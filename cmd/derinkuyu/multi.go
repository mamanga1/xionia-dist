package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// ============================================================
// multi.go — MULTITAREA REAL, sin TUI: mientras vive un ssh por
// túnel, el MISMO teclado y la MISMA pantalla alternan entre el
// proceso remoto y el chat del kernel.
//
// Regla de oro (la que hace esto posible): EXACTAMENTE UN lector
// de stdin por instante. Durante el ssh, el readline de la consola
// duerme entre líneas (entra y sale de raw por cada Readline) y su
// ioloop no lee — el lector de acá es el único dueño del teclado,
// con poll de vuelta corta (50 ms) para que al morir el ssh no
// quede un lector zombi robándole teclas al readline que despierta.
//
// Ctrl+T (0x14) alterna ssh ↔ chat. En ssh, cada byte viaja al
// proceso (con -tt el ^C es SIGINT remoto, como siempre; ojo: el
// Ctrl+T local NUNCA llega al remoto). En chat: Enter manda por el
// kernel, BS borra un rune UTF-8 completo, ^U limpia la línea y ^C
// la descarta.
//
// Limitación asumida y aceptada: una sola corriente en pantalla —
// el output del ssh puede pisar la línea de chat en curso (nada se
// pierde: el mensaje que llega se imprime entero).
// ============================================================

const (
	mCtrlT = 0x14 // alterna ssh ↔ chat
	mBS    = 0x7f // backspace: borra un rune completo
	mCtrlU = 0x15 // limpia la línea
	mCtrlC = 0x03 // descarta la línea (en ssh viaja al proceso)
	mESC   = 0x1b // inicio de secuencia de flechas: se traga
)

const (
	mModeSSH  = 0 // el teclado es del proceso remoto
	mModeChat = 1 // el teclado es del editor de chat
)

// multiPlex — el estado vivo de una sesión multitarea. NACE y
// MUERE con el ssh del túnel: no hay nada que cerrar a mano.
type multiPlex struct {
	sc    *shellCtx
	peer  string         // DID del nodo del túnel (chat por defecto)
	stdin io.WriteCloser // StdinPipe del ssh (modo ssh)
	done  chan struct{}  // cerrado cuando el ssh muere
	echo  io.Writer      // por dónde se hace el eco (tests: buffer)

	mu      sync.Mutex
	mode    int    // mModeSSH · mModeChat
	line    []rune // línea en curso del editor de chat
	pending []byte // rune UTF-8 partido entre dos lecturas
	esc     int    // bytes de secuencia ESC por tragar
	dead    bool   // el ssh ya murió: no se toca nada

	sendMu sync.Mutex // serializa los Send (van en goroutine)
}

// alive — ¿el ssh del túnel sigue corriendo?
func (m *multiPlex) alive() bool {
	select {
	case <-m.done:
		return false
	default:
		return true
	}
}

// chatTarget — ¿a quién le habla el editor? Al chat activo si lo
// hay (to <alias>), si no al nodo del túnel. Así se puede abrir el
// ssh a tvbox y chatear con jubilarte a la vez.
func (m *multiPlex) chatTarget() string {
	if m.sc != nil && m.sc.chatWith != "" {
		return m.sc.chatWith
	}
	return m.peer
}

// ---------- el lector (el único dueño del teclado) ----------

// readLoop — poll de vuelta corta: cada 50 ms mira si el ssh sigue
// vivo, así jamás queda un lector zombi compitiéndole por las
// teclas al readline cuando la consola despierta.
func (m *multiPlex) readLoop() {
	buf := make([]byte, 1024)
	for {
		if !m.alive() {
			return
		}
		p := []unix.PollFd{{Fd: 0, Events: unix.POLLIN}}
		n, err := unix.Poll(p, 50)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if n == 0 {
			continue // ventana para notar que el ssh murió
		}
		r, err := unix.Read(0, buf)
		if r <= 0 || err != nil {
			return
		}
		m.feed(buf[:r])
	}
}

// feed — un chorrito de bytes crudos del teclado. Dispatch por modo.
func (m *multiPlex) feed(b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dead {
		return
	}
	if m.mode == mModeSSH {
		for len(b) > 0 {
			// corta en el primer Ctrl+T; el resto viaja entero
			if i := bytes.IndexByte(b, mCtrlT); i >= 0 {
				m.writeSSHLocked(b[:i])
				b = b[i+1:]
				m.toChatLocked()
				// lo que venía pegado al Ctrl+T ya es del chat
				m.chatKeysLocked(b)
				return
			}
			m.writeSSHLocked(b)
			b = nil
		}
		return
	}
	m.chatKeysLocked(b)
}

// writeSSHLocked — al proceso remoto, tal cual (menos Ctrl+T).
func (m *multiPlex) writeSSHLocked(p []byte) {
	if len(p) == 0 || m.stdin == nil {
		return
	}
	_, _ = m.stdin.Write(p) // si murió: el done corta el loop igual
}

// ---------- el editor de chat ----------

// chatKeysLocked — decodifica UTF-8 incremental (un emoji puede
// llegar partido en dos lecturas) y despacha rune por rune.
func (m *multiPlex) chatKeysLocked(b []byte) {
	m.pending = append(m.pending, b...)
	for len(m.pending) > 0 {
		if !utf8.FullRune(m.pending) {
			return // esperar el resto del rune
		}
		r, size := utf8.DecodeRune(m.pending)
		m.pending = m.pending[size:]
		if r == utf8.RuneError && size == 1 {
			continue // byte basura: al tacho
		}
		m.chatKeyLocked(r)
		// si la tecla fue un Ctrl+T, lo que queda del chorrito
		// ya le pertenece al ssh
		if m.mode == mModeSSH {
			m.writeSSHLocked(m.pending)
			m.pending = nil
			return
		}
	}
}

// chatKeyLocked — una tecla del editor. Requiere m.mu.
func (m *multiPlex) chatKeyLocked(r rune) {
	// secuencia ESC (flechas, etc.): se traga entera
	if m.esc > 0 {
		m.esc--
		return
	}
	switch {
	case r == mCtrlT:
		m.toSSHLocked()
	case r == '\r' || r == '\n':
		m.enterLocked()
	case r == mBS:
		if len(m.line) > 0 {
			last := m.line[len(m.line)-1]
			m.line = m.line[:len(m.line)-1]
			if last >= 0x1100 {
				fmt.Fprint(m.echo, "\b \b") // celda extra del rune ancho
			}
			fmt.Fprint(m.echo, "\b \b")
		}
	case r == mCtrlU:
		m.eraseLineLocked()
		m.line = nil
	case r == mCtrlC:
		m.eraseLineLocked()
		m.line = nil
		fmt.Fprint(m.echo, "^C\r\n")
	case r == mESC:
		m.esc = 2 // ESC [ A: dos bytes más y estuvo
	case r < 0x20:
		// otros controles: no tienen sentido en el chat
	default:
		m.line = append(m.line, r)
		fmt.Fprintf(m.echo, "%c", r)
	}
}

// enterLocked — manda la línea por el kernel (10s de presupuesto)
// y limpia el editor. El Send va en goroutine con su propio lock:
// si el camino es relay y tarda, el teclado NUNCA se congela.
func (m *multiPlex) enterLocked() {
	text := strings.TrimSpace(string(m.line))
	m.line = nil
	fmt.Fprint(m.echo, "\r\n")
	if text == "" || m.sc == nil {
		return
	}
	target := m.chatTarget()
	fmt.Fprintf(m.echo, "%s\r\n",
		styleOK.Render(fmt.Sprintf("📤 Vos → %s: %s", m.sc.displayName(target), text)))
	go func() {
		m.sendMu.Lock()
		defer m.sendMu.Unlock()
		ctx, cancel := context.WithTimeout(m.sc.ctx, 10*time.Second)
		defer cancel()
		if _, err := m.sc.k.Send(ctx, target, []byte(text)); err != nil {
			m.print("\r\n%s\r\n", styleErr.Render("❌ no pudo salir el mensaje: "+err.Error()))
		}
	}()
}

// print — printf propio del mundo crudo (todo con \r\n, OPOST off).
func (m *multiPlex) print(format string, args ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dead {
		return
	}
	fmt.Fprintf(m.echo, format, args...)
}

// eraseLineLocked — borra la línea en curso de la pantalla.
func (m *multiPlex) eraseLineLocked() {
	fmt.Fprint(m.echo, "\r\x1b[K")
}

// reechoLocked — vuelve a dibujar la línea en curso (tras un
// mensaje que la pisó).
func (m *multiPlex) reechoLocked() {
	if len(m.line) > 0 {
		fmt.Fprintf(m.echo, "%s", string(m.line))
	}
}

// toChatLocked — Ctrl+T desde el ssh: el teclado pasa al editor.
func (m *multiPlex) toChatLocked() {
	m.mode = mModeChat
	m.esc = 0
	name := m.peer
	if m.sc != nil {
		name = m.sc.displayName(m.chatTarget())
	}
	fmt.Fprintf(m.echo, "\r\n· CHAT con %s — Enter manda · ^U limpia · ^C descarta · Ctrl+T vuelve al ssh\r\n", name)
}

// toSSHLocked — Ctrl+T desde el chat: el teclado vuelve al proceso.
func (m *multiPlex) toSSHLocked() {
	m.mode = mModeSSH
	fmt.Fprint(m.echo, "\r\n· SSH — Ctrl+T vuelve al chat\r\n")
}

// incoming — un mensaje del kernel mientras vive la sesión. Borra
// la línea en curso, imprime el mensaje entero y la re-ecoa: nada
// se pierde aunque el ssh esté escupiendo output.
func (m *multiPlex) incoming(peer, text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dead {
		return
	}
	ts := time.Now().Format("15:04:05")
	name := peer
	if m.sc != nil {
		name = m.sc.displayName(peer)
	}
	m.eraseLineLocked()
	fmt.Fprintf(m.echo, "\r\n%s\r\n",
		styleGreen.Render(fmt.Sprintf("[%s] 💬 %s: %s", ts, name, text)))
	m.reechoLocked()
}

// ---------- la terminal cruda ----------

// multiRaw — la terminal en raw para el multiplexor: sin eco del
// driver (eco nosotros), sin línea (byte a byte), sin señales (el
// ^C viaja como byte: al ssh como SIGINT remoto, al chat como
// descarte) y sin OPOST (los \r\n los controlamos nosotros).
func multiRaw() (*unix.Termios, error) {
	old, err := unix.IoctlGetTermios(0, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	raw := *old
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP |
		unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(0, unix.TCSETS, &raw); err != nil {
		return nil, err
	}
	return old, nil
}

// multiRestore — la terminal vuelve a como la encontró.
func multiRestore(old *unix.Termios) {
	if old != nil {
		_ = unix.IoctlSetTermios(0, unix.TCSETS, old)
	}
}

// ---------- la entrada del túnel ----------

// multiSSH — corre el ssh del túnel en primer plano PERO con el
// teclado multiplexado: todo byte viaja al proceso salvo Ctrl+T,
// que alterna al editor de chat. Sin TTY local (o sin raw posible)
// cae al ssh clásico de siempre: nadie prometió multitarea sin
// terminal.
func (sc *shellCtx) multiSSH(cmd *exec.Cmd, peer string) error {
	if !isTerminal(os.Stdin) {
		cmd.Stdin = os.Stdin
		return cmd.Run()
	}
	old, err := multiRaw()
	if err != nil {
		cmd.Stdin = os.Stdin
		return cmd.Run()
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		multiRestore(old)
		cmd.Stdin = os.Stdin
		return cmd.Run()
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		multiRestore(old)
		return err
	}
	m := &multiPlex{
		sc:    sc,
		peer:  peer,
		stdin: stdin,
		done:  make(chan struct{}),
		echo:  os.Stdout,
	}
	sc.multi.Store(m)
	go m.readLoop()

	waitErr := cmd.Wait()

	// Orden de cierre: dead corta el feed, done corta el lector,
	// restore devuelve la terminal y recién ahí los mensajes del
	// kernel vuelven a su camino normal (con la terminal ya cocida).
	m.mu.Lock()
	m.dead = true
	m.mu.Unlock()
	close(m.done)
	multiRestore(old)
	sc.multi.Store(nil)
	return waitErr
}
