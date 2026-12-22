package main

import (
	"bytes"
	"strings"
	"testing"
)

// El editor de chat tiene que ser una máquina de estados pura
// respecto del eco: estos tests la ejercitan sin terminal, con un
// buffer como pantalla.

func newTestChat() (*multiPlex, *bytes.Buffer) {
	var buf bytes.Buffer
	m := &multiPlex{
		done: make(chan struct{}),
		echo: &buf,
		mode: mModeChat,
	}
	return m, &buf
}

func (m *multiPlex) lineText() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return string(m.line)
}

// tipeo básico: lo que entra, ecoa y queda en la línea
func TestMultiChatTipo(t *testing.T) {
	m, _ := newTestChat()
	m.feed([]byte("hola jubilarte"))
	if got := m.lineText(); got != "hola jubilarte" {
		t.Fatalf("línea = %q, esperaba %q", got, "hola jubilarte")
	}
}

// BS borra un RUNE completo, no un byte: "hola😀" + BS → "hola"
func TestMultiChatBackspaceRune(t *testing.T) {
	m, _ := newTestChat()
	m.feed([]byte("hola\xf0\x9f\x98\x80")) // "hola😀"
	if got := m.lineText(); got != "hola😀" {
		t.Fatalf("línea = %q, esperaba %q", got, "hola😀")
	}
	m.feed([]byte{mBS})
	if got := m.lineText(); got != "hola" {
		t.Fatalf("tras BS línea = %q, esperaba %q", got, "hola")
	}
}

// un emoji partido entre dos lecturas no se pierde ni se corta
func TestMultiChatRunesPartidos(t *testing.T) {
	m, _ := newTestChat()
	m.feed([]byte("ho\xF0")) // medio emoji
	if got := m.lineText(); got != "ho" {
		t.Fatalf("línea a mitad de rune = %q, esperaba %q", got, "ho")
	}
	m.feed([]byte("\x9F\x98\x80!")) // llega el resto
	if got := m.lineText(); got != "ho😀!" {
		t.Fatalf("línea = %q, esperaba %q", got, "ho😀!")
	}
}

// ^U limpia la línea de un golpe
func TestMultiChatCtrlU(t *testing.T) {
	m, buf := newTestChat()
	m.feed([]byte("chau chau"))
	m.feed([]byte{mCtrlU})
	if got := m.lineText(); got != "" {
		t.Fatalf("tras ^U línea = %q, esperaba vacía", got)
	}
	if !strings.Contains(buf.String(), "\r\x1b[K") {
		t.Fatal("el ^U no borró la línea de la pantalla")
	}
}

// ^C descarta la línea y avisa
func TestMultiChatCtrlC(t *testing.T) {
	m, buf := newTestChat()
	m.feed([]byte("no salgo"))
	m.feed([]byte{mCtrlC})
	if got := m.lineText(); got != "" {
		t.Fatalf("tras ^C línea = %q, esperaba vacía", got)
	}
	if !strings.Contains(buf.String(), "^C") {
		t.Fatal("el ^C no avisó en pantalla")
	}
}

// las flechas (ESC [ A) no ensucian la línea: se tragan enteras
func TestMultiChatFlechas(t *testing.T) {
	m, _ := newTestChat()
	m.feed([]byte("ab\x1b[A\x1b[Dcd"))
	if got := m.lineText(); got != "abcd" {
		t.Fatalf("línea = %q, esperaba %q (flechas tragadas)", got, "abcd")
	}
}

// Ctrl+T alterna: ssh → chat (hint) → ssh (hint)
func TestMultiCtrlTAlterna(t *testing.T) {
	var buf bytes.Buffer
	m := &multiPlex{done: make(chan struct{}), echo: &buf, mode: mModeSSH}
	m.feed([]byte{mCtrlT})
	if m.mode != mModeChat {
		t.Fatalf("modo = %d, esperaba chat", m.mode)
	}
	if !strings.Contains(buf.String(), "CHAT") {
		t.Fatal("el toggle a chat no mostró el hint")
	}
	m.feed([]byte{mCtrlT})
	if m.mode != mModeSSH {
		t.Fatalf("modo = %d, esperaba ssh", m.mode)
	}
	if !strings.Contains(buf.String(), "SSH") {
		t.Fatal("el toggle a ssh no mostró el hint")
	}
}

// en modo ssh TODO viaja al proceso salvo el Ctrl+T
func TestMultiSSHFeed(t *testing.T) {
	var buf bytes.Buffer
	m := &multiPlex{
		done:  make(chan struct{}),
		echo:  &buf,
		mode:  mModeSSH,
		stdin: &nopCloser{&buf},
	}
	m.feed([]byte("apt up\x14grade"))
	// "apt up" viajó, Ctrl+T alternó, "grade" quedó para el chat
	if m.mode != mModeChat {
		t.Fatalf("modo = %d, esperaba chat tras Ctrl+T", m.mode)
	}
	if got := m.lineText(); got != "grade" {
		t.Fatalf("línea = %q, esperaba %q", got, "grade")
	}
}

// feed sobre un multiPlex muerto no toca nada
func TestMultiDeadNoCome(t *testing.T) {
	m, buf := newTestChat()
	close(m.done)
	m.mu.Lock()
	m.dead = true
	m.mu.Unlock()
	m.feed([]byte("zombi"))
	if got := m.lineText(); got != "" {
		t.Fatalf("el muerto comió teclas: línea = %q", got)
	}
	if buf.Len() != 0 {
		t.Fatal("el muerto escribió en pantalla")
	}
}

type nopCloser struct{ w *bytes.Buffer }

func (n *nopCloser) Write(p []byte) (int, error) { return n.w.Write(p) }
func (n *nopCloser) Close() error                { return nil }
