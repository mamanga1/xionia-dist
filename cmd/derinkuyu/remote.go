// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// remote.go — TÚNELES SSH POR DID · nivel 1: LAS TRES PUERTAS.
//
// Hermano de sangre del XFER: mismos frames de texto por la sesión Noise
// que ya existe, mismo SendDirect (JAMÁS relay), mismo demux por prefijo
// en el OnMessage de la consola. pkg/ queda INTACTO: todo vive acá.
//
// Nivel 0 ejecutaba openssh al pedido. Nivel 1 le agrega las tres puertas
// del MEMO-INTERNO-TUNEL-SSH-POR-DID (§4) y las correcciones del veredicto
// de auditoría (A–H):
//
//      PUERTA 1 — ACL del kernel:       quién puede hablarme (ya existía).
//      PUERTA 2 — catálogo sellado:     quién puede administrar el host.
//                  remote-admin.json, firmado Ed25519 por el dueño.
//                  Nivel 1: un solo perfil, ROOT_ADMIN (todo lo que deja
//                  hacer la cuenta que corre la consola del bastión).
//      PUERTA 3 — clave efímera:        con qué clave y por cuánto tiempo.
//                  ed25519 que nace y muere con la sesión; el sshd de
//                  sesión NO acepta passwords ni claves permanentes.
//
//      operador:  remote <alias|DID> [usuario]
//        1. consola genera par ed25519 efímero y manda TUNREQ con la
//           clave pública DENTRO del pedido (viaja cifrada por Noise)
//        2. bastión: ACL ✓ → catálogo ROOT_ADMIN ✓ → crea directorio de
//           sesión (host key propio + authorized_keys con ESA clave +
//           sshd_config aislado) → EJECUTA `sshd -i -f <cfg>` → SONDA:
//           espera el banner "SSH-2.0-…" real antes de confirmar
//        3. cliente: listener efímero 127.0.0.1:0 + `ssh -i <clave
//           efímera>` nativo ahí (solo esa clave: sin passwords, sin
//           agente, sin claves del operador)
//        4. datos:   TUNC / TUNS numerados + ACK (stop-and-wait, 1 KB)
//        5. cierre:  TUNBYE → muere el directorio de sesión, muere la
//           clave, y queda el registro FIRMADO (DID, huellas, bytes, duración)
//
// Protocolo TUN v2 (texto, como XFER — el header termina en el primer \n):
//
//      TUNREQ:<id>\n<authorized_keys>  pedido (cliente → bastión). El id
//                                     tiene 128 bits de entropía (32 hex).
//      TUNOK:<id>\n<fp_host>           sshd de sesión VIVO y hablando SSH
//                                     (la sonda leyó su banner). El body
//                                     es la huella del host key de sesión.
//      TUNNO:<id>:<MOTIVO>             rechazo idempotente. MOTIVOS:
//                                     NOT_ADMIN | BAD_KEY | SSHD_DOWN |
//                                     SSHD_NOT_READY | RATE_LIMIT |
//                                     TOO_MANY | CLOSING
//      TUNC:<id>:<n>\n<bytes>          datos cliente → bastión (chunk n, 1-based)
//      TUNS:<id>:<n>\n<bytes>          datos bastión → cliente
//      TUNACKC:<id>:<n>                ACK del chunk n de la dirección C
//      TUNACKS:<id>:<n>                ACK del chunk n de la dirección S
//      TUNBYE:<id>:<motivo>            cierre limpio de cualquier lado
//
// Correcciones de auditoría (v9.3 → v9.4):
//   A. idempotencia con estados STARTING/READY/FAILED: TUNOK solo en READY;
//      TUNNO se re-confirma dentro de una ventana de gracia; un túnel
//      existente solo responde a SU par (t.peer == peer).
//   B. ids de 128 bits + validación de formato en todo frame que entra.
//   C. ciclo de vida del engine: closing + goTrack (ninguna goroutine se
//      agota del WaitGroup después de que Close() empezó a esperar).
//   D. writeFull: ninguna escritura parcial se calla; corto = túnel caído.
//   E. límites: túneles entrantes totales, por DID, ejecuciones de sshd
//      por DID por ventana (rate limit), preBuf acotado por túnel.
//   F. vencimientos: el cliente que nunca conecta su ssh local y el
//      bastión que nunca recibe el primer chunk se cierran solos (IDLE).
//   G. TUNOK = servicio SSH operativo (la sonda leyó el banner), no
//      "proceso lanzado". Un sshd que nace muerto da SSHD_NOT_READY con
//      las últimas palabras del proceso para el diagnóstico.
//   H. sin fallback a 127.0.0.1:22: la regla es UN sshd PROPIO por sesión.
//      Si no se puede ejecutar, es TUNNO — jamás un servidor ajeno.
//
// Nivel 1.1 (coda tras la valoración de campo, prueba WARP):
//   I. failures con tope (1024) y poda por edad: un par autenticado pero
//      no-admin no puede hacer crecer el mapa de TUNNO inundando TUNREQ
//      con ids únicos (el rate limit E solo cuenta ejecuciones de sshd,
//      y un NOT_ADMIN jamás llega a ejecutar).
//   J. sweep al arranque: tun-sess se barre completo al construir el
//      engine — un SIGKILL deja directorios de sesión atrás; ninguna
//      clave sobrevive a un reinicio.
//
// Nivel 1.2 (fix K — la chispa, tras la prueba WARP tvbox↔xeon en campo:
// sin un chat que mueva al kernel, la sesión directa dormida se comía el
// TUNREQ completo):
//   K. Open dispara la chispa ANTES del primer TUNREQ: el __PING__ por
//      el send NORMAL del kernel (el mismo camino del chat — relay de
//      fallback + hole-punching) es lo único que despierta el directo.
//      La repite mientras se negocia y, con chispa, la paciencia sube a
//      24s (el directo en frío tardó ~20s medido). El túnel sigue
//      viajando JAMÁS por relay: la chispa solo enciende el camino.
//
// Desviación declarada del memo: D2 pedía ventana 8 y fragmentos de 4 KB;
// este adaptador es stop-and-wait de 1 KB (decisión sellada del nivel 0:
// interactivo, retransmite barato). D8 (campo de canal del protocolo) se
// resuelve por ahora con el multiplexado de canales del propio OpenSSH
// (shell + sftp sobre la MISMA conexión ssh); el canal del protocolo TUN
// sigue pendiente para el nivel 2.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/kernel"
)

// ============================================================
// Constantes del protocolo y límites
// ============================================================

const (
	tunChunkMax   = 1024 // decisión sellada: 1 KB interactivo
	tunErrRetry   = 500 * time.Millisecond
	tunReqTimeout = 12 * time.Second
	tunReqWake    = 24 * time.Second // K: paciencia con chispa (directo frío ~20s, medido en campo)
	tunWakeEach   = 8                // K: re-chispa cada 8 retransmisiones de TUNREQ (≈4s)
	tunInboxLen   = 256
	tunPreBufMax  = 64 * 1024 // banner del sshd antes de que conecte el ssh local

	tunIDLen = 32 // 16 bytes hex = 128 bits de entropía

	// catálogo sellado (puerta 2) y registro (D6)
	remoteAdminFile = "remote-admin.json"
	remoteLogFile   = "remote-sesiones.jsonl"
	remotePerfil    = "ROOT_ADMIN" // nivel 1: un solo perfil, todo el host
)

// estados del túnel (puerta A del veredicto: idempotencia con estados).
const (
	tunStarting int32 = iota
	tunReady
	tunFailed
)

var errTunClosed = fmt.Errorf("túnel cerrado")

// ============================================================
// Engine
// ============================================================

// directSender — la primitiva del kernel que hace imposible el relay
// (misma aserción que hace el XFER).
type directSender interface {
	SendDirect(peerDID string, payload []byte) error
}

type remoteEngine struct {
	ds      directSender
	onEvent func(string)
	reqSem  chan struct{}

	// El bastión ejecuta ESTE binario con ESTOS args al llegar el pedido.
	// Producción: sshd del sistema, ["-i", "-f", <cfg de sesión>]. El
	// override total existe para el laboratorio (fakes y openssh portable
	// con sus libs); con override el cfg de sesión NO se pasa al proceso.
	sshdBin  string
	sshdArgs []string
	sshdEnv  []string

	// Bastión: dónde viven catálogo, registro y sesiones efímeras, y con
	// qué identidad se firma todo (la del nodo: identity.Identity).
	dataDir string
	sig     identity.Identity

	mu       sync.Mutex
	closing  bool
	incoming map[string]*tunnel     // yo soy bastión
	outgoing map[string]*tunnel     // yo soy cliente
	execHist map[string][]time.Time // ejecuciones de sshd por DID (rate limit)
	failures map[string]tunFailure  // TUNNO reciente por id (re-confirmación)

	// Fix K — la chispa: send NORMAL del kernel (el camino del chat:
	// relay de fallback + hole-punching) que despierta la sesión
	// directa. La inyecta newRemoteFromKernel; nil en el laboratorio
	// (tests sin kernel) → comportamiento exacto del 1.1.
	wake func(peer string)

	wg sync.WaitGroup

	// tests los aceleran / ajustan
	ackTimeout    time.Duration
	probeWait     time.Duration // sonda de banner tras el exec (G)
	localWait     time.Duration // cliente: conexión del ssh local (F)
	firstDataWait time.Duration // bastión: primer chunk de datos (F)
	failGrace     time.Duration // ventana de re-confirmación de TUNNO (A)
	rateWindow    time.Duration // ventana del rate limit (E)
	maxIncoming   int           // túneles entrantes simultáneos (E)
	maxPerPeer    int           // túneles simultáneos por DID (E)
	rateMax       int           // ejecuciones de sshd por DID por ventana (E)

	logMu sync.Mutex
}

// tunFailure — el TUNNO idempotente: un pedido repetido dentro de la
// gracia re-confirma el rechazo SIN volver a ejecutar nada.
type tunFailure struct {
	peer string
	why  string
	at   time.Time
}

// tunFailuresMax — tope del mapa de TUNNO idempotentes (fix I). Un par
// autenticado pero no-admin inunda TUNREQ con ids únicos: el rate limit
// (E) solo cuenta EJECUCIONES de sshd y un NOT_ADMIN jamás llega a
// ejecutar, así que cada rechazo deja una entrada que nadie borra. Con
// tope: se poda lo vencido y, si igual quedó lleno, se va el rechazo más
// viejo (el que más cerca está de vencer solo).
const tunFailuresMax = 1024

// newRemoteEngine — constructor (tests incluidos: pueden punter su propio
// "sshd" en sshdBin para probar el camino de ejecución).
func newRemoteEngine(ds directSender, onEvent func(string), sshdBin string) *remoteEngine {
	return &remoteEngine{
		ds:            ds,
		onEvent:       onEvent,
		reqSem:        make(chan struct{}, 16),
		sshdBin:       sshdBin,
		incoming:      map[string]*tunnel{},
		outgoing:      map[string]*tunnel{},
		execHist:      map[string][]time.Time{},
		failures:      map[string]tunFailure{},
		ackTimeout:    2 * time.Second,
		probeWait:     5 * time.Second,
		localWait:     90 * time.Second,
		firstDataWait: 180 * time.Second,
		failGrace:     30 * time.Second,
		rateWindow:    time.Minute,
		maxIncoming:   4,
		maxPerPeer:    2,
		rateMax:       6,
	}
}

// resolveSSHDBin — dónde vive el openssh del nodo, si vive.
func resolveSSHDBin() string {
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	for _, d := range []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
		if _, err := os.Stat(d); err == nil {
			return d
		}
	}
	return ""
}

// newRemoteFromKernel — el que usa la consola (hermano del xfer.New).
// Sin sshd en el nodo no es error: ese nodo solo puede ser cliente.
// dataDir + id (identidad del nodo) son del ROL BASTIÓN: catálogo sellado,
// registro firmado y directorios de sesión.
func newRemoteFromKernel(kern kernel.Kernel, id identity.Identity, dataDir string, onEvent func(string)) (*remoteEngine, error) {
	ds, ok := kern.(directSender)
	if !ok {
		return nil, fmt.Errorf("kernel sin SendDirect")
	}
	e := newRemoteEngine(ds, onEvent, resolveSSHDBin())
	e.sig = id
	e.dataDir = dataDir
	e.sweepSessions() // fix J: residuos de una vida anterior, fuera
	// Fix K — la chispa: el send NORMAL del kernel (relay de fallback
	// + dispara el hole-punching) es lo único que despierta una
	// sesión directa dormida. El TUNREQ y los datos del túnel siguen
	// viajando SOLO por SendDirect — jamás relay. El receptor ignora
	// el __PING__ en silencio (main.go lo descarta del chat).
	e.wake = func(peer string) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = kern.Send(ctx, peer, []byte("__PING__"))
	}
	return e, nil
}

// sweepSessions — barre el piso de sesiones al arrancar (fix J). Ninguna
// sesión sobrevive al proceso: los sshd -i mueren solos por EOF en stdin
// cuando la consola se va, pero un SIGKILL o un corte de luz deja los
// DIRECTORIOS de sesión atrás. Si hay algo en tun-sess ahora, es residuo
// de una vida anterior: fuera.
func (e *remoteEngine) sweepSessions() {
	if e.dataDir == "" {
		return
	}
	if err := os.RemoveAll(filepath.Join(e.dataDir, "tun-sess")); err != nil {
		e.event("⚠️ no pude barrer residuos de tun-sess: " + err.Error())
	}
	for _, pat := range []string{"tun-key-*", "tun-kh-*"} {
		if matches, err := filepath.Glob(filepath.Join(e.dataDir, pat)); err == nil {
			for _, m := range matches {
				_ = os.Remove(m)
			}
		}
	}
}

// goTrack — el fix C del veredicto: NINGUNA goroutine del engine nace
// sin pasar por acá. Add() y el chequeo de closing viven bajo el mismo
// mutex, así Close() nunca espera un WaitGroup que todavía puede crecer.
func (e *remoteEngine) goTrack(fn func()) bool {
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return false
	}
	e.wg.Add(1)
	e.mu.Unlock()
	go func() {
		defer e.wg.Done()
		fn()
	}()
	return true
}

// Close — cierre ordenado de todo (BYE a los pares antes de morir).
func (e *remoteEngine) Close() {
	e.mu.Lock()
	e.closing = true
	all := make([]*tunnel, 0, len(e.incoming)+len(e.outgoing))
	for _, t := range e.incoming {
		all = append(all, t)
	}
	for _, t := range e.outgoing {
		all = append(all, t)
	}
	e.mu.Unlock()
	for _, t := range all {
		t.close("SHUTDOWN")
	}
	e.wg.Wait()
}

func (e *remoteEngine) event(s string) {
	if e.onEvent != nil {
		e.onEvent(s)
	}
}

// Count — túneles vivos (tests y diagnóstico).
func (e *remoteEngine) Count() (in, out int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.incoming), len(e.outgoing)
}

// TunInfo — lo que ve el operador en `remote list`.
type TunInfo struct {
	ID       string
	Peer     string
	IsClient bool
	Ready    bool
	Rx, Tx   int64
	Age      time.Duration
}

func (t *tunnel) info() TunInfo {
	return TunInfo{
		ID:       t.id,
		Peer:     t.peer,
		IsClient: t.isClient,
		Ready:    atomic.LoadInt32(&t.state) == tunReady,
		Rx:       t.rx.Load(),
		Tx:       t.tx.Load(),
		Age:      time.Since(t.opened).Round(time.Second),
	}
}

// Tunnels — snapshot de los túneles vivos (remote list).
func (e *remoteEngine) Tunnels() []TunInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]TunInfo, 0, len(e.incoming)+len(e.outgoing))
	for _, t := range e.outgoing {
		out = append(out, t.info())
	}
	for _, t := range e.incoming {
		out = append(out, t.info())
	}
	return out
}

// CloseTunnel — `remote close <prefijo>`: cierra un túnel propio por
// prefijo de id (mínimo 4 caracteres, sin ambigüedad).
func (e *remoteEngine) CloseTunnel(prefix string) (bool, error) {
	if len(prefix) < 4 {
		return false, fmt.Errorf("dame al menos 4 caracteres del id")
	}
	e.mu.Lock()
	var hit *tunnel
	for _, m := range []map[string]*tunnel{e.outgoing, e.incoming} {
		for id, t := range m {
			if strings.HasPrefix(id, prefix) {
				if hit != nil {
					e.mu.Unlock()
					return false, fmt.Errorf("prefijo ambiguo")
				}
				hit = t
			}
		}
	}
	e.mu.Unlock()
	if hit == nil {
		return false, nil
	}
	hit.close("MANUAL")
	return true, nil
}

// ============================================================
// Claves efímeras (puerta 3) — sin dependencias nuevas:
// el formato OpenSSH (público y privado) se arma a mano.
// ============================================================

func sshPackString(s []byte) []byte {
	out := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(out, uint32(len(s)))
	copy(out[4:], s)
	return out
}

// sshFP — huella al estilo OpenSSH: SHA256:base64-sin-padding del blob.
func sshFP(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// genOpenSSHKeypair — par ed25519 efímero con formato OpenSSH de stock:
//   - privPEM: bloque "BEGIN OPENSSH PRIVATE KEY" (cifrado none) que el
//     `ssh -i` y el `sshd HostKey` de stock aceptan sin parchear nada;
//   - pubLine: línea de authorized_keys "ssh-ed25519 AAAA… comentario";
//   - fp: huella SHA256 del blob público.
//
// La clave privada NUNCA toca disco del lado cliente: vive en memoria el
// tiempo del túnel (cmdRemote la baja a un archivo 0600 solo porque el
// ssh de stock exige un path, y lo borra al salir).
func genOpenSSHKeypair(comment string) (privPEM []byte, pubLine, fp string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", "", err
	}
	pubBlob := append(sshPackString([]byte("ssh-ed25519")), sshPackString(pub)...)

	// bloque privado: openssh-key-v1, cipher none, 1 clave
	seed := priv.Seed()
	sk64 := append(append([]byte{}, seed...), pub...) // ed25519: seed || pub
	var chk [4]byte
	_, _ = rand.Read(chk[:])
	inner := []byte{}
	inner = append(inner, chk[:]...) // checkint
	inner = append(inner, chk[:]...) // checkint (repetido)
	inner = append(inner, sshPackString([]byte("ssh-ed25519"))...)
	inner = append(inner, sshPackString(pub)...)
	inner = append(inner, sshPackString(sk64)...)
	inner = append(inner, sshPackString([]byte(comment))...)
	for i := byte(1); len(inner)%8 != 0; i++ { // padding 1,2,3…
		inner = append(inner, i)
	}

	var body bytes.Buffer
	body.WriteString("openssh-key-v1\x00")
	body.Write(sshPackString([]byte("none"))) // ciphername
	body.Write(sshPackString([]byte("none"))) // kdfname
	body.Write(sshPackString(nil))            // kdfoptions
	var nkeys [4]byte
	binary.BigEndian.PutUint32(nkeys[:], 1)
	body.Write(nkeys[:])
	body.Write(sshPackString(pubBlob))
	body.Write(sshPackString(inner))

	b64 := base64.StdEncoding.EncodeToString(body.Bytes())
	var pem bytes.Buffer
	pem.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(b64) > 70 {
		pem.WriteString(b64[:70])
		pem.WriteByte('\n')
		b64 = b64[70:]
	}
	if b64 != "" {
		pem.WriteString(b64)
		pem.WriteByte('\n')
	}
	pem.WriteString("-----END OPENSSH PRIVATE KEY-----\n")

	pubLine = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(pubBlob) + " " + comment
	return pem.Bytes(), pubLine, sshFP(pubBlob), nil
}

// parseEphPubKey — el bastión valida la clave pública que llega en el
// TUNREQ: UNA línea, sin opciones, solo ed25519, blob bien formado.
// Devuelve su huella (para el registro firmado). Todo lo demás es BAD_KEY.
func parseEphPubKey(line string) (string, error) {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 512 {
		return "", fmt.Errorf("línea vacía o demasiado larga")
	}
	f := strings.Fields(line)
	if len(f) < 2 || len(f) > 3 {
		return "", fmt.Errorf("se esperaba '<tipo> <base64> [comentario]'")
	}
	if f[0] != "ssh-ed25519" {
		return "", fmt.Errorf("solo ed25519, llegó %q", f[0])
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return "", err
	}
	// blob = string("ssh-ed25519") + string(pub 32 bytes)
	if len(blob) != 4+11+4+32 {
		return "", fmt.Errorf("blob de %d bytes (esperado 51)", len(blob))
	}
	if string(blob[4:15]) != "ssh-ed25519" {
		return "", errors.New("el blob no dice ssh-ed25519")
	}
	if binary.BigEndian.Uint32(blob[15:19]) != 32 {
		return "", errors.New("longitud de clave inesperada")
	}
	return sshFP(blob), nil
}

// writeFull — fix D: un io.Writer puede escribir menos bytes de los
// pedidos SIN errorar. Una escritura corta silenciosa trunca el flujo
// SSH: acá corta = error = túnel caído.
func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// ============================================================
// Demux — llamado DESDE el OnMessage (hilo de red: NO bloquear)
// ============================================================

// HandleIncoming — hermano del xfer.HandleIncoming. true = era TUN, consumido.
func (e *remoteEngine) HandleIncoming(peer string, payload []byte) bool {
	if !bytes.HasPrefix(payload, []byte("TUN")) {
		return false
	}
	head := payload
	var body []byte
	if i := bytes.IndexByte(payload, '\n'); i >= 0 {
		head, body = payload[:i], payload[i+1:]
	}
	f := strings.Split(string(head), ":")
	if len(f) < 2 || f[1] == "" {
		return true // prefijo nuestro, frame roto: tragado en silencio
	}
	id := f[1]
	switch f[0] {
	case "TUNREQ": // ejecutar openssh puede tardar: fuera del hilo de red
		if validTunID(id) {
			sem := e.reqSem
			if sem == nil {
				sem = make(chan struct{}, 16)
			}
			select {
			case sem <- struct{}{}:
				pubLine := strings.TrimSpace(string(body))
				if !e.goTrack(func() {
					defer func() { <-sem }()
					e.handleReq(peer, id, pubLine)
				}) {
					<-sem
				}
			default:
				// Saturación de pedidos concurrentes: descartar sin agotar goroutines
			}
		}
	case "TUNOK":
		e.route(peer, id, tunFrame{kind: "OK", body: body})
	case "TUNNO":
		why := "REFUSED"
		if len(f) >= 3 {
			why = f[2]
		}
		e.route(peer, id, tunFrame{kind: "NO", why: why})
	case "TUNC", "TUNS":
		if len(f) == 3 {
			if n, err := strconv.Atoi(f[2]); err == nil && n >= 1 {
				e.route(peer, id, tunFrame{kind: f[0][3:], seq: n, body: body})
			}
		}
	case "TUNACKC", "TUNACKS":
		if len(f) == 3 {
			if n, err := strconv.Atoi(f[2]); err == nil && n >= 1 {
				e.route(peer, id, tunFrame{kind: "ACK" + f[0][6:], seq: n})
			}
		}
	case "TUNBYE":
		why := "BYE"
		if len(f) >= 3 {
			why = f[2]
		}
		e.route(peer, id, tunFrame{kind: "BYE", why: why})
	}
	return true // todo lo que empieza con TUN es nuestro, se conozca o no
}

// route — busca el túnel por id y encola el frame (NUNCA bloquea:
// cola llena → drop; el ARQ del emisor retransmite). Fix B: ids de
// formato inválido no rutean a nada.
func (e *remoteEngine) route(peer, id string, fr tunFrame) {
	if !validTunID(id) {
		return
	}
	e.mu.Lock()
	t := e.outgoing[id]
	if t == nil {
		t = e.incoming[id]
	}
	if t != nil && t.peer != peer {
		t = nil // frame de otro par con un id que coincide: al cesto
	}
	e.mu.Unlock()
	if t == nil {
		return
	}
	// FIX ARQ-FRÍO (2ª mitad): los ACK jamás pasan por el inbox del
	// túnel — se aplican DIRECTO al sendChunk que espera. Un consumer
	// bloqueado escribiendo localmente (pipe lleno) deja de drenar su
	// inbox; si el ACK se encola atrás de retransmisiones y el inbox
	// se llena, el ACK se descarta y el stop-and-wait del par queda
	// congelado para siempre. ackIn es no-bloqueante (sendMu + chan 1).
	if fr.kind == "ACKC" || fr.kind == "ACKS" {
		t.ackIn(fr.seq)
		return
	}
	select {
	case t.inbox <- fr:
	default:
	}
}

// ============================================================
// Puerta 2 — catálogo sellado: remote-admin.json firmado por el dueño
// ============================================================

// adminCat — el catálogo más simple que un auditor lee entero: un perfil
// (ROOT_ADMIN) y la lista de DIDs habilitados. Firmado con la clave del
// nodo: si la firma no calza, el catálogo NO vale (fail closed).
type adminCat struct {
	V       int      `json:"v"`
	Perfil  string   `json:"perfil"`
	Admins  []string `json:"admins"`
	Updated string   `json:"updated"`
	Sig     string   `json:"sig,omitempty"`
}

func adminCatPayload(c adminCat) []byte {
	c.Sig = ""
	b, _ := json.Marshal(c)
	return b
}

func (e *remoteEngine) adminPath() string {
	return filepath.Join(e.dataDir, remoteAdminFile)
}

// AllowAdmin — `remote allow`: agrega un DID al catálogo y re-firma.
// Si el catálogo está manipulado o corrupto (firma inválida), el dueño lo
// RE-CREA desde vacío: el contenido viejo no es de fiar, pero la palabra
// del dueño sí (la clave que firma es la del propio nodo). Sin esto, un
// catálogo tocado dejaría la consola inoperable para siempre.
func (e *remoteEngine) AllowAdmin(did string) error {
	admins, err := e.loadAdmins()
	if err != nil {
		e.event("⚠️ catálogo sellado inválido (" + err.Error() + ") — el dueño lo re-crea desde cero")
		admins = nil
	}
	for _, a := range admins {
		if a == did {
			return nil // ya estaba
		}
	}
	admins = append(admins, did)
	return e.saveAdmins(admins)
}

// RevokeAdmin — `remote revoke`: saca un DID del catálogo y re-firma.
// Revocar es instantáneo para TUNNELES NUEVOS; los vivos se cortan con
// `remote close` o esperan su cierre (documentado en el LEEME).
func (e *remoteEngine) RevokeAdmin(did string) error {
	admins, err := e.loadAdmins()
	if err != nil {
		return err
	}
	out := admins[:0]
	for _, a := range admins {
		if a != did {
			out = append(out, a)
		}
	}
	return e.saveAdmins(out)
}

// loadAdmins — lee y VERIFICA. Cualquier problema (archivo corrupto,
// firma inválida, sin identidad para verificar) = lista vacía + error:
// fail closed. La puerta 2 jamás se abre sola.
func (e *remoteEngine) loadAdmins() ([]string, error) {
	data, err := os.ReadFile(e.adminPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // sin catálogo: nadie habilitado (estado por defecto)
		}
		return nil, fmt.Errorf("leyendo catálogo: %w", err)
	}
	var c adminCat
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("catálogo corrupto (JSON inválido): %w", err)
	}
	if e.sig == nil {
		return nil, errors.New("sin identidad del nodo para verificar la firma del catálogo")
	}
	sig, err := hex.DecodeString(c.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("catálogo sin firma válida")
	}
	if !ed25519.Verify(e.sig.PubKeyEd(), adminCatPayload(c), sig) {
		return nil, errors.New("FIRMA DEL CATÁLOGO INVÁLIDA — se ignora todo su contenido (fail closed)")
	}
	if c.Perfil != remotePerfil {
		return nil, fmt.Errorf("perfil desconocido %q (nivel 1: %s)", c.Perfil, remotePerfil)
	}
	return c.Admins, nil
}

// saveAdmins — persiste y firma el catálogo completo.
func (e *remoteEngine) saveAdmins(admins []string) error {
	if e.sig == nil {
		return errors.New("sin identidad del nodo: no puedo firmar el catálogo")
	}
	if e.dataDir == "" {
		return errors.New("sin dataDir")
	}
	sort.Strings(admins) // canónico: orden estable, firma reproducible
	c := adminCat{
		V:       1,
		Perfil:  remotePerfil,
		Admins:  admins,
		Updated: time.Now().UTC().Format(time.RFC3339),
	}
	c.Sig = hex.EncodeToString(e.sig.Sign(adminCatPayload(c)))
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.dataDir, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(e.adminPath(), data, 0600); err != nil {
		return err
	}
	return os.Chmod(e.adminPath(), 0600)
}

// ============================================================
// Bastión — el nodo que se deja someter: EJECUTA openssh al pedido
// ============================================================

// prepareSession — el directorio efímero de ESTA sesión (D4): host key
// propia, authorized_keys con LA clave efímera del par y un sshd_config
// aislado que no acepta passwords ni claves permanentes. Todo muere con
// la sesión. Solo se llama DESPUÉS de puerta 2 (catálogo) y de validar
// la clave: la clave de un par no autorizado jamás toca el disco.
func (e *remoteEngine) prepareSession(id, pubLine string) (sessDir, hostFP, keyFP string, err error) {
	if e.dataDir == "" {
		return "", "", "", errors.New("sin dataDir para la sesión")
	}
	keyFP, err = parseEphPubKey(pubLine)
	if err != nil {
		return "", "", "", err
	}
	sessDir = filepath.Join(e.dataDir, "tun-sess", id)
	if err := os.MkdirAll(sessDir, 0700); err != nil {
		return "", "", "", err
	}
	hostPriv, _, hFP, err := genOpenSSHKeypair("xionia-sesion-" + id)
	if err != nil {
		return "", "", "", err
	}
	hostKey := filepath.Join(sessDir, "host_ed25519")
	if err := os.WriteFile(hostKey, hostPriv, 0600); err != nil {
		return "", "", "", err
	}
	authKeys := filepath.Join(sessDir, "authorized_keys")
	if err := os.WriteFile(authKeys, []byte(pubLine+"\n"), 0600); err != nil {
		return "", "", "", err
	}
	// Config aislado: SOLO la clave efímera de esta sesión. Ni passwords,
	// ni PAM, ni las claves permanentes del usuario, ni su sshd_config.
	cfg := "HostKey " + hostKey + "\n" +
		"AuthorizedKeysFile " + authKeys + "\n" +
		"PasswordAuthentication no\n" +
		"KbdInteractiveAuthentication no\n" +
		"PubkeyAuthentication yes\n" +
		"PermitRootLogin prohibit-password\n" + // la consola corre como root → root entra por clave
		"UsePAM no\n" +
		"StrictModes no\n" +
		"UseDNS no\n" +
		"PrintMotd no\n" +
		"LogLevel VERBOSE\n" + // cada intento con huella de clave → stderr del proceso
		"Subsystem sftp internal-sftp\n"
	if err := os.WriteFile(filepath.Join(sessDir, "sshd_config"), []byte(cfg), 0600); err != nil {
		return "", "", "", err
	}
	return sessDir, hFP, keyFP, nil
}

// tryExecSSH — la puerta principal: `sshd -i` (modo inetd de OpenSSH)
// con el config de sesión. El binario se ejecuta AHORA, con este pedido:
// no hay demonio previo, no hay puerto escuchando, no hay superficie
// antes del pedido. NIVEL 1: sin fallback — si no se puede ejecutar el
// sshd propio de la sesión, es SSHD_DOWN (jamás el sshd del sistema).
func (e *remoteEngine) tryExecSSH(sessDir string) *cmdConn {
	if e.sshdBin == "" {
		return nil
	}
	args := e.sshdArgs
	if len(args) == 0 {
		args = []string{"-i", "-f", filepath.Join(sessDir, "sshd_config")}
	}
	// privilege separation: varias distros exigen /run/sshd (best effort,
	// igual que sshd-keygen.service; si no se puede, la sonda lo dirá)
	_ = os.MkdirAll("/run/sshd", 0755)
	cmd := exec.Command(e.sshdBin, args...)
	stdin, err1 := cmd.StdinPipe()
	if err1 != nil {
		return nil
	}
	stdout, err2 := cmd.StdoutPipe()
	if err2 != nil {
		return nil
	}
	errBuf := &cappedWriter{max: 4096} // diagnóstico acotado si algo explota
	cmd.Stderr = errBuf
	cmd.Env = append(os.Environ(), e.sshdEnv...)
	if err := cmd.Start(); err != nil {
		e.event("⚠️ no pude ejecutar " + e.sshdBin + ": " + err.Error())
		return nil
	}
	c := &cmdConn{cmd: cmd, stdin: stdin, stdout: stdout, errBuf: errBuf, dead: make(chan struct{}), bdone: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(c.dead) }()
	c.probeBanner() // fix G: la sonda arranca YA
	return c
}

// waitBanner — fix G: "proceso lanzado" ≠ "servicio SSH listo". El sshd
// en modo inetd escupe su identificación ("SSH-2.0-…\n") apenas nace:
// esperarla es la prueba más honesta de que el servicio existe. Sin
// banner dentro de probeWait (o proceso muerto) → SSHD_NOT_READY, con
// las últimas palabras del proceso para el diagnóstico.
func (e *remoteEngine) waitBanner(c *cmdConn) error {
	timeout := time.After(e.probeWait)
	select {
	case <-c.bdone:
		c.bmu.Lock()
		b := c.banner
		c.bmu.Unlock()
		if bytes.HasPrefix(b, []byte("SSH-2.0")) {
			return nil
		}
		return fmt.Errorf("el proceso habló, pero no SSH (%q)", truncStr(string(b), 80))
	case <-c.dead:
		return fmt.Errorf("el sshd murió al nacer: %s", tailOr(c.tail(), "sin salida"))
	case <-timeout:
		_ = c.Close() // cuelga sin hablar: palo y a otra cosa
		return fmt.Errorf("sin banner SSH en %v (¿config colgada?)", e.probeWait)
	}
}

// handleReq — TUNREQ: la tres puertas + idempotencia con estados (A) +
// límites (E). Corre en su propia goroutine (goTrack), nunca en el hilo
// de red.

func (e *remoteEngine) handleReq(peer, id, pubLine string) {
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return
	}

	// A — idempotencia con estados. Un TUNREQ repetido:
	//   READY    → re-confirmar TUNOK (se perdió el primero)
	//   STARTING → silencio: el cliente retransmite, la sonda tarda poco
	//   FAILED   → re-confirmar TUNNO dentro de la gracia (se perdió)
	// Y siempre: un túnel existente solo le responde a SU par.
	if t := e.incoming[id]; t != nil {
		e.mu.Unlock()
		if t.peer != peer {
			return // id ajeno: ni confirmo ni niego
		}
		switch atomic.LoadInt32(&t.state) {
		case tunReady:
			_ = e.ds.SendDirect(peer, []byte("TUNOK:"+id+"\n"+t.hostFP))
		case tunFailed:
			_ = e.ds.SendDirect(peer, []byte("TUNNO:"+id+":"+t.failWhy))
		}
		return
	}
	// A — la ventana de gracia del TUNNO (el túnel ya no vive, el rechazo sí).
	// fix I: de paso, vencidos fuera del mapa, que no crezca de más.
	e.pruneFailuresLocked()
	if f, ok := e.failures[id]; ok {
		if time.Since(f.at) < e.failGrace && f.peer == peer {
			e.mu.Unlock()
			_ = e.ds.SendDirect(peer, []byte("TUNNO:"+id+":"+f.why))
			return
		}
		delete(e.failures, id) // venció: puede reintentar de verdad
	}

	// E — límites ANTES de gastar nada: totales, por DID, ejecuciones/min.
	if len(e.incoming) >= e.maxIncoming {
		e.mu.Unlock()
		_ = e.ds.SendDirect(peer, []byte("TUNNO:"+id+":TOO_MANY"))
		e.event("⛔ " + truncDID(peer) + ": demasiados túneles simultáneos (total)")
		return
	}
	live := 0
	for _, t := range e.incoming {
		if t.peer == peer {
			live++
		}
	}
	if live >= e.maxPerPeer {
		e.mu.Unlock()
		_ = e.ds.SendDirect(peer, []byte("TUNNO:"+id+":TOO_MANY"))
		e.event("⛔ " + truncDID(peer) + ": demasiados túneles simultáneos suyos")
		return
	}
	hist := e.execHist[peer][:0]
	for _, at := range e.execHist[peer] {
		if time.Since(at) < e.rateWindow {
			hist = append(hist, at)
		}
	}
	if len(hist) >= e.rateMax {
		e.execHist[peer] = hist
		e.mu.Unlock()
		_ = e.ds.SendDirect(peer, []byte("TUNNO:"+id+":RATE_LIMIT"))
		e.event("⛔ " + truncDID(peer) + ": rate limit de ejecuciones de sshd")
		return
	}
	e.execHist[peer] = hist

	// Puerta 3 se valida primero (barata, sin disco)…
	if _, kerr := parseEphPubKey(pubLine); kerr != nil {
		e.mu.Unlock()
		_ = e.ds.SendDirect(peer, []byte("TUNNO:"+id+":BAD_KEY"))
		e.event("⛔ clave efímera inválida de " + truncDID(peer) + ": " + kerr.Error())
		return
	}

	t := &tunnel{
		id:      id,
		peer:    peer,
		e:       e,
		inbox:   make(chan tunFrame, tunInboxLen),
		done:    make(chan struct{}),
		okCh:    make(chan string, 1),
		hsDone:  make(chan struct{}),
		recvSeq: 1, // chunks 1-based
		opened:  time.Now(),
	}
	e.incoming[id] = t
	e.mu.Unlock()

	// Puerta 2 — catálogo sellado: la ACL dice quién HABLA; esto dice
	// quién ADMINISTRA el host. Sin firma válida del dueño: nadie.
	admins, aerr := e.loadAdmins()
	if aerr != nil {
		e.reject(t, "NOT_ADMIN", "⛔ catálogo sellado ilegible de lado bastión: "+aerr.Error())
		return
	}
	if !containsDID(admins, peer) {
		e.reject(t, "NOT_ADMIN",
			"🚫 "+truncDID(peer)+" pidió capa host sin ROOT_ADMIN — el dueño debe hacer: remote allow")
		return
	}

	// Puerta 3 — directorio de sesión (recién ahora su clave toca disco).
	sessDir, hostFP, keyFP, perr := e.prepareSession(id, pubLine)
	if perr != nil {
		e.reject(t, "BAD_KEY", "⛔ clave efímera de "+truncDID(peer)+" rechazada: "+perr.Error())
		return
	}
	t.sessDir, t.hostFP, t.keyFP = sessDir, hostFP, keyFP

	// E — la ejecución cuenta para el rate limit (ya validamos todo).
	e.mu.Lock()
	e.execHist[peer] = append(e.execHist[peer], time.Now())
	e.mu.Unlock()

	// OpenSSH EJECUTADO ante el pedido — la regla del diseño, sin fallback.
	conn := e.tryExecSSH(sessDir)
	if conn == nil {
		e.reject(t, "SSHD_DOWN", "❌ túnel SSH de "+truncDID(peer)+": no pude ejecutar "+sshdDesc(e))
		return
	}

	// Fix G — la sonda: TUNOK recién cuando el servicio SSH HABLA.
	if berr := e.waitBanner(conn); berr != nil {
		_ = os.RemoveAll(sessDir)
		e.reject(t, "SSHD_NOT_READY", "❌ sshd de sesión nació muerto ("+berr.Error()+")")
		return
	}

	atomic.StoreInt32(&t.state, tunReady)
	t.wasReady = true // el registro de cierre solo existe para sesiones reales
	t.setConn(conn)

	// F — si el cliente nunca manda el primer chunk, la sesión vence sola.
	t.gotData.Store(false)
	t.bmu.Lock()
	t.idleTimer = time.AfterFunc(e.firstDataWait, func() {
		if !t.gotData.Load() {
			t.close("IDLE")
		}
	})
	t.bmu.Unlock()

	_ = e.ds.SendDirect(peer, []byte("TUNOK:"+id+"\n"+hostFP))
	e.event("🕳 openssh de sesión listo ante el pedido de " + truncDID(peer) +
		" — clave " + keyFP + " · host " + hostFP + " (ROOT_ADMIN)")

	// D6 — registro firmado de APERTURA: quién entró, con qué clave.
	e.logSesion(sesRec{Ev: "open", ID: id, Peer: peer, KeyFP: keyFP, HostFP: hostFP})

	t.start()
}

// reject — cierre temprano del túnel bastión: TUNNO idempotente (queda en
// failures por la ventana de gracia), sin sesión, sin proceso, sin log.
func (e *remoteEngine) reject(t *tunnel, why, ev string) {
	atomic.StoreInt32(&t.state, tunFailed)
	t.failWhy = why
	if t.sessDir != "" {
		_ = os.RemoveAll(t.sessDir)
	}
	e.mu.Lock()
	if e.incoming[t.id] == t {
		delete(e.incoming, t.id)
	}
	// fix I — el mapa de rechazos no puede crecer sin techo:
	// vencidos fuera y, si igual quedó lleno, el más viejo se va.
	e.pruneFailuresLocked()
	if len(e.failures) >= tunFailuresMax {
		e.dropOldestFailureLocked()
	}
	e.failures[t.id] = tunFailure{peer: t.peer, why: why, at: time.Now()}
	e.mu.Unlock()
	_ = e.ds.SendDirect(t.peer, []byte("TUNNO:"+t.id+":"+why))
	if ev != "" {
		e.event(ev)
	}
}

// pruneFailuresLocked — TUNNO cuya ventana de gracia venció: ya no sirven
// ni para re-confirmar. Requiere e.mu tomado (quien llama ya lo tiene).
func (e *remoteEngine) pruneFailuresLocked() {
	for id, f := range e.failures {
		if time.Since(f.at) >= e.failGrace {
			delete(e.failures, id)
		}
	}
}

// dropOldestFailureLocked — el mapa llegó al tope (fix I): se va el
// rechazo más viejo, que es el que más cerca está de vencer solo.
// Requiere e.mu tomado.
func (e *remoteEngine) dropOldestFailureLocked() {
	var oldestID string
	var oldest time.Time
	first := true
	for id, f := range e.failures {
		if first || f.at.Before(oldest) {
			oldestID, oldest, first = id, f.at, false
		}
	}
	if !first {
		delete(e.failures, oldestID)
	}
}

func containsDID(list []string, did string) bool {
	for _, d := range list {
		if d == did {
			return true
		}
	}
	return false
}

func sshdDesc(e *remoteEngine) string {
	if e.sshdBin == "" {
		return "sshd (no hay binario en este nodo)"
	}
	return filepath.Base(e.sshdBin)
}

// ---------- el sshd -i como conexión ----------

// cmdConn — un `sshd -i` vivo: su stdin/stdout SON el túnel.
type cmdConn struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	errBuf *cappedWriter
	dead   chan struct{} // el proceso terminó

	bmu    sync.Mutex
	banner []byte        // lo que leyó la sonda: se re-sirve (no se pierde)
	bdone  chan struct{} // la sonda terminó
}

// probeBanner — lee el primer pedazo de stdout (hasta el \n del ident
// SSH, máx 256 bytes). Lo leído queda en c.banner y Read lo devuelve
// ANTES de seguir con el pipe: el banner del sshd le llega entero al
// ssh del cliente.
func (c *cmdConn) probeBanner() {
	go func() {
		defer close(c.bdone)
		var acc []byte
		buf := make([]byte, 256)
		for len(acc) < 256 {
			n, err := c.stdout.Read(buf)
			if n > 0 {
				acc = append(acc, buf[:n]...)
			}
			if err != nil {
				break
			}
			if bytes.IndexByte(acc, '\n') >= 0 {
				break
			}
		}
		c.bmu.Lock()
		c.banner = acc
		c.bmu.Unlock()
	}()
}

func (c *cmdConn) Read(p []byte) (int, error) {
	c.bmu.Lock()
	if len(c.banner) > 0 {
		n := copy(p, c.banner)
		c.banner = c.banner[n:]
		c.bmu.Unlock()
		return n, nil
	}
	c.bmu.Unlock()
	return c.stdout.Read(p)
}

func (c *cmdConn) Write(p []byte) (int, error) { return c.stdin.Write(p) }

// Close — cortar los pipes es el EOF del sshd: se muere solo. Si se
// cuelga (no debería), palo a los 3 segundos.
func (c *cmdConn) Close() error {
	_ = c.stdin.Close()
	_ = c.stdout.Close()
	select {
	case <-c.dead:
	case <-time.After(3 * time.Second):
		_ = c.cmd.Process.Kill()
		<-c.dead
	}
	return nil
}

// tail — últimas palabras del sshd, para el diagnóstico del operador.
func (c *cmdConn) tail() string {
	if c.errBuf == nil {
		return ""
	}
	s := strings.TrimSpace(c.errBuf.String())
	if len(s) > 200 {
		s = "…" + s[len(s)-200:]
	}
	return s
}

func tailOr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// cappedWriter — buffer de escritura acotado (para stderr del sshd).
type cappedWriter struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if len(w.buf) < w.max {
		w.buf = append(w.buf, p...)
		if len(w.buf) > w.max {
			w.buf = w.buf[:w.max]
		}
	}
	w.mu.Unlock()
	return len(p), nil
}

func (w *cappedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.buf)
}

// ============================================================
// Túnel — el mismo tipo para ambos lados
// ============================================================

type tunFrame struct {
	kind string // "C" | "S" | "ACKC" | "ACKS" | "OK" | "NO" | "BYE"
	seq  int
	body []byte
	why  string
}

type tunnel struct {
	id       string
	peer     string
	e        *remoteEngine
	isClient bool
	state    int32 // tunStarting | tunReady | tunFailed (atómico)
	failWhy  string

	// bastión: la sesión efímera y sus huellas (D4 + D6)
	sessDir  string
	hostFP   string // huella del host key de sesión
	keyFP    string // huella de la clave efímera del par
	wasReady bool   // loguear cierre solo de sesiones que existieron de verdad

	// cliente: la clave efímera (D4) — la privada vive SOLO en memoria
	pubLine string // línea authorized_keys de la clave efímera
	epPriv  []byte // PEM OpenSSH de la clave privada efímera
	ephFP   string // su huella
	hostFPc string // huella del host de sesión que reportó el bastión

	ln net.Listener // cliente: listener efímero para el ssh local

	// conn + preBuf viven bajo wmu (el banner del sshd puede llegar
	// ANTES de que el ssh local conecte: se acumula en preBuf).
	wmu    sync.Mutex
	conn   io.ReadWriteCloser
	preBuf []byte

	inbox chan tunFrame
	okCh  chan string // handshake del cliente: "" = OK, "MOTIVO" = TUNNO
	done  chan struct{}

	hsOnce  sync.Once
	hsDone  chan struct{} // corta el retransmisor del TUNREQ
	sendMu  sync.Mutex
	sendSeq int
	ackCh   chan struct{}
	recvSeq int // solo toca el consumer — arranca en 1 (chunks 1-based, como XFER)

	gotData   atomic.Bool // bastión: llegó el primer chunk (corta el timer F)
	idleTimer *time.Timer // bastión: vence si nunca llega el primer chunk
	connTimer *time.Timer // cliente: vence si el ssh local nunca conecta

	rx atomic.Int64
	tx atomic.Int64

	closeOnce sync.Once
	bmu       sync.Mutex // guarda byeWhy: la disputan close, consumer y timers (FIX RACE)
	byeWhy    string
	opened    time.Time
}

// ---------- ciclo de vida ----------

// Open — lado cliente: clave efímera nueva, TUNREQ con paciencia
// (calca XFER) y listener listo. La clave pública VIAJA en el pedido
// (cifrada por Noise, como todo el frame).
func (e *remoteEngine) Open(peer string) (*tunnel, int, error) {
	priv, pubLine, fp, err := genOpenSSHKeypair("xionia-tun")
	if err != nil {
		return nil, 0, fmt.Errorf("generando clave efímera: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0") // LITERAL
	if err != nil {
		return nil, 0, fmt.Errorf("listener local: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		_ = ln.Close()
		return nil, 0, errTunClosed
	}
	id := randTunID()
	t := &tunnel{
		id:       id,
		peer:     peer,
		e:        e,
		isClient: true,
		ln:       ln,
		pubLine:  pubLine,
		epPriv:   priv,
		ephFP:    fp,
		inbox:    make(chan tunFrame, tunInboxLen),
		okCh:     make(chan string, 1),
		done:     make(chan struct{}),
		hsDone:   make(chan struct{}),
		recvSeq:  1, // chunks 1-based
		opened:   time.Now(),
	}
	e.outgoing[id] = t
	e.mu.Unlock()

	// F — si el ssh local nunca conecta, el túnel no queda colgado
	// esperando para siempre: vence y avisa al par. FIX RACE: la
	// asignación va bajo bmu — con un localWait acelerado el callback
	// puede dispararse y leer connTimer (closeLocal) mientras acá
	// todavía no terminaba de asignarse.
	t.bmu.Lock()
	t.connTimer = time.AfterFunc(e.localWait, func() { t.close("IDLE") })
	t.bmu.Unlock()

	// consumer vivo desde el arranque: el TUNOK/TUNNO y hasta los primeros
	// TUNS (banner del sshd) pueden llegar antes de que el ssh conecte.
	e.goTrack(t.consume)
	e.goTrack(t.acceptLoop)

	// Fix K — la chispa ANTES del primer TUNREQ: no esperar al chat
	// de nadie. El __PING__ viaja por el send normal del kernel (con
	// relay de fallback si hace falta) y enciende la sesión directa;
	// el TUNREQ que le sigue viaja SOLO por SendDirect, como siempre.
	if e.wake != nil {
		e.wake(peer)
	}

	// TUNREQ con retransmisión hasta que llegue la respuesta.
	e.goTrack(func() {
		req := append([]byte("TUNREQ:"+id+"\n"), []byte(pubLine)...)
		n := 0
		for {
			_ = e.ds.SendDirect(peer, req)
			n++
			if e.wake != nil && n%tunWakeEach == 0 {
				e.wake(peer) // K: re-chispa mientras el directo se negocia
			}
			select {
			case <-time.After(tunErrRetry):
			case <-t.hsDone:
				return
			case <-t.done:
				return
			}
		}
	})

	// K — la paciencia depende del camino: con chispa, el directo
	// frío puede tardar ~20s en negociarse; sin chispa, el timeout
	// del 1.1.
	patience := tunReqTimeout
	if e.wake != nil {
		patience = tunReqWake
	}
	select {
	case why := <-t.okCh:
		if why != "" {
			t.closeLocal()
			return nil, 0, fmt.Errorf("el nodo remoto rechazó: %s", why)
		}
	case <-time.After(patience):
		t.closeLocal()
		return nil, 0, fmt.Errorf("sin respuesta de %s en %v — el túnel SSH viaja SOLO por directo (jamás relay): probá 'ping %s' y reintentá", truncDID(peer), patience, truncDID(peer))
	case <-t.done:
		return nil, 0, errTunClosed
	}
	return t, port, nil
}

// acceptLoop — cliente: el ssh local conecta al listener efímero.
// Un ssh por túnel: el listener se cierra apenas entra el primero;
// cuando esa sesión muere, el túnel entero muere con ella.
func (t *tunnel) acceptLoop() {
	conn, err := t.ln.Accept()
	_ = t.ln.Close() // un solo ssh por túnel: nada de colas silenciosas
	if err != nil {
		return
	}
	t.bmu.Lock()
	vencio := false
	if t.connTimer != nil {
		// false = ya disparó (o ya lo frenó closeLocal): el close
		// está en marcha y Stop() no lo deshace.
		vencio = !t.connTimer.Stop()
	}
	t.bmu.Unlock()
	if vencio {
		// FIX AUDIT — aceptó tarde: el túnel ya se está
		// cerrando. Cerrar la conn acá: no entra a un túnel muerto.
		_ = conn.Close()
		return
	}
	if !t.setConn(conn) {
		return
	}
	t.e.goTrack(t.pumpOut)
}

// setConn — fija la conexión local (una sola) y vuelca el preBuf.
// Fix D: el vuelco es writeFull — una escritura corta acá corrompería
// el arranque SSH en silencio.
func (t *tunnel) setConn(conn io.ReadWriteCloser) bool {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	// FIX AUDIT — chequeo de túnel muerto. En closeLocal,
	// close(t.done) corre ANTES de drenar t.conn bajo este mismo wmu:
	// si done ya está cerrado, esta conn nunca va a ser drenada, e
	// instalarla deja una conn huérfana que nadie cierra (closeOnce ya
	// corrió) con pumpOut colgado en Read para siempre. Vale para las
	// dos puntas: la conn del ssh local (acceptLoop) y la del sshd de
	// sesión (bastión).
	select {
	case <-t.done:
		_ = conn.Close()
		return false
	default:
	}
	if t.conn != nil {
		_ = conn.Close()
		return false
	}
	t.conn = conn
	if len(t.preBuf) > 0 {
		if err := writeFull(conn, t.preBuf); err != nil {
			t.conn = nil
			_ = conn.Close()
			t.close("ERR")
			return false
		}
		t.preBuf = nil
	}
	return true
}

// start — bastión: consumer + pumpOut con la conn ya ejecutada y probada.
func (t *tunnel) start() {
	t.e.goTrack(t.consume)
	t.e.goTrack(t.pumpOut)
}

func (t *tunnel) signalOK(why string) {
	t.hsOnce.Do(func() { close(t.hsDone) })
	select {
	case t.okCh <- why:
	default:
	}
}

// ---------- consumidor de frames (1 goroutine por túnel) ----------

func (t *tunnel) consume() {
	for {
		select {
		case <-t.done:
			return
		case fr := <-t.inbox:
			// sanity de rol: cliente come S, bastión come C. Los
			// ACKC/ACKS ya NO pasan por acá: route los aplica
			// directo (FIX ARQ-FRÍO).
			if t.isClient {
				switch fr.kind {
				case "S":
					t.deliverBody(fr)
				case "OK":
					if fp := strings.TrimSpace(string(fr.body)); fp != "" {
						t.hostFPc = fp
					}
					t.signalOK("")
				case "NO":
					t.signalOK(fr.why)
				case "BYE":
					t.setBye(fr.why)
					t.closeLocal()
					return
				}
			} else {
				switch fr.kind {
				case "C":
					t.deliverBody(fr)
				case "BYE":
					t.setBye(fr.why)
					t.closeLocal()
					return
				}
			}
		}
	}
}

// deliverBody — datos del par → conexión local (con preBuf si el ssh no
// llegó). Fix D: writeFull; escritura corta o error = túnel caído, jamás
// un flujo SSH truncado en silencio.
//
// FIX ARQ-FRÍO: el ACK de recepción viaja ANTES de la escritura local.
// Si el pipe local se llena (sshd pausado, eco detenido), el ACK igual
// sale: el stop-and-wait del par jamás queda congelado detrás de una
// escritura local bloqueante. Sin esto, un flujo grande en ambas
// direcciones se deadlockea (lo cazó TestRemoteStreamGrande, 300 KB).
func (t *tunnel) deliverBody(fr tunFrame) {
	if fr.seq == t.recvSeq { // el que esperaba
		t.wmu.Lock()
		if t.conn == nil {
			if len(t.preBuf)+len(fr.body) > tunPreBufMax {
				t.wmu.Unlock()
				t.close("ERR")
				return
			}
			t.preBuf = append(t.preBuf, fr.body...)
			t.wmu.Unlock()
			t.ackRecv(fr) // recibido y bufferizado: confirmar ya
		} else {
			conn := t.conn
			t.wmu.Unlock()
			t.ackRecv(fr) // ANTES de writeFull — ver FIX ARQ-FRÍO arriba
			if err := writeFull(conn, fr.body); err != nil {
				t.close("ERR")
				return
			}
		}
		t.recvSeq++
		t.rx.Add(int64(len(fr.body)))
		if !t.isClient {
			t.gotData.Store(true) // F: el cliente despertó — no vence
			t.bmu.Lock()
			if t.idleTimer != nil {
				t.idleTimer.Stop()
			}
			t.bmu.Unlock()
		}
		return
	}
	// ACK SIEMPRE (dedup): el que llegó, confirmado — aunque sea repetido.
	// seq futuro no puede existir con stop-and-wait; si llega, se ignora.
	if fr.seq < t.recvSeq {
		t.ackRecv(fr)
	}
}

// ackRecv — confirma recepción del chunk del frame (TUNACKC / TUNACKS).
func (t *tunnel) ackRecv(fr tunFrame) {
	_ = t.e.ds.SendDirect(t.peer, []byte(fmt.Sprintf("TUNACK%s:%s:%d", fr.kind, t.id, fr.seq)))
}

// ackIn — llegó el ACK de mi chunk en vuelo.
func (t *tunnel) ackIn(seq int) {
	t.sendMu.Lock()
	if seq == t.sendSeq && t.ackCh != nil {
		select {
		case t.ackCh <- struct{}{}:
		default:
		}
	}
	t.sendMu.Unlock()
}

// ---------- bomba conexión → frames (1 goroutine por túnel) ----------

func (t *tunnel) pumpOut() {
	buf := make([]byte, tunChunkMax)
	for {
		t.wmu.Lock()
		conn := t.conn
		t.wmu.Unlock()
		if conn == nil {
			select {
			case <-t.done:
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		n, err := conn.Read(buf)
		if n > 0 {
			if serr := t.sendChunk(buf[:n]); serr != nil {
				t.close("ERR")
				return
			}
		}
		if err != nil {
			t.close("EOF")
			return
		}
	}
}

// sendChunk — stop-and-wait calca XFER: 1 chunk en vuelo, retransmisión
// hasta agotar la paciencia. Sin ACK ≠ link muerto (puede ser el ssh
// pausado): la paciencia es larga.
func (t *tunnel) sendChunk(data []byte) error {
	kind := "TUNS"
	if t.isClient {
		kind = "TUNC"
	}
	t.sendMu.Lock()
	t.sendSeq++
	seq := t.sendSeq
	ackCh := make(chan struct{}, 1)
	t.ackCh = ackCh
	t.sendMu.Unlock()

	frame := append([]byte(fmt.Sprintf("%s:%s:%d\n", kind, t.id, seq)), data...)
	t.tx.Add(int64(len(data)))

	deadline := time.Now().Add(20 * time.Minute) // paciencia total
	for time.Now().Before(deadline) {
		select {
		case <-t.done:
			return errTunClosed
		default:
		}
		if err := t.e.ds.SendDirect(t.peer, frame); err != nil {
			// sin túnel directo: esperar al latido (calca XFER)
			select {
			case <-time.After(tunErrRetry):
			case <-t.done:
				return errTunClosed
			}
			continue
		}
		select {
		case <-ackCh:
			return nil
		case <-time.After(t.e.ackTimeout):
			// sin ACK → retransmitir
		case <-t.done:
			return errTunClosed
		}
	}
	return fmt.Errorf("chunk %d sin ACK (paciencia agotada)", seq)
}

// ---------- cierre ----------

// close — avisa al par (BYE best-effort) y cierra todo lo local.
func (t *tunnel) close(why string) {
	t.setBye(why)
	_ = t.e.ds.SendDirect(t.peer, []byte("TUNBYE:"+t.id+":"+why))
	t.closeLocal()
}

// setBye — escritura de byeWhy bajo lock (FIX RACE): close, el consumer
// (BYE del par) y los timers la disputan concurrentemente.
func (t *tunnel) setBye(why string) {
	t.bmu.Lock()
	t.byeWhy = why
	t.bmu.Unlock()
}

// closeLocal — cierra sin avisar (el par ya avisó, o no importa).
// Al cerrar un túnel bastión READY: muere el directorio de sesión (la
// clave efímera deja de existir) y queda el registro firmado de cierre.
func (t *tunnel) closeLocal() {
	t.closeOnce.Do(func() {
		t.bmu.Lock()
		if t.idleTimer != nil {
			t.idleTimer.Stop()
		}
		if t.connTimer != nil {
			t.connTimer.Stop()
		}
		t.bmu.Unlock()
		if t.ln != nil {
			// FIX HANG: si nadie conectó jamás (p.ej. TUNNO), el
			// acceptLoop queda dormido en Accept para siempre y el
			// Close() del engine no retorna. Cerrar el listener lo
			// despierta (Accept devuelve error y la goroutine muere).
			_ = t.ln.Close()
		}
		close(t.done)
		t.hsOnce.Do(func() { close(t.hsDone) })
		t.wmu.Lock()
		conn := t.conn
		t.conn = nil
		t.wmu.Unlock()
		if conn != nil {
			_ = conn.Close()
			// si el sshd -i murió sin entregar nada, sus últimas palabras
			// le sirven al operador (config rota, permisos, lo que sea)
			if cc, ok := conn.(*cmdConn); ok && t.rx.Load() == 0 {
				if tail := cc.tail(); tail != "" {
					t.e.event("⚠️ sshd: " + tail)
				}
			}
		}
		wasReady := t.wasReady
		if t.sessDir != "" {
			_ = os.RemoveAll(t.sessDir) // D4: el directorio efímero muere ACÁ
		}
		t.e.unregister(t)
		if !t.isClient && wasReady {
			// D6 — registro firmado de CIERRE: cuánto duró y cuánto pasó.
			t.bmu.Lock()
			byeWhy := t.byeWhy
			t.bmu.Unlock()
			t.e.logSesion(sesRec{
				Ev:    "close",
				ID:    t.id,
				Peer:  t.peer,
				KeyFP: t.keyFP,
				Why:   byeWhy,
				Rx:    t.rx.Load(),
				Tx:    t.tx.Load(),
				Dur:   time.Since(t.opened).Seconds(),
			})
		}
		t.e.event(fmt.Sprintf("🔒 túnel %s con %s cerrado (↑%s ↓%s, %s)",
			t.id, truncDID(t.peer), humanBytes(t.tx.Load()), humanBytes(t.rx.Load()),
			time.Since(t.opened).Round(time.Second)))
	})
}

func (e *remoteEngine) unregister(t *tunnel) {
	e.mu.Lock()
	if e.outgoing[t.id] == t {
		delete(e.outgoing, t.id)
	}
	if e.incoming[t.id] == t {
		delete(e.incoming, t.id)
	}
	e.mu.Unlock()
}

// ============================================================
// D6 — registro firmado de sesiones (remote-sesiones.jsonl)
// ============================================================

// sesRec — una línea del registro. La firma cubre el registro SIN el
// campo sig (canónico por construcción: marshaling determinista de Go
// con omitempty en ambos lados).
type sesRec struct {
	Ev     string  `json:"ev"` // "open" | "close"
	ID     string  `json:"id"`
	Peer   string  `json:"peer"`
	KeyFP  string  `json:"key_fp,omitempty"`
	HostFP string  `json:"host_fp,omitempty"`
	Why    string  `json:"why,omitempty"`
	Rx     int64   `json:"rx,omitempty"`
	Tx     int64   `json:"tx,omitempty"`
	Dur    float64 `json:"dur_s,omitempty"`
	T      string  `json:"t"`
	Sig    string  `json:"sig,omitempty"`
}

func (e *remoteEngine) logPath() string {
	return filepath.Join(e.dataDir, remoteLogFile)
}

// logSesion — firma (si hay identidad) y append. Sin dataDir no registra
// (tests de laboratorio del lado cliente).
func (e *remoteEngine) logSesion(rec sesRec) {
	if e.dataDir == "" {
		return
	}
	rec.T = time.Now().UTC().Format(time.RFC3339Nano)
	if e.sig != nil {
		rec.Sig = hex.EncodeToString(e.sig.Sign(sesRecPayload(rec)))
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	e.logMu.Lock()
	defer e.logMu.Unlock()
	if err := os.MkdirAll(e.dataDir, 0700); err != nil {
		return
	}
	f, err := os.OpenFile(e.logPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
	_ = f.Chmod(0600)
}

func sesRecPayload(r sesRec) []byte {
	r.Sig = ""
	b, _ := json.Marshal(r)
	return b
}

// ReadLog — las últimas n líneas del registro (remote log).
func (e *remoteEngine) ReadLog(n int) ([]sesRec, error) {
	data, err := os.ReadFile(e.logPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	if n > 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := make([]sesRec, 0, len(lines))
	for _, ln := range lines {
		var r sesRec
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			return out, fmt.Errorf("línea corrupta: %w", err)
		}
		out = append(out, r)
	}
	return out, nil
}

// VerifyLog — re-verifica TODA la cadena de firmas (remote log verify).
// Devuelve (total, malas). Sin identidad no hay nada verificable.
func (e *remoteEngine) VerifyLog() (int, int, error) {
	if e.sig == nil {
		return 0, 0, errors.New("sin identidad del nodo")
	}
	recs, err := e.ReadLog(0)
	if err != nil {
		return 0, 0, err
	}
	bad := 0
	for _, r := range recs {
		sig, err := hex.DecodeString(r.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize ||
			!ed25519.Verify(e.sig.PubKeyEd(), sesRecPayload(r), sig) {
			bad++
		}
	}
	return len(recs), bad, nil
}

// ============================================================
// Comando de consola (hermano del case xfer en el dispatcher)
// ============================================================

func (sc *shellCtx) cmdRemote(parts []string) {
	if sc.remoteM == nil {
		fmt.Println(styleErr.Render("❌ REMOTE no disponible (sin SendDirect)"))
		return
	}
	if len(parts) < 2 {
		sc.remoteHelp()
		return
	}
	switch parts[1] {
	case "allow", "revoke":
		sc.cmdRemoteAllowRevoke(parts)
	case "admins":
		sc.cmdRemoteAdmins()
	case "list":
		sc.cmdRemoteList()
	case "close":
		if len(parts) < 3 {
			fmt.Println(styleWarn.Render("Uso: remote close <prefijo-del-id> (remote list para verlos)"))
			return
		}
		ok, err := sc.remoteM.CloseTunnel(parts[2])
		if err != nil {
			fmt.Println(styleErr.Render("❌ " + err.Error()))
			return
		}
		if !ok {
			fmt.Println(styleWarn.Render("no encontré un túnel con ese prefijo"))
			return
		}
		fmt.Println(styleOK.Render("✅ túnel cerrado"))
	case "log":
		sc.cmdRemoteLog(parts[2:])
	default:
		sc.cmdRemoteTunel(parts)
	}
}

func (sc *shellCtx) remoteHelp() {
	fmt.Println(styleWarn.Render("Uso:"))
	fmt.Println(styleWarn.Render("  remote <alias|DID> [usuario]   túnel SSH (clave efímera por sesión)"))
	fmt.Println(styleWarn.Render("  remote allow <alias|DID>       habilitar ROOT_ADMIN (solo el dueño)"))
	fmt.Println(styleWarn.Render("  remote revoke <alias|DID>      revocar ROOT_ADMIN"))
	fmt.Println(styleWarn.Render("  remote admins                  ver el catálogo sellado"))
	fmt.Println(styleWarn.Render("  remote list | close <id>       túneles vivos / cerrar uno"))
	fmt.Println(styleWarn.Render("  remote log [n] | log verify    registro firmado de sesiones"))
}

var sshUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validateSSHUser(user string) error {
	if user == "" {
		return nil
	}
	if !sshUserRe.MatchString(user) {
		return fmt.Errorf("usuario SSH inválido %q (solo minúsculas, números, _ o -, máx 32)", user)
	}
	return nil
}

// cmdRemoteTunel — el túnel: clave efímera nueva por sesión (D4).
func (sc *shellCtx) cmdRemoteTunel(parts []string) {
	target := sc.resolveDID(parts[1])
	user := ""
	if len(parts) >= 3 {
		user = parts[2]
	}
	if err := validateSSHUser(user); err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleInfo.Render(fmt.Sprintf("🕳 abriendo túnel SSH hacia %s (solo directo, jamás relay)...",
		sc.displayName(target))))

	t, port, err := sc.remoteM.Open(target)
	if err != nil {
		fmt.Println(styleErr.Render("❌ remote: " + err.Error()))
		sc.remoteHint(err.Error())
		return
	}

	dest := "root@127.0.0.1"
	if user != "" {
		dest = user + "@127.0.0.1"
	}

	// La clave efímera baja a un archivo SOLO porque el ssh de stock
	// exige un path: 0600, propio del túnel, y se borra al salir. La
	// privada vive en memoria el resto del tiempo.
	keyPath := filepath.Join(sc.dataDir, "tun-key-"+t.id)
	khPath := filepath.Join(sc.dataDir, "tun-kh-"+t.id)
	keepUntilTunnelDone := false
	defer func() {
		if !keepUntilTunnelDone {
			_ = os.Remove(keyPath)
			_ = os.Remove(khPath)
		}
	}()
	if err := os.WriteFile(keyPath, t.epPriv, 0600); err != nil {
		t.close("ERR")
		fmt.Println(styleErr.Render("❌ no pude materializar la clave efímera: " + err.Error()))
		return
	}

	sshPath, lookErr := exec.LookPath("ssh")
	tty := isTerminal(os.Stdin)
	if lookErr != nil || !tty {
		keepUntilTunnelDone = true
		go func() {
			<-t.done
			_ = os.Remove(keyPath)
			_ = os.Remove(khPath)
		}()
		fmt.Println(styleOK.Render(fmt.Sprintf("✅ Túnel SSH listo → %s (puerto local %d)",
			sc.displayName(target), port)))
		fmt.Println(styleYellow.Render("   Clave efímera: " + t.ephFP))
		if t.hostFPc != "" {
			fmt.Println(styleYellow.Render("   Host de sesión: " + t.hostFPc))
		}
		fmt.Println(styleYellow.Render("   Tenés " + sc.remoteM.localWait.Round(time.Second).String() +
			" para conectar (luego vence solo):"))
		fmt.Println(styleYellow.Render(fmt.Sprintf("   ssh -i %s -p %d -- %s", keyPath, port, dest)))
		return
	}

	// El TTY handoff es seguro: readline está en modo cocido entre líneas
	// (entra/sale de raw por cada Readline) y su ioloop duerme sin leer.
	fmt.Println(styleOK.Render(fmt.Sprintf("✅ Túnel listo — el nodo remoto ejecutó su openssh de sesión (puerto local %d).", port)))
	fmt.Println(styleOK.Render("   Clave efímera " + t.ephFP + " · host de sesión " + t.hostFPc + ". Exit para volver."))
	fmt.Println(styleInfo.Render("   · MULTITAREA: Ctrl+T alterna ssh ↔ chat en vivo (multi.go)"))

	// El ^C durante el ssh es DEL SSH: la consola no se muere.
	sc.spawn.gate(true) // también enjaula los eventos: no ensuciar la pantalla
	defer sc.spawn.gate(false)

	cmd := exec.Command(sshPath,
		"-tt", // fuerza pty remota aunque stdin local sea un pipe
		"-i", keyPath,
		"-o", "IdentitiesOnly=yes", // SOLO la clave efímera
		"-o", "PasswordAuthentication=no", // jamás passwords
		"-o", "PubkeyAuthentication=yes",
		"-o", "BatchMode=yes", // sin diálogos: o entra con LA clave o no entra
		"-o", "ClearAllForwardings=yes", // nada de forwards sorpresa
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile="+khPath, // huellas de sesión, muere con el túnel
		"-p", strconv.Itoa(port), "--", dest)
	// MULTITAREA (multi.go): el stdin ya no es del ssh — es del
	// multiplexor. Todo byte viaja al proceso salvo Ctrl+T, que
	// alterna al editor de chat. Sin TTY local cae al ssh clásico.
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	runErr := sc.multiSSH(cmd, target)

	fmt.Println()
	if runErr != nil {
		fmt.Println(styleWarn.Render("ssh terminó: " + runErr.Error()))
	} else {
		fmt.Println(styleOK.Render("🔒 sesión ssh cerrada limpia"))
	}
	t.close("EOF") // por si el túnel sigue vivo
	sc.spawn.drain()
}

// remoteHint — traducir el TUNNO a lo que el operador puede hacer.
func (sc *shellCtx) remoteHint(errMsg string) {
	switch {
	case strings.Contains(errMsg, "NOT_ADMIN"):
		fmt.Println(styleInfo.Render("   El dueño de ese nodo tiene que habilitarte: remote allow <tu-DID> (ahí, en su consola)."))
	case strings.Contains(errMsg, "BAD_KEY"):
		fmt.Println(styleInfo.Render("   Tu clave efímera no llegó bien (¿versión vieja del kit en algún lado?)."))
	case strings.Contains(errMsg, "SSHD_DOWN"), strings.Contains(errMsg, "SSHD_NOT_READY"):
		fmt.Println(styleInfo.Render("   El nodo no pudo levantar su sshd -i de sesión: pedile ver su consola (ahí queda el diagnóstico)."))
	case strings.Contains(errMsg, "RATE_LIMIT"), strings.Contains(errMsg, "TOO_MANY"):
		fmt.Println(styleInfo.Render("   Demasiados túneles: esperá un minuto o cerrá alguno (remote list / remote close)."))
	}
}

// cmdRemoteAllowRevoke — la puerta 2 en mano del dueño.
func (sc *shellCtx) cmdRemoteAllowRevoke(parts []string) {
	if len(parts) < 3 {
		fmt.Println(styleWarn.Render("Uso: remote " + parts[1] + " <alias|DID>"))
		return
	}
	target := sc.resolveDID(parts[2])
	if !strings.HasPrefix(target, "did:") {
		fmt.Println(styleErr.Render("❌ eso no es un alias ni un DID conocido"))
		return
	}
	var err error
	var verb string
	if parts[1] == "allow" {
		err = sc.remoteM.AllowAdmin(target)
		verb = "ROOT_ADMIN habilitado para"
	} else {
		err = sc.remoteM.RevokeAdmin(target)
		verb = "ROOT_ADMIN revocado a"
	}
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleOK.Render(fmt.Sprintf("✅ %s %s (%s) — catálogo re-firmado", verb, sc.displayName(target), truncDID(target))))
	fmt.Println(styleDIM.Render("   (los túneles ya abiertos siguen hasta cerrarse: remote list para verlos)"))
}

// cmdRemoteAdmins — el catálogo, con su estado de firma a la vista.
func (sc *shellCtx) cmdRemoteAdmins() {
	admins, err := sc.remoteM.loadAdmins()
	if err != nil {
		fmt.Println(styleErr.Render("❌ catálogo sellado INUTILIZABLE (fail closed): " + err.Error()))
		fmt.Println(styleWarn.Render("   Reparálo con remote allow <DID> (re-firma el catálogo entero)."))
		return
	}
	if len(admins) == 0 {
		fmt.Println(styleInfo.Render("Catálogo " + remotePerfil + ": vacío — nadie puede abrir la capa host."))
		return
	}
	fmt.Println(styleOK.Render(fmt.Sprintf("Catálogo %s (%s) — firma verificada ✔", remotePerfil, remoteAdminFile)))
	for _, did := range admins {
		fmt.Printf("  %s  %s\n", styleOK.Render(sc.displayName(did)), styleDIM.Render(truncDID(did)))
	}
}

// cmdRemoteList — túneles vivos de este nodo (ambos roles).
func (sc *shellCtx) cmdRemoteList() {
	ts := sc.remoteM.Tunnels()
	if len(ts) == 0 {
		fmt.Println(styleInfo.Render("sin túneles vivos"))
		return
	}
	for _, ti := range ts {
		rol := "bastión"
		if ti.IsClient {
			rol = "cliente"
		}
		estado := "arrancando"
		if ti.Ready {
			estado = "listo"
		}
		fmt.Printf("  %s  %s  %s  ↑%s ↓%s  %s\n",
			styleYellow.Render(ti.ID[:8]+"…"),
			rol, sc.displayName(ti.Peer),
			humanBytes(ti.Tx), humanBytes(ti.Rx), estado)
		fmt.Printf("      %s\n", styleDIM.Render("edad "+ti.Age.String()+" — remote close "+ti.ID[:8]))
	}
}

// cmdRemoteLog — el registro firmado (D6): la evidencia, no la promesa.
func (sc *shellCtx) cmdRemoteLog(args []string) {
	if len(args) > 0 && args[0] == "verify" {
		total, bad, err := sc.remoteM.VerifyLog()
		if err != nil {
			fmt.Println(styleErr.Render("❌ " + err.Error()))
			return
		}
		if total == 0 {
			fmt.Println(styleInfo.Render("registro vacío: sin sesiones todavía"))
			return
		}
		if bad == 0 {
			fmt.Println(styleOK.Render(fmt.Sprintf("✔ %d registros, TODAS las firmas verificadas (Ed25519 del nodo)", total)))
		} else {
			fmt.Println(styleErr.Render(fmt.Sprintf("✘ %d de %d registros con firma INVÁLIDA — investigalo ya", bad, total)))
		}
		return
	}
	n := 10
	if len(args) > 0 {
		if v, err := strconv.Atoi(args[0]); err == nil && v > 0 {
			n = v
		}
	}
	recs, err := sc.remoteM.ReadLog(n)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	if len(recs) == 0 {
		fmt.Println(styleInfo.Render("registro vacío: sin sesiones todavía"))
		return
	}
	for _, r := range recs {
		t := strings.Replace(r.T, "T", " ", 1)
		who := sc.displayName(r.Peer)
		switch r.Ev {
		case "open":
			fmt.Printf("  %s  ABIERTO  %s  clave %s · host %s\n",
				styleDIM.Render(t[:19]), who, r.KeyFP, r.HostFP)
		case "close":
			fmt.Printf("  %s  CERRADO  %s  ↑%s ↓%s  %.0fs (%s)\n",
				styleDIM.Render(t[:19]), who, humanBytes(r.Tx), humanBytes(r.Rx), r.Dur, r.Why)
		default:
			fmt.Printf("  %s  %s  %s\n", t, r.Ev, who)
		}
	}
	fmt.Println(styleDIM.Render("   (remote log verify re-verifica todas las firmas)"))
}

// ---------- eventos enjaulados durante el ssh ----------

// sshSpawn — state del ssh en primer plano: mientras corre, los eventos
// del remote se acumulan (no ensucian la pantalla del ssh) y el ^C le
// pertenece al ssh (la consola no se muere: parche del main).
type sshSpawn struct {
	mu   sync.Mutex
	busy bool
	pend []string
}

func (s *sshSpawn) active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.busy
}

func (s *sshSpawn) gate(on bool) {
	s.mu.Lock()
	s.busy = on
	s.mu.Unlock()
}

// print — printer de eventos del remote (el que recibe newRemoteFromKernel).
func (s *sshSpawn) print(msg string) {
	s.mu.Lock()
	if s.busy {
		s.pend = append(s.pend, msg)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	fmt.Printf("\n%s\n", styleInfo.Render(msg))
}

func (s *sshSpawn) drain() {
	s.mu.Lock()
	pend := s.pend
	s.pend = nil
	s.mu.Unlock()
	for _, m := range pend {
		fmt.Printf("%s\n", styleInfo.Render(m))
	}
}

// ---------- helpers ----------

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// randTunID — fix B: 128 bits de entropía. Con 32 bits un vecino curioso
// podía adivinar ids de sesión; con 128, no.
func randTunID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// validTunID — todo frame que rutea exige id hexadecimal de 32 caracteres.
func validTunID(id string) bool {
	if len(id) != tunIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func humanBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1fMB", float64(n)/1024/1024)
	}
}
