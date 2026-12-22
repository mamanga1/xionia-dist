// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// remote_test.go — las tres puertas probadas en laboratorio (sin kernel UDP).
//
// Dos engines reales cruzados por un wire falso (datagramas en memoria).
// El "sshd" del bastión NO es un listener: es UN PROCESO EJECUTADO AL
// PEDIDO (/bin/sh -c 'printf banner; cat') — exactamente el camino del
// diseño (sshd -i por pipes). El bastión tiene identidad REAL (firma el
// catálogo sellado y el registro) y dataDir real (sesiones efímeras).
// Si esto está verde, en el mundo real solo queda por probar el túnel
// UDP/Noise del kernel entre dos nodos.
//
// Nivel 1.1: Test 16 (fix I, failures con tope) y Test 17 (fix J, sweep
// al arranque) — la coda de la valoración de campo.

package main

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
)

// ============================================================
// Infra: wire falso (datagramas en memoria, entregas asíncronas)
// ============================================================

const (
	didA = "did:maia:AAAAcliente"
	didB = "did:maia:BBBBbastion"
)

type fakeWire struct {
	mu      sync.Mutex
	engines map[string]*remoteEngine
	// dropDataAtoB: si > 0, descarta los primeros N frames de DATOS
	// (TUNC) de A→B — para probar la retransmisión del ARQ.
	dropDataAtoB int
	// holdTunAtoB: directo DORMIDO de A→B (fix K): todo frame TUN se
	// pierde, como un NAT sin hueco. Lo abre la chispa del test.
	holdTunAtoB bool
}

func (w *fakeWire) deliver(from, to string, payload []byte) error {
	go func() { // entrega asíncrona: como un datagrama de verdad
		w.mu.Lock()
		if w.dropDataAtoB > 0 && from == didA && to == didB &&
			bytes.HasPrefix(payload, []byte("TUNC")) {
			w.dropDataAtoB--
			w.mu.Unlock()
			return // pérdida simulada: el ARQ debe retransmitir
		}
		if w.holdTunAtoB && from == didA && to == didB &&
			bytes.HasPrefix(payload, []byte("TUN")) {
			w.mu.Unlock()
			return // directo dormido (fix K): el datagrama no llega
		}
		e := w.engines[to]
		w.mu.Unlock()
		if e != nil {
			e.HandleIncoming(from, payload)
		}
	}()
	return nil
}

type fakeDS struct {
	name string
	wire *fakeWire
}

func (f *fakeDS) SendDirect(peer string, payload []byte) error {
	return f.wire.deliver(f.name, peer, payload)
}

// newBastion — engine bastión con identidad real (firma catálogo +
// registro), dataDir real y su "sshd" ejecutable al pedido.
func newBastion(t *testing.T, w *fakeWire, sshdBin string) *remoteEngine {
	t.Helper()
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("identidad del bastión: %v", err)
	}
	e := newRemoteEngine(&fakeDS{name: didB, wire: w}, func(string) {}, sshdBin)
	e.sig = id
	e.dataDir = dir
	e.ackTimeout = 150 * time.Millisecond
	return e
}

// newPair — dos engines cruzados; didA habilitado como ROOT_ADMIN en el
// catálogo sellado de didB. El bastión ejecuta su "sshd" al pedido:
// /bin/sh que escupe banner y ecoa (cat) por stdin/stdout, como sshd -i.
func newPair(t *testing.T) (*remoteEngine, *remoteEngine, *fakeWire) {
	t.Helper()
	w := &fakeWire{engines: map[string]*remoteEngine{}}

	eA := newRemoteEngine(&fakeDS{name: didA, wire: w}, func(string) {}, "")
	eA.ackTimeout = 150 * time.Millisecond

	eB := newBastion(t, w, "/bin/sh")
	eB.sshdArgs = []string{"-c", "printf 'SSH-2.0-fake\\r\\n'; cat"}
	if err := eB.AllowAdmin(didA); err != nil {
		t.Fatalf("AllowAdmin: %v", err)
	}

	w.engines[didA] = eA
	w.engines[didB] = eB
	t.Cleanup(func() { eA.Close(); eB.Close() })
	return eA, eB, w
}

// ============================================================
// Helpers
// ============================================================

func readUntil(t *testing.T, c net.Conn, want string, timeout time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("leyendo %q: %v", want, err)
	}
	if string(buf) != want {
		t.Fatalf("esperaba %q, llegó %q", want, string(buf))
	}
}

func waitCounts(t *testing.T, e *remoteEngine, timeout time.Duration) (int, int) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if in, out := e.Count(); in == 0 && out == 0 {
			return 0, 0
		}
		time.Sleep(50 * time.Millisecond)
	}
	return e.Count()
}

// sessDirsLeft — directorios de sesión que quedaron vivos en el bastión
// (deben ser CERO al cerrar: la clave efímera muere con la sesión).
func sessDirsLeft(t *testing.T, e *remoteEngine) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(e.dataDir, "tun-sess"))
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatalf("leyendo tun-sess: %v", err)
	}
	return len(entries)
}

// ============================================================
// Tests — el tubo (nivel 0 sigue intacto bajo las puertas nuevas)
// ============================================================

// Test 1 — E2E: TUNREQ con clave efímera → catálogo ✓ → bastión EJECUTA
// su "sshd" → sonda de banner → TUNOK con huella del host → banner al
// cliente (preBuf) → eco → BYE → directorio de sesión ELIMINADO.
func TestRemoteE2E(t *testing.T) {
	eA, eB, _ := newPair(t)

	tun, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if tun == nil || port == 0 {
		t.Fatalf("tun/port inválidos: %v %d", tun, port)
	}
	// clave efímera viva y huellas reportadas (D4)
	if !strings.HasPrefix(tun.ephFP, "SHA256:") {
		t.Fatalf("sin huella de clave efímera: %q", tun.ephFP)
	}
	if !strings.HasPrefix(tun.hostFPc, "SHA256:") {
		t.Fatalf("el TUNOK no trajo la huella del host de sesión: %q", tun.hostFPc)
	}

	// ¿el bastión registró el túnel entrante?
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if in, _ := eB.Count(); in == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if in, _ := eB.Count(); in != 1 {
		t.Fatalf("bastión no registró el túnel: in=%d", in)
	}

	// el "ssh" del cliente conecta al listener efímero
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial local: %v", err)
	}

	// El banner se escribió cuando el bastión EJECUTÓ (antes de este
	// dial): tuvo que sobrevivir en el preBuf y llegar igual.
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)

	// ida y vuelta por el tubo
	if _, err := c.Write([]byte("hola\n")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "hola\n", 3*time.Second)

	// cierre: el ssh local se va → EOF → TUNBYE → el bastión limpia
	_ = c.Close()
	if in, out := waitCounts(t, eB, 5*time.Second); in != 0 || out != 0 {
		t.Fatalf("bastión no limpió: in=%d out=%d", in, out)
	}
	if in, out := waitCounts(t, eA, 5*time.Second); in != 0 || out != 0 {
		t.Fatalf("cliente no limpió: in=%d out=%d", in, out)
	}
	// D4: el directorio de sesión (host key + authorized_keys) MURIÓ.
	if n := sessDirsLeft(t, eB); n != 0 {
		t.Fatalf("quedaron %d directorios de sesión vivos", n)
	}
}

// Test 2 — pérdida simulada: el primer chunk de datos A→B se pierde;
// el ARQ retransmite y el proceso del otro lado recibe el stream UNA vez.
func TestRemoteRetransmite(t *testing.T) {
	eA, _, w := newPair(t)
	w.mu.Lock()
	w.dropDataAtoB = 1 // perder el primer TUNC
	w.mu.Unlock()

	_, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)

	if _, err := c.Write([]byte("hola\n")); err != nil {
		t.Fatal(err)
	}
	// retransmite tras el ackTimeout acelerado (150ms): llega igual
	readUntil(t, c, "hola\n", 5*time.Second)

	// exactamente una vez: no tiene que llegar NADA más en 700ms
	_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	one := make([]byte, 8)
	if n, err := c.Read(one); err == nil {
		t.Fatalf("entrega duplicada: llegó %q extra", one[:n])
	}
}

// Test 3 — stream grande multichunk (1 KB por chunk): en orden y
// byte-exacto. El eco devuelve TODO lo recibido: hash de ida vs vuelta.
func TestRemoteStreamGrande(t *testing.T) {
	eA, _, _ := newPair(t)

	_, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)

	// ~300 KB → ~300 chunks de 1 KB: multichunk garantizado
	line := strings.Repeat("x", 99) + "\n"
	totalLines := 3000
	payload := make([]byte, 0, totalLines*len(line))
	for i := 0; i < totalLines; i++ {
		payload = append(payload, line...)
	}
	h := fnv.New64a()
	h.Write(payload)

	go func() {
		_, _ = c.Write(payload)
	}()

	// leer EXACTAMENTE lo ecoado (cat sigue vivo: no hay EOF que esperar)
	echo := make([]byte, len(payload))
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	if _, err := io.ReadFull(c, echo); err != nil {
		t.Fatalf("leyendo el eco: %v", err)
	}
	if len(echo) != len(payload) {
		t.Fatalf("eco corto: %d de %d bytes", len(echo), len(payload))
	}
	h2 := fnv.New64a()
	h2.Write(echo)
	if h.Sum64() != h2.Sum64() {
		t.Fatal("stream corrupto: el eco no es byte-exacto")
	}
}

// Test 4 — sin sshd en el bastión: TUNNO:SSHD_DOWN SIN fallback. La
// regla nivel 1: jamás el sshd del sistema en 127.0.0.1:22.
func TestRemoteSSHDdown(t *testing.T) {
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eA := newRemoteEngine(&fakeDS{name: didA, wire: w}, func(string) {}, "")
	eA.ackTimeout = 150 * time.Millisecond
	eB := newBastion(t, w, "") // sin sshd, PERO autorizado en el catálogo
	if err := eB.AllowAdmin(didA); err != nil {
		t.Fatal(err)
	}
	w.engines[didA] = eA
	w.engines[didB] = eB
	t.Cleanup(func() { eA.Close(); eB.Close() })

	_, _, err := eA.Open(didB)
	if err == nil {
		t.Fatal("esperaba error sin sshd")
	}
	if !strings.Contains(err.Error(), "SSHD_DOWN") {
		t.Fatalf("esperaba SSHD_DOWN, got: %v", err)
	}
	if in, _ := eB.Count(); in != 0 {
		t.Fatalf("sin sshd no debe quedar túnel registrado: in=%d", in)
	}
}

// Test 5 — idempotencia con estados (fix A): un TUNREQ repetido (se
// perdió el TUNOK) NO ejecuta otro sshd — re-confirma el túnel READY.
func TestRemoteIdempotencia(t *testing.T) {
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eA := newRemoteEngine(&fakeDS{name: didA, wire: w}, func(string) {}, "")
	eA.ackTimeout = 150 * time.Millisecond
	eB := newBastion(t, w, "/bin/sh")
	execLog := filepath.Join(eB.dataDir, "execs")
	eB.sshdArgs = []string{"-c", "printf 'SSH-2.0-fake\\r\\n'; echo 1 >> " + execLog + "; cat"}
	if err := eB.AllowAdmin(didA); err != nil {
		t.Fatal(err)
	}
	w.engines[didA] = eA
	w.engines[didB] = eB
	t.Cleanup(func() { eA.Close(); eB.Close() })

	tun, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)

	// el "sshd" ya se ejecutó una vez (el banner lo prueba). Ahora el
	// TUNREQ repetido (con SU clave efímera, como el cliente real):
	req := append([]byte("TUNREQ:"+tun.id+"\n"), []byte(tun.pubLine)...)
	eB.HandleIncoming(didA, req)
	eB.HandleIncoming(didA, req)
	// y uno de OTRO par con el mismo id: ni confirmar ni negar (fix A)
	eB.HandleIncoming("did:maia:OTRO", req)
	time.Sleep(400 * time.Millisecond)

	data, err := os.ReadFile(execLog)
	if err != nil {
		t.Fatalf("sin log de ejecuciones: %v", err)
	}
	if n := strings.Count(strings.TrimSpace(string(data)), "\n") + 1; n != 1 {
		t.Fatalf("el TUNREQ repetido ejecutó OTRO sshd: %d ejecuciones", n)
	}
	if in, _ := eB.Count(); in != 1 {
		t.Fatalf("esperaba 1 túnel entrante, hay %d", in)
	}
}

// Test 6 — demux: lo que no es TUN no se lo come (el chat sigue vivo).
func TestRemoteDemuxNoSeComeChat(t *testing.T) {
	eA, _, _ := newPair(t)
	cases := [][]byte{
		[]byte("hola, soy un chat"),
		[]byte("__PING__"),
		[]byte("XFER1:abcd:foto.jpg:1:100"),
	}
	for _, p := range cases {
		if eA.HandleIncoming(didB, p) {
			t.Fatalf("el demux se comió un frame ajeno: %q", p)
		}
	}
	// y los TUN son nuestros aunque el id no exista: silencio, sin panic
	if !eA.HandleIncoming(didB, []byte("TUNBYE:ffff:EOF")) {
		t.Fatal("un TUNBYE debía consumirse")
	}
	if !eA.HandleIncoming(didB, []byte("TUNC:ffff:1\ndatos")) {
		t.Fatal("un TUNC debía consumirse")
	}
}

// ============================================================
// Tests — las puertas nuevas del nivel 1
// ============================================================

// Test 7 — puerta 2: sin ROOT_ADMIN no hay túnel NI ejecución. La ACL
// del kernel (quién habla) no es la autorización del host (qué puede).
func TestRemoteSinROOT_ADMIN(t *testing.T) {
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eA := newRemoteEngine(&fakeDS{name: didA, wire: w}, func(string) {}, "")
	eA.ackTimeout = 150 * time.Millisecond
	eB := newBastion(t, w, "/bin/sh")
	execLog := filepath.Join(eB.dataDir, "execs")
	eB.sshdArgs = []string{"-c", "echo 1 >> " + execLog + "; printf 'SSH-2.0-fake\\r\\n'; cat"}
	// OJO: didA está en la "red" (el wire) pero NO en el catálogo sellado.
	w.engines[didA] = eA
	w.engines[didB] = eB
	t.Cleanup(func() { eA.Close(); eB.Close() })

	_, _, err := eA.Open(didB)
	if err == nil || !strings.Contains(err.Error(), "NOT_ADMIN") {
		t.Fatalf("esperaba NOT_ADMIN, got: %v", err)
	}
	if _, serr := os.Stat(execLog); serr == nil {
		t.Fatal("sin ROOT_ADMIN se ejecutó el sshd: puerta 2 rota")
	}
	if n := sessDirsLeft(t, eB); n != 0 {
		t.Fatalf("sin ROOT_ADMIN no puede haber sesión en disco: %d", n)
	}
	if in, _ := eB.Count(); in != 0 {
		t.Fatalf("sin ROOT_ADMIN no debe quedar túnel: in=%d", in)
	}
}

// Test 8 — fix G: sshd que nace muerto → TUNNO:SSHD_NOT_READY (jamás
// TUNOK por un proceso que solo "arrancó"). La sonda manda.
func TestRemoteSSHDNotReady(t *testing.T) {
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eA := newRemoteEngine(&fakeDS{name: didA, wire: w}, func(string) {}, "")
	eA.ackTimeout = 150 * time.Millisecond
	eB := newBastion(t, w, "/bin/sh")
	eB.sshdArgs = []string{"-c", "echo 'sshd: config rota' >&2; exit 7"}
	eB.probeWait = 500 * time.Millisecond
	if err := eB.AllowAdmin(didA); err != nil {
		t.Fatal(err)
	}
	w.engines[didA] = eA
	w.engines[didB] = eB
	t.Cleanup(func() { eA.Close(); eB.Close() })

	_, _, err := eA.Open(didB)
	if err == nil || !strings.Contains(err.Error(), "SSHD_NOT_READY") {
		t.Fatalf("esperaba SSHD_NOT_READY, got: %v", err)
	}
	if n := sessDirsLeft(t, eB); n != 0 {
		t.Fatalf("la sesión fallida dejó %d directorios vivos", n)
	}
}

// Test 9 — catálogo sellado: firma inválida = catálogo entero ignorado
// (fail closed), y el dueño lo puede re-crea re-firmando con allow.
func TestRemoteCatalogoSellado(t *testing.T) {
	eA, eB, w := newPair(t)

	// abrir y cerrar un túnel para saber que la puerta funciona
	_, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open inicial: %v", err)
	}
	c, _ := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)
	_ = c.Close()
	if in, _ := waitCounts(t, eB, 5*time.Second); in != 0 {
		t.Fatalf("no limpió el primer túnel: in=%d", in)
	}

	// manipular el catálogo como un atacante con acceso al disco
	path := filepath.Join(eB.dataDir, remoteAdminFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), didA, "did:maia:atacante", 1)
	if tampered == string(data) {
		t.Fatal("la manipulación no cambió nada")
	}
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}

	if _, lerr := eB.loadAdmins(); lerr == nil {
		t.Fatal("el catálogo manipulado pasó la verificación de firma")
	}
	_, _, err = eA.Open(didB)
	if err == nil || !strings.Contains(err.Error(), "NOT_ADMIN") {
		t.Fatalf("con firma rota debe ser NOT_ADMIN, got: %v", err)
	}

	// el dueño re-crea el catálogo re-firmándolo (remote allow)
	if aerr := eB.AllowAdmin(didA); aerr != nil {
		t.Fatalf("AllowAdmin tras manipulación: %v", aerr)
	}
	_ = w
	_, port2, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open tras reparar el catálogo: %v", err)
	}
	c2, _ := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port2))
	readUntil(t, c2, "SSH-2.0-fake\r\n", 3*time.Second)
	_ = c2.Close()
}

// Test 10 — fix E: rate limit de ejecuciones de sshd por DID.
func TestRemoteRateLimit(t *testing.T) {
	eA, eB, _ := newPair(t)
	eB.rateMax = 1
	eB.maxPerPeer = 4 // que no interfiera: acá se prueba el RATE

	_, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("primer Open: %v", err)
	}
	c, _ := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)

	// segunda ejecución dentro de la ventana: RATE_LIMIT
	_, _, err = eA.Open(didB)
	if err == nil || !strings.Contains(err.Error(), "RATE_LIMIT") {
		t.Fatalf("esperaba RATE_LIMIT, got: %v", err)
	}
}

// Test 11 — fix E: límite de túneles simultáneos por DID.
func TestRemoteTooManyPorPeer(t *testing.T) {
	eA, eB, _ := newPair(t)
	eB.maxPerPeer = 1

	_, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("primer Open: %v", err)
	}
	c, _ := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)

	_, _, err = eA.Open(didB)
	if err == nil || !strings.Contains(err.Error(), "TOO_MANY") {
		t.Fatalf("esperaba TOO_MANY, got: %v", err)
	}
}

// Test 12 — D6: el registro de sesiones queda FIRMADO y verificable.
func TestRemoteLogFirmado(t *testing.T) {
	eA, eB, _ := newPair(t)

	_, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "SSH-2.0-fake\r\n", 3*time.Second)
	if _, err := c.Write([]byte("auditoría\n")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "auditoría\n", 3*time.Second)
	_ = c.Close()

	if in, _ := waitCounts(t, eB, 5*time.Second); in != 0 {
		t.Fatalf("bastión no limpió: in=%d", in)
	}

	recs, err := eB.ReadLog(0)
	if err != nil {
		t.Fatalf("ReadLog: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("esperaba 2 registros (open+close), hay %d", len(recs))
	}
	open, clos := recs[0], recs[1]
	if open.Ev != "open" || clos.Ev != "close" {
		t.Fatalf("orden inesperado: %s / %s", open.Ev, clos.Ev)
	}
	if open.Peer != didA || open.KeyFP == "" || open.HostFP == "" {
		t.Fatalf("registro de apertura incompleto: %+v", open)
	}
	if clos.Rx == 0 || clos.Dur <= 0 {
		t.Fatalf("registro de cierre incompleto: %+v", clos)
	}

	total, bad, verr := eB.VerifyLog()
	if verr != nil {
		t.Fatalf("VerifyLog: %v", verr)
	}
	if total != 2 || bad != 0 {
		t.Fatalf("firmas: total=%d bad=%d (esperaba 2/0)", total, bad)
	}

	// manipular UN byte del registro: la verificación debe saltar
	path := filepath.Join(eB.dataDir, remoteLogFile)
	data, _ := os.ReadFile(path)
	idx := strings.Index(string(data), `"peer":"`+didA+`"`)
	if idx < 0 {
		t.Fatal("no encontré el campo peer en el registro")
	}
	fake := append([]byte{}, data...)
	fake[idx+8] = 'X' // did:maia:... → Xid:maia:...
	if len(fake) != len(data) {
		t.Fatal("el reemplazo cambió la longitud")
	}
	if err := os.WriteFile(path, fake, 0600); err != nil {
		t.Fatal(err)
	}
	_, bad, _ = eB.VerifyLog()
	if bad == 0 {
		t.Fatal("un registro manipulado pasó la verificación de firma")
	}
}

// Test 13 — fix B: ids de 128 bits y frames con id malformado no rutean.
func TestRemoteIDentropia(t *testing.T) {
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eA := newRemoteEngine(&fakeDS{name: didA, wire: w}, func(string) {}, "")
	eA.ackTimeout = 150 * time.Millisecond
	eB := newBastion(t, w, "/bin/sh")
	eB.sshdArgs = []string{"-c", "printf 'SSH-2.0-fake\\r\\n'; cat"}
	if err := eB.AllowAdmin(didA); err != nil {
		t.Fatal(err)
	}
	w.engines[didA] = eA
	w.engines[didB] = eB
	t.Cleanup(func() { eA.Close(); eB.Close() })

	tun, _, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(tun.id) != 32 {
		t.Fatalf("id de %d caracteres (esperado 32 = 128 bits)", len(tun.id))
	}
	for i := 0; i < len(tun.id); i++ {
		c := tun.id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Fatalf("id con carácter no hex: %q", tun.id)
		}
	}

	// frames con ids malformados (cortos, con caracteres raros): se
	// consumen (son TUN) pero NO crean ni rutean nada.
	for _, bad := range []string{"abc", "zzzz", strings.Repeat("g", 32), "TUNREQ:xyz\nssh-ed25519 AAAA"} {
		eB.HandleIncoming(didA, []byte("TUNREQ:"+bad))
	}
	eB.HandleIncoming(didA, []byte("TUNREQ:"+strings.Repeat("ab", 16)+"\nbasura"))
	time.Sleep(300 * time.Millisecond)
	if in, _ := eB.Count(); in != 1 {
		t.Fatalf("ids malformados crearon túneles: in=%d (esperado 1)", in)
	}
}

// Test 14 — fix F: el túnel del cliente que nunca conecta su ssh local
// VENCE solo (no queda esperando para siempre) y el bastión también
// limpia por el BYE.
func TestRemoteVenceSinConexionLocal(t *testing.T) {
	eA, eB, _ := newPair(t)
	eA.localWait = 250 * time.Millisecond

	_, _, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// NO conectamos nada al listener local: tiene que vencer solo.
	if in, out := waitCounts(t, eA, 5*time.Second); in != 0 || out != 0 {
		t.Fatalf("el cliente no venció el túnel huérfano: in=%d out=%d", in, out)
	}
	if in, _ := waitCounts(t, eB, 5*time.Second); in != 0 {
		t.Fatalf("el bastión no limpió tras el vencimiento: in=%d", in)
	}
}

// Test 15 — fix D: writeFull no se traga escrituras cortas.
func TestRemoteWriteFull(t *testing.T) {
	w := &oneByteWriter{}
	if err := writeFull(w, []byte("hola mundo cruel")); err != nil {
		t.Fatalf("writeFull: %v", err)
	}
	if w.String() != "hola mundo cruel" {
		t.Fatalf("writeFull perdió bytes: %q", w.buf)
	}
	if w.calls < 2 {
		t.Fatalf("el writer parcial no fue ejercitado (calls=%d)", w.calls)
	}
	if err := writeFull(&failWriter{}, []byte("x")); err == nil {
		t.Fatal("writeFull ignoró un error de escritura")
	}
}

// oneByteWriter — escribe UN byte por llamada, sin error: el caso exacto
// que el v9.3 ignoraba (escritura corta silenciosa).
type oneByteWriter struct {
	buf   []byte
	calls int
}

func (w *oneByteWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.buf = append(w.buf, p[0])
	w.calls++
	return 1, nil
}

func (w *oneByteWriter) String() string { return string(w.buf) }

type failWriter struct{}

func (failWriter) Write(p []byte) (int, error) { return 0, fmt.Errorf("disco lleno") }

// ============================================================
// Tests — nivel 1.1: fix I (failures con tope) y fix J (sweep)
// ============================================================

// Test 16 — fix I: el mapa de TUNNO idempotentes tiene TOPE. Un par
// autenticado (pasó puerta 1: está en el wire) pero sin ROOT_ADMIN
// inunda TUNREQ con ids únicos: el rate limit (E) no lo frena porque
// solo cuenta EJECUCIONES de sshd y un NOT_ADMIN jamás llega a ejecutar
// — así que cada rechazo deja una entrada que nadie borra. Sin fix I es
// memoria lenta pero segura; con fix I: poda por edad + tope duro, y el
// rechazo más viejo es el que se va.
func TestRemoteFailuresCap(t *testing.T) {
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eB := newBastion(t, w, "") // sin sshd: acá nadie llega a ejecutar nada
	// OJO: didA NO va al catálogo — todos los pedidos son NOT_ADMIN.
	w.engines[didB] = eB
	t.Cleanup(func() { eB.Close() })

	_, pubLine, _, err := genOpenSSHKeypair("flood")
	if err != nil {
		t.Fatal(err)
	}
	flood := tunFailuresMax + 500 // más que el tope, para probar la expulsión
	for i := 0; i < flood; i++ {
		// handleReq directo (sincrónico): el flood es exactamente esto,
		// sin esperar entregas asíncronas del wire.
		eB.handleReq(didA, fmt.Sprintf("%032x", i), pubLine)
	}
	eB.mu.Lock()
	n := len(eB.failures)
	_, idCero := eB.failures[fmt.Sprintf("%032x", 0)]
	eB.mu.Unlock()
	if n != tunFailuresMax {
		t.Fatalf("failures=%d, esperaba el tope %d (fix I no aplica)", n, tunFailuresMax)
	}
	if idCero {
		t.Fatal("el rechazo más viejo (id 0) debía ser expulsado del tope")
	}
	// el flood no deja nada vivo: los rechazos no son túneles
	if in, _ := eB.Count(); in != 0 {
		t.Fatalf("el flood dejó %d túneles vivos (deben ser 0)", in)
	}
}

// Test 17 — fix J: barre residuos de una vida anterior. Un SIGKILL deja
// los directorios de sesión atrás (los sshd -i mueren solos por EOF en
// stdin, los directorios no); al arrancar el engine, tun-sess se barre
// completo: ninguna clave sobrevive a un reinicio.
func TestRemoteSweepAlArrancar(t *testing.T) {
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eB := newBastion(t, w, "")

	// simular el residuo del crash: sesión huérfana de la vida anterior,
	// con su host key adentro (lo que un perito no debe encontrar jamás
	// después de un reinicio)
	residuo := filepath.Join(eB.dataDir, "tun-sess", "deadbeefdeadbeefdeadbeefdeadbeef")
	if err := os.MkdirAll(residuo, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(residuo, "host_ed25519"), []byte("clave muerta"), 0600); err != nil {
		t.Fatal(err)
	}

	eB.sweepSessions() // lo que newRemoteFromKernel corre al arrancar

	if _, err := os.Stat(filepath.Join(eB.dataDir, "tun-sess")); !os.IsNotExist(err) {
		t.Fatal("tun-sess sobrevivió al arranque: el sweep no corrió")
	}
}

// ============================================================
// Tests — nivel 1.2: fix K (la chispa que despierta el directo)
// ============================================================

// Test 18 — fix K: el directo arranca DORMIDO (todo TUN de A→B se pierde,
// como un NAT sin hueco). Sin la chispa, el TUNREQ retransmite al vacío —
// exactamente lo que la prueba WARP mostró en campo: sin un chat que
// moviese al kernel, el túnel no abría. Con fix K, Open dispara la chispa
// (el send normal del kernel) y esa chispa SOLA abre el camino.
func TestRemoteTunelDespiertaDirecto(t *testing.T) {
	eA, _, w := newPair(t)

	// el directo duerme: nada de A llega a B hasta que la chispa abra
	w.mu.Lock()
	w.holdTunAtoB = true
	w.mu.Unlock()

	chispas := 0
	eA.wake = func(peer string) {
		if peer != didB {
			t.Errorf("chispa dirigida a %s, esperaba %s", peer, didB)
		}
		// el hole-punching tarda un toque: el hueco abre un rato
		// DESPUÉS de la chispa (los primeros TUNREQ mueren igual)
		time.AfterFunc(600*time.Millisecond, func() {
			w.mu.Lock()
			w.holdTunAtoB = false // el directo despertó
			w.mu.Unlock()
		})
		w.mu.Lock()
		chispas++
		w.mu.Unlock()
	}

	t0 := time.Now()
	tun, port, err := eA.Open(didB)
	if err != nil {
		t.Fatalf("Open con directo dormido y chispa: %v", err)
	}
	defer tun.close("TEST")

	w.mu.Lock()
	c := chispas
	w.mu.Unlock()
	if c < 1 {
		t.Fatal("la chispa nunca se disparó (fix K sin cablear)")
	}
	if !strings.HasPrefix(tun.hostFPc, "SHA256:") {
		t.Fatalf("túnel sin huella de host: %q", tun.hostFPc)
	}
	if d := time.Since(t0); d < 600*time.Millisecond {
		t.Fatalf("abrió en %v: no ejercitó el camino dormido", d)
	}
	t.Logf("túnel listo en %v con %d chispa(s), puerto %d — camino abierto por la chispa, no por un chat",
		time.Since(t0).Round(time.Millisecond), c, port)
}
