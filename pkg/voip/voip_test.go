// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Parche 0023 · zappa 2.0 — la máquina de VoIP. Propiedades fijadas:
//
//  1. loopback A↔B: OFFER→ringing→ANSWER→active en ambos, con
//     códecs POR DIRECCIÓN (A codifica opus y decodifica lo que
//     manda B, y viceversa);
//  2. frames llegan en orden y sin duplicados aunque la red los
//     desordene (ventana de resecuenciación);
//  3. un hueco que rebalsa la ventana = pérdida contada, no
//     bloqueo eterno;
//  4. ocupado: OFFER contra un nodo en llamada → ANSWER busy;
//  5. el ring vence solo (reloj inyectado) y avisa al otro lado;
//  6. sin llamada activa no se manda audio.
package voip

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock — reloj manual: nada de sleeps en los tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)}
}
func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}
func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = f.t.Add(d)
}

// testNet — mini kernel: enruta por DID como hace el verdadero. El
// sender recibe el DID del DESTINO y la entrega se hace con el ORIGEN
// correcto — nada de pipes fijos que entregan al vecino de siempre.
type testNet struct {
	mu    sync.Mutex
	nodes map[string]*Manager
}

func newTestNet() *testNet { return &testNet{nodes: map[string]*Manager{}} }

func (n *testNet) join(m *Manager, did string) {
	n.mu.Lock()
	n.nodes[did] = m
	n.mu.Unlock()
	setSender(m, func(dest string, payload []byte) error {
		n.mu.Lock()
		dst := n.nodes[dest]
		n.mu.Unlock()
		if dst == nil {
			return fmt.Errorf("nodo %s inalcanzable", dest)
		}
		if IsFrame(payload) {
			dst.HandleFrame(did, payload)
			return nil
		}
		dst.HandleControl(did, string(payload))
		return nil
	})
}

// setSender — inyección tardía del canal de envío.
func setSender(m *Manager, s Sender) {
	m.mu.Lock()
	m.send = s
	m.mu.Unlock()
}

// setSendDirect — ídem para el canal solo-directo (0024).
func setSendDirect(m *Manager, s SendDirect) {
	m.mu.Lock()
	m.sendDirect = s
	m.mu.Unlock()
}

type frameLog struct {
	mu     sync.Mutex
	frames []string // "seq:payload"
}

func (l *frameLog) sink(_ string, seq, ts uint32, payload []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.frames = append(l.frames, fmt.Sprintf("%d:%s", seq, string(payload)))
}

func (l *frameLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.frames...)
}

func findEvent(evs []Event, typ string) *Event {
	for i := range evs {
		if evs[i].Type == typ {
			return &evs[i]
		}
	}
	return nil
}

func countType(evs []Event, typ string) int {
	n := 0
	for _, e := range evs {
		if e.Type == typ {
			n++
		}
	}
	return n
}

// duplexer arma la red A↔B con reloj compartido y sinks que graban.
func duplexer(t *testing.T) (a, b *Manager, clk *fakeClock, gotA, gotB *frameLog) {
	t.Helper()
	clk = newFakeClock()
	gotA, gotB = &frameLog{}, &frameLog{}
	net := newTestNet()
	a = New(Config{Now: clk.Now, OnFrame: gotA.sink})
	b = New(Config{Now: clk.Now, OnFrame: gotB.sink})
	net.join(a, "did:xion:A")
	net.join(b, "did:xion:B")
	return a, b, clk, gotA, gotB
}

// TestLoopbackCompleto — Z1 en miniatura: llamada, respuesta, audio
// en ambos sentidos con códecs distintos por dirección, y cierre.
func TestLoopbackCompleto(t *testing.T) {
	a, b, _, _, gotB := duplexer(t)

	if err := a.Start("did:xion:B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if ev := findEvent(a.PollEvents(), "calling"); ev == nil {
		t.Fatalf("A no quedó calling")
	}
	if ev := findEvent(b.PollEvents(), "ringing"); ev == nil {
		t.Fatalf("B no recibió el ring")
	}

	// B responde con OTRO códec: cada dirección negocia el suyo.
	if err := b.Answer("amrnb"); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	evA := findEvent(a.PollEvents(), "active")
	if evA == nil {
		t.Fatalf("A no pasó a active tras el ANSWER")
	}
	if evA.PeerCodec != "amrnb" {
		t.Fatalf("A debería decodificar amrnb, got %q", evA.PeerCodec)
	}
	evB := findEvent(b.PollEvents(), "active")
	if evB == nil || evB.PeerCodec != "opus" {
		t.Fatalf("B debería decodificar opus: %+v", evB)
	}

	// voz en ambos sentidos
	if err := a.SendFrame([]byte("fa0")); err != nil {
		t.Fatalf("SendFrame A: %v", err)
	}
	if err := a.SendFrame([]byte("fa1")); err != nil {
		t.Fatalf("SendFrame A: %v", err)
	}
	if err := b.SendFrame([]byte("fb0")); err != nil {
		t.Fatalf("SendFrame B: %v", err)
	}
	if got := gotB.snapshot(); len(got) != 2 || got[0] != "0:fa0" || got[1] != "1:fa1" {
		t.Fatalf("B recibió mal: %v", got)
	}

	// cierre limpio: el que cuelga ve "colgaste", el otro "colgó"
	if err := b.Hangup(); err != nil {
		t.Fatalf("Hangup: %v", err)
	}
	if ev := findEvent(b.PollEvents(), "ended"); ev == nil || ev.Reason != "colgaste" {
		t.Fatalf("B debería ver colgaste")
	}
	if ev := findEvent(a.PollEvents(), "ended"); ev == nil || ev.Reason != "colgó" {
		t.Fatalf("A debería ver colgó")
	}
	// y sin llamada no hay audio
	if err := a.SendFrame([]byte("x")); err == nil {
		t.Fatalf("SendFrame sin llamada activa debería fallar")
	}
}

// TestResecuenciadorOrdenaDuplicados — la red desordena y repite: la
// ventana de 3 lo endereza sin entregar dos veces lo mismo.
func TestResecuenciadorOrdenaDuplicados(t *testing.T) {
	a, b, _, _, gotB := duplexer(t)

	// B llama a A para variar los roles; A contesta.
	if err := b.Start("did:xion:A", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := a.Answer("opus"); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	a.PollEvents()
	b.PollEvents()

	b.mu.Lock()
	id := b.call.id
	b.mu.Unlock()

	// inyección manual desde A: seq 0,2,3,1 y el 1 repetido
	inject := func(seq uint32, body string) {
		_ = a.send("did:xion:B", frameWire(id, seq, seq*20, []byte(body)))
	}
	inject(0, "f0")
	inject(2, "f2")
	inject(3, "f3")
	inject(1, "f1")
	inject(1, "f1") // duplicado puro

	if got := gotB.snapshot(); len(got) != 4 || got[0] != "0:f0" || got[3] != "3:f3" {
		t.Fatalf("resecuenciador entregó mal: %v", got)
	}
	if st := b.Snapshot(); st.Dup != 1 || st.Recv != 4 {
		t.Fatalf("stats mal: %+v", st)
	}
}

// TestHuecoRebalsaYCuentaPerdida — seq 0 entregado; 2,3,4 en espera;
// llega 5 → ventana rebalsada → el hueco (1) se pierde y se cuenta.
func TestHuecoRebalsaYCuentaPerdida(t *testing.T) {
	_, b, _, _, gotB := duplexer(t)
	// llamada entrante a B armada a mano (wire crudo)
	b.HandleControl("did:xion:A", "CALL:OFFER:abcd1234abcd1234:opus,48000,1,20")
	if err := b.Answer("opus"); err != nil {
		t.Fatalf("Answer: %v", err)
	}

	inject := func(seq uint32, body string) {
		b.HandleFrame("did:xion:A", frameWire("abcd1234abcd1234", seq, 0, []byte(body)))
	}
	inject(0, "f0")
	inject(2, "f2")
	inject(3, "f3")
	inject(4, "f4")
	inject(5, "f5") // rebalsa: el hueco del 1 se da por perdido

	got := gotB.snapshot()
	if len(got) != 5 {
		t.Fatalf("deberían llegar 5 frames: %v", got)
	}
	if got[1] != "2:f2" {
		t.Fatalf("tras el hueco sigue el 2: %v", got)
	}
	if st := b.Snapshot(); st.Lost != 1 || st.Recv != 5 {
		t.Fatalf("stats mal: %+v", st)
	}
}

// TestOcupado — B está en llamada con A; C llama a A: A responde busy
// solo y C vuelve a idle. Este test exige rutear por DID, no por pipe.
func TestOcupado(t *testing.T) {
	a, b, _, _, _ := duplexer(t)
	clk := newFakeClock()
	net := newTestNet()
	net.join(a, "did:xion:A")
	net.join(b, "did:xion:B")

	if err := a.Start("did:xion:B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := b.Answer("opus"); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	a.PollEvents()
	b.PollEvents()

	// C entra a la red y llama a A
	c := New(Config{Now: clk.Now})
	net.join(c, "did:xion:C")
	if err := c.Start("did:xion:A", "opus"); err != nil {
		t.Fatalf("Start C: %v", err)
	}
	if ev := findEvent(c.PollEvents(), "busy"); ev == nil {
		t.Fatalf("C debería recibir busy (A está ocupado)")
	}
	if st := c.Snapshot(); st.State != "" {
		t.Fatalf("C debería volver a idle: %+v", st)
	}
	// A no perdió su llamada con B por el intento de C
	if st := a.Snapshot(); st.State != "active" {
		t.Fatalf("la llamada A-B no tenía que morir: %+v", st)
	}
}

// TestRingVence — nadie contesta: el reloj inyectado mata la llamada
// y el HANGUP le limpia el ring al otro lado (evento missed).
func TestRingVence(t *testing.T) {
	a, b, clk, _, _ := duplexer(t)
	if err := a.Start("did:xion:B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	b.PollEvents() // drena el ringing

	clk.advance(46 * time.Second)
	a.tick() // vence el ring de A
	if ev := findEvent(a.PollEvents(), "ended"); ev == nil || ev.Reason != "sin respuesta" {
		t.Fatalf("A debería ver 'sin respuesta'")
	}
	// el HANGUP viajó: B pasa de ringing a missed
	if ev := findEvent(b.PollEvents(), "missed"); ev == nil {
		t.Fatalf("B debería ver missed tras el HANGUP de A")
	}
}

// TestStallAviso — activa sin frames entrantes: un solo aviso de
// señal débil, no una tormenta.
func TestStallAviso(t *testing.T) {
	a, b, clk, _, _ := duplexer(t)
	if err := a.Start("did:xion:B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := b.Answer("opus"); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	a.PollEvents()
	b.PollEvents()

	clk.advance(9 * time.Second)
	a.tick()
	clk.advance(1 * time.Second)
	a.tick()
	clk.advance(1 * time.Second)
	a.tick()

	evs := a.PollEvents()
	if n := countType(evs, "stall"); n != 1 {
		t.Fatalf("esperaba UN stall, got %d: %+v", n, evs)
	}
}

// TestActivaMuere (0042) — active sin frames entrantes: la llamada
// muere sola a los 25 s (muerte por silencio) y el HANGUP le cuenta
// al otro lado, que todavía la tenía viva.
func TestActivaMuere(t *testing.T) {
	a, b, clk, _, _ := duplexer(t)
	if err := a.Start("did:xion:B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := b.Answer("opus"); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	a.PollEvents()
	b.PollEvents()

	clk.advance(26 * time.Second)
	a.tick() // 25 s sin señal: muere
	if ev := findEvent(a.PollEvents(), "ended"); ev == nil || ev.Reason != "sin señal" {
		t.Fatalf("A debería ver 'sin señal'")
	}
	// el HANGUP del dead-call viajó: B, que seguía active, termina
	if ev := findEvent(b.PollEvents(), "ended"); ev == nil || ev.Reason != "colgó" {
		t.Fatalf("B debería ver 'colgó' tras el HANGUP de A")
	}
}

// TestActivaVivaEnSilencio (0043) — el complemento del de arriba: 45 s
// SIN un solo frame de voz, con los ticks mandando CALL:ALIVE cada 9 s.
// La llamada NO muere: la muerte por silencio de 0042 mata canales
// muertos, no silencios (el cinturón para el DTX de #5). El "stall" de
// señal débil sí puede aparecer: es la alarma de AUDIO, no del canal.
func TestActivaVivaEnSilencio(t *testing.T) {
	a, b, clk, _, _ := duplexer(t)
	if err := a.Start("did:xion:B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := b.Answer("opus"); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	a.PollEvents()
	b.PollEvents()

	for i := 0; i < 5; i++ {
		clk.advance(9 * time.Second)
		a.tick() // su ALIVE refresca el lastIn de B
		b.tick() // y el de B refresca el de A
	}
	if ev := findEvent(a.PollEvents(), "ended"); ev != nil {
		t.Fatalf("A no debería morir con ALIVE fluyendo: %+v", ev)
	}
	if ev := findEvent(b.PollEvents(), "ended"); ev != nil {
		t.Fatalf("B no debería morir con ALIVE fluyendo: %+v", ev)
	}
}

// TestRejectAvisaBusy — rechazar entra como busy del lado llamador.
func TestRejectAvisaBusy(t *testing.T) {
	a, b, _, _, _ := duplexer(t)
	if err := a.Start("did:xion:B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	b.PollEvents()
	if err := b.Reject(); err != nil {
		t.Fatalf("Reject: %v", err)
	}
	if ev := findEvent(a.PollEvents(), "busy"); ev == nil {
		t.Fatalf("A debería ver busy tras el rechazo")
	}
	if ev := findEvent(b.PollEvents(), "ended"); ev == nil || ev.Reason != "rechazada" {
		t.Fatalf("B debería ver 'rechazada'")
	}
}

// TestWireParams — el formato del OFFER/ANSWER y del frame es el
// contrato de la 2.0: ida y vuelta byte a byte.
func TestWireParams(t *testing.T) {
	p, err := ParseParams("amrnb,8000,1,20")
	if err != nil || p.Codec != "amrnb" || p.Rate != 8000 || p.Ch != 1 || p.FrameMs != 20 {
		t.Fatalf("ParseParams: %+v err=%v", p, err)
	}
	if _, err := ParseParams("roto"); err == nil {
		t.Fatalf("params rotos deben dar error")
	}
	if d := DefaultParams("OPUS"); d.Codec != "opus" || d.FrameMs != 20 {
		t.Fatalf("DefaultParams normaliza: %+v", d)
	}
	// frame wire ida y vuelta
	f := frameWire("0011223344556677", 7, 140, []byte("audio"))
	if !IsFrame(f) {
		t.Fatalf("IsFrame no reconoce su propio wire")
	}
	id, seq, ts, body, ok := parseFrame(f)
	if !ok || id != "0011223344556677" || seq != 7 || ts != 140 || string(body) != "audio" {
		t.Fatalf("parseFrame: id=%s seq=%d ts=%d body=%q ok=%v", id, seq, ts, body, ok)
	}
	// chat legado no es frame ni control
	if IsFrame([]byte("hola")) || IsControl([]byte("hola")) {
		t.Fatalf("un mensaje de chat jamás es CALL/VP1")
	}
}

// TestSenalizacionJamasRelay (0024 · corrección del credo): con
// SendDirect cableado, TODO control CALL:* (OFFER, ANSWER, HANGUP)
// sale por el canal solo-directo y NADA de señalización toca el
// Sender dual — el que puede caer al relay del faro y filtrar quién
// llama a quién. Los frames VP1 siguen por el dual: la voz conserva
// Z3. Y con SendDirect en nil, el control vuelve al Sender de
// siempre (retrocompatible: el demo y los loopback no cambian).
func TestSenalizacionJamasRelay(t *testing.T) {
	clock := newFakeClock()
	var mu sync.Mutex
	ctlDirect, ctlDual, framesDual := 0, 0, 0

	// entrega real de A→B y B→A por el canal que sea.
	deliver := func(from string, to *Manager, payload []byte) {
		if IsFrame(payload) {
			to.HandleFrame(from, payload)
		} else {
			to.HandleControl(from, string(payload))
		}
	}
	ctl := func(from string, to *Manager, counter *int) func(string, []byte) error {
		return func(_ string, payload []byte) error {
			mu.Lock()
			if IsFrame(payload) {
				framesDual++
			} else {
				*counter++
			}
			mu.Unlock()
			deliver(from, to, payload)
			return nil
		}
	}

	a := New(Config{Now: clock.Now})
	b := New(Config{Now: clock.Now})
	setSender(a, ctl("A", b, &ctlDual))       // dual de A: frames (Z3)
	setSender(b, ctl("B", a, &ctlDual))       // dual de B: frames (Z3)
	setSendDirect(a, ctl("A", b, &ctlDirect)) // señalización de A
	setSendDirect(b, ctl("B", a, &ctlDirect)) // señalización de B

	var gotB frameLog
	b.onFrame = gotB.sink

	// 1) OFFER: señalización — tiene que salir SOLO por el directo.
	if err := a.Start("B", "opus"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if ev := findEvent(b.PollEvents(), "ringing"); ev == nil {
		t.Fatalf("B debería estar sonando")
	}
	mu.Lock()
	d, u := ctlDirect, ctlDual
	mu.Unlock()
	if d != 1 || u != 0 {
		t.Fatalf("OFFER: esperaba 1 control por directo y 0 por dual, tengo %d/%d", d, u)
	}

	// 2) ANSWER: también señalización, también solo-directo.
	if err := b.Answer("amrnb"); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	if ev := findEvent(a.PollEvents(), "active"); ev == nil {
		t.Fatalf("A debería estar activo")
	}
	mu.Lock()
	d, u = ctlDirect, ctlDual
	mu.Unlock()
	if d != 2 || u != 0 {
		t.Fatalf("ANSWER: esperaba 2 controles por directo y 0 por dual, tengo %d/%d", d, u)
	}

	// 3) FRAME: por el dual — la voz conserva la red de seguridad Z3.
	if err := a.SendFrame([]byte("audio")); err != nil {
		t.Fatalf("SendFrame: %v", err)
	}
	mu.Lock()
	d, u, f := ctlDirect, ctlDual, framesDual
	mu.Unlock()
	if f != 1 || d != 2 || u != 0 {
		t.Fatalf("frame: esperaba 1 frame por dual y señalización intacta (2/0), tengo %d/%d/%d", f, d, u)
	}
	if got := gotB.snapshot(); len(got) != 1 || got[0] != "0:audio" {
		t.Fatalf("B no recibió el frame intacto: %v", got)
	}

	// 4) HANGUP: señalización otra vez.
	if err := a.Hangup(); err != nil {
		t.Fatalf("Hangup: %v", err)
	}
	mu.Lock()
	d, u = ctlDirect, ctlDual
	mu.Unlock()
	if d != 3 || u != 0 {
		t.Fatalf("HANGUP: esperaba 3 controles por directo y 0 por dual, tengo %d/%d", d, u)
	}

	// 5) retrocompat: sin SendDirect, el control sale por el Sender.
	var sawCtl []string
	c := New(Config{Now: clock.Now, Sender: func(_ string, payload []byte) error {
		if !IsFrame(payload) {
			sawCtl = append(sawCtl, string(payload))
		}
		return nil
	}})
	if err := c.Start("X", "opus"); err != nil {
		t.Fatalf("Start retrocompat: %v", err)
	}
	if len(sawCtl) != 1 || !strings.HasPrefix(sawCtl[0], "CALL:OFFER:") {
		t.Fatalf("sin SendDirect el OFFER debía salir por el Sender: %v", sawCtl)
	}
}
