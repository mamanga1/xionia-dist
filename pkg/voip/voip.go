// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Package voip — la voz viaja por la MISMA sesión Noise del chat.
//
// QUÉ ES: la máquina de estados de llamada de zappa 2.0 (hitos Z0-Z3
// del ROADMAP). Sin servidores de voz, sin puertos nuevos: la
// señalización son mensajes de control por la sesión cifrada y el
// audio son datagramas de la misma sesión (direct P2P primero; si el
// directo murió, el Send del kernel cae al relay del faro — Z3 gratis).
//
// WIRE (todo por dentro del túnel Noise IK / IKpsk2):
//
//	control (texto, legible en un log):
//	  "CALL:OFFER:<callID>:<codec>,<rate>,<ch>,<ms>"     llamador → par
//	  "CALL:ANSWER:<callID>:ok,<codec>,<rate>,<ch>,<ms>" par → llamador
//	  "CALL:ANSWER:<callID>:busy"                        ocupado / rechazo
//	  "CALL:HANGUP:<callID>"                             cualquiera corta
//
//	frames (binario, mágico "VP1"):
//	  "VP1" || callIDhex(16) || seq(4 BE) || tsMs(4 BE) || payload
//
// El payload es OPACO: el códec vive en los extremos (Opus donde el
// teléfono lo tiene, AMR-NB como piso universal de telefonía). El
// kernel solo resecuencia, cuenta y entrega.
//
// QUÉ NO ES: no mezcla ni graba audio, no conoce RTP, no negocia SDP.
// La simplicidad es el contrato.
//
// Diseño de referencia: docs/VOIP-Z0.md.
package voip

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// FrameMagic encabeza todo frame de voz ("Voice Protocol v1").
var FrameMagic = []byte("VP1")

// CallIDLen — 8 bytes aleatorios en hex: 16 chars.
const CallIDLen = 16

// codecDefaults — el piso de parámetros por nombre de códec. El OFFER
// los lleva al par para que el decodificador se arme solo.
var codecDefaults = map[string]string{
	"opus":  "48000,1,20",
	"amrnb": "8000,1,20",
}

// CodecParams normaliza "opus,48000,1,20".
type CodecParams struct {
	Codec   string
	Rate    int
	Ch      int
	FrameMs int
}

// DefaultParams arma los params canónicos de un códec conocido;
// desconocido → opus por defecto (el norte del diseño).
func DefaultParams(codec string) CodecParams {
	c := strings.ToLower(strings.TrimSpace(codec))
	raw, ok := codecDefaults[c]
	if !ok {
		c, raw = "opus", codecDefaults["opus"]
	}
	p := CodecParams{Codec: c}
	fmt.Sscanf(raw, "%d,%d,%d", &p.Rate, &p.Ch, &p.FrameMs)
	return p
}

// String serializa para el wire ("opus,48000,1,20").
func (p CodecParams) String() string {
	return fmt.Sprintf("%s,%d,%d,%d", p.Codec, p.Rate, p.Ch, p.FrameMs)
}

// ParseParams decodifica el campo del OFFER/ANSWER; error = wire roto.
func ParseParams(s string) (CodecParams, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 4 {
		return CodecParams{}, fmt.Errorf("voip: params mal formados: %q", s)
	}
	p := CodecParams{Codec: strings.ToLower(parts[0])}
	if _, err := fmt.Sscanf(parts[1], "%d", &p.Rate); err != nil {
		return CodecParams{}, fmt.Errorf("voip: rate: %w", err)
	}
	if _, err := fmt.Sscanf(parts[2], "%d", &p.Ch); err != nil {
		return CodecParams{}, fmt.Errorf("voip: canales: %w", err)
	}
	if _, err := fmt.Sscanf(parts[3], "%d", &p.FrameMs); err != nil {
		return CodecParams{}, fmt.Errorf("voip: frame ms: %w", err)
	}
	return p, nil
}

// Event — lo que la piel drena con PollEvents. Los Type son contrato:
//
//	"calling" saliente sonando | "ringing" entrante sonando
//	"active"  llamada activa   | "busy"   ocupado
//	"ended"   terminó (Reason) | "missed" perdida (Reason)
//	"stall"   señal débil (informativa, la llamada sigue)
type Event struct {
	Type      string
	Peer      string
	CallID    string
	Reason    string
	Codec     string // códec PROPIO (con el que codifico)
	PeerCodec string // códec del PAR (con el que decodifico)
}

// Stats — el estado vivo para la UI en llamada.
type Stats struct {
	State     string  `json:"state"` // "", "calling", "ringing", "active"
	Peer      string  `json:"peer"`
	CallID    string  `json:"call_id"`
	Codec     string  `json:"codec"`
	PeerCodec string  `json:"peer_codec"`
	Sent      uint32  `json:"sent"`
	Recv      uint32  `json:"recv"`
	Lost      uint32  `json:"lost"`
	Dup       uint32  `json:"dup"`
	JitterMs  float64 `json:"jitter_ms"`
}

// Sender entrega un payload al par por el canal que sea (en el SDK:
// kern.Send — directo primero, relay del faro como red de seguridad).
// Es el canal de los FRAMES VP1: la voz tiene que sobrevivir a la
// caída del túnel directo (Z3), relay incluido.
type Sender func(peer string, payload []byte) error

// SendDirect (0024 · corrección del credo): canal SOLO-directo para
// la SEÑALIZACIÓN CALL:* — jamás relay, la misma primitiva que XFER
// ("JAMÁS relay"). El sobre del relay lleva los DID en claro: si el
// OFFER viajara por el faro, el faro se enteraría de quién llama a
// quién y cuándo. Con SendDirect la llamada exige sesión directa
// viva y, si no la hay, falla HONESTO al toque ("sin sesión") en
// lugar de un ring fantasma de 45 s hacia una cola. nil → la
// señalización sale por Sender (retrocompatible: demo y tests de
// loopback siguen iguales).
type SendDirect func(peer string, payload []byte) error

// FrameSink recibe frames ya resecuenciados, en orden, sin duplicados.
type FrameSink func(peer string, seq uint32, ts uint32, payload []byte)

// Config — todo inyectable para que el test sea determinista.
type Config struct {
	Sender      Sender
	SendDirect  SendDirect // 0024: señalización jamás relay (nil → Sender)
	OnFrame     FrameSink
	Now         func() time.Time // nil → time.Now (arranca el watchdog)
	RingTimeout time.Duration    // 0 → 45 s
	StallAfter  time.Duration    // 0 → 8 s sin frames entrantes
	DeadAfter   time.Duration    // 0042 · 0 → 25 s: active sin nada entrante, la llamada muere sola
	ReseqDepth  int              // 0 → 3 frames de ventana de reorden
}

// Manager — una llamada a la vez (el teléfono es un teléfono).
type Manager struct {
	mu         sync.Mutex
	send       Sender
	sendDirect SendDirect // 0024: control CALL:* por acá si existe
	onFrame    FrameSink
	now        func() time.Time

	ringTimeout time.Duration
	stallAfter  time.Duration
	deadAfter   time.Duration // 0042 · el tiro de gracia del zombi
	reseqDepth  int

	call    *callState
	events  []Event
	stopped bool

	wakeWatch chan struct{} // el watchdog se apaga en Close
}

type callState struct {
	id       string
	peer     string
	role     string // "caller" | "callee"
	state    string // "calling" | "ringing" | "active"
	codec    CodecParams
	peerCdc  CodecParams
	started  time.Time // momento del OFFER (ring) o del ANSWER (active)
	lastIn   time.Time // último frame/control entrante
	lastOut  time.Time // último frame saliente
	stalled  bool      // ya avisamos "señal débil" en este episodio
	seqOut   uint32    // siguiente seq a enviar
	next     uint32    // siguiente seq esperado (resecuenciador)
	buf      map[uint32][]byte
	lastArr  time.Time     // última llegada (para el flush por edad)
	avgDelta time.Duration // EMA interarribo (jitter RFC3550-ish)
	jitter   time.Duration
	// contadores
	sent, recv, lost, dup uint32
	firstIn               bool // aún no llegó el primer frame

	// 0043 · keepalive de canal: cuándo salió el último CALL:ALIVE.
	// Campo propio al final a propósito: gofmt no realinea lo que no toca.
	lastAlive time.Time
}

// New arma el Manager. Con reloj real (Now==nil) arranca el watchdog
// que vence el ring, detecta la pérdida y avisa "señal débil".
func New(cfg Config) *Manager {
	m := &Manager{
		send:        cfg.Sender,
		sendDirect:  cfg.SendDirect,
		onFrame:     cfg.OnFrame,
		ringTimeout: cfg.RingTimeout,
		stallAfter:  cfg.StallAfter,
		reseqDepth:  cfg.ReseqDepth,
	}
	if m.now = cfg.Now; m.now == nil {
		m.now = time.Now
	}
	if m.ringTimeout <= 0 {
		m.ringTimeout = 45 * time.Second
	}
	if m.stallAfter <= 0 {
		m.stallAfter = 8 * time.Second
	}
	if m.deadAfter <= 0 {
		m.deadAfter = 25 * time.Second
	}
	if m.reseqDepth <= 0 {
		m.reseqDepth = 3
	}
	if cfg.Now == nil { // reloj real → watchdog vivo
		m.wakeWatch = make(chan struct{})
		go m.watchdog()
	}
	return m
}

// ctl — el cable de CONTROL (CALL:*): SendDirect si existe, si no
// el Sender de siempre. Los FRAMES VP1 no pasan por acá: siguen el
// dual directo→relay (Z3) — la voz sobrevive a la caída del túnel.
func (m *Manager) ctl(peer, wire string) error {
	if m.sendDirect != nil {
		return m.sendDirect(peer, []byte(wire))
	}
	return m.send(peer, []byte(wire))
}

// Close apaga el watchdog (la piel lo llama al morir el proceso).
func (m *Manager) Close() {
	m.mu.Lock()
	stopped := m.stopped
	m.stopped = true
	m.mu.Unlock()
	if !stopped && m.wakeWatch != nil {
		close(m.wakeWatch)
	}
}

// ── API del llamador ────────────────────────────────────────────

// Start dispara una llamada: OFFER con MI códec y queda "calling".
// El primer frame que se mande sale con seq 0.
//
// REGLA DE LA CASA: NADIE envía por la red con el lock tomado — el
// send puede reentrar (pipes de test) o tardar (relay). Primero el
// cable, después el estado.
func (m *Manager) Start(peer, codec string) error {
	if m.send == nil {
		return fmt.Errorf("voip: sin canal de envío (¿kernel apagado?)")
	}
	id, err := newCallID()
	if err != nil {
		return err
	}
	params := DefaultParams(codec)

	// 1) registrar ANTES de mandar: si el par contesta busy al toque,
	// el ANSWER tiene que encontrar la llamada ya viva. (Si mandáramos
	// primero, un reply síncrono o más rápido que la registración
	// rebotaría y el llamador quedaría colgado en "calling".)
	m.mu.Lock()
	if m.call != nil {
		m.mu.Unlock()
		return fmt.Errorf("voip: ya hay una llamada en curso contra %s", m.call.peer)
	}
	m.call = &callState{
		id: id, peer: peer, role: "caller", state: "calling",
		codec: params, started: m.now(), buf: map[uint32][]byte{}, firstIn: true,
	}
	m.mu.Unlock()

	// 2) mandar SIN lock (regla de la casa: nada de red bajo lock).
	// 0024: el OFFER es SEÑALIZACIÓN — jamás relay (ver SendDirect).
	if err := m.ctl(peer, "CALL:OFFER:"+id+":"+params.String()); err != nil {
		m.mu.Lock()
		if m.call != nil && m.call.id == id {
			m.call = nil // el OFFER no salió: no hay llamada
		}
		m.mu.Unlock()
		return fmt.Errorf("voip: OFFER: %w", err)
	}

	m.mu.Lock()
	m.pushEventLocked(Event{Type: "calling", Peer: peer, CallID: id, Codec: params.Codec})
	m.mu.Unlock()
	return nil
}

// ── API del que recibe ──────────────────────────────────────────

// Answer levanta el teléfono: ANSWER ok con MI códec y queda "active".
// El códec puede diferir del del llamador: cada dirección codifica con
// el suyo y decodifica el del par (negociación por dirección).
func (m *Manager) Answer(codec string) error {
	params := DefaultParams(codec)

	// 1) bajo lock: validar y fijar MI códec; armar el cable.
	m.mu.Lock()
	c := m.call
	if c == nil || c.state != "ringing" {
		m.mu.Unlock()
		return fmt.Errorf("voip: no hay llamada entrante que responder")
	}
	c.codec = params
	wire := answerOKWire(c)
	m.mu.Unlock()

	// 2) sin lock: mandar el ANSWER (señalización: jamás relay).
	if err := m.ctl(c.peer, wire); err != nil {
		return fmt.Errorf("voip: ANSWER: %w", err)
	}

	// 3) bajo lock de nuevo: si nadie colgó entretanto, activar.
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.call == nil || m.call.id != c.id || m.call.state != "ringing" {
		return fmt.Errorf("voip: la llamada murió mientras respondías")
	}
	c.state = "active"
	c.started = m.now()
	c.lastIn = m.now()
	c.lastAlive = m.now() // 0043 · arranca el reloj del keepalive
	m.pushEventLocked(Event{Type: "active", Peer: c.peer, CallID: c.id,
		Codec: c.codec.Codec, PeerCodec: c.peerCdc.Codec})
	return nil
}

// Reject corta una entrada sonando: ANSWER busy al llamador.
func (m *Manager) Reject() error {
	m.mu.Lock()
	c := m.call
	if c == nil || c.state != "ringing" {
		m.mu.Unlock()
		return fmt.Errorf("voip: no hay llamada entrante que rechazar")
	}
	wire, peer, id := answerBusyWire(c), c.peer, c.id
	m.call = nil
	m.pushEventLocked(Event{Type: "ended", Peer: peer, CallID: id, Reason: "rechazada"})
	m.mu.Unlock()
	_ = m.ctl(peer, wire)
	return nil
}

// ── API de ambos ────────────────────────────────────────────────

// Hangup corta la llamada activa (o la saliente que nadie tomó).
func (m *Manager) Hangup() error {
	m.mu.Lock()
	c := m.call
	if c == nil {
		m.mu.Unlock()
		return fmt.Errorf("voip: no hay llamada activa")
	}
	wire, peer, id := hangupWire(c), c.peer, c.id
	reason := "colgaste"
	if c.state == "calling" {
		reason = "cancelada"
	}
	m.call = nil
	m.pushEventLocked(Event{Type: "ended", Peer: peer, CallID: id, Reason: reason})
	m.mu.Unlock()
	_ = m.ctl(peer, wire)
	// 0042 · REFUERZO DEL HANGUP: el único control cuya pérdida deja al
	// PAR clavado en "EN LLAMADA" para siempre (bug de campo: el receptor
	// colgaba a mano y encima las notificaciones quedaban mudas). UDP no
	// promete entrega; el HANGUP sí — tres veces, cada una por el camino
	// dual (directo primero, relay de faro de respaldo). Idempotente
	// allá: tras la primera, call==nil y las demás rebotan sin rastro.
	go func() {
		for i := 0; i < 2; i++ {
			time.Sleep(600 * time.Millisecond)
			_ = m.ctl(peer, wire)
		}
	}()
	return nil
}

// SendFrame envía UN frame de audio (payload opaco del códec propio).
// seq y timestamp los pone el Manager; el ts es ms desde el active.
// El wire se arma bajo lock; el envío va SIN lock (50 Hz no espera I/O).
func (m *Manager) SendFrame(payload []byte) error {
	m.mu.Lock()
	c := m.call
	if c == nil || c.state != "active" {
		m.mu.Unlock()
		return fmt.Errorf("voip: sin llamada activa")
	}
	seq := c.seqOut
	c.seqOut++
	ts := uint32(m.now().Sub(c.started).Milliseconds())
	c.sent++
	c.lastOut = m.now()
	id, peer := c.id, c.peer
	m.mu.Unlock()
	return m.send(peer, frameWire(id, seq, ts, payload))
}

// PollEvents drena la cola de eventos (la piel los lee en su loop).
func (m *Manager) PollEvents() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	evs := m.events
	m.events = nil
	return evs
}

// Snapshot devuelve el estado vivo (para la pantalla de llamada).
func (m *Manager) Snapshot() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Stats{}
	if c := m.call; c != nil {
		s.State = c.state
		s.Peer = c.peer
		s.CallID = c.id
		s.Codec = c.codec.Codec
		s.PeerCodec = c.peerCdc.Codec
		s.Sent = c.sent
		s.Recv = c.recv
		s.Lost = c.lost
		s.Dup = c.dup
		s.JitterMs = float64(c.jitter.Microseconds()) / 1000.0
	}
	return s
}

// Reset tira la llamada vigente (kernel murió, faro cambió). Evento
// "ended" con el motivo para que la piel cierre la pantalla.
func (m *Manager) Reset(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.call; c != nil {
		m.call = nil
		m.pushEventLocked(Event{Type: "ended", Peer: c.peer, CallID: c.id, Reason: reason})
	}
}

// ── entrada del kernel ──────────────────────────────────────────

// IsFrame dice si el payload es un frame VP1 (para rutear ANTES del
// chat). Barato: 3 bytes.
func IsFrame(payload []byte) bool {
	return len(payload) > 3 && bytes.HasPrefix(payload, FrameMagic)
}

// IsControl dice si el payload es un CALL:* (ídem).
func IsControl(payload []byte) bool {
	return bytes.HasPrefix(payload, []byte("CALL:"))
}

// HandleFrame — un payload VP1 entrante (ya rutado por IsFrame).
// Reordena, deduplica y entrega por el FrameSink. NUNCA envía red.
func (m *Manager) HandleFrame(peer string, payload []byte) {
	id, seq, ts, body, ok := parseFrame(payload)
	if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.call
	if c == nil || c.id != id || c.peer != peer {
		return // frame de otra época: al agua
	}
	now := m.now()

	// jitter: EMA del interarribo y su desvío (RFC 3550 destilado)
	if !c.lastArr.IsZero() {
		delta := now.Sub(c.lastArr)
		if delta > 0 && delta < 2*time.Second {
			if c.firstIn {
				c.avgDelta = delta
				c.firstIn = false
			} else {
				c.avgDelta = (c.avgDelta*15 + delta) / 16
				d := delta - c.avgDelta
				if d < 0 {
					d = -d
				}
				c.jitter = (c.jitter*15 + d) / 16
			}
		}
	}
	c.lastArr = now
	c.lastIn = now
	c.stalled = false

	switch {
	case seq < c.next: // ya entregado: duplicado o retrasado
		c.dup++
	case seq == c.next: // el esperado: entrega y drená la ventana
		c.deliver(m.onFrame, seq, ts, body)
	default: // hueco: guardalo
		if _, dup := c.buf[seq]; dup {
			c.dup++
			return
		}
		c.buf[seq] = body
		if len(c.buf) > m.reseqDepth { // ventana rebalsada: saltar el hueco
			c.skipGap(m.onFrame)
		}
	}
}

// deliver entrega y drena consecutivos del buffer.
func (c *callState) deliver(sink FrameSink, seq uint32, ts uint32, body []byte) {
	if sink != nil {
		sink(c.peer, seq, ts, body)
	}
	c.recv++
	c.next = seq + 1
	for {
		b, ok := c.buf[c.next]
		if !ok {
			break
		}
		delete(c.buf, c.next)
		if sink != nil {
			sink(c.peer, c.next, 0, b)
		}
		c.recv++
		c.next++
	}
}

// skipGap — la ventana de reorden rebalsó: el hueco se da por perdido.
func (c *callState) skipGap(sink FrameSink) {
	if len(c.buf) == 0 {
		return
	}
	keys := make([]int, 0, len(c.buf))
	for k := range c.buf {
		keys = append(keys, int(k))
	}
	sort.Ints(keys)
	lowest := uint32(keys[0])
	if lowest > c.next {
		c.lost += lowest - c.next // el hueco entero, de una
	}
	for _, k := range keys {
		b := c.buf[uint32(k)]
		delete(c.buf, uint32(k))
		if sink != nil {
			sink(c.peer, uint32(k), 0, b)
		}
		c.recv++
		c.next = uint32(k) + 1
	}
}

// HandleControl — un CALL:* entrante. Las respuestas por la red
// (ANSWER busy automático) salen DESPUÉS de soltar el lock.
func (m *Manager) HandleControl(peer, cmd string) {
	if !strings.HasPrefix(cmd, "CALL:") {
		return
	}
	parts := strings.Split(cmd, ":") // CALL OFFER id params | CALL ANSWER id resp | CALL HANGUP id

	var reply string // respuesta a mandar sin lock ("" = nada)

	m.mu.Lock()
	switch {
	case strings.HasPrefix(cmd, "CALL:OFFER:"):
		if len(parts) < 4 {
			m.mu.Unlock()
			return
		}
		id, params := parts[2], parts[3]
		if m.call != nil {
			// ¿retransmisión del mismo OFFER? ignorar; si no: ocupado.
			if m.call.id != id {
				reply = "CALL:ANSWER:" + id + ":busy"
			}
			m.mu.Unlock()
			if reply != "" {
				_ = m.ctl(peer, reply) // ocupado también es señalización
			}
			return
		}
		p, err := ParseParams(params)
		if err != nil {
			m.mu.Unlock()
			return // wire roto: no hay llamada
		}
		m.call = &callState{
			id: id, peer: peer, role: "callee", state: "ringing",
			peerCdc: p, started: m.now(), lastIn: m.now(),
			buf: map[uint32][]byte{}, firstIn: true,
		}
		m.pushEventLocked(Event{Type: "ringing", Peer: peer, CallID: id, PeerCodec: p.Codec})

	case strings.HasPrefix(cmd, "CALL:ANSWER:"):
		if len(parts) < 4 {
			m.mu.Unlock()
			return
		}
		id, resp := parts[2], parts[3]
		c := m.call
		if c == nil || c.id != id || c.state != "calling" {
			m.mu.Unlock()
			return
		}
		if resp == "busy" {
			m.call = nil
			m.pushEventLocked(Event{Type: "busy", Peer: peer, CallID: id})
			m.mu.Unlock()
			return
		}
		// "ok,<codec>,<rate>,<ch>,<ms>"
		respParts := strings.SplitN(resp, ",", 2)
		if respParts[0] != "ok" || len(respParts) != 2 {
			m.mu.Unlock()
			return
		}
		p, err := ParseParams(respParts[1])
		if err != nil {
			m.mu.Unlock()
			return
		}
		c.peerCdc = p
		c.state = "active"
		c.started = m.now()
		c.lastIn = m.now()
		c.lastAlive = m.now() // 0043 · arranca el reloj del keepalive
		m.pushEventLocked(Event{Type: "active", Peer: peer, CallID: id,
			Codec: c.codec.Codec, PeerCodec: p.Codec})

	case strings.HasPrefix(cmd, "CALL:HANGUP:"):
		if len(parts) < 3 {
			m.mu.Unlock()
			return
		}
		id := parts[2]
		c := m.call
		if c == nil || c.id != id {
			m.mu.Unlock()
			return
		}
		m.call = nil
		if c.state == "ringing" {
			m.pushEventLocked(Event{Type: "missed", Peer: peer, CallID: id, Reason: "sin respuesta de tu lado"})
		} else {
			m.pushEventLocked(Event{Type: "ended", Peer: peer, CallID: id, Reason: "colgó"})
		}
	case strings.HasPrefix(cmd, "CALL:ALIVE:"):
		// 0043 · KEEPALIVE DE CANAL: el par sigue ahí aunque no viaje
		// voz (DTX de #5, micrófono suspendido por el OS, silencio
		// largo). Refresca lastIn y nada más: sin evento, sin respuesta,
		// sin eco. Un ALIVE viejo (call-id que ya no existe) rebota solo
		// — la misma guardia de call-id que blinda el HANGUP ×3.
		if len(parts) == 3 {
			if c := m.call; c != nil && c.id == parts[2] && c.state == "active" {
				c.lastIn = m.now()
			}
		}
	default:
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
}

// pushEventLocked — cap 64 eventos: la piel que no drena no retiene
// memoria por siempre.
func (m *Manager) pushEventLocked(e Event) {
	m.events = append(m.events, e)
	if len(m.events) > 64 {
		m.events = m.events[len(m.events)-64:]
	}
}

// ── watchdog (ring que vence, entrada que expira, señal débil) ──

func (m *Manager) watchdog() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-m.wakeWatch:
			return
		case <-t.C:
			m.tick()
		}
	}
}

// tick — un paso del reloj. Público para tests con reloj inyectado.
// Los envíos que dispara (HANGUP del ring vencido) salen tras el lock.
func (m *Manager) tick() {
	var after func()
	var alive func() // 0043 · keepalive CALL:ALIVE (se envía tras el lock)
	m.mu.Lock()
	c := m.call
	if c == nil {
		m.mu.Unlock()
		return
	}
	now := m.now()
	switch c.state {
	case "calling":
		if now.Sub(c.started) > m.ringTimeout {
			id, peer := c.id, c.peer
			m.call = nil
			m.pushEventLocked(Event{Type: "ended", Peer: peer, CallID: id, Reason: "sin respuesta"})
			after = func() { _ = m.ctl(peer, "CALL:HANGUP:"+id) } // que deje de sonar allá
		}
	case "ringing":
		// cinturón y tirantes: el HANGUP del llamador limpia esto; si
		// se perdió, la entrada expira sola un poco después.
		if now.Sub(c.started) > m.ringTimeout+10*time.Second {
			id, peer := c.id, c.peer
			m.call = nil
			m.pushEventLocked(Event{Type: "missed", Peer: peer, CallID: id, Reason: "expiró"})
		}
	case "active":
		if now.Sub(c.lastIn) > m.stallAfter && !c.stalled {
			c.stalled = true
			m.pushEventLocked(Event{Type: "stall", Peer: c.peer, CallID: c.id, Reason: "señal débil"})
		}
		// 0042 · MUERTE POR SILENCIO: el HANGUP del par se perdió (o el
		// par murió sin avisar). Antes: active PARA SIEMPRE — el receptor
		// colgaba a mano y el modo-quieto silenciaba las notificaciones
		// con una llamada zombi adentro. Ahora: 25 s sin un byte entrante
		// = la llamada muere y el HANGUP le cuenta al otro lado (quizás
		// él todavía la tenga viva).
		if now.Sub(c.lastIn) > m.deadAfter {
			id, peer := c.id, c.peer
			m.call = nil
			m.pushEventLocked(Event{Type: "ended", Peer: peer, CallID: id, Reason: "sin señal"})
			after = func() { _ = m.ctl(peer, "CALL:HANGUP:"+id) }
		} else if now.Sub(c.lastAlive) > 8*time.Second {
			// 0043 · KEEPALIVE DE CANAL: 12 bytes cada 8 s mientras la
			// llamada viva, aunque no viaje voz. Es el cinturón que
			// faltaba sobre la muerte por silencio de 0042: ésta mata
			// CANALES muertos, no silencios. Hoy, sin DTX, los frames
			// fluyen solos y el ALIVE casi no trabaja; cuando llegue #5
			// (Opus 6k + DTX) un silencio largo de AMBOS lados no va a
			// matar una llamada viva. "Señal débil" (stall) sigue siendo
			// alarma de AUDIO — esto solo prueba que el canal respira.
			c.lastAlive = now
			id, peer := c.id, c.peer
			alive = func() { _ = m.ctl(peer, "CALL:ALIVE:"+id) }
		}
		// flush por edad: buffer con un hueco que nunca llegó
		if len(c.buf) > 0 && now.Sub(c.lastArr) > 120*time.Millisecond {
			c.skipGap(m.onFrame)
		}
	}
	m.mu.Unlock()
	if after != nil {
		after()
	}
	if alive != nil {
		alive()
	}
}

// ── wire ────────────────────────────────────────────────────────

func newCallID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("voip: callID: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func answerOKWire(c *callState) string {
	return "CALL:ANSWER:" + c.id + ":ok," + c.codec.String()
}

func answerBusyWire(c *callState) string {
	return "CALL:ANSWER:" + c.id + ":busy"
}

func hangupWire(c *callState) string {
	return "CALL:HANGUP:" + c.id
}

// frameWire — "VP1" || callID(16 ascii) || seq(4 BE) || ts(4 BE) || payload.
func frameWire(id string, seq, ts uint32, payload []byte) []byte {
	out := make([]byte, 0, 3+CallIDLen+8+len(payload))
	out = append(out, FrameMagic...)
	out = append(out, id...)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], seq)
	out = append(out, b[:]...)
	binary.BigEndian.PutUint32(b[:], ts)
	out = append(out, b[:]...)
	return append(out, payload...)
}

// parseFrame — el inverso de frameWire.
func parseFrame(p []byte) (id string, seq, ts uint32, body []byte, ok bool) {
	if len(p) < 3+CallIDLen+8 || !bytes.HasPrefix(p, FrameMagic) {
		return "", 0, 0, nil, false
	}
	id = string(p[3 : 3+CallIDLen])
	seq = binary.BigEndian.Uint32(p[19:23])
	ts = binary.BigEndian.Uint32(p[23:27])
	body = p[27:]
	return id, seq, ts, body, true
}
