// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	gn "github.com/flynn/noise"
	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/pq"
)

const (
	RekeyAfterMessages   = 1000
	RekeyAfterDuration   = 5 * time.Minute
	antiReplayWindowBits = 64
)

// ErrReplay marca un descarte por ventana anti-replay (secuencia vieja o
// duplicada). NO es una falla criptográfica: es el precio normal de un
// enlace que reordena. El kernel lo distingue para no declarar podrida
// una sesión sana por una ráfaga de reordenamiento.
var ErrReplay = errors.New("anti-replay")

// ── v9.2 · PQ: los dos largos posibles del msg1 ─────────────────────
//
//	msg1 = e(32) + Enc(s)(32+16) + Enc(payload)(len+16)
//	legado: 32+48+(0+16)    =   96 B  (payload vacío, como toda la vida)
//	con PQ: 32+48+(1122+16) = 1218 B  (payload = blob KEM §4 ANEXO)
//
// El RESPONDEDOR decide la rama por este largo: no hay negociación
// intercambiada que un MITM pueda toquetear. Son constantes del patrón
// Noise, no números mágicos: si el patrón cambia, cambia el protocolo
// y todo revienta ruidoso (que es el diseño). El INICIADOR decide por
// su ACL: peer con PubKem → IKpsk2 híbrido; sin PubKem → IK clásico
// byte a byte como siempre. La coherencia la garantiza que ambos
// lados ven la misma ACL (regla de la casa: la migración a híbrido de
// un par es bilateral — re-importar con las 4 claves en ambos nodos).
const (
	msg1Clasico = 32 + (32 + 16) + 16       // 96
	msg1PQ      = msg1Clasico + pq.BlobSize // 1218
)

type State int

const (
	StateNew State = iota
	StateHandshaking
	StateActive
	StateClosed
)

func (s State) String() string {
	names := [...]string{"NEW", "HANDSHAKING", "ACTIVE", "CLOSED"}
	if int(s) < len(names) {
		return names[s]
	}
	return fmt.Sprintf("UNKNOWN(%d)", int(s))
}

type Session struct {
	mu sync.Mutex

	peerDID     string
	isInitiator bool

	sendCS *gn.CipherState
	recvCS *gn.CipherState

	state       State
	createdAt   time.Time
	activatedAt time.Time
	lastRekeyAt time.Time

	msgCount   uint64
	recvMaxSeq uint64
	recvWindow uint64
	sendSeq    atomic.Uint64
	rekeyCount uint64
}

func (s *Session) PeerDID() string   { return s.peerDID }
func (s *Session) IsInitiator() bool { return s.isInitiator }

func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Session) IsActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == StateActive
}

type Stats struct {
	PeerDID     string        `json:"peer_did"`
	State       string        `json:"state"`
	IsInitiator bool          `json:"is_initiator"`
	MsgCount    uint64        `json:"msg_count"`
	RekeyCount  uint64        `json:"rekey_count"`
	CreatedAt   time.Time     `json:"created_at"`
	ActivatedAt time.Time     `json:"activated_at"`
	Uptime      time.Duration `json:"uptime"`
}

func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	uptime := time.Duration(0)
	if !s.activatedAt.IsZero() {
		uptime = time.Since(s.activatedAt)
	}
	return Stats{
		PeerDID:     s.peerDID,
		State:       s.state.String(),
		IsInitiator: s.isInitiator,
		MsgCount:    s.msgCount,
		RekeyCount:  s.rekeyCount,
		CreatedAt:   s.createdAt,
		ActivatedAt: s.activatedAt,
		Uptime:      uptime.Round(time.Second),
	}
}

func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state != StateActive {
		return nil, fmt.Errorf("sesión no activa (estado: %s)", s.state)
	}

	// v8.9 · SIESTA — el rekey automático fue removido (llamada original:
	// s.maybeRekeyLocked()). Era UNILATERAL: cada lado rekeyaba sus dos
	// cipherstates al ENVIAR, con el nonce de su momento y sin negociar →
	// al primer mensaje tras 5 min de vida de la sesión, las claves de
	// ambas puntas divergían y la dirección del que habló primero moría EN
	// SILENCIO. La clave vive lo que vive la sesión. Si algún día hace
	// falta rekey, será NEGOCIADO — protocolo nuevo, contra un síntoma real.
	seq := s.sendSeq.Add(1)
	if seq == ^uint64(0) {
		return nil, errors.New("sesión agotada: límite de secuencia alcanzado")
	}

	out := make([]byte, 8)
	putUint64BE(out, seq)

	// T1-M1: vincular explícitamente el nonce AEAD a seq-1 para transporte UDP
	// sin estado (tolera pérdida y reordenamiento dentro de la ventana de 64).
	s.sendCS.SetNonce(seq - 1)
	ct, err := s.sendCS.Encrypt(out, nil, plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt Noise: %w", err)
	}

	s.msgCount++
	return ct, nil
}

func (s *Session) Decrypt(ciphertext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state != StateActive {
		return nil, fmt.Errorf("sesión no activa (estado: %s)", s.state)
	}
	if len(ciphertext) < 8+16 {
		return nil, errors.New("ciphertext demasiado corto")
	}

	seq := getUint64BE(ciphertext[:8])
	if err := s.checkReplayLocked(seq); err != nil {
		return nil, err
	}

	s.recvCS.SetNonce(seq - 1)
	plaintext, err := s.recvCS.Decrypt(nil, nil, ciphertext[8:])
	if err != nil {
		return nil, fmt.Errorf("decrypt Noise: %w", err)
	}

	s.markReceivedLocked(seq)
	s.msgCount++
	return plaintext, nil
}

func (s *Session) ForceRekey() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rekeyLocked()
}

func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = StateClosed
}

// v8.9: MUERTA a propósito — nadie la llama desde que la SIESTA se curó
// (ver lápida en Encrypt). Queda para no romper tests que la usen directo.
func (s *Session) maybeRekeyLocked() {
	if s.msgCount >= RekeyAfterMessages || time.Since(s.lastRekeyAt) >= RekeyAfterDuration {
		s.rekeyLocked()
	}
}

func (s *Session) rekeyLocked() {
	s.sendCS.Rekey()
	s.recvCS.Rekey()
	s.lastRekeyAt = time.Now()
	s.msgCount = 0
	s.rekeyCount++
}

func (s *Session) checkReplayLocked(seq uint64) error {
	if seq == 0 {
		return fmt.Errorf("%w: secuencia 0 inválida", ErrReplay)
	}
	if seq > s.recvMaxSeq {
		return nil
	}
	diff := s.recvMaxSeq - seq
	if diff >= antiReplayWindowBits {
		return fmt.Errorf("%w: secuencia %d vieja (max=%d)", ErrReplay, seq, s.recvMaxSeq)
	}
	bit := uint64(1) << diff
	if s.recvWindow&bit != 0 {
		return fmt.Errorf("%w: secuencia %d duplicada", ErrReplay, seq)
	}
	return nil
}

func (s *Session) markReceivedLocked(seq uint64) {
	if seq > s.recvMaxSeq {
		shift := seq - s.recvMaxSeq
		if shift >= antiReplayWindowBits {
			s.recvWindow = 0
		} else {
			s.recvWindow <<= shift
		}
		s.recvWindow |= 1
		s.recvMaxSeq = seq
	} else {
		diff := s.recvMaxSeq - seq
		s.recvWindow |= uint64(1) << diff
	}
}

type Handshaker struct {
	mu          sync.Mutex
	peerDID     string
	isInitiator bool
	hs          *gn.HandshakeState
	session     *Session
	done        bool
	doneCh      chan struct{}

	lastMsg1 []byte
	lastMsg2 []byte

	// ── v9.2 · PQ ──
	id       identity.Identity // identidad propia — el respondedor arma el estado al ver el msg1
	pqSelf   *pq.Identity      // identidad híbrida propia (node.key v2); nil = IK clásico solamente
	peerKem  []byte            // PubKem del par (solo la mira el iniciador); nil = par legado
	blob     []byte            // blob KEM a mandar como payload del msg1 (iniciador PQ)
	pqActive bool              // este handshake lleva híbrido (IKpsk2)
}

func buildPrologue(myDID, peerDID string) []byte {
	prologue := []byte("xionia-kernel:v1:")
	prologue = append(prologue, []byte(myDID)...)
	prologue = append(prologue, ':')
	prologue = append(prologue, []byte(peerDID)...)
	return prologue
}

func newHandshakeState(isInitiator bool, myID identity.Identity, peerDID string, peerPubX []byte) (*gn.HandshakeState, error) {
	cs := gn.NewCipherSuite(gn.DH25519, gn.CipherChaChaPoly, gn.HashSHA256)
	myPrivX := myID.PrivKeyX()
	myPubX := myID.PubKeyX()

	var prologue []byte
	if isInitiator {
		prologue = buildPrologue(myID.DID(), peerDID)
	} else {
		prologue = buildPrologue(peerDID, myID.DID())
	}

	cfg := gn.Config{
		CipherSuite:   cs,
		Pattern:       gn.HandshakeIK,
		Initiator:     isInitiator,
		StaticKeypair: gn.DHKey{Private: myPrivX[:], Public: myPubX[:]},
		Prologue:      prologue,
	}
	if isInitiator {
		if len(peerPubX) != 32 {
			return nil, errors.New("iniciador IK requiere peerPubX de 32 bytes")
		}
		cfg.PeerStatic = peerPubX
	}

	return gn.NewHandshakeState(cfg)
}

// newResponderStatePQ construye el estado del respondedor en modo
// IKpsk2: placement 2 SIN psk — el psk se entera recién al decapsular
// el blob que viaja dentro del msg1 (flynn/noise lo permite a partir
// de psk2). Transcripción del molde pkg/pq/noiseik validado en cancha.
func newResponderStatePQ(myID identity.Identity, peerDID string) (*gn.HandshakeState, error) {
	cs := gn.NewCipherSuite(gn.DH25519, gn.CipherChaChaPoly, gn.HashSHA256)
	myPrivX := myID.PrivKeyX()
	myPubX := myID.PubKeyX()

	cfg := gn.Config{
		CipherSuite:           cs,
		Pattern:               gn.HandshakeIK,
		Initiator:             false,
		StaticKeypair:         gn.DHKey{Private: myPrivX[:], Public: myPubX[:]},
		Prologue:              buildPrologue(peerDID, myID.DID()),
		PresharedKeyPlacement: 2,
	}
	return gn.NewHandshakeState(cfg)
}

// NewHandshaker arma un Handshaker para peerDID.
//
// v9.2 · PQ: el argumento variádico peerPubKem (opcional, hacia atrás
// compatible con las 3 llamadas de siempre) habilita el híbrido:
//   - iniciador con PubKem del par (1184 B) → IKpsk2: encapsula YA
//     (necesita el psk antes de escribir msg1) y el blob viaja como
//     payload del msg1 (1218 B en el cable).
//   - PubKem ausente → IK clásico de toda la vida (96 B): compat
//     total con nodos legados, por diseño (ANEXO §4).
//   - respondedor: NO decide acá — decide por el LARGO del msg1 que
//     reciba (96 = legado, 1218 = PQ). Su identidad híbrida propia
//     queda lista para decapsular.
func NewHandshaker(isInitiator bool, myID identity.Identity, peerDID string, peerPubX []byte, peerPubKem ...[]byte) (*Handshaker, error) {
	h := &Handshaker{
		peerDID:     peerDID,
		isInitiator: isInitiator,
		id:          myID,
		doneCh:      make(chan struct{}),
	}

	// Identidad híbrida propia, si el node.key la trae (v2). Sin ella
	// este nodo solo puede hablar/responder IK clásico.
	if ks, ok := myID.(identity.KEMSource); ok {
		h.pqSelf = ks.PQIdentity()
	}

	var kem []byte
	if len(peerPubKem) > 0 {
		kem = peerPubKem[0]
	}

	if isInitiator {
		if len(kem) == pq.PubKemSize {
			if h.pqSelf == nil {
				return nil, errors.New("handshake PQ: nuestro node.key no tiene semilla ML-KEM — reintentar tras reiniciar el nodo (migración v2)")
			}
			blob, psk, err := pq.Encaps(pq.PeerPub{X: peerPubX, Kem: kem})
			if err != nil {
				return nil, fmt.Errorf("encapsulando híbrido al par %s: %w", peerDID, err)
			}
			hs, err := newHandshakeStatePQInitiator(myID, peerDID, peerPubX, psk)
			if err != nil {
				return nil, fmt.Errorf("creando handshake Noise IKpsk2: %w", err)
			}
			h.hs = hs
			h.blob = blob
			h.peerKem = append([]byte(nil), kem...)
			h.pqActive = true
			return h, nil
		}
		if len(kem) != 0 {
			return nil, fmt.Errorf("PubKem del par len=%d (esperado %d o vacío=legado)", len(kem), pq.PubKemSize)
		}
		// peer legado: IK clásico, byte a byte como toda la vida.
		hs, err := newHandshakeState(true, myID, peerDID, peerPubX)
		if err != nil {
			return nil, fmt.Errorf("creando handshake Noise IK: %w", err)
		}
		h.hs = hs
		return h, nil
	}

	// Respondedor: estado diferido — se construye al ver el msg1 y su
	// largo. (PeerStatic() devolverá nil hasta entonces; el kernel solo
	// la consulta al completar, como siempre.)
	return h, nil
}

// newHandshakeStatePQInitiator: IKpsk2 del lado iniciador, con el psk
// híbrido ya mezclado (el iniciador lo conoce ANTES de escribir msg1).
func newHandshakeStatePQInitiator(myID identity.Identity, peerDID string, peerPubX, psk []byte) (*gn.HandshakeState, error) {
	cs := gn.NewCipherSuite(gn.DH25519, gn.CipherChaChaPoly, gn.HashSHA256)
	myPrivX := myID.PrivKeyX()
	myPubX := myID.PubKeyX()

	cfg := gn.Config{
		CipherSuite:           cs,
		Pattern:               gn.HandshakeIK,
		Initiator:             true,
		StaticKeypair:         gn.DHKey{Private: myPrivX[:], Public: myPubX[:]},
		Prologue:              buildPrologue(myID.DID(), peerDID),
		PeerStatic:            peerPubX,
		PresharedKey:          psk,
		PresharedKeyPlacement: 2,
	}
	return gn.NewHandshakeState(cfg)
}

// PeerStatic devuelve la clave estática del par aprendida en el handshake.
// El kernel la compara contra la PubKeyX de la ACL al completar.
func (h *Handshaker) PeerStatic() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hs == nil {
		return nil
	}
	return h.hs.PeerStatic()
}

// Start lanza la retransmisión localizada de msg1 (cada 500ms hasta
// completar o timeout). Pion NO retransmite datos de aplicación.
func (h *Handshaker) Start(ctx context.Context, sendFunc func(msg []byte) error) error {
	if !h.isInitiator {
		return nil
	}
	msg1, err := h.InitiatorHello()
	if err != nil {
		return err
	}
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		_ = sendFunc(msg1)
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.doneCh:
				return
			case <-ticker.C:
				_ = sendFunc(msg1)
			}
		}
	}()
	return nil
}

// PQActive informa si este handshake lleva el híbrido X25519+ML-KEM-768
// (IKpsk2). Para logs de cancha: "sesión PQ" vs "sesión legada".
func (h *Handshaker) PQActive() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.pqActive
}

func (h *Handshaker) InitiatorHello() ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if !h.isInitiator {
		return nil, errors.New("InitiatorHello: solo el iniciador")
	}
	if h.done {
		return nil, errors.New("handshake ya completado")
	}

	// v9.2 · PQ: el payload del msg1 — que viajaba vacío desde siempre —
	// lleva el blob KEM cuando el par lo permite. Es el ÚNICO engorde
	// del cable: 96 B → 1218 B, dentro del mismo datagrama (§6 ANEXO).
	var payload []byte
	if h.pqActive {
		payload = h.blob
	}

	msg, cs1, cs2, err := h.hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, fmt.Errorf("WriteMessage: %w", err)
	}

	// El largo del msg1 es parte del contrato: si diverge, el patrón
	// cambió bajo nuestros pies y preferimos ruido a ambigüedad.
	if h.pqActive && len(msg) != msg1PQ {
		return nil, fmt.Errorf("msg1 PQ mide %d (esperado %d) — patrón divergente", len(msg), msg1PQ)
	}
	if !h.pqActive && len(msg) != msg1Clasico {
		return nil, fmt.Errorf("msg1 clásico mide %d (esperado %d) — patrón divergente", len(msg), msg1Clasico)
	}

	if cs1 != nil && cs2 != nil {
		h.activateLocked(cs1, cs2)
	}
	return msg, nil
}

func (h *Handshaker) HandleMessage(msg []byte) (response []byte, completed bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.done {
		if !h.isInitiator && h.lastMsg2 != nil && bytes.Equal(msg, h.lastMsg1) {
			return h.lastMsg2, false, nil
		}
		return nil, false, nil
	}

	if h.isInitiator {
		// msg2 del respondedor. Si el par fuera legado de verdad, jamás
		// habría aceptado nuestro msg1 de 1218 B: cualquier downgrade o
		// blob adulterado revienta ACÁ, ruidoso. Nunca caída silenciosa.
		_, cs1, cs2, err := h.hs.ReadMessage(nil, msg)
		if err != nil {
			return nil, false, fmt.Errorf("ReadMessage (msg2) — ¿downgrade o blob adulterado?: %w", err)
		}
		if cs1 != nil && cs2 != nil {
			h.activateLocked(cs1, cs2)
			return nil, true, nil
		}
		return nil, false, nil
	}

	h.lastMsg1 = make([]byte, len(msg))
	copy(h.lastMsg1, msg)

	// ── v9.2 · PQ: el respondedor decide por el LARGO del msg1 ──
	// 96 B = IK clásico de toda la vida (peer legado o ACL sin su KEM).
	// 1218 B = IKpsk2 con blob KEM en el payload → decapsular ANTES de
	// escribir el msg2. Otro largo = protocolo divergente o vandalismo.
	switch len(msg) {
	case msg1PQ:
		if h.pqSelf == nil {
			return nil, false, fmt.Errorf("msg1 PQ de %d B pero este nodo no tiene semilla ML-KEM — no se puede responder", len(msg))
		}
		hs, cerr := newResponderStatePQ(h.id, h.peerDID)
		if cerr != nil {
			return nil, false, fmt.Errorf("armando estado IKpsk2: %w", cerr)
		}
		payload, _, _, rerr := hs.ReadMessage(nil, msg)
		if rerr != nil {
			return nil, false, fmt.Errorf("ReadMessage (msg1 PQ): %w", rerr)
		}
		psk, derr := pq.Decaps(h.pqSelf, payload)
		if derr != nil {
			return nil, false, fmt.Errorf("blob KEM inválido: %w", derr)
		}
		if serr := hs.SetPresharedKey(psk); serr != nil {
			return nil, false, fmt.Errorf("fijando psk híbrido: %w", serr)
		}
		resp, cs1, cs2, werr := hs.WriteMessage(nil, nil)
		if werr != nil {
			return nil, false, fmt.Errorf("WriteMessage (msg2 PQ): %w", werr)
		}
		h.hs = hs
		h.pqActive = true
		h.lastMsg2 = resp
		if cs1 != nil && cs2 != nil {
			h.activateLocked(cs1, cs2)
			return resp, true, nil
		}
		return resp, false, nil

	case msg1Clasico:
		if h.hs == nil {
			hs, cerr := newHandshakeState(false, h.id, h.peerDID, nil)
			if cerr != nil {
				return nil, false, fmt.Errorf("creando handshake Noise IK: %w", cerr)
			}
			h.hs = hs
		}
		payload, _, _, rerr := h.hs.ReadMessage(nil, msg)
		if rerr != nil {
			return nil, false, fmt.Errorf("ReadMessage (msg1): %w", rerr)
		}
		if len(payload) != 0 {
			// Regla R2 (§4 ANEXO): el payload del msg1 está reservado al
			// blob PQ. Un clásico con payload es protocolo desconocido.
			return nil, false, fmt.Errorf("msg1 legado con payload no vacío (%d B) — payload del msg1 reservado al blob PQ", len(payload))
		}

		resp, cs1b, cs2b, werr := h.hs.WriteMessage(nil, nil)
		if werr != nil {
			return nil, false, fmt.Errorf("WriteMessage (msg2): %w", werr)
		}

		h.lastMsg2 = resp

		if cs1b != nil && cs2b != nil {
			h.activateLocked(cs1b, cs2b)
			return resp, true, nil
		}
		return resp, false, nil

	default:
		return nil, false, fmt.Errorf("msg1 de largo desconocido (%d B): ni legado (%d) ni PQ (%d) — protocolo divergente o vandalismo", len(msg), msg1Clasico, msg1PQ)
	}
}

func (h *Handshaker) activateLocked(cs1, cs2 *gn.CipherState) {
	now := time.Now()
	s := &Session{
		peerDID:     h.peerDID,
		isInitiator: h.isInitiator,
		state:       StateActive,
		createdAt:   now,
		activatedAt: now,
		lastRekeyAt: now,
	}
	if h.isInitiator {
		s.sendCS = cs1
		s.recvCS = cs2
	} else {
		s.sendCS = cs2
		s.recvCS = cs1
	}
	h.session = s
	h.done = true
	close(h.doneCh)
}

func (h *Handshaker) Session() *Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.session
}

func (h *Handshaker) IsDone() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.done
}

const DefaultMaxSessions = 100

type Manager struct {
	mu          sync.RWMutex
	myID        identity.Identity
	acl         identity.ACL
	sessions    map[string]*Session
	maxSessions int
}

func NewManager(myID identity.Identity, acl identity.ACL) *Manager {
	return &Manager{
		myID:        myID,
		acl:         acl,
		sessions:    make(map[string]*Session),
		maxSessions: DefaultMaxSessions,
	}
}

func (m *Manager) NewHandshake(isInitiator bool, peerDID string, peerPubX []byte, peerPubKem ...[]byte) (*Handshaker, error) {
	if isInitiator && len(peerPubX) == 0 {
		_, px, err := m.acl.GetKeys(peerDID)
		if err != nil {
			return nil, fmt.Errorf("iniciador necesita PubKeyX de %s: %w", peerDID, err)
		}
		peerPubX = px
	}
	// v9.2 · PQ: si el llamador no trajo la PubKem del par y nuestra ACL
	// la conoce (KEMACL), el híbrido se arma solo — el kernel no necesita
	// saber nada de KEMs. ACL sin KEM o peer legado → nil → IK clásico.
	if isInitiator && len(peerPubKem) == 0 {
		if kacl, ok := m.acl.(identity.KEMACL); ok {
			if kem, err := kacl.GetKEM(peerDID); err == nil {
				peerPubKem = append(peerPubKem, kem)
			}
		}
	}
	return NewHandshaker(isInitiator, m.myID, peerDID, peerPubX, peerPubKem...)
}

func (m *Manager) Register(s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.sessions[s.peerDID]; ok {
		if old == s {
			return nil
		}
		old.Close()
		m.sessions[s.peerDID] = s
		return nil
	}
	max := m.maxSessions
	if max == 0 {
		max = DefaultMaxSessions
	}
	if len(m.sessions) >= max {
		return fmt.Errorf("session manager: límite de %d sesiones", max)
	}
	m.sessions[s.peerDID] = s
	return nil
}

func (m *Manager) Get(peerDID string) *Session {
	m.mu.RLock()
	s := m.sessions[peerDID]
	m.mu.RUnlock()
	if s != nil && !s.IsActive() {
		m.mu.Lock()
		cur := m.sessions[peerDID]
		if cur == s {
			delete(m.sessions, peerDID)
			cur = nil
		}
		m.mu.Unlock()
		if cur != nil && cur.IsActive() {
			return cur
		}
		return nil
	}
	return s
}

// Remove cierra y elimina inmediatamente la sesión activa de un peer (revocación ACL).
func (m *Manager) Remove(peerDID string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	s := m.sessions[peerDID]
	delete(m.sessions, peerDID)
	m.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

// PruneExcept cierra y elimina todas las sesiones cuyo DID no esté en allowed.
func (m *Manager) PruneExcept(allowed map[string]struct{}) {
	if m == nil {
		return
	}
	var toClose []*Session
	m.mu.Lock()
	for did, s := range m.sessions {
		if _, ok := allowed[did]; !ok {
			delete(m.sessions, did)
			if s != nil {
				toClose = append(toClose, s)
			}
		}
	}
	m.mu.Unlock()
	for _, s := range toClose {
		s.Close()
	}
}

// Peek devuelve la sesión del peer SIN efecto secundario. Get borra del
// mapa las sesiones cerradas (limpieza perezosa): correcto para los
// caminos de envío, pero un lector de solo-lectura no debería mutar el
// mapa al consultar. Ojo al diseño: las sesiones en pleno handshake
// viven en kernel.handshakers, NO acá — recién se registran al
// completarse, y Register recibe una sesión ya StateActive.
func (m *Manager) Peek(peerDID string) *Session {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[peerDID]
}

func (m *Manager) GetOrHandshake(ctx context.Context, peerDID string, peerPubX []byte) (*Session, error) {
	if s := m.Get(peerDID); s != nil {
		return s, nil
	}
	return nil, fmt.Errorf("no hay sesión activa (usar NewHandshake + capa de red)")
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for did, s := range m.sessions {
		s.Close()
		delete(m.sessions, did)
	}
}

func (m *Manager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, s := range m.sessions {
		if s.IsActive() {
			count++
		}
	}
	return count
}

func putUint64BE(b []byte, v uint64) {
	b[0] = byte(v >> 56)
	b[1] = byte(v >> 48)
	b[2] = byte(v >> 40)
	b[3] = byte(v >> 32)
	b[4] = byte(v >> 24)
	b[5] = byte(v >> 16)
	b[6] = byte(v >> 8)
	b[7] = byte(v)
}

func getUint64BE(b []byte) uint64 {
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
}
