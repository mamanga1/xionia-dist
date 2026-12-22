// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Package noiseik es el MOLDE del parche quirúrgico que injerta PQ en
// el Noise IK del kernel (pkg/session/session.go). No es un reemplazo
// del paquete session: es la referencia compilable y testeada que se
// transcribe casi línea a línea al kernel.
//
// La cirugía entera cabe en tres movimientos sobre session.go:
//
//  1. newHandshakeState: si el par tiene PubKem en la ACL, el iniciador
//     hace pq.Encaps y pasa PresharedKey + PresharedKeyPlacement: 2
//     (patrón Noise_IKpsk2_DH25519_ChaChaPoly_SHA256). El respondedor
//     construye con placement 2 SIN psk: se entera de la clave al leer
//     el payload del msg1 (flynn/noise lo permite a partir de psk2).
//  2. InitiatorHello: WriteMessage(nil, blob) — el payload del msg1,
//     que hoy viaja vacío, lleva el blob KEM (1122 B).
//  3. HandleMessage (lado respondedor): decide por el LARGO del msg1
//     si el par es legado (96 B = IK clásico de toda la vida) o PQ
//     (1218 B = IKpsk2 con blob), decapsula y llama SetPresharedKey
//     ANTES de escribir el msg2.
//
// Todo lo demás — suite DH25519/ChaChaPoly/SHA256, prologue con DIDs,
// sesión con seq BE uint64 + ventana anti-replay de 64 — es la misma
// tela que el kernel usa hoy. Espejo deliberado, no coincidencia.
package noiseik

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	gn "github.com/flynn/noise"

	"github.com/mamanga1/xionia-kernel/pkg/pq"
)

// ProloguePrefix es EXACTAMENTE el de session.go. Si alguna vez diverge,
// ningún handshake viejo vuelve a completarse: este string es parte del
// contrato de identidad de la red, no un detalle de implementación.
const ProloguePrefix = "xionia-kernel:v1:"

// Tamaños de msg1 derivados del patrón IK de Noise (DH25519):
//
//	msg1 = e(32) + Enc(s)(32+16) + Enc(payload)(len+16)
//	legado: 32+48+(0+16)  =   96 B   (payload vacío, como hoy)
//	con PQ: 32+48+(1122+16) = 1218 B (payload = blob KEM)
//
// El respondedor decide la rama por este largo: no hay negociación
// intercambiada que un MITM pueda toquetear. Son constantes del patrón,
// no números mágicos: si el patrón cambia, cambia el nombre del
// protocolo y todo el mundo revienta ruidoso (que es el diseño).
const (
	Msg1Clasico = 32 + (32 + 16) + 16       // 96
	Msg1PQ      = Msg1Clasico + pq.BlobSize // 1218
)

// Peer describe al par como lo ve la ACL v2: DID, PubKeyX de siempre
// y la PubKem nueva (nil si la entrada es legaria → IK clásico).
type Peer struct {
	DID    string
	PubX   []byte // 32 B — como hoy
	PubKem []byte // 1184 B — nueva; nil => par legado
}

// Config configura un Handshaker.
type Config struct {
	Initiator bool
	MyDID     string
	My        *pq.Identity // identidad PQ propia (X25519 estática + ML-KEM)
	Peer      Peer
}

// Handshaker ejecuta un handshake IK / IKpsk2 con un par.
type Handshaker struct {
	mu       sync.Mutex
	cfg      Config
	hs       *gn.HandshakeState
	blob     []byte // blob a mandar como payload del msg1 (iniciador PQ)
	pqActive bool   // este handshake lleva PQ (IKpsk2)
	isLegacy bool   // este handshake salió clásico (par legario)
	session  *Session
	done     bool
	lastMsg1 []byte // espejo del kernel: retransmisión de msg1
	lastMsg2 []byte // … se responde el MISMO msg2, sin reencapsular
}

// New arma el Handshaker. El iniciador encapsula ACÁ (necesita el psk
// antes de escribir msg1); el respondedor no construye el estado hasta
// ver el largo del msg1 — decide legado/PQ con el datagrama en la mano.
func New(cfg Config) (*Handshaker, error) {
	if cfg.My == nil {
		return nil, errors.New("noiseik: identidad propia requerida")
	}
	h := &Handshaker{cfg: cfg}
	if cfg.Initiator {
		if len(cfg.Peer.PubX) != pq.EphXSize {
			return nil, errors.New("noiseik: iniciador requiere PubX del par (32 B, ACL)")
		}
		suite := gn.NewCipherSuite(gn.DH25519, gn.CipherChaChaPoly, gn.HashSHA256)
		gcfg := gn.Config{
			CipherSuite:   suite,
			Pattern:       gn.HandshakeIK,
			Initiator:     true,
			StaticKeypair: gn.DHKey{Private: cfg.My.PrivXRaw(), Public: cfg.My.PubX()},
			Prologue:      buildPrologue(cfg),
			PeerStatic:    append([]byte(nil), cfg.Peer.PubX...),
		}
		if len(cfg.Peer.PubKem) == pq.PubKemSize {
			blob, psk, err := pq.Encaps(pq.PeerPub{X: cfg.Peer.PubX, Kem: cfg.Peer.PubKem})
			if err != nil {
				return nil, fmt.Errorf("noiseik: encapsulando al par: %w", err)
			}
			gcfg.PresharedKey = psk
			gcfg.PresharedKeyPlacement = 2
			h.blob = blob
			h.pqActive = true
		} else if len(cfg.Peer.PubKem) != 0 {
			return nil, fmt.Errorf("noiseik: PubKem del par len=%d (esperado %d o vacío)",
				len(cfg.Peer.PubKem), pq.PubKemSize)
		}
		hs, err := gn.NewHandshakeState(gcfg)
		if err != nil {
			return nil, fmt.Errorf("noiseik: armando estado iniciador: %w", err)
		}
		h.hs = hs
	}
	return h, nil
}

// buildPrologue espeja session.go: siempre iniciadorDID:respondedorDID.
func buildPrologue(cfg Config) []byte {
	p := []byte(ProloguePrefix)
	if cfg.Initiator {
		p = append(p, cfg.MyDID...)
		p = append(p, ':')
		p = append(p, cfg.Peer.DID...)
	} else {
		p = append(p, cfg.Peer.DID...)
		p = append(p, ':')
		p = append(p, cfg.MyDID...)
	}
	return p
}

// PQActive informa si este handshake lleva híbrido PQ.
func (h *Handshaker) PQActive() bool { return h.pqActive }

// LegacyActive informa si el par se presentó como legado (IK clásico).
// Para logs de cancha: el respondedor atiende legado por diseño; lo
// que jamás acepta es un PAR CON PubKem EN ACL que venga sin blob —
// eso del lado del iniciador revienta solo.
func (h *Handshaker) LegacyActive() bool { return h.isLegacy }

// Hello es el InitiatorHello del kernel: devuelve el msg1 (con blob PQ
// si el par lo permite). Idempotente a la retransmisión: el kernel
// reenvía el MISMO msg1 cada 500 ms hasta completar.
func (h *Handshaker) Hello() ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.cfg.Initiator {
		return nil, errors.New("noiseik: Hello es del iniciador")
	}
	if h.done {
		return nil, errors.New("noiseik: handshake ya completado")
	}
	var payload []byte
	if h.pqActive {
		payload = h.blob
	}
	msg, _, _, err := h.hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, fmt.Errorf("noiseik: escribiendo msg1: %w", err)
	}
	if h.pqActive && len(msg) != Msg1PQ {
		return nil, fmt.Errorf("noiseik: msg1 PQ mide %d (esperado %d) — patrón divergente", len(msg), Msg1PQ)
	}
	if !h.pqActive && len(msg) != Msg1Clasico {
		return nil, fmt.Errorf("noiseik: msg1 clásico mide %d (esperado %d) — patrón divergente", len(msg), Msg1Clasico)
	}
	return msg, nil
}

// Handle procesa un mensaje entrante:
//
// iniciador:  recibe msg2 → sesión lista.
// respondedor: recibe msg1 → decide legado/PQ por largo → responde msg2.
//
// Devuelve (respuesta a mandar, handshake completo, error). Cualquier
// intento de downgrade o upgrade se manifiesta como error RUIDOSO del
// lado que no fue avisado: nunca hay caída silenciosa a IK clásico.
func (h *Handshaker) Handle(msg []byte) (resp []byte, completed bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done {
		// Retransmisión del msg1: el kernel reenvía cada 500 ms; el
		// respondedor contesta el MISMO msg2 ya calculado.
		if !h.cfg.Initiator && h.lastMsg1 != nil && bytes.Equal(msg, h.lastMsg1) {
			return h.lastMsg2, true, nil
		}
		return nil, true, nil
	}

	if h.cfg.Initiator {
		// msg2 del respondedor. Si el par es legado de verdad, acá no
		// llega nunca: el respondedor habría contestado bajo IKpsk2 y
		// este ReadMessage reventaría igual. Downgrade = ruido.
		_, cs1, cs2, rerr := h.hs.ReadMessage(nil, msg)
		if rerr != nil {
			return nil, false, fmt.Errorf("noiseik: msg2 RECHAZADO (¿downgrade o blob adulterado?): %w", rerr)
		}
		if cs1 == nil || cs2 == nil {
			return nil, false, errors.New("noiseik: msg2 no completó el handshake")
		}
		h.activate(cs1, cs2)
		return nil, true, nil
	}

	// Lado respondedor: msg1. La rama se decide por el LARGO.
	switch {
	case len(msg) == Msg1Clasico:
		// Par legario (o ACL nuestra sin su PubKem): IK clásico byte a
		// byte como hoy. Compatibilidad por adición.
		hs, cerr := h.newResponderState(false)
		if cerr != nil {
			return nil, false, cerr
		}
		h.hs = hs
		h.isLegacy = true
		h.lastMsg1 = append([]byte(nil), msg...)
		payload, _, _, rerr := hs.ReadMessage(nil, msg)
		if rerr != nil {
			return nil, false, fmt.Errorf("noiseik: msg1 legado RECHAZADO: %w", rerr)
		}
		if len(payload) != 0 {
			return nil, false, fmt.Errorf("noiseik: msg1 legado con payload no vacío (%d B) — payload del msg1 está reservado al blob PQ (regla R2)", len(payload))
		}
		resp, w1, w2, werr := hs.WriteMessage(nil, nil)
		if werr != nil {
			return nil, false, fmt.Errorf("noiseik: escribiendo msg2 legado: %w", werr)
		}
		h.lastMsg2 = append([]byte(nil), resp...)
		if w1 != nil && w2 != nil {
			h.activate(w1, w2)
			return resp, true, nil
		}
		return resp, false, nil

	case len(msg) == Msg1PQ:
		// Par PQ: IKpsk2. El psk se entera el respondedor AHORA.
		hs, cerr := h.newResponderState(true)
		if cerr != nil {
			return nil, false, cerr
		}
		h.hs = hs
		h.pqActive = true
		h.lastMsg1 = append([]byte(nil), msg...)
		payload, _, _, rerr := hs.ReadMessage(nil, msg)
		if rerr != nil {
			return nil, false, fmt.Errorf("noiseik: msg1 PQ RECHAZADO: %w", rerr)
		}
		psk, derr := pq.Decaps(h.cfg.My, payload)
		if derr != nil {
			return nil, false, fmt.Errorf("noiseik: blob KEM inválido: %w", derr)
		}
		if serr := hs.SetPresharedKey(psk); serr != nil {
			return nil, false, fmt.Errorf("noiseik: fijando psk: %w", serr)
		}
		resp, cs1, cs2, werr := hs.WriteMessage(nil, nil)
		if werr != nil {
			return nil, false, fmt.Errorf("noiseik: escribiendo msg2 PQ: %w", werr)
		}
		h.lastMsg2 = append([]byte(nil), resp...)
		if cs1 != nil && cs2 != nil {
			h.activate(cs1, cs2)
			return resp, true, nil
		}
		return resp, false, nil

	default:
		return nil, false, fmt.Errorf("noiseik: msg1 de largo desconocido (%d B): ni legado (%d) ni PQ (%d) — protocolo divergente o vandalismo", len(msg), Msg1Clasico, Msg1PQ)
	}
}

// newResponderState construye el estado del respondedor. pq=true arma
// IKpsk2 con placement 2 y SIN psk (se fija tras decapsular el msg1).
// pq=false arma el IK clásico de hoy, byte a byte.
func (h *Handshaker) newResponderState(pqMode bool) (*gn.HandshakeState, error) {
	suite := gn.NewCipherSuite(gn.DH25519, gn.CipherChaChaPoly, gn.HashSHA256)
	cfg := gn.Config{
		CipherSuite:   suite,
		Pattern:       gn.HandshakeIK,
		Initiator:     false,
		StaticKeypair: gn.DHKey{Private: h.cfg.My.PrivXRaw(), Public: h.cfg.My.PubX()},
		Prologue:      buildPrologue(h.cfg),
	}
	if pqMode {
		cfg.PresharedKeyPlacement = 2 // psk aún desconocido: flynn lo permite desde psk2
	}
	return gn.NewHandshakeState(cfg)
}

// Session devuelve la sesión activa tras completar el handshake.
func (h *Handshaker) Session() (*Session, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.session == nil {
		return nil, errors.New("noiseik: handshake no completado")
	}
	return h.session, nil
}

// PeerStatic devuelve la estática del par aprendida en el handshake.
// El kernel la compara contra la PubKeyX de la ACL al completar:
// impersonación = handshake bonito + estática que no está en la lista.
// Ese chequeo es de la CASA, no de Noise: va en la capa de arriba.
func (h *Handshaker) PeerStatic() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hs == nil {
		return nil
	}
	return h.hs.PeerStatic()
}

func (h *Handshaker) activate(cs1, cs2 *gn.CipherState) {
	s := &Session{peer: h.cfg.Peer.DID}
	if h.cfg.Initiator {
		s.send, s.recv = cs1, cs2
	} else {
		s.send, s.recv = cs2, cs1
	}
	h.session = s
	h.done = true
}

// Session es la sesión activa: misma tela que session.go (seq BE
// uint64 prefijado + ventana anti-replay de 64), transcripción fiel
// para que el parche al kernel no tenga sorpresas.
type Session struct {
	mu        sync.Mutex
	peer      string
	send      *gn.CipherState
	recv      *gn.CipherState
	sendSeq   uint64
	recvMax   uint64
	recvWin   uint64
	recvCount uint64
	sendCount uint64
}

const antiReplayWindowBits = 64

// Encrypt cifra un frame: [seq 8B BE][AEAD(plaintext)]. La clave vive
// lo que vive la sesión — rekey negociado es protocolo nuevo y por ahora
// lápida (v8.9 SIESTA), igual que en el kernel.
func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.send == nil {
		return nil, errors.New("noiseik: sesión sin clave de envío")
	}
	s.sendSeq++
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, s.sendSeq)
	ct, err := s.send.Encrypt(out, nil, plaintext)
	if err != nil {
		return nil, fmt.Errorf("noiseik: encrypt: %w", err)
	}
	s.sendCount++
	return ct, nil
}

// Decrypt descifra un frame y aplica la ventana anti-replay (espejo
// de checkReplayLocked/markReceivedLocked del kernel).
func (s *Session) Decrypt(frame []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(frame) < 8+16 {
		return nil, errors.New("noiseik: frame demasiado corto")
	}
	seq := binary.BigEndian.Uint64(frame[:8])
	if seq == 0 {
		return nil, errors.New("anti-replay: secuencia 0 inválida")
	}
	if seq > s.recvMax {
		shift := seq - s.recvMax
		if shift >= antiReplayWindowBits {
			s.recvWin = 0
		} else {
			s.recvWin <<= shift
		}
		s.recvWin |= 1
		s.recvMax = seq
	} else {
		diff := s.recvMax - seq
		if diff >= antiReplayWindowBits {
			return nil, fmt.Errorf("anti-replay: secuencia %d vieja (max=%d)", seq, s.recvMax)
		}
		bit := uint64(1) << diff
		if s.recvWin&bit != 0 {
			return nil, fmt.Errorf("anti-replay: secuencia %d duplicada", seq)
		}
		s.recvWin |= bit
	}
	pt, err := s.recv.Decrypt(nil, nil, frame[8:])
	if err != nil {
		return nil, fmt.Errorf("noiseik: decrypt: %w", err)
	}
	s.recvCount++
	return pt, nil
}

// Stats resume la sesión para logs de cancha.
type Stats struct {
	Peer    string
	Sent    uint64
	Recv    uint64
	LastSeq uint64
}

func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{Peer: s.peer, Sent: s.sendCount, Recv: s.recvCount, LastSeq: s.recvMax}
}

// PeerDID devuelve el DID del par.
func (s *Session) PeerDID() string { return s.peer }
