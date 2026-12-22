// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

// relay.go implementa el RelayTransport: fallback de transporte cuando el
// hole punching falla o no es posible (NAT simétrico, WSS-only peers).
//
// TRANSICIÓN — ELIMINAR CUANDO TURN ESTÉ OPERATIVO.
//
// El cifrado usa X25519 + ChaCha20Poly1305 estático (compatible con Web5-Mesh
// Fase 1 para interoperabilidad durante la migración). No tiene Forward Secrecy
// a nivel de sesión — ese es el trade-off explícito del fallback.
//
// Formato de payload relay:
//
//	RELAY <targetDID> <senderDID> <kid_hex(4B)>|<base64(ciphertext)>|<padding>
package transport

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// ============================================================
// FaroSignaler — la interface que vivía en direct.go
// ============================================================

// FaroSignaler envía mensajes de señalización al Faro.
// (Definida originalmente en direct.go; tras el delete-last, su único
// consumidor vivo es RelayTransport — acá es su hogar correcto.)
type FaroSignaler interface {
	Send(msg string) error
}

// ============================================================
// innerPayload — mensaje cifrado (compatible con Web5-Mesh Fase 1)
// ============================================================

type innerPayload struct {
	FromDID string `json:"from"`
	TS      int64  `json:"ts"`
	Cmd     string `json:"cmd"`
	Sig     string `json:"sig"`
	// DataB64 (0023 · VoIP): payload BINARIO en base64. El campo Cmd
	// es un string JSON y json.Marshal reemplaza los bytes inválidos
	// como UTF-8 por U+FFFD — los frames VP1 de voz morirían en el
	// relay. Regla: texto válido → Cmd (wire idéntico al de siempre,
	// los nodos viejos ni se enteran); binario → DataB64 y Cmd vacío.
	// El receptor prefiere DataB64 si está.
	DataB64 string `json:"d,omitempty"`
}

// ============================================================
// RelayConn — una "conexión" relay (lógica, no persistente)
// ============================================================

// RelayConn implementa Conn sobre relay vía Faro.
// Las conexiones relay son lógicas: cada Send envía un datagrama relay completo.
// Recv bloquea hasta que el Manager entrega un mensaje entrante.
type RelayConn struct {
	mu sync.Mutex

	peerDID   string
	myID      identity.Identity
	sharedKey []byte
	faro      FaroSignaler

	recvCh   chan []byte
	quit     chan struct{}
	quitOnce sync.Once

	sendSeq atomic.Uint64

	// Nonce counter para ChaCha20 (evita colisiones)
	nonceCounter atomic.Uint64
}

func (c *RelayConn) PeerDID() string      { return c.peerDID }
func (c *RelayConn) Kind() string         { return "relay" }
func (c *RelayConn) LocalAddr() net.Addr  { return nil }
func (c *RelayConn) RemoteAddr() net.Addr { return nil }
func (c *RelayConn) RTT() time.Duration   { return 0 }

func (c *RelayConn) Send(payload []byte) error {
	inner := innerPayload{
		FromDID: c.myID.DID(),
		TS:      time.Now().Unix(),
	}
	// 0023: binario (frames VP1, XFER relayado) viaja en base64 para
	// sobrevivir al JSON; el texto sigue byte a byte en Cmd.
	if utf8.Valid(payload) {
		inner.Cmd = string(payload)
	} else {
		inner.DataB64 = base64.StdEncoding.EncodeToString(payload)
	}
	innerJSON, _ := json.Marshal(inner)

	// Firma Ed25519 del inner sin la firma (para evitar recursión)
	inner.Sig = base64.StdEncoding.EncodeToString(c.myID.Sign(innerJSON))
	innerJSON, _ = json.Marshal(inner)

	// Cifrar con ChaCha20Poly1305 + nonce incremental
	ct, err := c.encrypt(innerJSON)
	if err != nil {
		return fmt.Errorf("relay: encrypt: %w", err)
	}

	// kid = primeros 4 bytes de PubKeyX del sender (indexación O(1) en el receptor)
	kid := c.myID.PubKeyX()[:4]
	encodedPayload := fmt.Sprintf("%s|%s",
		hex.EncodeToString(kid),
		base64.StdEncoding.EncodeToString(ct),
	)
	encodedPayload = addRelayPadding(encodedPayload)

	msg := fmt.Sprintf("RELAY %s %s %s", c.peerDID, c.myID.DID(), encodedPayload)
	return c.faro.Send(msg)
}

func (c *RelayConn) Recv(ctx context.Context) ([]byte, error) {
	select {
	case payload, ok := <-c.recvCh:
		if !ok {
			return nil, fmt.Errorf("relay: conexión cerrada")
		}
		return payload, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.quit:
		return nil, fmt.Errorf("relay: conexión cerrada")
	}
}

func (c *RelayConn) Close() error {
	c.quitOnce.Do(func() { close(c.quit) })
	return nil
}

// Deliver entrega un payload ya descifrado desde el Manager.
func (c *RelayConn) Deliver(payload []byte) {
	select {
	case c.recvCh <- payload:
	case <-c.quit:
	default: // buffer lleno: descartar
	}
}

// encrypt cifra plaintext con ChaCha20Poly1305.
// Usa nonce completamente aleatorio (crypto/rand) para evitar
// reutilizacion de nonce tras reinicios — fallo critico para AEAD.
func (c *RelayConn) encrypt(plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(c.sharedKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("relay: nonce rand: %w", err)
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

// decrypt descifra ciphertext producido por encrypt.
func decryptRelay(sharedKey, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(sharedKey)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(ciphertext) < ns+aead.Overhead() {
		return nil, fmt.Errorf("relay: ciphertext demasiado corto")
	}
	nonce := ciphertext[:ns]
	return aead.Open(nil, nonce, ciphertext[ns:], nil)
}

// ============================================================
// RelayTransport
// ============================================================

// RelayTransport implementa Transport sobre relay vía Faro.
type RelayTransport struct {
	mu sync.RWMutex

	myID   identity.Identity
	faro   FaroSignaler
	aclIdx ACLIndex
	conns  map[string]*RelayConn // peerDID → conn activa

	// FIX AUDIT: cache anti-replay de datagramas relay verificados.
	// El cifrado usa nonce aleatorio por mensaje → un datagrama
	// byte-idéntico solo puede ser una reinyección de la red.
	seenMu    sync.Mutex
	seen      map[string]time.Time // sha256(kid|ct) → visto por última vez
	seenSwept time.Time

	closed bool
}

// NewRelayTransport crea un RelayTransport.
func NewRelayTransport(myID identity.Identity, faro FaroSignaler, acl ACLIndex) *RelayTransport {
	return &RelayTransport{
		myID:   myID,
		faro:   faro,
		aclIdx: acl,
		conns:  make(map[string]*RelayConn),
		seen:   make(map[string]time.Time), // FIX AUDIT
	}
}

func (rt *RelayTransport) Name() string { return "relay" }

// Dial devuelve una RelayConn al peer (crea una si no existe).
func (rt *RelayTransport) Dial(ctx context.Context, peerDID string) (Conn, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	if rt.closed {
		return nil, fmt.Errorf("relay: transporte cerrado")
	}

	if conn, ok := rt.conns[peerDID]; ok {
		return conn, nil
	}

	peer, ok := rt.aclIdx[peerDID]
	if !ok {
		return nil, fmt.Errorf("relay: %s no está en la ACL", peerDID)
	}

	rawKey, err := identity.DeriveSharedKey(rt.myID.PrivKeyX(), peer.PubKeyX)
	if err != nil {
		return nil, fmt.Errorf("relay: derivando clave compartida con %s: %w", peerDID, err)
	}
	// FIX P2: aplicar HKDF-SHA256 a la clave X25519 cruda
	sharedKey, err := deriveRelayKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("relay: HKDF con %s: %w", peerDID, err)
	}

	conn := &RelayConn{
		peerDID:   peerDID,
		myID:      rt.myID,
		sharedKey: sharedKey,
		faro:      rt.faro,
		recvCh:    make(chan []byte, 64),
		quit:      make(chan struct{}),
	}
	rt.conns[peerDID] = conn
	return conn, nil
}

// HandleIncoming procesa un payload relay entrante.
// Devuelve true si el payload era para este nodo y fue entregado.
func (rt *RelayTransport) HandleIncoming(raw string) bool {
	// Formato esperado: "<kid_hex(4B)>|<base64(ct)>" (ya sin RELAY prefix y sin padding)
	parts := strings.SplitN(raw, "|", 2)
	if len(parts) != 2 {
		return false
	}

	kidBytes, err := hex.DecodeString(parts[0])
	if err != nil || len(kidBytes) != 4 {
		return false
	}
	var kid [4]byte
	copy(kid[:], kidBytes)

	// Buscar el peer por kid (primeros 4 bytes de su PubKeyX)
	rt.mu.RLock()
	aclIdx := rt.aclIdx
	rt.mu.RUnlock()

	var matchedPeer PeerKeys
	found := false
	for _, pk := range aclIdx {
		if len(pk.PubKeyX) >= 4 {
			var pkid [4]byte
			copy(pkid[:], pk.PubKeyX[:4])
			if pkid == kid {
				matchedPeer = pk
				found = true
				break
			}
		}
	}
	if !found {
		return false
	}

	ct, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}

	rawKey, err := identity.DeriveSharedKey(rt.myID.PrivKeyX(), matchedPeer.PubKeyX)
	if err != nil {
		return false
	}
	// FIX P2: aplicar HKDF-SHA256 a la clave X25519 cruda
	sharedKey, err := deriveRelayKey(rawKey)
	if err != nil {
		return false
	}

	plain, err := decryptRelay(sharedKey, ct)
	if err != nil {
		return false
	}

	var inner innerPayload
	if err := json.Unmarshal(plain, &inner); err != nil {
		return false
	}

	// Verificar timestamp anti-replay simple (±60s)
	if abs(time.Now().Unix()-inner.TS) > 60 {
		return false
	}

	// Verificar firma Ed25519
	innerForVerify := inner
	innerForVerify.Sig = ""
	verifyJSON, _ := json.Marshal(innerForVerify)
	sigBytes, err := base64.StdEncoding.DecodeString(inner.Sig)
	if err != nil {
		return false
	}
	v := identity.StdVerifier{}
	if !v.Verify(matchedPeer.PubKeyEd, verifyJSON, sigBytes) {
		return false
	}

	// FIX AUDIT: el DID declarado en el payload debe ser exactamente
	// el del par cuya firma acabamos de verificar. Antes se entregaba al
	// conn del DID declarado: cualquier peer de la ACL podía firmar como
	// sí mismo y suplantar a otro (chat, XFER y comandos con identidad
	// ajena). La firma es válida — el firmante es otro.
	if inner.FromDID != matchedPeer.DID {
		return false
	}

	// FIX AUDIT: deduplicar el datagrama completo (nonce aleatorio por
	// mensaje → mismo ciphertext = reinyección dentro de la ventana TS).
	if !rt.markSeen(parts[0] + "|" + parts[1]) {
		return false
	}

	// Entregar al RelayConn del peer (crear si no existe)
	conn, err := rt.getOrCreateConn(inner.FromDID)
	if err != nil {
		return false
	}
	// 0023: el binario viene en DataB64 (Cmd vacío); el texto en Cmd.
	var payload []byte
	if inner.DataB64 != "" {
		payload, err = base64.StdEncoding.DecodeString(inner.DataB64)
		if err != nil {
			return false
		}
	} else {
		payload = []byte(inner.Cmd)
	}
	conn.Deliver(payload)
	return true
}

func (rt *RelayTransport) getOrCreateConn(peerDID string) (*RelayConn, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	if conn, ok := rt.conns[peerDID]; ok {
		return conn, nil
	}

	peer, ok := rt.aclIdx[peerDID]
	if !ok {
		return nil, fmt.Errorf("relay: %s no está en la ACL", peerDID)
	}

	rawKey, err := identity.DeriveSharedKey(rt.myID.PrivKeyX(), peer.PubKeyX)
	if err != nil {
		return nil, err
	}
	// FIX P2: aplicar HKDF-SHA256 a la clave X25519 cruda
	sharedKey, err := deriveRelayKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("relay: HKDF: %w", err)
	}

	conn := &RelayConn{
		peerDID:   peerDID,
		myID:      rt.myID,
		sharedKey: sharedKey,
		faro:      rt.faro,
		recvCh:    make(chan []byte, 64),
		quit:      make(chan struct{}),
	}
	rt.conns[peerDID] = conn
	return conn, nil
}

// UpdateACL actualiza el índice de peers autorizados.
func (rt *RelayTransport) UpdateACL(acl ACLIndex) {
	rt.mu.Lock()
	rt.aclIdx = acl
	rt.mu.Unlock()
}

// ActiveConns devuelve un snapshot de las conexiones relay activas.
func (rt *RelayTransport) ActiveConns() map[string]Conn {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	result := make(map[string]Conn, len(rt.conns))
	for did, conn := range rt.conns {
		result[did] = conn
	}
	return result
}

func (rt *RelayTransport) Close() error {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.closed = true
	for did, conn := range rt.conns {
		conn.Close()
		delete(rt.conns, did)
	}
	return nil
}

// markSeen — FIX AUDIT: registra un datagrama verificado y rechaza su
// reinyección dentro de la ventana (120 s > ±60 s del chequeo de TS).
// Solo entran mensajes con firma verificada: un atacante no puede llenar la
// cache con basura. Purga perezosa, tope de entradas.
func (rt *RelayTransport) markSeen(ct string) bool {
	h := sha256.Sum256([]byte(ct))
	key := string(h[:])
	now := time.Now()

	rt.seenMu.Lock()
	defer rt.seenMu.Unlock()

	if t, ok := rt.seen[key]; ok && now.Sub(t) < 120*time.Second {
		return false // reinyección
	}
	if len(rt.seen) > 4096 || now.Sub(rt.seenSwept) > 30*time.Second {
		for k, t := range rt.seen {
			if now.Sub(t) >= 120*time.Second {
				delete(rt.seen, k)
			}
		}
		rt.seenSwept = now
	}
	rt.seen[key] = now
	return true
}

// ============================================================
// helpers internos
// ============================================================

// deriveRelayKey aplica HKDF-SHA256 a la clave X25519 cruda.
// FIX P2: usar DH raw como clave simétrica es inseguro — HKDF lo convierte
// en material de clave criptográficamente seguro.
func deriveRelayKey(rawSharedKey []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, rawSharedKey, nil, []byte("xionia-relay-v1"))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, fmt.Errorf("relay: HKDF: %w", err)
	}
	return key, nil
}

func addRelayPadding(payload string) string {
	sizeBuf := make([]byte, 1)
	rand.Read(sizeBuf)
	size := 50 + int(sizeBuf[0])%151

	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	randBuf := make([]byte, size)
	rand.Read(randBuf)
	padding := make([]byte, size)
	for i := range padding {
		padding[i] = charset[int(randBuf[i])%len(charset)]
	}
	return fmt.Sprintf("%s|%s", payload, string(padding))
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
