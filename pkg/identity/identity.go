// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

// Package identity implementa la identidad soberana de un nodo xionia-kernel.
//
// Cada nodo tiene un par de claves:
//   - Ed25519: firma de mensajes y derivación del DID (did:maia:base58(pubkey))
//   - X25519: Noise IK handshake (derivada de una clave aleatoria, no del Ed25519)
//
// v9.2 · PQ (ANEXO §9.2): el nodo gana UNA clave más, aditiva:
//   - ML-KEM-768 (FIPS 203): mitad post-cuántica del PSK híbrido de la sesión
//
// La identidad se persiste en DataDir/node.key con permisos 0600.
// Si el archivo no existe, se genera automáticamente.
//
// MIGRACIÓN v1→v2: un node.key v1 (solo priv_ed/priv_x) carga igual que
// siempre; al cargarlo se le GENERA la semilla ML-KEM que le falta y se
// re-escribe con el campo nuevo. El DID (que deriva SOLO de Ed25519) no
// cambia: es el mismo nodo ante toda la red. Los pares híbridos se
// activan cuando cada lado tiene la PubKem del otro en su ACL (§4).
package identity

import (
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/mamanga1/xionia-kernel/pkg/pq"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/curve25519"
)

const keyFileName = "node.key"

// Identity representa la identidad soberana de un nodo.
type Identity interface {
	// DID devuelve el identificador descentralizado (did:maia:base58pubkey).
	DID() string

	// Sign firma msg con la clave privada Ed25519.
	Sign(msg []byte) []byte

	// PubKeyEd devuelve la clave pública Ed25519 (para verificación de firmas).
	PubKeyEd() []byte

	// PrivKeyX devuelve la clave privada X25519 (para Noise IK).
	PrivKeyX() *[32]byte

	// PubKeyX devuelve la clave pública X25519 (para compartir con peers).
	PubKeyX() *[32]byte
}

// Verifier verifica firmas Ed25519 de peers.
type Verifier interface {
	Verify(pubKeyEd []byte, msg, sig []byte) bool
}

// StdVerifier es la implementación estándar de Verifier.
type StdVerifier struct{}

func (StdVerifier) Verify(pubKeyEd []byte, msg, sig []byte) bool {
	if len(pubKeyEd) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pubKeyEd, msg, sig)
}

// nodeIdentity es la implementación concreta de Identity.
type nodeIdentity struct {
	did       string
	privKeyEd ed25519.PrivateKey
	pubKeyEd  ed25519.PublicKey
	privKeyX  *[32]byte
	pubKeyX   *[32]byte
	pqID      *pq.Identity // v9.2: X25519 estática + ML-KEM-768 del node.key v2
}

func (n *nodeIdentity) DID() string         { return n.did }
func (n *nodeIdentity) PubKeyEd() []byte    { return n.pubKeyEd }
func (n *nodeIdentity) PrivKeyX() *[32]byte { return n.privKeyX }
func (n *nodeIdentity) PubKeyX() *[32]byte  { return n.pubKeyX }

// PQIdentity devuelve la identidad híbrida (X25519 estática + ML-KEM-768)
// para el handshake IKpsk2. nil solo si el node.key no pudo migrar —
// en ese caso el nodo habla IK clásico y los pares PQ caen a legado.
func (n *nodeIdentity) PQIdentity() *pq.Identity { return n.pqID }

// KEMSource lo satisfacen las identidades con semilla ML-KEM. Los
// consumidores (session, kernel) lo preguntan por type assertion: la
// interface Identity de toda la vida NO cambia y ningún mock se rompe.
type KEMSource interface {
	PQIdentity() *pq.Identity
}

func (n *nodeIdentity) Sign(msg []byte) []byte {
	return ed25519.Sign(n.privKeyEd, msg)
}

// savedKey es la estructura serializada en node.key.
//
// v9.2 · PQ: PrivKem es la semilla ML-KEM-768 "d || z" (64 B). El campo
// es aditivo con omitempty: un node.key v1 (sin PrivKem) sigue cargando
// y un binario viejo que lea un node.key v2 ignora el campo que no
// conoce. Compatibilidad en ambas direcciones, sin ceremonia.
type savedKey struct {
	PrivEd  []byte `json:"priv_ed"`
	PrivX   []byte `json:"priv_x"`
	PrivKem []byte `json:"priv_kem,omitempty"` // v9.2 · 64 B (d||z)
}

// LoadOrCreate carga la identidad desde dataDir/node.key.
// Si no existe, la genera y persiste con permisos 0600.
func LoadOrCreate(dataDir string) (Identity, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("creando dataDir: %w", err)
	}
	path := filepath.Join(dataDir, keyFileName)

	if _, err := os.Stat(path); os.IsNotExist(err) {
		return generate(path)
	}
	return load(path)
}

func generate(path string) (Identity, error) {
	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generando Ed25519: %w", err)
	}

	var privX, pubX [32]byte
	if _, err := rand.Read(privX[:]); err != nil {
		return nil, fmt.Errorf("generando X25519: %w", err)
	}
	curve25519.ScalarBaseMult(&pubX, &privX)

	// v9.2 · PQ: nace YA híbrido — semilla ML-KEM-768 en el primer write.
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generando ML-KEM-768: %w", err)
	}

	data, err := json.Marshal(savedKey{PrivEd: privEd, PrivX: privX[:], PrivKem: dk.Bytes()})
	if err != nil {
		return nil, fmt.Errorf("serializando clave: %w", err)
	}
	if err := writeKeyAtomic(path, data); err != nil {
		return nil, fmt.Errorf("guardando clave en %s: %w", path, err)
	}

	return buildIdentity(privEd, pubEd, &privX, &pubX, dk.Bytes()), nil
}

func load(path string) (Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("leyendo %s: %w", path, err)
	}
	// Forzar permisos seguros al leer (archivos existentes pueden tener permisos viejos)
	_ = os.Chmod(path, 0600)

	var sk savedKey
	if err := json.Unmarshal(data, &sk); err != nil {
		return nil, errors.New("node.key corrupto: JSON inválido")
	}
	if len(sk.PrivEd) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("node.key corrupto: PrivEd len=%d (esperado %d)", len(sk.PrivEd), ed25519.PrivateKeySize)
	}
	if len(sk.PrivX) != 32 {
		return nil, fmt.Errorf("node.key corrupto: PrivX len=%d (esperado 32)", len(sk.PrivX))
	}

	privEd := ed25519.PrivateKey(sk.PrivEd)
	pubEd := privEd.Public().(ed25519.PublicKey)

	var privX, pubX [32]byte
	copy(privX[:], sk.PrivX)
	curve25519.ScalarBaseMult(&pubX, &privX)

	// ── v9.2 · PQ: migración v1→v2 ATÓMICA (FIX AUDIT ──────
	// node.key sin PrivKem (o con el campo ausente): el nodo es el
	// mismo (mismo Ed25519, mismo X25519, mismo DID) — solo le falta
	// la mitad ML-KEM. Se genera AHORA, se respalda el v1 ORIGINAL a
	// node.key.bak y se re-escribe con escritura atómica (tmp+fsync+
	// rename). Antes un corte de luz a mitad de la escritura dejaba
	// un JSON truncado → "node.key corrupto" → DID perdido para
	// siempre (los pares tienen la clave vieja en la ACL y nadie
	// puede volver a firmar como él). Y cualquier fallo de migración
	// mataba el arranque del binario. Ahora: si la migración falla
	// por CUALQUIER motivo el nodo arranca IGUAL en modo legado (IK
	// clásico) y reintenta en el próximo arranque — JAMÁS hard-fail
	// por esto. El DID no participa: la red no ve nada moverse.
	if len(sk.PrivKem) == 0 {
		dk, gerr := mlkem.GenerateKey768()
		if gerr != nil {
			fmt.Fprintf(os.Stderr, "[identity] migracion v1->v2 (ML-KEM) fallo: %v — sigo en modo legado, reintento en el proximo arranque\n", gerr)
			return buildIdentity(privEd, pubEd, &privX, &pubX, nil), nil
		}
		sk.PrivKem = dk.Bytes()
		out, merr := json.Marshal(sk)
		if merr != nil {
			fmt.Fprintf(os.Stderr, "[identity] migracion v1->v2 fallo: %v — sigo en modo legado, reintento en el proximo arranque\n", merr)
			return buildIdentity(privEd, pubEd, &privX, &pubX, nil), nil
		}
		// respaldo del v1 ORIGINAL (una sola vez: si ya existe, no se pisa)
		bak := path + ".bak"
		if _, serr := os.Stat(bak); os.IsNotExist(serr) {
			if berr := writeKeyAtomic(bak, data); berr != nil {
				fmt.Fprintf(os.Stderr, "[identity] respaldo node.key.bak fallo (no fatal): %v\n", berr)
			}
		}
		if werr := writeKeyAtomic(path, out); werr != nil {
			fmt.Fprintf(os.Stderr, "[identity] persistiendo node.key v2 fallo: %v — archivo original INTACTO, sigo en modo legado, reintento en el proximo arranque\n", werr)
			return buildIdentity(privEd, pubEd, &privX, &pubX, nil), nil
		}
		return buildIdentity(privEd, pubEd, &privX, &pubX, sk.PrivKem), nil
	}
	if len(sk.PrivKem) != pq.SeedKemSize {
		return nil, fmt.Errorf("node.key corrupto: PrivKem len=%d (esperado %d)", len(sk.PrivKem), pq.SeedKemSize)
	}

	return buildIdentity(privEd, pubEd, &privX, &pubX, sk.PrivKem), nil
}

func buildIdentity(privEd ed25519.PrivateKey, pubEd ed25519.PublicKey, privX, pubX *[32]byte, seedKem []byte) Identity {
	did := fmt.Sprintf("did:maia:%s", base58.Encode(pubEd))
	n := &nodeIdentity{
		did:       did,
		privKeyEd: privEd,
		pubKeyEd:  pubEd,
		privKeyX:  privX,
		pubKeyX:   pubX,
	}
	// La identidad PQ reusa la MISMA X25519 estática del nodo (doble
	// servicio: Noise DH + mitad clásica del híbrido — la separación
	// de dominios la hace el label del combinador en pkg/pq).
	if len(seedKem) == pq.SeedKemSize {
		if pqID, err := pq.IdentityFromSeed(privX[:], seedKem); err == nil {
			n.pqID = pqID
		}
		// err != nil solo con semilla malformada: el nodo carga
		// igual y habla IK clásico. La sesión lo detecta por
		// PQIdentity()==nil y no ofrece híbrido (caída segura).
	}
	return n
}

// DeriveSharedKey deriva la clave compartida X25519 entre myPrivX y theirPubX.
// Usada internamente por el SessionManager para el cifrado pre-Noise (relay legacy).
// En Noise IK el kernel lo hace automáticamente — esta función es para compatibilidad.
func DeriveSharedKey(myPrivX *[32]byte, theirPubX []byte) ([]byte, error) {
	if len(theirPubX) != 32 {
		return nil, errors.New("theirPubX debe tener 32 bytes")
	}
	var their [32]byte
	copy(their[:], theirPubX)
	var shared [32]byte
	curve25519.ScalarMult(&shared, myPrivX, &their)
	return shared[:], nil
}

// ============================================================
// ACL
// ============================================================

const aclFileName = "acl.json"

// ACL gestiona la lista de peers autorizados del nodo.
type ACL interface {
	// IsAllowed devuelve true si el DID está en la ACL.
	IsAllowed(did string) bool

	// GetKeys devuelve las claves públicas de un peer autorizado.
	GetKeys(did string) (pubKeyEd, pubKeyX []byte, err error)

	// Add agrega o actualiza un peer en la ACL.
	Add(did string, pubKeyEd, pubKeyX []byte) error

	// Remove elimina un peer de la ACL.
	Remove(did string) error

	// Clear elimina todos los peers de la ACL en memoria y disco.
	Clear() error

	// List devuelve todos los peers autorizados.
	List() []PeerEntry

	// Save persiste la ACL en disco.
	Save() error
}

// PeerEntry representa un peer en la ACL.
type PeerEntry struct {
	DID       string `json:"did"`
	PubKeyEd  string `json:"pubkey_ed"`            // hex
	PubKeyX   string `json:"pubkey_x"`             // hex
	PubKeyKem string `json:"pubkey_kem,omitempty"` // v9.2 · hex 1184 B (vacío = peer legado)
}

// aclFile es la estructura serializada en acl.json.
type aclFile struct {
	Peers map[string]aclPeer `json:"peers"`
}

type aclPeer struct {
	PubKeyEd  string `json:"pubkey_ed"`
	PubKeyX   string `json:"pubkey_x"`
	PubKeyKem string `json:"pubkey_kem,omitempty"` // v9.2 · aditivo
}

// fileACL es la implementación de ACL respaldada por disco.
type fileACL struct {
	mu      sync.RWMutex
	dataDir string
	peers   map[string]aclPeer
}

// LoadACL carga la ACL desde dataDir/acl.json.
// Si no existe, devuelve una ACL vacía lista para usar.
func LoadACL(dataDir string) (ACL, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("creando dataDir: %w", err)
	}
	path := filepath.Join(dataDir, aclFileName)

	a := &fileACL{
		dataDir: dataDir,
		peers:   make(map[string]aclPeer),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return a, nil
		}
		return nil, fmt.Errorf("leyendo acl.json: %w", err)
	}
	_ = os.Chmod(path, 0600)

	var f aclFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("acl.json corrupto: %w", err)
	}
	if f.Peers != nil {
		a.peers = f.Peers
	}
	return a, nil
}

func (a *fileACL) IsAllowed(did string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.peers[did]
	return ok
}

func (a *fileACL) GetKeys(did string) ([]byte, []byte, error) {
	a.mu.RLock()
	p, ok := a.peers[did]
	a.mu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("peer %s no está en la ACL", did)
	}
	pubEd, err := hexDecode(p.PubKeyEd)
	if err != nil {
		return nil, nil, fmt.Errorf("PubKeyEd de %s corrupta: %w", did, err)
	}
	pubX, err := hexDecode(p.PubKeyX)
	if err != nil {
		return nil, nil, fmt.Errorf("PubKeyX de %s corrupta: %w", did, err)
	}
	return pubEd, pubX, nil
}

func (a *fileACL) Add(did string, pubKeyEd, pubKeyX []byte) error {
	return a.AddKEM(did, pubKeyEd, pubKeyX, nil)
}

// AddKEM agrega o actualiza un peer con su pública ML-KEM-768 (v9.2).
// pubKeyKem nil/vacía = entrada legada: SIEMPRE reescribe el campo — una
// importación de 3 claves de un peer que tenía KEM lo DEGRADA a legado
// a propósito (la importación es la fuente de verdad de lo que creés
// del peer; un downgrade accidental de seguridad no pasa en silencio:
// la cancha lo ve en el handshake como msg1 de 96 B).
func (a *fileACL) AddKEM(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error {
	if did == "" {
		return errors.New("DID no puede estar vacío")
	}
	if len(pubKeyEd) != ed25519.PublicKeySize {
		return fmt.Errorf("PubKeyEd debe tener %d bytes", ed25519.PublicKeySize)
	}
	if len(pubKeyX) != 32 {
		return errors.New("PubKeyX debe tener 32 bytes")
	}
	if len(pubKeyKem) != 0 {
		if len(pubKeyKem) != pq.PubKemSize {
			return fmt.Errorf("PubKeyKem debe tener %d bytes o estar vacía (legado)", pq.PubKemSize)
		}
		if _, err := mlkem.NewEncapsulationKey768(pubKeyKem); err != nil {
			return fmt.Errorf("PubKeyKem ML-KEM-768 inválida (FIPS 203): %w", err)
		}
	}
	a.mu.Lock()
	a.peers[did] = aclPeer{
		PubKeyEd:  hexEncode(pubKeyEd),
		PubKeyX:   hexEncode(pubKeyX),
		PubKeyKem: hexEncode(pubKeyKem),
	}
	a.mu.Unlock()
	return a.Save()
}

// GetKEM devuelve la pública ML-KEM-768 de un peer (nil, nil si es
// legado o si el hex está vacío). Parte de la interface KEMACL: se
// consume por type assertion para no romper la interface ACL vieja.
func (a *fileACL) GetKEM(did string) ([]byte, error) {
	a.mu.RLock()
	p, ok := a.peers[did]
	a.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("peer %s no está en la ACL", did)
	}
	if p.PubKeyKem == "" {
		return nil, nil // legado: sin error — el handshake cae a IK clásico
	}
	kem, err := hexDecode(p.PubKeyKem)
	if err != nil {
		return nil, fmt.Errorf("PubKeyKem de %s corrupta: %w", did, err)
	}
	return kem, nil
}

// KEMACL la satisfacen las ACLs que guardan la pública ML-KEM de cada
// peer (fileACL desde v9.2). session/kernel la preguntan por type
// assertion: la interface ACL de toda la vida NO cambia, ningún mock
// de tests viejos se rompe, y una ACL custom sin KEM simplemente hace
// que el nodo hable IK clásico con todos (caída segura, nunca error).
type KEMACL interface {
	GetKEM(did string) ([]byte, error)
}

func (a *fileACL) Remove(did string) error {
	a.mu.Lock()
	delete(a.peers, did)
	a.mu.Unlock()
	return a.Save()
}

func (a *fileACL) Clear() error {
	a.mu.Lock()
	a.peers = make(map[string]aclPeer)
	a.mu.Unlock()
	return a.Save()
}

func (a *fileACL) List() []PeerEntry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]PeerEntry, 0, len(a.peers))
	for did, p := range a.peers {
		out = append(out, PeerEntry{DID: did, PubKeyEd: p.PubKeyEd, PubKeyX: p.PubKeyX, PubKeyKem: p.PubKeyKem})
	}
	return out
}

func (a *fileACL) Save() error {
	a.mu.RLock()
	f := aclFile{Peers: make(map[string]aclPeer, len(a.peers))}
	for k, v := range a.peers {
		f.Peers[k] = v
	}
	a.mu.RUnlock()

	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("serializando ACL: %w", err)
	}
	path := filepath.Join(a.dataDir, aclFileName)
	// FIX AUDIT: escritura atómica — un corte de luz a
	// mitad ya no puede dejar acl.json truncado (antes se perdía la
	// ACL completa y el reset solo prendía tras reiniciar).
	if err := writeKeyAtomic(path, data); err != nil {
		return fmt.Errorf("guardando ACL: %w", err)
	}
	return nil
}

// ============================================================
// helpers internos
// ============================================================

// writeKeyAtomic — tmp + fsync + rename + fsync del dir (FIX AUDIT.
// Si algo falla a mitad de camino, el archivo ORIGINAL queda intacto:
// os.WriteFile directo sobre node.key dejaba una ventana donde un corte
// de luz escribía un JSON truncado → "node.key corrupto" en el próximo
// arranque → DID perdido para siempre (los pares tienen la clave vieja
// en la ACL y nadie puede volver a firmar como él).
func writeKeyAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0600)
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func hexEncode(b []byte) string {
	const hextable = "0123456789abcdef"
	dst := make([]byte, len(b)*2)
	for i, v := range b {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
	return string(dst)
}

func hexDecode(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, errors.New("hex inválido: longitud impar")
	}
	b := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		hi, ok1 := hexVal(s[i])
		lo, ok2 := hexVal(s[i+1])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("hex inválido en posición %d", i)
		}
		b[i/2] = hi<<4 | lo
	}
	return b, nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
