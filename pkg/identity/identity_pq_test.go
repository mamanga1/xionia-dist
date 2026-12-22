// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// Tests de la cirugía 9.2 en identity: migración de node.key v1→v2
// (semilla ML-KEM aditiva, DID inmutable) y ACL con pubkey_kem.

package identity

import (
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-tron/base58"
)

// TestNodeKeyV1MigraAV2DIDEstable: el corazón de la compatibilidad.
// Un node.key v1 (el de todos los nodos hoy) debe cargar igual, ganar
// la semilla ML-KEM en el mismo arranque, persistirla, y el DID — que
// deriva SOLO de Ed25519 — no puede moverse ni un bit.
func TestNodeKeyV1MigraAV2DIDEstable(t *testing.T) {
	dir := t.TempDir()

	// ── fabricar un node.key v1 a mano (como lo escribía el código viejo)
	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var privX [32]byte
	if _, err := rand.Read(privX[:]); err != nil {
		t.Fatal(err)
	}
	v1, err := json.Marshal(map[string][]byte{"priv_ed": privEd, "priv_x": privX[:]})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, keyFileName)
	if err := os.WriteFile(path, v1, 0600); err != nil {
		t.Fatal(err)
	}

	// ── primer load: migra a v2 en el lugar
	id, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("cargando node.key v1: %v", err)
	}
	didViejo := id.DID()
	if didViejo != "did:maia:"+base58.Encode(pubEd) {
		t.Fatalf("DID no deriva del pubEd del node.key v1: %s", didViejo)
	}
	ks, ok := id.(KEMSource)
	if !ok || ks.PQIdentity() == nil {
		t.Fatalf("node.key v1 no migró a v2: PQIdentity() == nil")
	}
	pubKem1 := ks.PQIdentity().PubKem()
	if len(pubKem1) != 1184 {
		t.Fatalf("PubKem len=%d (esperado 1184)", len(pubKem1))
	}

	// ── el archivo en disco tiene que haber ganado priv_kem
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string][]byte
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatalf("node.key v2 re-escrito no es JSON: %v", err)
	}
	if len(persisted["priv_kem"]) != 64 {
		t.Fatalf("priv_kem persistido len=%d (esperado 64)", len(persisted["priv_kem"]))
	}
	// y las claves viejas siguen intactas (el mismo nodo, no uno nuevo)
	if string(persisted["priv_ed"]) != string(privEd) {
		t.Fatalf("priv_ed cambió en la migración: NO es el mismo nodo")
	}
	if string(persisted["priv_x"]) != string(privX[:]) {
		t.Fatalf("priv_x cambió en la migración: NO es el mismo nodo")
	}

	// ── segundo load: v2 ya está, DID y PubKem estables
	id2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("recargando node.key v2: %v", err)
	}
	if id2.DID() != didViejo {
		t.Fatalf("DID cambió entre loads: %s → %s", didViejo, id2.DID())
	}
	ks2, ok := id2.(KEMSource)
	if !ok || ks2.PQIdentity() == nil {
		t.Fatalf("recarga v2 sin identidad PQ")
	}
	if string(ks2.PQIdentity().PubKem()) != string(pubKem1) {
		t.Fatalf("PubKem inestable entre loads: la semilla no se persistió bien")
	}

	// ── la mitad X25519 del híbrido ES la estática del nodo (doble servicio)
	if string(ks.PQIdentity().PubX()) != string(id.PubKeyX()[:]) {
		t.Fatalf("la X25519 del híbrido no es la estática del node.key")
	}
}

// (helper retirado: base58.Encode directo)

// TestACLKEMRoundtrip: Add con KEM → GetKEM; peer legado → nil sin error;
// re-import de 3 claves degrada a legado a propósito (fuente de verdad).
func TestACLKEMRoundtrip(t *testing.T) {
	dir := t.TempDir()
	acl, err := LoadACL(dir)
	if err != nil {
		t.Fatal(err)
	}

	peerED := make([]byte, 32)
	peerX := make([]byte, 32)
	rand.Read(peerED)
	rand.Read(peerX)
	dkKem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	peerKem := dkKem.EncapsulationKey().Bytes()

	// legado primero
	if err := acl.Add("did:maia:legado", peerED, peerX); err != nil {
		t.Fatal(err)
	}
	kemACL := acl.(KEMACL)
	kem, err := kemACL.GetKEM("did:maia:legado")
	if err != nil || kem != nil {
		t.Fatalf("peer legado: GetKEM debía dar (nil, nil), dio (%d B, %v)", len(kem), err)
	}

	// upgrade a híbrido
	if err := acl.(interface {
		AddKEM(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
	}).AddKEM("did:maia:legado", peerED, peerX, peerKem); err != nil {
		t.Fatal(err)
	}
	kem, err = kemACL.GetKEM("did:maia:legado")
	if err != nil || kem == nil || string(kem) != string(peerKem) {
		t.Fatalf("GetKEM tras AddKEM: %d B, err=%v", len(kem), err)
	}

	// persistencia + recarga
	acl2, err := LoadACL(dir)
	if err != nil {
		t.Fatal(err)
	}
	kem2, err := acl2.(KEMACL).GetKEM("did:maia:legado")
	if err != nil || string(kem2) != string(peerKem) {
		t.Fatalf("pubkey_kem no sobrevivió el disco")
	}
	entry := acl2.List()[0]
	if entry.PubKeyKem == "" {
		t.Fatalf("List() no expone PubKeyKem")
	}

	// re-import de 3 claves → degrada a legado (decisión de la casa)
	if err := acl2.Add("did:maia:legado", peerED, peerX); err != nil {
		t.Fatal(err)
	}
	kem3, err := acl2.(KEMACL).GetKEM("did:maia:legado")
	if err != nil || kem3 != nil {
		t.Fatalf("re-import legado debía limpiar la KEM: (%d B, %v)", len(kem3), err)
	}

	// KEM de largo inválido → rechazo ruidoso
	if err := acl2.(interface {
		AddKEM(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
	}).AddKEM("did:maia:mal", peerED, peerX, []byte{1, 2, 3}); err == nil {
		t.Fatalf("AddKEM con 3 bytes debía reventar")
	}

	// KEM de 1184 B con codificación polinómica inválida (FIPS 203, hallazgo A2) → rechazo ruidoso
	invalidKem := make([]byte, 1184)
	invalidKem[0], invalidKem[1], invalidKem[2] = 0xff, 0xff, 0xff
	if err := acl2.(interface {
		AddKEM(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
	}).AddKEM("did:maia:mal-fips203", peerED, peerX, invalidKem); err == nil {
		t.Fatalf("BUG A2: AddKEM con 1184 B inválidos según FIPS 203 debía reventar")
	}
}
