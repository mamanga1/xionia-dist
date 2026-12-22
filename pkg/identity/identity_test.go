// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

package identity_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
)

// ============================================================
// Identity
// ============================================================

func TestLoadOrCreate_GeneratesNewIdentity(t *testing.T) {
	dir := t.TempDir()

	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	if id.DID() == "" {
		t.Error("DID vacío")
	}
	if len(id.PubKeyEd()) == 0 {
		t.Error("PubKeyEd vacía")
	}
	if id.PrivKeyX() == nil {
		t.Error("PrivKeyX nil")
	}
	if id.PubKeyX() == nil {
		t.Error("PubKeyX nil")
	}

	// DID debe tener el prefijo correcto
	did := id.DID()
	if len(did) < 10 || did[:9] != "did:maia:" {
		t.Errorf("DID con formato incorrecto: %s", did)
	}
}

func TestLoadOrCreate_PersistsAndReloads(t *testing.T) {
	dir := t.TempDir()

	id1, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("primera carga: %v", err)
	}

	id2, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("segunda carga: %v", err)
	}

	if id1.DID() != id2.DID() {
		t.Errorf("DID cambió entre cargas: %s vs %s", id1.DID(), id2.DID())
	}
}

func TestLoadOrCreate_KeyFilePermissions(t *testing.T) {
	dir := t.TempDir()

	if _, err := identity.LoadOrCreate(dir); err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("stat node.key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("permisos node.key: got %o, want 0600", perm)
	}
}

func TestSign_Verifies(t *testing.T) {
	dir := t.TempDir()
	id, _ := identity.LoadOrCreate(dir)

	msg := []byte("mensaje de prueba xionia-kernel")
	sig := id.Sign(msg)

	v := identity.StdVerifier{}
	if !v.Verify(id.PubKeyEd(), msg, sig) {
		t.Error("firma válida no verificó")
	}
}

func TestSign_WrongMsgFails(t *testing.T) {
	dir := t.TempDir()
	id, _ := identity.LoadOrCreate(dir)

	sig := id.Sign([]byte("mensaje original"))

	v := identity.StdVerifier{}
	if v.Verify(id.PubKeyEd(), []byte("mensaje modificado"), sig) {
		t.Error("firma con mensaje modificado no debería verificar")
	}
}

func TestSign_WrongKeyFails(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	id1, _ := identity.LoadOrCreate(dir1)
	id2, _ := identity.LoadOrCreate(dir2)

	msg := []byte("mensaje")
	sig := id1.Sign(msg)

	v := identity.StdVerifier{}
	if v.Verify(id2.PubKeyEd(), msg, sig) {
		t.Error("firma de id1 no debería verificar con clave de id2")
	}
}

func TestDeriveSharedKey_Symmetric(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	id1, _ := identity.LoadOrCreate(dir1)
	id2, _ := identity.LoadOrCreate(dir2)

	// Nodo 1 deriva con su privada y la pública de nodo 2
	shared1, err := identity.DeriveSharedKey(id1.PrivKeyX(), id2.PubKeyX()[:])
	if err != nil {
		t.Fatalf("DeriveSharedKey(1→2): %v", err)
	}

	// Nodo 2 deriva con su privada y la pública de nodo 1
	shared2, err := identity.DeriveSharedKey(id2.PrivKeyX(), id1.PubKeyX()[:])
	if err != nil {
		t.Fatalf("DeriveSharedKey(2→1): %v", err)
	}

	// Deben ser iguales (propiedad DH)
	for i := range shared1 {
		if shared1[i] != shared2[i] {
			t.Errorf("claves compartidas difieren en byte %d", i)
			break
		}
	}
}

func TestDeriveSharedKey_InvalidPubKey(t *testing.T) {
	dir := t.TempDir()
	id, _ := identity.LoadOrCreate(dir)

	_, err := identity.DeriveSharedKey(id.PrivKeyX(), []byte("demasiado corto"))
	if err == nil {
		t.Error("esperaba error con pubkey inválida")
	}
}

// ============================================================
// ACL
// ============================================================

func TestACL_AddAndGetKeys(t *testing.T) {
	dir := t.TempDir()
	acl, err := identity.LoadACL(dir)
	if err != nil {
		t.Fatalf("LoadACL: %v", err)
	}

	idDir := t.TempDir()
	peer, _ := identity.LoadOrCreate(idDir)

	if err := acl.Add(peer.DID(), peer.PubKeyEd(), peer.PubKeyX()[:]); err != nil {
		t.Fatalf("Add: %v", err)
	}

	if !acl.IsAllowed(peer.DID()) {
		t.Error("IsAllowed debería ser true")
	}

	gotEd, gotX, err := acl.GetKeys(peer.DID())
	if err != nil {
		t.Fatalf("GetKeys: %v", err)
	}
	if len(gotEd) == 0 || len(gotX) == 0 {
		t.Error("claves vacías")
	}
}

func TestACL_PersistsAndReloads(t *testing.T) {
	dir := t.TempDir()

	acl1, _ := identity.LoadACL(dir)
	peerDir := t.TempDir()
	peer, _ := identity.LoadOrCreate(peerDir)
	acl1.Add(peer.DID(), peer.PubKeyEd(), peer.PubKeyX()[:])

	// Recargar desde disco
	acl2, err := identity.LoadACL(dir)
	if err != nil {
		t.Fatalf("segunda carga: %v", err)
	}

	if !acl2.IsAllowed(peer.DID()) {
		t.Error("peer no encontrado después de recargar la ACL")
	}
}

func TestACL_Remove(t *testing.T) {
	dir := t.TempDir()
	acl, _ := identity.LoadACL(dir)
	peerDir := t.TempDir()
	peer, _ := identity.LoadOrCreate(peerDir)

	acl.Add(peer.DID(), peer.PubKeyEd(), peer.PubKeyX()[:])
	acl.Remove(peer.DID())

	if acl.IsAllowed(peer.DID()) {
		t.Error("peer debería estar removido")
	}
}

func TestACL_List(t *testing.T) {
	dir := t.TempDir()
	acl, _ := identity.LoadACL(dir)

	for i := 0; i < 3; i++ {
		pd := t.TempDir()
		p, _ := identity.LoadOrCreate(pd)
		acl.Add(p.DID(), p.PubKeyEd(), p.PubKeyX()[:])
	}

	list := acl.List()
	if len(list) != 3 {
		t.Errorf("esperaba 3 peers, got %d", len(list))
	}
}

func TestACL_GetKeys_NotFound(t *testing.T) {
	dir := t.TempDir()
	acl, _ := identity.LoadACL(dir)

	_, _, err := acl.GetKeys("did:maia:nonexistent")
	if err == nil {
		t.Error("esperaba error para DID inexistente")
	}
}

func TestACL_Add_InvalidInputs(t *testing.T) {
	dir := t.TempDir()
	acl, _ := identity.LoadACL(dir)

	// DID vacío
	if err := acl.Add("", make([]byte, 32), make([]byte, 32)); err == nil {
		t.Error("esperaba error con DID vacío")
	}

	// PubKeyEd con tamaño incorrecto
	if err := acl.Add("did:maia:abc", make([]byte, 10), make([]byte, 32)); err == nil {
		t.Error("esperaba error con PubKeyEd de tamaño incorrecto")
	}

	// PubKeyX con tamaño incorrecto
	if err := acl.Add("did:maia:abc", make([]byte, 32), make([]byte, 10)); err == nil {
		t.Error("esperaba error con PubKeyX de tamaño incorrecto")
	}
}

func TestACL_FilePermissions(t *testing.T) {
	dir := t.TempDir()
	acl, _ := identity.LoadACL(dir)
	peerDir := t.TempDir()
	peer, _ := identity.LoadOrCreate(peerDir)

	acl.Add(peer.DID(), peer.PubKeyEd(), peer.PubKeyX()[:])

	info, err := os.Stat(filepath.Join(dir, "acl.json"))
	if err != nil {
		t.Fatalf("stat acl.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("permisos acl.json: got %o, want 0600", perm)
	}
}

func TestACL_ClearRevocaEnMemoriaYDisco(t *testing.T) {
	dir := t.TempDir()
	acl, err := identity.LoadACL(dir)
	if err != nil {
		t.Fatalf("LoadACL: %v", err)
	}
	peer, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if err := acl.Add(peer.DID(), peer.PubKeyEd(), peer.PubKeyX()[:]); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if !acl.IsAllowed(peer.DID()) {
		t.Fatalf("esperaba peer autorizado antes de Clear")
	}
	if err := acl.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if acl.IsAllowed(peer.DID()) {
		t.Fatalf("peer sigue autorizado en memoria tras Clear()")
	}
	if len(acl.List()) != 0 {
		t.Fatalf("esperaba 0 peers en List(), got %d", len(acl.List()))
	}
	aclReload, err := identity.LoadACL(dir)
	if err != nil {
		t.Fatalf("LoadACL reload: %v", err)
	}
	if aclReload.IsAllowed(peer.DID()) {
		t.Fatalf("peer sigue autorizado tras recargar desde disco")
	}
}
