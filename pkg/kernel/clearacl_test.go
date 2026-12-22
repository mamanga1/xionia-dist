// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
package kernel

import (
	"testing"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
)

func TestKernel_ClearACLRevocaEnMemoriaYDisco(t *testing.T) {
	dir := t.TempDir()
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("LoadOrCreate local: %v", err)
	}
	acl, err := identity.LoadACL(dir)
	if err != nil {
		t.Fatalf("LoadACL: %v", err)
	}
	peer, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreate peer: %v", err)
	}
	if err := acl.Add(peer.DID(), peer.PubKeyEd(), peer.PubKeyX()[:]); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if !acl.IsAllowed(peer.DID()) {
		t.Fatalf("esperaba peer autorizado antes de ClearACL")
	}

	k := &kernel{id: id, acl: acl}
	k.ClearACL()

	if k.acl.IsAllowed(peer.DID()) {
		t.Fatalf("BUG T3-7: peer sigue autorizado en memoria tras ClearACL()")
	}
	if n := len(k.acl.List()); n != 0 {
		t.Fatalf("esperaba 0 peers en memoria tras ClearACL(), got %d", n)
	}

	reloaded, err := identity.LoadACL(dir)
	if err != nil {
		t.Fatalf("LoadACL reload: %v", err)
	}
	if reloaded.IsAllowed(peer.DID()) {
		t.Fatalf("peer sigue autorizado tras recargar acl.json desde disco")
	}
}
