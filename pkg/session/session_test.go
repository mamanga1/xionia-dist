// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

package session_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/session"
)

// ============================================================
// helpers de test
// ============================================================

func makeIdentity(t *testing.T) identity.Identity {
	t.Helper()
	id, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("makeIdentity: %v", err)
	}
	return id
}

func makeACL(t *testing.T) identity.ACL {
	t.Helper()
	acl, err := identity.LoadACL(t.TempDir())
	if err != nil {
		t.Fatalf("makeACL: %v", err)
	}
	return acl
}

func handshake(t *testing.T, idA, idB identity.Identity) (sessA, sessB *session.Session) {
	t.Helper()
	hsA, err := session.NewHandshaker(true, idA, idB.DID(), idB.PubKeyX()[:])
	if err != nil {
		t.Fatalf("NewHandshaker (iniciador): %v", err)
	}
	hsB, err := session.NewHandshaker(false, idB, idA.DID(), nil)
	if err != nil {
		t.Fatalf("NewHandshaker (respondedor): %v", err)
	}
	msg1, err := hsA.InitiatorHello()
	if err != nil {
		t.Fatalf("InitiatorHello: %v", err)
	}
	msg2, completedB, err := hsB.HandleMessage(msg1)
	if err != nil || !completedB {
		t.Fatalf("HandleMessage B: err=%v done=%v", err, completedB)
	}
	_, completedA, err := hsA.HandleMessage(msg2)
	if err != nil || !completedA {
		t.Fatalf("HandleMessage A: err=%v done=%v", err, completedA)
	}
	sessA = hsA.Session()
	sessB = hsB.Session()
	if sessA == nil || sessB == nil {
		t.Fatal("sesiones nil después del handshake")
	}
	return
}

// ============================================================
// Tests de Handshake
// ============================================================

func TestHandshake_Completes(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	if sessA.PeerDID() != idB.DID() {
		t.Errorf("sessA.PeerDID = %s, want %s", sessA.PeerDID(), idB.DID())
	}
	if sessB.PeerDID() != idA.DID() {
		t.Errorf("sessB.PeerDID = %s, want %s", sessB.PeerDID(), idA.DID())
	}
	if !sessA.IsInitiator() {
		t.Error("sessA debe ser iniciador")
	}
	if sessB.IsInitiator() {
		t.Error("sessB no debe ser iniciador")
	}
}

func TestHandshake_InitiatorHelloOnResponder(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	hsB, _ := session.NewHandshaker(false, idB, idA.DID(), nil)
	_, err := hsB.InitiatorHello()
	if err == nil {
		t.Error("InitiatorHello en respondedor debe retornar error")
	}
}

func TestHandshake_MissingPeerPubX(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	_, err := session.NewHandshaker(true, idA, idB.DID(), nil)
	if err == nil {
		t.Error("iniciador sin peerPubX debe retornar error")
	}
}

// ============================================================
// Tests de Encrypt/Decrypt
// ============================================================

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	plaintext := []byte("hola xionia-kernel")
	ct, err := sessA.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := sessB.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("got %q, want %q", got, plaintext)
	}
}

func TestEncryptDecrypt_BothDirections(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	msgAB := []byte("A para B")
	ct, _ := sessA.Encrypt(msgAB)
	got, err := sessB.Decrypt(ct)
	if err != nil {
		t.Fatalf("A->B: %v", err)
	}
	if string(got) != string(msgAB) {
		t.Errorf("A->B: got %q, want %q", got, msgAB)
	}

	msgBA := []byte("B para A")
	ct2, _ := sessB.Encrypt(msgBA)
	got2, err := sessA.Decrypt(ct2)
	if err != nil {
		t.Fatalf("B->A: %v", err)
	}
	if string(got2) != string(msgBA) {
		t.Errorf("B->A: got %q, want %q", got2, msgBA)
	}
}

func TestEncryptDecrypt_Sequential(t *testing.T) {
	// NOTA: Noise CipherState es estrictamente secuencial.
	// Mensajes deben procesarse en el mismo orden en que se cifraron.
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	for i := 0; i < 20; i++ {
		msg := []byte("secuencial")
		ct, err := sessA.Encrypt(msg)
		if err != nil {
			t.Fatalf("Encrypt %d: %v", i, err)
		}
		got, err := sessB.Decrypt(ct)
		if err != nil {
			t.Fatalf("Decrypt %d: %v", i, err)
		}
		if string(got) != string(msg) {
			t.Errorf("msg %d diferente", i)
		}
	}
}

func TestEncryptDecrypt_EmptyPayload(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	ct, err := sessA.Encrypt([]byte{})
	if err != nil {
		t.Fatalf("Encrypt vacío: %v", err)
	}
	got, err := sessB.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt vacío: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("esperaba vacío, got %d bytes", len(got))
	}
}

func TestEncryptDecrypt_LargePayload(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	large := make([]byte, 64*1024)
	for i := range large {
		large[i] = byte(i % 256)
	}
	ct, err := sessA.Encrypt(large)
	if err != nil {
		t.Fatalf("Encrypt large: %v", err)
	}
	got, err := sessB.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt large: %v", err)
	}
	if len(got) != len(large) {
		t.Errorf("size: got %d, want %d", len(got), len(large))
	}
}

func TestEncryptOnClosedSession(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, _ := handshake(t, idA, idB)
	sessA.Close()
	_, err := sessA.Encrypt([]byte("test"))
	if err == nil {
		t.Error("Encrypt en sesión cerrada debe retornar error")
	}
}

// ============================================================
// Tests de Anti-Replay
// ============================================================

// MODELO CORRECTO DE NOISE IK:
// El CipherState de Noise es estrictamente secuencial. Un mismo ciphertext
// no puede descifrarse dos veces — el nonce interno ya avanzó y el MAC falla.
// Out-of-order delivery pertenece a la capa de transporte, no a la sesión.

func TestAntiReplay_DuplicateRejected(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	ct, _ := sessA.Encrypt([]byte("único"))

	// Primera vez: OK
	if _, err := sessB.Decrypt(ct); err != nil {
		t.Fatalf("primer Decrypt: %v", err)
	}

	// Segunda vez con el mismo ciphertext: debe fallar.
	// El CipherState de Noise ya avanzó + nuestra ventana anti-replay detecta duplicado.
	if _, err := sessB.Decrypt(ct); err == nil {
		t.Error("replay no fue rechazado")
	}
}

func TestAntiReplay_TamperedCiphertext(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	ct, _ := sessA.Encrypt([]byte("original"))
	if len(ct) > 10 {
		tampered := make([]byte, len(ct))
		copy(tampered, ct)
		tampered[9] ^= 0xFF
		if _, err := sessB.Decrypt(tampered); err == nil {
			t.Error("ciphertext manipulado debería rechazarse")
		}
	}
}

func TestAntiReplay_SequentialOrdering(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	msgs := []string{"msg1", "msg2", "msg3", "msg4", "msg5"}
	ciphertexts := make([][]byte, len(msgs))
	for i, m := range msgs {
		ct, err := sessA.Encrypt([]byte(m))
		if err != nil {
			t.Fatalf("Encrypt %d: %v", i, err)
		}
		ciphertexts[i] = ct
	}
	for i, ct := range ciphertexts {
		got, err := sessB.Decrypt(ct)
		if err != nil {
			t.Fatalf("Decrypt %d: %v", i, err)
		}
		if string(got) != msgs[i] {
			t.Errorf("msg %d: got %q, want %q", i, got, msgs[i])
		}
	}
}

// ============================================================
// Tests de Rekey
// ============================================================

func TestForceRekey_ContinuesWorking(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	for i := 0; i < 5; i++ {
		ct, _ := sessA.Encrypt([]byte("pre-rekey"))
		sessB.Decrypt(ct)
	}

	sessA.ForceRekey()
	sessB.ForceRekey()

	plaintext := []byte("post-rekey")
	ct, err := sessA.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt post-rekey: %v", err)
	}
	got, err := sessB.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt post-rekey: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("post-rekey: got %q, want %q", got, plaintext)
	}
}

func TestStats_RekeyCount(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, _ := handshake(t, idA, idB)

	before := sessA.Stats().RekeyCount
	sessA.ForceRekey()
	sessA.ForceRekey()
	after := sessA.Stats().RekeyCount

	if after-before != 2 {
		t.Errorf("esperaba 2 rekeys, got %d", after-before)
	}
}

// ============================================================
// Tests de concurrencia CORRECTOS para Noise IK
// ============================================================

// Noise IK es secuencial DENTRO de un par de sesiones.
// La concurrencia legítima es entre DIFERENTES pares simultáneos.

func TestConcurrentPairs_Independent(t *testing.T) {
	const pairs = 10
	const msgsEach = 20

	errs := make(chan error, pairs)

	for i := 0; i < pairs; i++ {
		go func() {
			idA := makeIdentity(t)
			idB := makeIdentity(t)
			sessA, sessB := handshake(t, idA, idB)

			for j := 0; j < msgsEach; j++ {
				msg := []byte("par independiente")
				ct, err := sessA.Encrypt(msg)
				if err != nil {
					errs <- err
					return
				}
				if _, err := sessB.Decrypt(ct); err != nil {
					errs <- err
					return
				}
			}
			errs <- nil
		}()
	}

	for i := 0; i < pairs; i++ {
		if err := <-errs; err != nil {
			t.Errorf("par %d: %v", i, err)
		}
	}
}

func TestConcurrentReadStats(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	sessA, sessB := handshake(t, idA, idB)

	var wg sync.WaitGroup

	// Cifrado/descifrado secuencial en una goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			ct, err := sessA.Encrypt([]byte("stats"))
			if err != nil {
				return
			}
			sessB.Decrypt(ct)
		}
	}()

	// Lecturas concurrentes de Stats() — no deben bloquearse
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = sessA.Stats()
				_ = sessB.Stats()
				time.Sleep(time.Millisecond)
			}
		}()
	}

	wg.Wait()
}

// ============================================================
// Tests de Manager
// ============================================================

func TestManager_RegisterAndGet(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	acl := makeACL(t)
	mgr := session.NewManager(idA, acl)
	defer mgr.Close()

	sessA, _ := handshake(t, idA, idB)
	mgr.Register(sessA)

	got := mgr.Get(idB.DID())
	if got == nil {
		t.Fatal("Get debería retornar la sesión registrada")
	}
	if got.PeerDID() != idB.DID() {
		t.Errorf("PeerDID = %s, want %s", got.PeerDID(), idB.DID())
	}
}

func TestManager_GetNonExistent(t *testing.T) {
	idA := makeIdentity(t)
	acl := makeACL(t)
	mgr := session.NewManager(idA, acl)
	defer mgr.Close()

	if got := mgr.Get("did:maia:nonexistent"); got != nil {
		t.Error("Get de DID inexistente debería retornar nil")
	}
}

func TestManager_RegisterReplacesOld(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	acl := makeACL(t)
	mgr := session.NewManager(idA, acl)
	defer mgr.Close()

	sess1A, _ := handshake(t, idA, idB)
	mgr.Register(sess1A)
	sess2A, _ := handshake(t, idA, idB)
	mgr.Register(sess2A)

	got := mgr.Get(idB.DID())
	if got == nil {
		t.Fatal("Get después de reemplazo retornó nil")
	}
	if sess1A.IsActive() {
		t.Error("sesión vieja debería estar cerrada")
	}
}

func TestManager_GetOrHandshake_NoSession(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	acl := makeACL(t)
	mgr := session.NewManager(idA, acl)
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := mgr.GetOrHandshake(ctx, idB.DID(), idB.PubKeyX()[:])
	if err == nil {
		t.Error("GetOrHandshake sin sesión debe retornar error")
	}
}

func TestManager_ActiveCount(t *testing.T) {
	idA := makeIdentity(t)
	acl := makeACL(t)
	mgr := session.NewManager(idA, acl)
	defer mgr.Close()

	if mgr.ActiveCount() != 0 {
		t.Error("ActiveCount debe ser 0 inicialmente")
	}
	for i := 0; i < 3; i++ {
		idPeer := makeIdentity(t)
		sessA, _ := handshake(t, idA, idPeer)
		mgr.Register(sessA)
	}
	if got := mgr.ActiveCount(); got != 3 {
		t.Errorf("ActiveCount = %d, want 3", got)
	}
}

func TestManager_Close(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	acl := makeACL(t)
	mgr := session.NewManager(idA, acl)

	sessA, _ := handshake(t, idA, idB)
	mgr.Register(sessA)
	mgr.Close()

	if mgr.ActiveCount() != 0 {
		t.Error("ActiveCount debe ser 0 después de Close")
	}
	if sessA.IsActive() {
		t.Error("sesión debe estar cerrada después de Manager.Close")
	}
}

func TestManager_NewHandshake_FromACL(t *testing.T) {
	idA := makeIdentity(t)
	idB := makeIdentity(t)
	acl := makeACL(t)
	acl.Add(idB.DID(), idB.PubKeyEd(), idB.PubKeyX()[:])

	mgr := session.NewManager(idA, acl)
	defer mgr.Close()

	hs, err := mgr.NewHandshake(true, idB.DID(), nil)
	if err != nil {
		t.Fatalf("NewHandshake desde ACL: %v", err)
	}
	if hs == nil {
		t.Fatal("Handshaker nil")
	}
}
