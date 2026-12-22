// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
package session

import (
	"bytes"
	"testing"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
)

func mustHandshakePair(t *testing.T, idA, idB identity.Identity) (*Handshaker, *Handshaker, []byte, []byte) {
	t.Helper()
	hsA, err := NewHandshaker(true, idA, idB.DID(), idB.PubKeyX()[:])
	if err != nil {
		t.Fatalf("NewHandshaker initiator: %v", err)
	}
	hsB, err := NewHandshaker(false, idB, idA.DID(), nil)
	if err != nil {
		t.Fatalf("NewHandshaker responder: %v", err)
	}
	msg1, err := hsA.InitiatorHello()
	if err != nil {
		t.Fatalf("InitiatorHello: %v", err)
	}
	msg2, doneB, err := hsB.HandleMessage(msg1)
	if err != nil || !doneB || len(msg2) == 0 {
		t.Fatalf("responder HandleMessage(msg1): done=%v len(msg2)=%d err=%v", doneB, len(msg2), err)
	}
	_, doneA, err := hsA.HandleMessage(msg2)
	if err != nil || !doneA {
		t.Fatalf("initiator HandleMessage(msg2): done=%v err=%v", doneA, err)
	}
	return hsA, hsB, msg1, msg2
}

func TestRegister_IdempotenteNoDestruyeSesionActiva(t *testing.T) {
	idA, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idB: %v", err)
	}
	aclB, err := identity.LoadACL(t.TempDir())
	if err != nil {
		t.Fatalf("aclB: %v", err)
	}

	hsA, hsB, _, _ := mustHandshakePair(t, idA, idB)
	mgrB := NewManager(idB, aclB)
	sessA := hsA.Session()
	sessB := hsB.Session()

	if err := mgrB.Register(sessB); err != nil {
		t.Fatalf("primer Register falló: %v", err)
	}
	if err := mgrB.Register(sessB); err != nil {
		t.Fatalf("segundo Register (misma sesión) falló: %v", err)
	}
	if !sessB.IsActive() {
		t.Fatalf("BUG A3: el segundo Register cerró la sesión activa")
	}

	ct, err := sessA.Encrypt([]byte("hola xionia"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := sessB.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt tras doble Register falló: %v", err)
	}
	if string(pt) != "hola xionia" {
		t.Fatalf("plaintext inesperado: %q", string(pt))
	}
}

func TestHandleMessage_ReplayMsg1NoRecompletaYRetransmiteMsg2(t *testing.T) {
	idA, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idB: %v", err)
	}

	hsA, hsB, msg1, msg2 := mustHandshakePair(t, idA, idB)

	respReplay, doneReplay, err := hsB.HandleMessage(msg1)
	if err != nil {
		t.Fatalf("replay msg1 devolvió error: %v", err)
	}
	if doneReplay {
		t.Fatalf("BUG A3: replay de msg1 devolvió completed=true y dispararía re-registro")
	}
	if !bytes.Equal(respReplay, msg2) {
		t.Fatalf("replay de msg1 no retransmitió el mismo msg2")
	}

	ct, err := hsA.Session().Encrypt([]byte("sigue vivo"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := hsB.Session().Decrypt(ct)
	if err != nil || string(pt) != "sigue vivo" {
		t.Fatalf("sesión dañada tras replay: pt=%q err=%v", string(pt), err)
	}
}

func TestRegister_LimiteSesionesPermiteReemplazarPeerExistente(t *testing.T) {
	idLocal, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idLocal: %v", err)
	}
	aclLocal, err := identity.LoadACL(t.TempDir())
	if err != nil {
		t.Fatalf("aclLocal: %v", err)
	}
	mgr := NewManager(idLocal, aclLocal)
	mgr.maxSessions = 2

	p1, _ := identity.LoadOrCreate(t.TempDir())
	p2, _ := identity.LoadOrCreate(t.TempDir())
	p3, _ := identity.LoadOrCreate(t.TempDir())

	_, hs1Old, _, _ := mustHandshakePair(t, p1, idLocal)
	_, hs2, _, _ := mustHandshakePair(t, p2, idLocal)
	_, hs3, _, _ := mustHandshakePair(t, p3, idLocal)

	if err := mgr.Register(hs1Old.Session()); err != nil {
		t.Fatalf("Register p1: %v", err)
	}
	if err := mgr.Register(hs2.Session()); err != nil {
		t.Fatalf("Register p2: %v", err)
	}
	if err := mgr.Register(hs3.Session()); err == nil {
		t.Fatalf("esperaba error por límite de 2 sesiones al registrar p3")
	}

	// Reemplazo de sesión para p1 estando al tope (2/2): debe permitirse y cerrar la vieja.
	_, hs1New, _, _ := mustHandshakePair(t, p1, idLocal)
	if err := mgr.Register(hs1New.Session()); err != nil {
		t.Fatalf("BUG T1-M4: no permitió reemplazar peer existente al tope: %v", err)
	}
	if hs1Old.Session().IsActive() {
		t.Fatalf("la sesión vieja de p1 debería haberse cerrado al reemplazarse")
	}
	if !hs1New.Session().IsActive() {
		t.Fatalf("la sesión nueva de p1 debería estar activa")
	}
	if mgr.ActiveCount() != 2 {
		t.Fatalf("ActiveCount esperado 2, got %d", mgr.ActiveCount())
	}
}

func TestSession_UDPPerdidaDePaquetesNoDesincronizaNonce(t *testing.T) {
	idA, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idB: %v", err)
	}
	hsA, hsB, _, _ := mustHandshakePair(t, idA, idB)
	sessA := hsA.Session()
	sessB := hsB.Session()

	msgs := []string{"pkt-1", "pkt-2", "pkt-3", "pkt-4", "pkt-5"}
	cts := make([][]byte, len(msgs))
	for i, m := range msgs {
		ct, err := sessA.Encrypt([]byte(m))
		if err != nil {
			t.Fatalf("Encrypt %d: %v", i, err)
		}
		cts[i] = ct
	}

	// Simulamos pérdida UDP de pkt-1 y pkt-2; llegan pkt-3, pkt-4 y pkt-5.
	for i := 2; i < len(cts); i++ {
		got, err := sessB.Decrypt(cts[i])
		if err != nil {
			t.Fatalf("BUG T1-M1: Decrypt tras pérdida de paquetes falló en %s: %v", msgs[i], err)
		}
		if string(got) != msgs[i] {
			t.Fatalf("plaintext inesperado: got %q, want %q", string(got), msgs[i])
		}
	}
}

func TestSession_UDPReordenamientoYDuplicadosEnVentana(t *testing.T) {
	idA, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idB: %v", err)
	}
	hsA, hsB, _, _ := mustHandshakePair(t, idA, idB)
	sessA := hsA.Session()
	sessB := hsB.Session()

	msgs := []string{"orden-1", "orden-2", "orden-3", "orden-4", "orden-5"}
	cts := make([][]byte, len(msgs))
	for i, m := range msgs {
		ct, err := sessA.Encrypt([]byte(m))
		if err != nil {
			t.Fatalf("Encrypt %d: %v", i, err)
		}
		cts[i] = ct
	}

	// Llegada desordenada por UDP: seq 3, 1, 5, 2, 4
	ordenLlegada := []int{2, 0, 4, 1, 3}
	for _, idx := range ordenLlegada {
		got, err := sessB.Decrypt(cts[idx])
		if err != nil {
			t.Fatalf("BUG T1-M1: Decrypt desordenado falló en %s: %v", msgs[idx], err)
		}
		if string(got) != msgs[idx] {
			t.Fatalf("plaintext desordenado: got %q, want %q", string(got), msgs[idx])
		}
	}

	// Duplicados dentro de la ventana deben rechazarse
	for _, dupIdx := range []int{1, 2} {
		if _, err := sessB.Decrypt(cts[dupIdx]); err == nil {
			t.Fatalf("esperaba rechazo por replay duplicado en %s", msgs[dupIdx])
		}
	}
}

func TestSession_PaqueteAdulteradoNoAvanzaVentanaReplay(t *testing.T) {
	idA, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("idB: %v", err)
	}
	hsA, hsB, _, _ := mustHandshakePair(t, idA, idB)
	sessA := hsA.Session()
	sessB := hsB.Session()

	ct1, err := sessA.Encrypt([]byte("msg-1"))
	if err != nil {
		t.Fatalf("Encrypt 1: %v", err)
	}
	ct2, err := sessA.Encrypt([]byte("msg-2"))
	if err != nil {
		t.Fatalf("Encrypt 2: %v", err)
	}

	// Paquete forjado con seq=1000 y tag inválido
	forged := append([]byte(nil), ct2...)
	putUint64BE(forged[:8], 1000)
	forged[len(forged)-1] ^= 0xff

	if _, err := sessB.Decrypt(forged); err == nil {
		t.Fatalf("esperaba error AEAD en paquete adulterado")
	}

	// Los paquetes legítimos 1 y 2 siguen siendo válidos (recvMaxSeq no fue envenenado)
	if got, err := sessB.Decrypt(ct1); err != nil || string(got) != "msg-1" {
		t.Fatalf("msg-1 falló tras paquete adulterado: got=%q err=%v", string(got), err)
	}
	if got, err := sessB.Decrypt(ct2); err != nil || string(got) != "msg-2" {
		t.Fatalf("msg-2 falló tras paquete adulterado: got=%q err=%v", string(got), err)
	}
}
