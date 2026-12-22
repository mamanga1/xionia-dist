// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// Tests de la cirugía 9.2 en session: handshake IKpsk2 híbrido de punta
// a punta con las identidades reales de identity (node.key v2), caída a
// legado, downgrade ruidoso y vandalismo de blob.

package session

import (
	"bytes"
	"testing"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/pq"
)

// parDeNodos arma dos identidades v2 completas (dirs temporales) y dos
// ACLs que se importan mutuamente — el set de cancha de dos nodos.
func parDeNodos(t *testing.T) (aID, bID identity.Identity, aACL, bACL identity.ACL) {
	t.Helper()
	var err error
	aID, err = identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identidad A: %v", err)
	}
	bID, err = identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identidad B: %v", err)
	}
	aACL, err = identity.LoadACL(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bACL, err = identity.LoadACL(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return aID, bID, aACL, bACL
}

// importar: cada ACL guarda al otro peer. conKEM = import de 4 claves.
func importar(t *testing.T, acl identity.ACL, miID, suID identity.Identity, conKEM bool) {
	t.Helper()
	add := acl.(interface {
		AddKEM(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
	})
	var kem []byte
	if conKEM {
		if ks, ok := suID.(identity.KEMSource); ok && ks.PQIdentity() != nil {
			kem = ks.PQIdentity().PubKem()
		} else {
			t.Fatalf("identidad de %s sin KEM para importar", suID.DID())
		}
	}
	if err := add.AddKEM(suID.DID(), suID.PubKeyEd(), suID.PubKeyX()[:], kem); err != nil {
		t.Fatalf("importando %s: %v", suID.DID(), err)
	}
}

// TestHandshakeHibridoPuntoAPunto: la cancha completa en memoria.
// A y B con node.key v2 y ACLs de 4 claves: el iniciador debe producir
// msg1 de 1218 B, el respondedor decidir por largo, y ambas sesiones
// deben cifrar/descifrar con la clave mezclada por el PSK híbrido.
func TestHandshakeHibridoPuntoAPunto(t *testing.T) {
	aID, bID, aACL, bACL := parDeNodos(t)
	importar(t, aACL, aID, bID, true)
	importar(t, bACL, bID, aID, true)

	mA := NewManager(aID, aACL)
	mB := NewManager(bID, bACL)

	// iniciador = DID menor (misma regla que pkg/ice y kernel)
	ini, res := mA, mB
	iniID, resID := aID, bID
	if aID.DID() > bID.DID() {
		ini, res = mB, mA
		iniID, resID = bID, aID
	}

	hsI, err := ini.NewHandshake(true, resID.DID(), nil)
	if err != nil {
		t.Fatalf("NewHandshake iniciador: %v", err)
	}
	if !hsI.PQActive() {
		t.Fatalf("iniciador con PubKem en ACL debía salir híbrido (IKpsk2)")
	}

	msg1, err := hsI.InitiatorHello()
	if err != nil {
		t.Fatalf("InitiatorHello: %v", err)
	}
	if len(msg1) != msg1PQ {
		t.Fatalf("msg1 híbrido mide %d B (esperado %d = 96 + blob)", len(msg1), msg1PQ)
	}

	hsR, err := res.NewHandshake(false, iniID.DID(), nil)
	if err != nil {
		t.Fatalf("NewHandshake respondedor: %v", err)
	}
	msg2, done, err := hsR.HandleMessage(msg1)
	if err != nil {
		t.Fatalf("respondedor HandleMessage(msg1): %v", err)
	}
	if !done {
		t.Fatalf("respondedor no completó")
	}
	if !hsR.PQActive() {
		t.Fatalf("respondedor de msg1 de %d B debía quedar en modo PQ", len(msg1))
	}

	_, done, err = hsI.HandleMessage(msg2)
	if err != nil {
		t.Fatalf("iniciador HandleMessage(msg2): %v (¿psk divergente?)", err)
	}
	if !done {
		t.Fatalf("iniciador no completó")
	}

	sI, sR := hsI.Session(), hsR.Session()
	if sI == nil || sR == nil {
		t.Fatalf("sesiones nil tras handshake completo")
	}
	if !sI.IsActive() || !sR.IsActive() {
		t.Fatalf("sesiones no activas")
	}

	// datos de aplicación en ambos sentidos por la sesión híbrida
	ct, err := sI.Encrypt([]byte("hola desde el iniciador por IKpsk2"))
	if err != nil {
		t.Fatalf("Encrypt A: %v", err)
	}
	pt, err := sR.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt B: %v", err)
	}
	if string(pt) != "hola desde el iniciador por IKpsk2" {
		t.Fatalf("payload corrupto: %q", pt)
	}
	ct2, err := sR.Encrypt([]byte("respuesta del respondedor"))
	if err != nil {
		t.Fatalf("Encrypt B: %v", err)
	}
	pt2, err := sI.Decrypt(ct2)
	if err != nil {
		t.Fatalf("Decrypt A: %v", err)
	}
	if string(pt2) != "respuesta del respondedor" {
		t.Fatalf("payload corrupto: %q", pt2)
	}

	// la estática aprendida por el respondedor es la del iniciador:
	// el chequeo anti-impersonación del kernel sigue válido con PQ.
	if !bytes.Equal(hsR.PeerStatic(), iniID.PubKeyX()[:]) {
		t.Fatalf("PeerStatic del respondedor != PubX del iniciador")
	}
}

// TestHandshakeLegadoSigueVivo: ACLs de 3 claves (o nodos viejos): el
// handshake es IK clásico byte a byte — 96 B — y completa igual que hoy.
func TestHandshakeLegadoSigueVivo(t *testing.T) {
	aID, bID, aACL, bACL := parDeNodos(t)
	importar(t, aACL, aID, bID, false) // sin KEM: legado bilateral
	importar(t, bACL, bID, aID, false)

	mA := NewManager(aID, aACL)
	mB := NewManager(bID, bACL)

	hsI, err := mA.NewHandshake(true, bID.DID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if hsI.PQActive() {
		t.Fatalf("ACL legada no puede producir handshake PQ")
	}
	msg1, err := hsI.InitiatorHello()
	if err != nil {
		t.Fatal(err)
	}
	if len(msg1) != msg1Clasico {
		t.Fatalf("msg1 legado mide %d B (esperado 96)", len(msg1))
	}

	hsR, err := mB.NewHandshake(false, aID.DID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	msg2, done, err := hsR.HandleMessage(msg1)
	if err != nil || !done {
		t.Fatalf("legado: respondedor err=%v done=%v", err, done)
	}
	_, done, err = hsI.HandleMessage(msg2)
	if err != nil || !done {
		t.Fatalf("legado: iniciador err=%v done=%v", err, done)
	}
	if hsR.PQActive() {
		t.Fatalf("respondedor legado marcado PQ: imposible")
	}
	ct, _ := hsI.Session().Encrypt([]byte("mensaje de toda la vida"))
	pt, err := hsR.Session().Decrypt(ct)
	if err != nil || string(pt) != "mensaje de toda la vida" {
		t.Fatalf("legado: decrypt err=%v pt=%q", err, pt)
	}
}

// TestManagerArmaElHibridoSolo: el kernel llama NewHandshake(isInitiator,
// peerDID, pubX) SIN kem explícita — el Manager la busca en la ACL.
// Es el test del wiring: la mitad de la red no cambia ni una llamada.
func TestManagerArmaElHibridoSolo(t *testing.T) {
	aID, bID, aACL, _ := parDeNodos(t)
	importar(t, aACL, aID, bID, true)

	mA := NewManager(aID, aACL)
	hs, err := mA.NewHandshake(true, bID.DID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !hs.PQActive() {
		t.Fatalf("el Manager debía auto-armar el híbrido desde la ACL")
	}
	msg1, err := hs.InitiatorHello()
	if err != nil || len(msg1) != msg1PQ {
		t.Fatalf("msg1=%d B err=%v (esperado 1218)", len(msg1), err)
	}
}

// TestMsg1AdulteradoReviertaRuidoso: vandalismo en tránsito. El blob KEM
// NO viaja en claro: es el payload del msg1 y Noise lo cifra con AEAD
// (clave derivada de es+ss). Mover UN byte — el tag final, el medio del
// blob cifrado o la efímera pública — revienta el AEAD del msg1 en el
// respondedor, ANTES de llegar a decapsular. Defensa por capas: el
// atacante no puede ni TOCAR el ct ML-KEM sin romper todo el msg1, y un
// ct que llegara válido pero adulterado muere igual (FIPS 203, rechazo
// implícito → psk distinto → msg2 con otra clave → AEAD del iniciador).
// En ninguno de los casos hay handshake completo en silencio.
func TestMsg1AdulteradoReviertaRuidoso(t *testing.T) {
	aID, bID, aACL, bACL := parDeNodos(t)
	importar(t, aACL, aID, bID, true)
	importar(t, bACL, bID, aID, true)

	mA := NewManager(aID, aACL)
	mB := NewManager(bID, bACL)

	ini, res := mA, mB
	iniID, resID := aID, bID
	if aID.DID() > bID.DID() {
		ini, res = mB, mA
		iniID, resID = bID, aID
	}

	hsI, err := ini.NewHandshake(true, resID.DID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	msg1, err := hsI.InitiatorHello()
	if err != nil {
		t.Fatal(err)
	}

	// tres vandalismo distintos: tag AEAD final, medio del blob
	// cifrado, y la efímera pública del inicio.
	for _, pos := range []struct {
		name string
		idx  int
	}{
		{"tag AEAD del payload", len(msg1) - 1},
		{"medio del blob cifrado", 32 + 48 + 500},
		{"efímera pública", 10},
	} {
		mutado := append([]byte(nil), msg1...)
		mutado[pos.idx] ^= 0xFF

		hsR, err := res.NewHandshake(false, iniID.DID(), nil)
		if err != nil {
			t.Fatal(err)
		}
		msg2, done, herr := hsR.HandleMessage(mutado)
		if herr == nil && done {
			// ¿logró completar el respondedor con un msg1 mutado?
			// Solo posible si el msg2 también pasa limpio: imposible
			// por diseño, pero lo verificamos igual.
			if _, done2, ierr := hsI.HandleMessage(msg2); ierr == nil && done2 {
				t.Fatalf("vandalismo en %s: handshake COMPLETO con msg1 adulterado — ruptura de seguridad", pos.name)
			}
		}
		// herr != nil (AEAD del msg1) o el iniciador rechaza el msg2:
		// cualquiera de las dos es la muerte ruidosa correcta.
	}
}

// TestMsg1LargoDesconocido: un msg1 que no es ni 96 ni 1218 es protocolo
// divergente o vandalismo — error nombrado, nunca adivinación.
func TestMsg1LargoDesconocido(t *testing.T) {
	aID, _, aACL, _ := parDeNodos(t)
	m := NewManager(aID, aACL)
	hsR, err := m.NewHandshake(false, "did:maia:fulano", nil)
	if err != nil {
		t.Fatal(err)
	}
	basura := make([]byte, 500)
	if _, _, err := hsR.HandleMessage(basura); err == nil {
		t.Fatalf("msg1 de 500 B debía ser rechazado con error")
	}
}

// TestTamanoDeConstantes: los largos de wire son parte del contrato.
func TestTamanoDeConstantes(t *testing.T) {
	if msg1Clasico != 96 {
		t.Fatalf("msg1Clasico=%d (esperado 96)", msg1Clasico)
	}
	if msg1PQ != 96+pq.BlobSize {
		t.Fatalf("msg1PQ=%d (esperado 96+BlobSize=%d)", msg1PQ, 96+pq.BlobSize)
	}
	if msg1PQ != 1218 {
		t.Fatalf("msg1PQ=%d (esperado 1218 — contrato de cancha)", msg1PQ)
	}
}
