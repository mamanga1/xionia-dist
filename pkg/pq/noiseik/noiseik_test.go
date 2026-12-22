// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package noiseik

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mamanga1/xionia-kernel/pkg/pq"
)

// par genera una identidad PQ + DID de prueba con la misma forma que el
// kernel (did:maia:...).
type par struct {
	id  *pq.Identity
	did string
}

func nuevoPar(t *testing.T, nombre string) par {
	t.Helper()
	id, err := pq.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return par{id: id, did: "did:maia:" + nombre}
}

// handshakePQ corre un handshake completo iniciador→respondedor.
// Devuelve ambos Handshaker (con sesión activa) y el tamaño del msg1.
func handshakePQ(t *testing.T, ana, bob par) (*Handshaker, *Handshaker, int) {
	t.Helper()
	ini, err := New(Config{
		Initiator: true,
		MyDID:     ana.did,
		My:        ana.id,
		Peer:      Peer{DID: bob.did, PubX: bob.id.PubX(), PubKem: bob.id.PubKem()},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(Config{
		Initiator: false,
		MyDID:     bob.did,
		My:        bob.id,
		Peer:      Peer{DID: ana.did, PubX: ana.id.PubX()},
	})
	if err != nil {
		t.Fatal(err)
	}

	msg1, err := ini.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, done, err := res.Handle(msg1)
	if err != nil {
		t.Fatal(err)
	}
	if !done || len(resp) == 0 {
		t.Fatalf("respondedor no completó: done=%v resp=%d", done, len(resp))
	}
	_, done, err = ini.Handle(resp)
	if err != nil {
		t.Fatal(err)
	}
	if !done {
		t.Fatal("iniciador no completó el handshake")
	}
	return ini, res, len(msg1)
}

func TestHandshakePQ(t *testing.T) {
	ana, bob := nuevoPar(t, "ana"), nuevoPar(t, "bob")
	ini, res, msg1Len := handshakePQ(t, ana, bob)

	if msg1Len != Msg1PQ {
		t.Fatalf("msg1=%d B (esperado %d)", msg1Len, Msg1PQ)
	}
	if !ini.PQActive() || !res.PQActive() {
		t.Fatal("el handshake no quedó marcado PQ")
	}

	// Datos en ambos sentidos bajo la sesión híbrida.
	si, err := ini.Session()
	if err != nil {
		t.Fatal(err)
	}
	sr, err := res.Session()
	if err != nil {
		t.Fatal(err)
	}
	frame, err := si.Encrypt([]byte("hola bob, esto ya no lo lee ni una computadora cuántica con las grabaciones de hoy"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := sr.Decrypt(frame)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pt), "hola bob") {
		t.Fatal("payload corrupto")
	}
	respFrame, err := sr.Encrypt([]byte("hola ana, confirmado"))
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := si.Decrypt(respFrame)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pt2), "confirmado") {
		t.Fatal("payload de vuelta corrupto")
	}
}

func TestHandshakeLegado(t *testing.T) {
	// El iniciador NO tiene PubKem del par (ACL legaria): IK clásico,
	// byte a byte como hoy. El respondedor con identidad PQ lo atiende.
	ana, bob := nuevoPar(t, "anaVieja"), nuevoPar(t, "bob")
	ini, err := New(Config{
		Initiator: true,
		MyDID:     ana.did,
		My:        ana.id,
		Peer:      Peer{DID: bob.did, PubX: bob.id.PubX()}, // sin PubKem
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(Config{
		Initiator: false,
		MyDID:     bob.did,
		My:        bob.id,
		Peer:      Peer{DID: ana.did, PubX: ana.id.PubX()},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg1, err := ini.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if len(msg1) != Msg1Clasico {
		t.Fatalf("msg1 legado=%d B (esperado %d)", len(msg1), Msg1Clasico)
	}
	resp, done, err := res.Handle(msg1)
	if err != nil {
		t.Fatal(err)
	}
	if !done {
		t.Fatal("legado no completó en el respondedor")
	}
	if !res.LegacyActive() || res.PQActive() {
		t.Fatal("respondedor clasificó mal el handshake legado")
	}
	if _, done, err = ini.Handle(resp); err != nil || !done {
		t.Fatalf("legado no completó en el iniciador: %v", err)
	}
	si, _ := ini.Session()
	sr, _ := res.Session()
	f, _ := si.Encrypt([]byte(" Viejo binario, nueva puerta: misma conversación."))
	if _, err := sr.Decrypt(f); err != nil {
		t.Fatal(err)
	}
}

func TestDowngradeImposible(t *testing.T) {
	// Un MITM NO puede armar un msg1 legado a partir de un msg1 PQ:
	// recortar el payload exige re-cifrar la estática del iniciador
	// bajo una efímera que no tiene. Todo recorte muere en el tag.
	ana, bob := nuevoPar(t, "ana"), nuevoPar(t, "bob")
	ini, err := New(Config{
		Initiator: true, MyDID: ana.did, My: ana.id,
		Peer: Peer{DID: bob.did, PubX: bob.id.PubX(), PubKem: bob.id.PubKem()},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(Config{
		Initiator: false, MyDID: bob.did, My: bob.id,
		Peer: Peer{DID: ana.did, PubX: ana.id.PubX()},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg1, _ := ini.Hello()

	// Recorte crudo a 96 B: basura AEAD.
	recortado := append([]byte(nil), msg1[:96]...)
	if _, _, err := res.Handle(recortado); err == nil {
		t.Fatal("msg1 recortado fue aceptado: el downgrade NO es silencioso")
	}
	// Recorte a 96 B rellenando con el tag viejo del final.
	recortado = append(recortado, msg1[len(msg1)-16:]...)
	if _, _, err := res.Handle(recortado); err == nil {
		t.Fatal("msg1 recortado+tag viejo fue aceptado")
	}
	// Vandalismo de un bit en el cuerpo.
	malo := append([]byte(nil), msg1...)
	malo[100] ^= 0x01
	if _, _, err := res.Handle(malo); err == nil {
		t.Fatal("msg1 con un bit cambiado fue aceptado")
	}
	// Largo desconocido.
	if _, _, err := res.Handle(make([]byte, 333)); err == nil {
		t.Fatal("msg1 de largo arbitrario fue aceptado")
	}
}

func TestImpersonacionCaeEnACL(t *testing.T) {
	// Caso real de impersonación: carlos MIENTE su DID (declara ser
	// ana) pero su estática es la suya. IK no autentica al iniciador
	// contra ninguna lista: Noise completa igual. Quién lo delata es
	// el chequeo de la casa — PeerStatic() contra la ACL — que es
	// exactamente lo que el kernel hace al completar el handshake.
	ana, bob, carlos := nuevoPar(t, "ana"), nuevoPar(t, "bob"), nuevoPar(t, "carlos")
	iniCarlos, err := New(Config{
		Initiator: true, MyDID: ana.did, My: carlos.id, // DID mentiroso
		Peer: Peer{DID: bob.did, PubX: bob.id.PubX(), PubKem: bob.id.PubKem()},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(Config{
		Initiator: false, MyDID: bob.did, My: bob.id,
		Peer: Peer{DID: ana.did, PubX: ana.id.PubX()}, // bob espera a ana
	})
	if err != nil {
		t.Fatal(err)
	}
	msg1, _ := iniCarlos.Hello()
	resp, done, err := res.Handle(msg1)
	if err != nil || !done {
		t.Fatalf("el handshake de carlos-que-dice-ser-ana debía completar a nivel Noise: %v", err)
	}
	if _, _, err := iniCarlos.Handle(resp); err != nil {
		t.Fatal(err)
	}
	// Chequeo de casa: la estática aprendida NO es la de ana.
	if bytes.Equal(res.PeerStatic(), ana.id.PubX()) {
		t.Fatal("carlos pasó por ana: el chequeo de ACL no tiene con qué trabajar")
	}
	if !bytes.Equal(res.PeerStatic(), carlos.id.PubX()) {
		t.Fatal("PeerStatic no refleja al hablante real")
	}
}

func TestReplayDeFrame(t *testing.T) {
	ana, bob := nuevoPar(t, "ana"), nuevoPar(t, "bob")
	ini, res, _ := handshakePQ(t, ana, bob)
	_ = ini
	sr, err := res.Session()
	if err != nil {
		t.Fatal(err)
	}
	si, err := ini.Session()
	if err != nil {
		t.Fatal(err)
	}
	frame, _ := si.Encrypt([]byte("uno"))
	if _, err := sr.Decrypt(frame); err != nil {
		t.Fatal(err)
	}
	if _, err := sr.Decrypt(frame); err == nil {
		t.Fatal("frame repetido aceptado")
	}
	// Ventana: un seq muy viejo también muere.
	viejo := append([]byte(nil), frame[:8]...)
	viejo[7] = 0 // seq 0
	if _, err := sr.Decrypt(viejo); err == nil {
		t.Fatal("seq 0 aceptado")
	}
}

func TestRetransmisionMsg1(t *testing.T) {
	// El kernel reenvía el msg1 cada 500 ms: el respondedor debe
	// contestar el MISMO msg2 sin armar un handshake nuevo.
	ana, bob := nuevoPar(t, "ana"), nuevoPar(t, "bob")
	ini, err := New(Config{
		Initiator: true, MyDID: ana.did, My: ana.id,
		Peer: Peer{DID: bob.did, PubX: bob.id.PubX(), PubKem: bob.id.PubKem()},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(Config{
		Initiator: false, MyDID: bob.did, My: bob.id,
		Peer: Peer{DID: ana.did, PubX: ana.id.PubX()},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg1, _ := ini.Hello()
	resp1, _, err := res.Handle(msg1)
	if err != nil {
		t.Fatal(err)
	}
	resp2, _, err := res.Handle(msg1) // retransmisión
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resp1, resp2) {
		t.Fatal("la retransmisión cambió el msg2")
	}
	if _, _, err := ini.Handle(resp1); err != nil {
		t.Fatal(err)
	}
}

func TestSesionesFrescas(t *testing.T) {
	// Dos handshakes del mismo par: claves de sesión distintas
	// (efímeras nuevas en ambas capas del híbrido).
	ana, bob := nuevoPar(t, "ana"), nuevoPar(t, "bob")
	i1, _, _ := handshakePQ(t, ana, bob)
	i2, _, _ := handshakePQ(t, ana, bob)
	s1, _ := i1.Session()
	s2, _ := i2.Session()
	f1, _ := s1.Encrypt([]byte("mismo mensaje"))
	f2, _ := s2.Encrypt([]byte("mismo mensaje"))
	if bytes.Equal(f1, f2) {
		t.Fatal("dos sesiones cifraron igual: efímeras muertas o claves reutilizadas")
	}
}

func TestPrologueAmarraDIDs(t *testing.T) {
	// DIDs distintos → prologue distinto → handshake revienta. Sin
	// esto, un msg1 servía para cualquier identidad (cross-protocol).
	ana, bob := nuevoPar(t, "ana"), nuevoPar(t, "bob")
	falsoAna := par{id: ana.id, did: "did:maia:otroNombre"}
	ini, err := New(Config{
		Initiator: true, MyDID: falsoAna.did, My: falsoAna.id,
		Peer: Peer{DID: bob.did, PubX: bob.id.PubX(), PubKem: bob.id.PubKem()},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(Config{
		Initiator: false, MyDID: bob.did, My: bob.id,
		Peer: Peer{DID: ana.did, PubX: ana.id.PubX()}, // bob cree que habla con ana
	})
	if err != nil {
		t.Fatal(err)
	}
	msg1, _ := ini.Hello()
	if _, _, err := res.Handle(msg1); err == nil {
		t.Fatal("handshake con prologue mentiroso fue aceptado")
	}
}

func BenchmarkHandshakePQ(b *testing.B) {
	for i := 0; i < b.N; i++ {
		anaID, _ := pq.GenerateIdentity()
		bobID, _ := pq.GenerateIdentity()
		ana := par{id: anaID, did: "did:maia:ana"}
		bob := par{id: bobID, did: "did:maia:bob"}
		ini, err := New(Config{
			Initiator: true, MyDID: ana.did, My: ana.id,
			Peer: Peer{DID: bob.did, PubX: bob.id.PubX(), PubKem: bob.id.PubKem()},
		})
		if err != nil {
			b.Fatal(err)
		}
		res, err := New(Config{
			Initiator: false, MyDID: bob.did, My: bob.id,
			Peer: Peer{DID: ana.did, PubX: ana.id.PubX()},
		})
		if err != nil {
			b.Fatal(err)
		}
		msg1, err := ini.Hello()
		if err != nil {
			b.Fatal(err)
		}
		resp, _, err := res.Handle(msg1)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := ini.Handle(resp); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHandshakeLegado(b *testing.B) {
	for i := 0; i < b.N; i++ {
		anaID, _ := pq.GenerateIdentity()
		bobID, _ := pq.GenerateIdentity()
		ana := par{id: anaID, did: "did:maia:ana"}
		bob := par{id: bobID, did: "did:maia:bob"}
		ini, err := New(Config{
			Initiator: true, MyDID: ana.did, My: ana.id,
			Peer: Peer{DID: bob.did, PubX: bob.id.PubX()},
		})
		if err != nil {
			b.Fatal(err)
		}
		res, err := New(Config{
			Initiator: false, MyDID: bob.did, My: bob.id,
			Peer: Peer{DID: ana.did, PubX: ana.id.PubX()},
		})
		if err != nil {
			b.Fatal(err)
		}
		msg1, err := ini.Hello()
		if err != nil {
			b.Fatal(err)
		}
		resp, _, err := res.Handle(msg1)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := ini.Handle(resp); err != nil {
			b.Fatal(err)
		}
	}
}
