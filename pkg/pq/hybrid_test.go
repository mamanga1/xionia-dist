// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package pq

import (
	"bytes"
	"testing"
)

func TestTamaniosFIPS203(t *testing.T) {
	if CTKemSize != 1088 {
		t.Fatalf("ct ML-KEM-768 = %d, esperado 1088 (FIPS 203)", CTKemSize)
	}
	if PubKemSize != 1184 {
		t.Fatalf("pk ML-KEM-768 = %d, esperado 1184 (FIPS 203)", PubKemSize)
	}
	if SeedKemSize != 64 {
		t.Fatalf("semilla ML-KEM = %d, esperado 64 (d||z)", SeedKemSize)
	}
	if BlobSize != 1122 {
		t.Fatalf("blob = %d, esperado 1122", BlobSize)
	}
	if PubSize != 1216 {
		t.Fatalf("PubBundle = %d, esperado 1216", PubSize)
	}
}

func TestSeedRoundtrip(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	id2, err := IdentityFromSeed(id.PrivXRaw(), id.SeedKem())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id.PubX(), id2.PubX()) {
		t.Fatal("PubX no sobrevive la semilla")
	}
	if !bytes.Equal(id.PubKem(), id2.PubKem()) {
		t.Fatal("PubKem no sobrevive la semilla")
	}
	if id.Fingerprint() != id2.Fingerprint() {
		t.Fatal("huella divergente tras reconstruir desde semilla")
	}
}

func TestEncapsDecaps(t *testing.T) {
	bob := mustID(t)
	blob, pskA, err := Encaps(bob.PeerPub())
	if err != nil {
		t.Fatal(err)
	}
	if len(blob) != BlobSize {
		t.Fatalf("blob len=%d", len(blob))
	}
	if len(pskA) != 32 {
		t.Fatalf("psk len=%d (SetPresharedKey exige 32)", len(pskA))
	}
	pskB, err := Decaps(bob, blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pskA, pskB) {
		t.Fatal("las puntas derivan secretos distintos")
	}
	// Tercero con su propia identidad: jamás.
	carlos := mustID(t)
	if _, err := Decaps(carlos, blob); err != nil {
		t.Fatal(err) // decapsula sin error (rechazo implícito)...
	}
	pskC, _ := Decaps(carlos, blob)
	if bytes.Equal(pskA, pskC) {
		t.Fatal("FUGA: un tercero derivó el mismo psk")
	}
}

func TestRechazoImplicitoTamperCT(t *testing.T) {
	// El rechazo implícito de FIPS 203: ct bien formado pero adulterado
	// NO da error en Decapsulate — da un secreto seudorandom. El que
	// grita es el AEAD del msg2. Acá verificamos la primera mitad.
	bob := mustID(t)
	blob, pskA, err := Encaps(bob.PeerPub())
	if err != nil {
		t.Fatal(err)
	}
	malo := append([]byte(nil), blob...)
	malo[len(malo)-1] ^= 0x01 // un solo bit en el ct
	pskB, err := Decaps(bob, malo)
	if err != nil {
		t.Fatalf("el rechazo implícito no grita en Decaps: %v", err)
	}
	if bytes.Equal(pskA, pskB) {
		t.Fatal("ct adulterado derivó el MISMO psk — combinador roto")
	}
}

func TestTamperVersionYEpoch(t *testing.T) {
	bob := mustID(t)
	blob, _, err := Encaps(bob.PeerPub())
	if err != nil {
		t.Fatal(err)
	}
	malo := append([]byte(nil), blob...)
	malo[0] = 9
	if _, err := Decaps(bob, malo); err == nil {
		t.Fatal("versión futura aceptada en silencio")
	}
	malo = append([]byte(nil), blob...)
	malo[1] = 1
	if _, err := Decaps(bob, malo); err == nil {
		t.Fatal("epoch no cero aceptado en v1")
	}
	if _, err := Decaps(bob, blob[:100]); err == nil {
		t.Fatal("blob truncado aceptado")
	}
	if _, err := Decaps(bob, append(append([]byte(nil), blob...), make([]byte, 4096)...)); err == nil {
		t.Fatal("blob inflado aceptado")
	}
}

func TestSeparacionDeDominio(t *testing.T) {
	// Dos encapus al MISMO par con efímeras distintas: psk distintos.
	bob := mustID(t)
	_, psk1, _ := Encaps(bob.PeerPub())
	_, psk2, _ := Encaps(bob.PeerPub())
	if bytes.Equal(psk1, psk2) {
		t.Fatal("dos handshakes derivaron el mismo psk (efímera muerta?)")
	}
}

func TestPubBundleRoundtrip(t *testing.T) {
	ana := mustID(t)
	pp, err := ParsePubBundle(ana.PubBundle())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pp.X, ana.PubX()) || !bytes.Equal(pp.Kem, ana.PubKem()) {
		t.Fatal("PubBundle corrupto en el roundtrip")
	}
	if _, err := ParsePubBundle(make([]byte, 999)); err == nil {
		t.Fatal("PubBundle de tamaño cualquiera aceptado")
	}
}

func TestFingerprintEstable(t *testing.T) {
	a := mustID(t)
	if a.Fingerprint() != FingerprintOf(a.PubX(), a.PubKem()) {
		t.Fatal("huella inestable")
	}
	b := mustID(t)
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("colisión de huella entre identidades distintas (imposible en teoría)")
	}
}

func BenchmarkGenerateIdentity(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := GenerateIdentity(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncaps(b *testing.B) {
	bob := mustID(b)
	peer := bob.PeerPub()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Encaps(peer); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecaps(b *testing.B) {
	bob := mustID(b)
	blob, _, err := Encaps(bob.PeerPub())
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Decaps(bob, blob); err != nil {
			b.Fatal(err)
		}
	}
}

func mustID(tb testing.TB) *Identity {
	id, err := GenerateIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	return id
}
