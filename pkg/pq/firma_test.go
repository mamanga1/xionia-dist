// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build go1.27

package pq

import (
	"bytes"
	"testing"
)

func TestCoFirmaRoundtrip(t *testing.T) {
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	doc := []byte("did:maia:faroKATI — PubBundle:1216B — epoca 2026-11-17")
	sig, err := s.Sign(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) < CoSigMinSize {
		t.Fatalf("co-firma len=%d", len(sig))
	}
	if err := VerifyCoSig(s.PubEd(), s.PubML(), doc, sig); err != nil {
		t.Fatal(err)
	}

	// Documento adulterado: ambas puntas deben rechazar.
	if err := VerifyCoSig(s.PubEd(), s.PubML(), append(doc, 'X'), sig); err == nil {
		t.Fatal("co-firma aceptó documento adulterado")
	}
	// Firma adulterada (parte Ed25519).
	mala := append([]byte(nil), sig...)
	mala[5] ^= 0x01
	if err := VerifyCoSig(s.PubEd(), s.PubML(), doc, mala); err == nil {
		t.Fatal("co-firma aceptó firma Ed25519 adulterada")
	}
	// Firma adulterada (parte ML-DSA).
	mala = append([]byte(nil), sig...)
	mala[len(mala)-1] ^= 0x01
	if err := VerifyCoSig(s.PubEd(), s.PubML(), doc, mala); err == nil {
		t.Fatal("co-firma aceptó firma ML-DSA adulterada")
	}
	// Clave equivocada.
	otro, _ := NewSigner()
	if err := VerifyCoSig(otro.PubEd(), otro.PubML(), doc, sig); err == nil {
		t.Fatal("co-firma aceptó claves de otro firmante")
	}
}

func TestCoFirmaDeterminista(t *testing.T) {
	s, _ := NewSigner()
	doc := []byte("mismo doc, mismas claves, mismos bytes")
	s1, _ := s.Sign(doc)
	s2, _ := s.Sign(doc)
	if !bytes.Equal(s1, s2) {
		t.Fatal("la co-firma no es determinista (reproducción forense rota)")
	}
}

func TestCoFirmaDesdeSemillas(t *testing.T) {
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	// Reconstruir desde node.key: Ed25519 raw + semilla ML-DSA 32B.
	s2, err := NewSignerFromKeys(s.ed, s.ml.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.PubEd(), s2.PubEd()) || !bytes.Equal(s.PubML(), s2.PubML()) {
		t.Fatal("claves no sobreviven la semilla")
	}
	sig, _ := s.Sign([]byte("doc"))
	if err := VerifyCoSig(s2.PubEd(), s2.PubML(), []byte("doc"), sig); err != nil {
		t.Fatal(err)
	}
}

func TestTamaniosCoFirma(t *testing.T) {
	s, _ := NewSigner()
	sig, _ := s.Sign([]byte("x"))
	t.Logf("co-firma total=%d B (ed=64 + mldsa65=%d) — para DID-docs, no para frames",
		len(sig), len(sig)-3-64)
	if len(s.PubML()) != 1952 {
		t.Logf("AVISO: PubML-65=%d B (esperado 1952 según FIPS 204)", len(s.PubML()))
	}
}

func BenchmarkCoFirmar(b *testing.B) {
	s, _ := NewSigner()
	doc := []byte("documento de identidad del faro")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Sign(doc); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCoVerificar(b *testing.B) {
	s, _ := NewSigner()
	doc := []byte("documento de identidad del faro")
	sig, _ := s.Sign(doc)
	ed, ml := s.PubEd(), s.PubML()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyCoSig(ed, ml, doc, sig); err != nil {
			b.Fatal(err)
		}
	}
}
