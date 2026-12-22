// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build go1.27

// Co-firma híbrida para documentos de identidad: Ed25519 || ML-DSA-65
// (NIST FIPS 204) sobre el MISMO mensaje, ambas obligatorias.
//
// BUILD TAG: crypto/mldsa existe desde Go 1.25 (el módulo del kernel
// hoy es go 1.24.4). Este archivo es del PASO 2 del ANEXO (co-firma
// de DID-docs): queda fuera de la compilación hasta que el go.mod
// suba. Sin este tag, `go build ./...` revienta en todo nodo con el
// Go 1.24 nativo — bomba que esta cirugía desactiva (§9.2, fix F1).
//
// PARA QUÉ: DID-docs del faro, entradas de registro, anuncios de share
// v2 — documentos de baja frecuencia donde 3.3 KB de firma no duelen y
// donde una falsificación cuántica futura (romper Ed25519 y hacerse
// pasar por un faro ante la red) sería catastrófica.
//
// PARA QUÉ NO: jamás firmar frames de sesión con esto. Mil bytes de
// impuesto por paquete es la receta para que nadie lo use.
//
// El DID (did:maia:base58(pubEd25519)) NO cambia: la co-firma se
// verifica aparte del DID. Renombrar el DID es rotación de identidad
// y eso va con mano de operador, como toda la vida.
package pq

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// CoSigVersion es la versión del formato de co-firma.
	CoSigVersion = 1

	// CoSigMinSize es el mínimo verificable: versión + ed(64) + largo(2).
	CoSigMinSize = 1 + ed25519.SignatureSize + 2
)

// Signer es un firmante híbrido: una Ed25519 (la de la identidad de
// hoy) más una ML-DSA-65 nueva que vive al lado en node.key.
type Signer struct {
	ed    ed25519.PrivateKey
	ml    *mldsa.PrivateKey
	mlPub []byte // encoding de la pública ML-DSA-65
}

// NewSigner genera un firmante desde cero (modo demo/cantera).
func NewSigner() (*Signer, error) {
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("pq: generando Ed25519: %w", err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("pq: generando ML-DSA-65: %w", err)
	}
	return &Signer{ed: ed, ml: ml, mlPub: ml.PublicKey().Bytes()}, nil
}

// NewSignerFromKeys reconstruye el firmante desde node.key: la Ed25519
// de hoy más la semilla ML-DSA de 32 bytes.
func NewSignerFromKeys(ed ed25519.PrivateKey, mlSeed []byte) (*Signer, error) {
	if len(ed) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("pq: Ed25519 len=%d (esperado %d)", len(ed), ed25519.PrivateKeySize)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, fmt.Errorf("pq: semilla ML-DSA inválida: %w", err)
	}
	return &Signer{ed: ed, ml: ml, mlPub: ml.PublicKey().Bytes()}, nil
}

// PubEd devuelve la pública Ed25519 (32 B).
func (s *Signer) PubEd() []byte { return s.ed.Public().(ed25519.PublicKey) }

// PubML devuelve la encoding de la pública ML-DSA-65.
func (s *Signer) PubML() []byte { return append([]byte(nil), s.mlPub...) }

// Sign produce la co-firma:
//
//	[versión 1B][firma Ed25519 64B][largo ML-DSA 2B BE][firma ML-DSA]
//
// Ambas firmas son deterministas (Ed25519 por diseño, ML-DSA con
// SignDeterministic): mismas claves y mensaje, mismos bytes. Bueno
// para tests, mejor para reproducción forense.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	mlSig, err := s.ml.SignDeterministic(msg, &mldsa.Options{})
	if err != nil {
		return nil, fmt.Errorf("pq: firmando ML-DSA-65: %w", err)
	}
	out := make([]byte, 0, CoSigMinSize+len(mlSig))
	out = append(out, CoSigVersion)
	out = append(out, ed25519.Sign(s.ed, msg)...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(mlSig)))
	out = append(out, l[:]...)
	return append(out, mlSig...), nil
}

// VerifyCoSig verifica AMBAS firmas con las públicas del firmante.
// Falla si cualquiera de las dos falla: híbrido significa que hay que
// romper las dos para falsificar, no elegir la más fácil.
func VerifyCoSig(pubEd, pubML, msg, coSig []byte) error {
	if len(coSig) < CoSigMinSize {
		return errors.New("pq: co-firma truncada")
	}
	if coSig[0] != CoSigVersion {
		return fmt.Errorf("pq: versión de co-firma %d desconocida", coSig[0])
	}
	if len(pubEd) != ed25519.PublicKeySize {
		return fmt.Errorf("pq: PubEd len=%d (esperado 32)", len(pubEd))
	}
	edSig := coSig[1 : 1+ed25519.SignatureSize]
	if !ed25519.Verify(pubEd, msg, edSig) {
		return errors.New("pq: co-firma RECHAZADA (Ed25519 no verifica)")
	}
	mlLen := int(binary.BigEndian.Uint16(coSig[1+ed25519.SignatureSize : 3+ed25519.SignatureSize]))
	rest := coSig[3+ed25519.SignatureSize:]
	if mlLen != len(rest) {
		return fmt.Errorf("pq: largo ML-DSA anuncia %d pero quedan %d", mlLen, len(rest))
	}
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubML)
	if err != nil {
		return fmt.Errorf("pq: PubML inválida: %w", err)
	}
	if err := mldsa.Verify(mlPub, msg, rest, &mldsa.Options{}); err != nil {
		return fmt.Errorf("pq: co-firma RECHAZADA (ML-DSA no verifica): %w", err)
	}
	return nil
}
