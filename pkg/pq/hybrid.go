// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Package pq implementa la capa post-cuántica (PQ) del xionia-kernel.
//
// QUÉ ES: un KEM híbrido X25519 + ML-KEM-768 (NIST FIPS 203) cuyo secreto
// combinado alimenta el Noise IK del kernel como PresharedKey (patrón
// IKpsk2 de flynn/noise v1.1.0, ya presente en go.mod). El blob público
// viaja como payload del mensaje 1 del handshake — payload que hoy viaja
// vacío — así que el cable apenas engorda un datagrama que ya existía.
// Sin puertos nuevos, sin capas nuevas, sin dependencias nuevas.
//
// QUÉ NO ES: no reemplaza a Noise, no toca al PSK_señal (raíz de los
// topics del enjambre CF), no es una librería PQ de propósito general.
// Es la cirugía mínima que mata harvest-now-decrypt-later en el túnel.
//
// Diseño de referencia: ANEXO-DISENO-CRYPTO-PQ-v1.md (§3 y §4).
package pq

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// Constantes de wire y de claves. Todas derivan de crypto/mlkem para que
// si la stdlib cambia un tamaño, la compilación grite y no el silencio.
const (
	// BlobVersion es la versión del blob KEM (byte 0 del payload del msg1).
	BlobVersion = 1

	// EphXSize es el tamaño de la pública efímera X25519 dentro del blob.
	EphXSize = 32

	// CTKemSize es el tamaño del ciphertext ML-KEM-768 (FIPS 203).
	CTKemSize = mlkem.CiphertextSize768 // 1088

	// PubKemSize es el tamaño de la clave pública ML-KEM-768.
	PubKemSize = mlkem.EncapsulationKeySize768 // 1184

	// SeedKemSize es el tamaño de la semilla ML-KEM en forma "d || z".
	SeedKemSize = mlkem.SeedSize // 64

	// BlobSize es el tamaño exacto del blob que viaja en el msg1:
	// [versión 1B][epoch 1B][efímera X25519 32B][ct ML-KEM 1088B].
	BlobSize = 1 + 1 + EphXSize + CTKemSize // 1122

	// PubSize es el tamaño del paquete de públicas de un par:
	// PubX(32) || PubKem(1184) — lo que viaja en share/ACL/DID-doc.
	PubSize = EphXSize + PubKemSize // 1216

	// PrivSize es lo que se persiste en node.key además de lo de hoy:
	// PrivX(32) || semilla ML-KEM(64).
	PrivSize = EphXSize + SeedKemSize // 96

	// labelCombiner separa el dominio del combinador híbrido. Cambiarlo
	// cambia cada PSK de la red: es un cambio de protocolo, no un ajuste.
	labelCombiner = "xionia/pq/v1/ikpsk2/x25519+mlkem768"
)

// Errores de parseo del blob. Distintos, nombrados: el respondedor los
// loguea ruidoso; jamás se traducen en "probamos sin PQ".
var (
	ErrBlobCorto   = errors.New("pq: blob más corto que el mínimo FIPS 203")
	ErrBlobLargo   = errors.New("pq: blob más largo que el máximo FIPS 203")
	ErrBlobVersion = errors.New("pq: versión de blob desconocida")
	ErrBlobEpoch   = errors.New("pq: epoch de clave KEM no soportado (v1 solo habla 0)")
)

// PeerPub son las públicas del par: la X25519 estática que YA viaja hoy
// en la ACL, más la ML-KEM-768 nueva. Sin la ML-KEM el hablante cae a
// IK clásico por diseño (compatibilidad por adición, regla de la casa).
type PeerPub struct {
	X   []byte // 32 B — la misma PubKeyX de la ACL de hoy
	Kem []byte // 1184 B — nueva, campo opcional en ACL v2
}

// Identity son las claves PQ de identidad de UN nodo: la misma X25519
// estática que usa el Noise IK de hoy, más una ML-KEM-768 nueva. La
// X25519 cumple doble servicio (Noise DH + mitad clásica del híbrido);
// la separación de dominios la hace el label del combinador.
type Identity struct {
	privX  *ecdh.PrivateKey
	pubX   []byte // 32
	dk     *mlkem.DecapsulationKey768
	seed   []byte // 64 (d || z) — lo que se persiste
	pubKem []byte // 1184
}

// GenerateIdentity genera una identidad PQ completa. En el kernel real
// la X25519 ya existe (node.key): para ese caso usar IdentityFromSeed.
func GenerateIdentity() (*Identity, error) {
	privX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pq: generando X25519: %w", err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("pq: generando ML-KEM-768: %w", err)
	}
	return &Identity{
		privX:  privX,
		pubX:   privX.PublicKey().Bytes(),
		dk:     dk,
		seed:   dk.Bytes(),
		pubKem: dk.EncapsulationKey().Bytes(),
	}, nil
}

// IdentityFromSeed reconstruye la identidad desde node.key: el PrivX
// crudo de 32 bytes (mismo formato de hoy) y la semilla ML-KEM de 64
// bytes en forma "d || z". Ambos lados clamp/expanden igual que la
// stdlib: mismas entradas, mismo secreto, garantizado por FIPS 203.
func IdentityFromSeed(privXRaw, seedKem []byte) (*Identity, error) {
	if len(privXRaw) != EphXSize {
		return nil, fmt.Errorf("pq: PrivX len=%d (esperado 32)", len(privXRaw))
	}
	privX, err := ecdh.X25519().NewPrivateKey(privXRaw)
	if err != nil {
		return nil, fmt.Errorf("pq: PrivX inválida: %w", err)
	}
	dk, err := mlkem.NewDecapsulationKey768(seedKem)
	if err != nil {
		return nil, fmt.Errorf("pq: semilla ML-KEM inválida: %w", err)
	}
	return &Identity{
		privX:  privX,
		pubX:   privX.PublicKey().Bytes(),
		dk:     dk,
		seed:   append([]byte(nil), seedKem...),
		pubKem: dk.EncapsulationKey().Bytes(),
	}, nil
}

// PrivXRaw devuelve el escalar X25519 crudo (32 B) para persistir.
func (id *Identity) PrivXRaw() []byte { return id.privX.Bytes() }

// SeedKem devuelve la semilla ML-KEM "d || z" (64 B) para persistir.
func (id *Identity) SeedKem() []byte { return append([]byte(nil), id.seed...) }

// PubX devuelve la pública X25519 (32 B).
func (id *Identity) PubX() []byte { return append([]byte(nil), id.pubX...) }

// PubKem devuelve la pública ML-KEM-768 (1184 B).
func (id *Identity) PubKem() []byte { return append([]byte(nil), id.pubKem...) }

// PeerPub arma el paquete de públicas de este nodo para que otro lo guarde.
func (id *Identity) PeerPub() PeerPub {
	return PeerPub{X: id.PubX(), Kem: id.PubKem()}
}

// PubBundle devuelve PubX || PubKem (1216 B) — formato de cable para
// share v2 / registro del faro.
func (id *Identity) PubBundle() []byte {
	out := make([]byte, 0, PubSize)
	out = append(out, id.pubX...)
	return append(out, id.pubKem...)
}

// ParsePubBundle parsea un PubBundle de 1216 B.
func ParsePubBundle(b []byte) (PeerPub, error) {
	if len(b) != PubSize {
		return PeerPub{}, fmt.Errorf("pq: PubBundle len=%d (esperado %d)", len(b), PubSize)
	}
	return PeerPub{X: b[:EphXSize], Kem: b[EphXSize:]}, nil
}

// Fingerprint es la huella a ojo del paquete de públicas: 8 bytes de
// SHA-256(PubX || PubKem) en hex agrupado de a 4, para comparar por
// teléfono/voz en la cancha sin leer 1216 bytes a mano.
func (id *Identity) Fingerprint() string { return FingerprintOf(id.pubX, id.pubKem) }

// FingerprintOf calcula la huella de un par de públicas arbitrarias.
func FingerprintOf(pubX, pubKem []byte) string {
	h := sha256.New()
	h.Write(pubX)
	h.Write(pubKem)
	raw := hex.EncodeToString(h.Sum(nil)[:8])
	return raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:16]
}

// Encaps es el lado del INICIADOR: encapsula un secreto de sesión al
// par y devuelve (blob, psk). El blob viaja como payload del msg1 de
// Noise; el psk alimenta IKpsk2 (32 bytes exactos, como exige
// flynn/noise). El par debe pasar el blob a Decaps con SU identidad.
func Encaps(peer PeerPub) (blob, psk []byte, err error) {
	if len(peer.X) != EphXSize {
		return nil, nil, fmt.Errorf("pq: PubX del par len=%d (esperado 32)", len(peer.X))
	}
	if len(peer.Kem) != PubKemSize {
		return nil, nil, fmt.Errorf("pq: PubKem del par len=%d (esperado %d)", len(peer.Kem), PubKemSize)
	}

	// Mitad clásica: efímera X25519 fresca contra la estática del par.
	// Clave nueva por handshake; la estática del par ya la tenemos (ACL).
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pq: generando efímera X25519: %w", err)
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peer.X)
	if err != nil {
		return nil, nil, fmt.Errorf("pq: PubX del par inválida: %w", err)
	}
	ssX, err := eph.ECDH(peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("pq: X25519 contra el par: %w", err)
	}

	// Mitad PQ: encapsulación ML-KEM-768 a la pública del par.
	ek, err := mlkem.NewEncapsulationKey768(peer.Kem)
	if err != nil {
		return nil, nil, fmt.Errorf("pq: PubKem del par inválida: %w", err)
	}
	ssKem, ct := ek.Encapsulate()

	blob = make([]byte, 0, BlobSize)
	blob = append(blob, BlobVersion, 0) // epoch 0: v1 no rota claves KEM
	blob = append(blob, eph.PublicKey().Bytes()...)
	blob = append(blob, ct...)

	psk = combiner(ssX, ssKem, blob[2:2+EphXSize], ct, peer.Kem)
	return blob, psk, nil
}

// Decaps es el lado del RESPONDEDOR: recibe el blob que llegó como
// payload del msg1 y devuelve el psk. Con blobs bien formados pero
// adulterados, ML-KEM no grita acá (rechazo implícito de FIPS 203):
// devuelve un secreto seudorandom y el handshake revienta RUIDOSO en
// el AEAD del msg2. Ese es el diseño, no un bug.
func Decaps(id *Identity, blob []byte) ([]byte, error) {
	if len(blob) < 2+EphXSize {
		return nil, ErrBlobCorto
	}
	if len(blob) > BlobSize {
		return nil, ErrBlobLargo
	}
	if blob[0] != BlobVersion {
		return nil, fmt.Errorf("%w: byte0=%d", ErrBlobVersion, blob[0])
	}
	if blob[1] != 0 {
		return nil, fmt.Errorf("%w: epoch=%d", ErrBlobEpoch, blob[1])
	}
	if len(blob) != BlobSize {
		return nil, fmt.Errorf("pq: blob len=%d (esperado %d)", len(blob), BlobSize)
	}

	ephPubRaw := blob[2 : 2+EphXSize]
	ct := blob[2+EphXSize:]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubRaw)
	if err != nil {
		return nil, fmt.Errorf("pq: efímera del blob inválida: %w", err)
	}
	ssX, err := id.privX.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("pq: X25519 contra la efímera del blob: %w", err)
	}

	ssKem, err := id.dk.Decapsulate(ct)
	if err != nil {
		return nil, fmt.Errorf("pq: decapsulando ML-KEM: %w", err)
	}

	return combiner(ssX, ssKem, ephPubRaw, ct, id.pubKem), nil
}

// combiner mezcla ambos secretos y VINCULA la transcripción: cualquier
// byte cambiado en la efímera, el ct o la pública destino cambia el
// psk entero. Salida de 32 bytes exactos: lo que SetPresharedKey exige.
func combiner(ssX, ssKem, ephPub, ct, peerPubKem []byte) []byte {
	h := sha256.New()
	h.Write([]byte(labelCombiner))
	h.Write(ssX)
	h.Write(ssKem)
	h.Write(ephPub)
	h.Write(ct)
	h.Write(peerPubKem)
	return h.Sum(nil)
}
