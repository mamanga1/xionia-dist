// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// Tests de regresión del FIX AUDIT C8: la migración v1→v2 del node.key
// debe ser ATÓMICA (corte de luz a mitad ≠ JSON truncado) y NUNCA puede
// matar el arranque del binario: si la migración falla, el nodo sigue
// en modo legado (IK clásico) con el mismo DID y reintenta en el
// próximo arranque.

package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-tron/base58"
)

// escribirV1 helper: fabrica un node.key v1 (sin priv_kem) como lo
// escribía el código viejo — el de TODOS los nodos de la flota real.
func escribirV1(t *testing.T, dir string) (v1 []byte, privEd ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var privX [32]byte
	if _, err := rand.Read(privX[:]); err != nil {
		t.Fatal(err)
	}
	v1, err = json.Marshal(map[string][]byte{"priv_ed": priv, "priv_x": privX[:]})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, keyFileName), v1, 0600); err != nil {
		t.Fatal(err)
	}
	return v1, priv
}

// TestC8EscrituraFallida_NodeArrancaLegadoYOriginalIntacto: el corazón
// del fix. Si la re-escritura v2 falla (acá inyectada haciendo que
// node.key.tmp sea un DIRECTORIO → OpenFile da EISDIR, inyección que
// funciona igual corriendo como root), el load NO puede devolver error:
// el nodo arranca en modo legado, el DID no se mueve, y el node.key en
// disco queda BYTE A BYTE igual al original (atomicidad).
func TestC8EscrituraFallida_NodeArrancaLegadoYOriginalIntacto(t *testing.T) {
	dir := t.TempDir()
	v1, priv := escribirV1(t, dir)
	path := filepath.Join(dir, keyFileName)
	didEsperado := "did:maia:" + base58.Encode(priv.Public().(ed25519.PublicKey))

	// inyección de fallo uid-independiente: node.key.tmp como directorio
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}

	id, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("C8 NO ARREGLADO: una migracion fallida mata el arranque: %v", err)
	}
	if id.DID() != didEsperado {
		t.Fatalf("DID cambio en migracion fallida: %s != %s", id.DID(), didEsperado)
	}
	if ks, ok := id.(KEMSource); !ok || ks.PQIdentity() != nil {
		t.Fatalf("migracion fallida deberia dejar el nodo en modo LEGADO (PQIdentity==nil)")
	}

	// atomicidad: el original queda byte a byte intacto
	actual, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, v1) {
		t.Fatalf("node.key fue MUTADO a pesar de que la escritura fallo (no es atomico)")
	}

	// ── reintento en el próximo arranque: sin la inyección, migra bien
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	id2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("reintento de migracion fallo: %v", err)
	}
	if id2.DID() != didEsperado {
		t.Fatalf("DID cambio al migrar bien: %s != %s", id2.DID(), didEsperado)
	}
	if ks, ok := id2.(KEMSource); !ok || ks.PQIdentity() == nil {
		t.Fatalf("reintento de migracion no produjo identidad PQ")
	}
}

// TestC8BackupDelV1: migración exitosa → node.key.bak existe y contiene
// EXACTAMENTE los bytes originales del v1 (red de seguridad si algún
// binario viejo tuviera que volver a leerlo). Y no se pisa si ya existe.
func TestC8BackupDelV1(t *testing.T) {
	dir := t.TempDir()
	v1, _ := escribirV1(t, dir)
	bak := filepath.Join(dir, keyFileName+".bak")

	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	bakBytes, err := os.ReadFile(bak)
	if err != nil {
		t.Fatalf("migracion exitosa sin node.key.bak: %v", err)
	}
	if !bytes.Equal(bakBytes, v1) {
		t.Fatalf("node.key.bak no contiene los bytes ORIGINALES del v1")
	}

	// segunda migración (vuelta a v1 en el main + .bak ya existente):
	// el .bak NO se pisa — sigue siendo el primer original.
	if err := os.Remove(filepath.Join(dir, keyFileName)); err != nil {
		t.Fatal(err)
	}
	v1b, _ := escribirV1(t, dir) // v1 NUEVO (otras claves)
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	bakBytes2, _ := os.ReadFile(bak)
	if !bytes.Equal(bakBytes2, v1) || bytes.Equal(bakBytes2, v1b) {
		t.Fatalf("node.key.bak fue PISADO en la segunda migracion (debe conservar el primer original)")
	}
}

// TestC8EscrituraAtomicaHelper: el helper deja el archivo escrito y SIN
// dejar basura (.tmp) ni truncar el original si el rename no llega.
func TestC8EscrituraAtomicaHelper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "prueba.json")

	if err := writeKeyAtomic(path, []byte(`{"a":1}`)); err != nil {
		t.Fatalf("writeKeyAtomic fallo: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != `{"a":1}` {
		t.Fatalf("contenido tras writeKeyAtomic: %q err=%v", got, err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("writeKeyAtomic dejo un .tmp rezagado")
	}
}
