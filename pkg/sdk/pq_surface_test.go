// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Parche 0022 · zappa 2.0 — la superficie PQ de la piel. Propiedades:
//
//  1. nodo fresco 9.2: identidad con 4 claves, GetMyPQJSON activo y
//     huella del formato sellado (4 grupos de 4 hex, 16 chars);
//  2. ExportACLPacket = la línea de 4 claves (DID Ed X Kem);
//  3. importar la línea de 4 claves → contacto pq:true con la huella
//     del par; importar la línea vieja de 3 → pq:false (legado vivo);
//  4. PubKem corrupta → alta legada, jamás error ni panic.
package sdk

import (
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/mamanga1/xionia-kernel/pkg/pq"
)

// huellaSellada — 4 grupos de 4 hex: "a1b2-c3d4-e5f6-a7b8" (16 chars).
var huellaSellada = regexp.MustCompile(`^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$`)

func TestPQIdentidadFrescaTiene4ClavesYHuella(t *testing.T) {
	resetNodoFresco(t)

	id := GetMyIdentity()
	if !strings.Contains(id, "PubKem: ") {
		t.Fatalf("identidad sin PubKem (¿node.key v1?): %s", id)
	}
	if strings.Count(id, "\n") != 3 { // DID, PubEd, PubX, PubKem
		t.Fatalf("esperaba 4 líneas: %q", id)
	}

	var pqInfo map[string]string
	if err := json.Unmarshal([]byte(GetMyPQJSON()), &pqInfo); err != nil {
		t.Fatalf("GetMyPQJSON no es JSON: %v", err)
	}
	if pqInfo["pq"] != "true" {
		t.Fatalf("nodo 9.2 fresco debería tener PQ activa: %v", pqInfo)
	}
	if !huellaSellada.MatchString(pqInfo["fingerprint"]) {
		t.Fatalf("huella fuera de formato: %q", pqInfo["fingerprint"])
	}
}

func TestPQLineaDe4ClavesExportaEImporta(t *testing.T) {
	resetNodoFresco(t)

	// mi línea
	line := ExportACLPacket()
	fields := strings.Fields(line)
	if len(fields) != 6 {
		t.Fatalf("línea de 4 claves esperaba 6 campos (acl import did ed x kem), got %d: %s", len(fields), line)
	}
	kemHex := fields[5]
	if kem, err := hex.DecodeString(kemHex); err != nil || len(kem) != pq.PubKemSize {
		t.Fatalf("PubKem exportada inválida: len=%d err=%v", len(kemHex)/2, err)
	}

	// un par PQ completo (generado como lo haría otro nodo 2.0)
	par, err := pq.GenerateIdentity()
	if err != nil {
		t.Fatalf("generando par PQ: %v", err)
	}
	const did = "did:xion:parPQ"
	parLine := "acl import " + did + " aabbccddeeff0011 " +
		hex.EncodeToString(par.PubX()) + " " + hex.EncodeToString(par.PubKem())
	ImportACLPacket(parLine)

	var cs []contactEntry
	if err := json.Unmarshal([]byte(GetContactsJSON()), &cs); err != nil {
		t.Fatalf("contacts JSON: %v", err)
	}
	var encontrado *contactEntry
	for i := range cs {
		if cs[i].DID == did {
			encontrado = &cs[i]
		}
	}
	if encontrado == nil {
		t.Fatalf("el par PQ no aparece en contactos: %s", GetContactsJSON())
	}
	if !encontrado.PQ {
		t.Fatalf("el par importado con 4 claves debería ser pq:true: %+v", encontrado)
	}
	if want := par.Fingerprint(); encontrado.PQFingerprint != want {
		t.Fatalf("huella del par: got %q want %q", encontrado.PQFingerprint, want)
	}
}

func TestPQLineaViejaDe3ClavesSigueViva(t *testing.T) {
	resetNodoFresco(t)
	const viejo = "did:xion:viejito"
	ImportACLPacket("acl import " + viejo + " aabbccddeeff0011 aabbccddeeff0022")

	var cs []contactEntry
	if err := json.Unmarshal([]byte(GetContactsJSON()), &cs); err != nil {
		t.Fatalf("contacts JSON: %v", err)
	}
	for _, c := range cs {
		if c.DID == viejo && (c.PQ || c.PQFingerprint != "") {
			t.Fatalf("par legado marcado como PQ: %+v", c)
		}
	}
}

func TestPQKemCorruptaCaeALegadoSinRomper(t *testing.T) {
	resetNodoFresco(t)
	const raro = "did:xion:rarito"
	// hex válido pero corto y hex inválido: ambos deben de caer a legado.
	ImportACLPacket("acl import " + raro + " aabb aabb zzzz-no-es-hex")
	ImportACLPacket("acl import did:xion:raro2 aabb aabb aabb") // 2 bytes, no 1184

	var cs []contactEntry
	if err := json.Unmarshal([]byte(GetContactsJSON()), &cs); err != nil {
		t.Fatalf("contacts JSON: %v", err)
	}
	for _, c := range cs {
		if c.PQ {
			t.Fatalf("kem corrupta no debería activar PQ: %+v", c)
		}
	}
}
