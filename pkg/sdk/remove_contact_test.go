// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Parche 0019 · zappa 2.0 — RemoveContact: la baja individual sin reset.
// Propiedades fijadas acá:
//
//  1. el contacto desaparece de TODO (ACL/pending, alias, grupos, inbox);
//  2. el RESTO no se toca (otros contactos, otros mensajes, grupos, identidad);
//  3. jamás baja la identidad propia;
//  4. idempotente: borrar dos veces = OK las dos.
package sdk

import (
	"strings"
	"testing"
)

// resetNodoFresco arranca el SDK con dataDir limpio (los tests del
// package comparten globals; cada caso empieza de cero).
func resetNodoFresco(t *testing.T) string {
	t.Helper()
	k, kCancel = nil, nil
	faroAddr = ""
	inbox = nil
	pending = nil
	id = nil
	als = nil
	grps = nil
	// 0023: el manager VoIP del SDK también arranca de cero (y su
	// watchdog muere con Close para no dejar goroutines sueltas).
	if voipMgr != nil {
		voipMgr.Close()
		voipMgr = nil
	}
	voipFrames = nil
	dir := t.TempDir()
	SetDataDir(dir)
	return dir
}

func TestRemoveContactBajaTodoYElRestoSigue(t *testing.T) {
	resetNodoFresco(t)
	const pepe = "did:xion:pepeAAAA"
	const maria = "did:xion:mariaBB"

	// dos contactos (kernel off → quedan en pending), alias para ambos,
	// un grupo con pepe de miembro, inbox de los dos.
	ImportACLPacket("acl import " + pepe + " aabbccddeeff0011 aabbccddeeff0022\n" +
		"acl import " + maria + " 112233445566ff 112233445566ee")
	SetAlias(pepe, "pepe")
	SetAlias(maria, "maria")
	if got := CreateGroup("asado", "Asado"); got != "OK" {
		t.Fatalf("CreateGroup: %s", got)
	}
	if got := GroupAddMember("asado", pepe); got != "OK" {
		t.Fatalf("GroupAddMember pepe: %s", got)
	}
	pushInbox(inboxMsg{Type: "chat", FromDID: pepe, From: "pepe", Text: "hola"})
	pushInbox(inboxMsg{Type: "chat", FromDID: maria, From: "maria", Text: "chau"})

	if got := RemoveContact(pepe); got != "OK" {
		t.Fatalf("RemoveContact: %s (esperaba OK)", got)
	}

	// 1. pepe desapareció de TODO
	if c := GetContactsJSON(); strings.Contains(c, pepe) {
		t.Fatalf("pepe sigue en contactos: %s", c)
	}
	if a := ListAliases(); strings.Contains(a, "pepe") {
		t.Fatalf("el alias de pepe sobrevivió: %s", a)
	}
	if g := ListGroups(); strings.Contains(g, pepe) {
		t.Fatalf("pepe sigue de miembro: %s", g)
	}
	m := PollMessagesJSON()
	if strings.Contains(m, pepe) || strings.Contains(m, "hola") {
		t.Fatalf("el inbox de pepe sobrevivió: %s", m)
	}

	// 2. el resto queda intacto — maría no pagó el error de pepe
	if c := GetContactsJSON(); !strings.Contains(c, maria) {
		t.Fatalf("maría no tenía que caerse: %s", c)
	}
	if a := ListAliases(); !strings.Contains(a, "maria") {
		t.Fatalf("el alias de maría no tenía que caerse: %s", a)
	}
	if !strings.Contains(m, "chau") {
		t.Fatalf("el mensaje de maría no tenía que caerse: %s", m)
	}
	if g := ListGroups(); !strings.Contains(g, "asado") {
		t.Fatalf("el grupo no tenía que morir: %s", g)
	}

	// 3. la identidad propia sigue viva
	if strings.Contains(GetMyDID(), "ERROR") {
		t.Fatalf("identidad propia dañada: %s", GetMyDID())
	}

	// 4. idempotente — la segunda baja no rompe nada
	if got := RemoveContact(pepe); got != "OK" {
		t.Fatalf("segunda baja debería ser OK: %s", got)
	}
	if c := GetContactsJSON(); !strings.Contains(c, maria) {
		t.Fatalf("maría cayó en la segunda pasada: %s", c)
	}
}

func TestRemoveContactNoSeAutoelimina(t *testing.T) {
	resetNodoFresco(t)
	if got := RemoveContact(GetMyDID()); !strings.HasPrefix(got, "ERROR") {
		t.Fatalf("borrarse a uno mismo debe ser ERROR: %s", got)
	}
}

func TestRemoveContactBajaPendienteSinKernel(t *testing.T) {
	// el flujo del QR escaneado ANTES de conectar el faro: el contacto
	// vive en pending — borrarlo sin kernel tiene que limpiarlo igual.
	resetNodoFresco(t)
	const juana = "did:xion:juanaCCCC"
	ImportACLPacket("acl import " + juana + " aabb aabb")
	if got := RemoveContact(juana); got != "OK" {
		t.Fatalf("RemoveContact con kernel off: %s (esperaba OK)", got)
	}
	if c := GetContactsJSON(); strings.Contains(c, juana) {
		t.Fatalf("juana sigue listada: %s", c)
	}
}
