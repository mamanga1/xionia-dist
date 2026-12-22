// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Contrato del puente estructurado (9.2.3): la cola de entrada es UNA
// sola (inbox []inboxMsg) con dos vistas — PollMessagesJSON (piel 1.6,
// enrutado por from_did/group exacto) y PollMessages (formato display
// legado). Estos tests fijan las tres propiedades del contrato:
// estructura fiel, una sola cola (sin doble entrega) y cap respetado.
package sdk

import (
	"encoding/json"
	"strings"
	"testing"
)

func drainCola(t *testing.T) {
	t.Helper()
	PollMessagesJSON()
	if len(inbox) != 0 {
		t.Fatalf("la cola no quedó drenada")
	}
}

func TestPollJSONChatYGrupoEstructurados(t *testing.T) {
	drainCola(t)
	handleIncoming("did:xion:peer1abc", []byte("hola mundo"))
	handleIncoming("did:xion:peer1abc", []byte("GROUP:asado:traigan carbón"))

	out := PollMessagesJSON()
	var got []inboxMsg
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("JSON inválido: %v — raw: %s", err, out)
	}
	if len(got) != 2 {
		t.Fatalf("esperaba 2 mensajes, tengo %d", len(got))
	}
	uno := got[0]
	if uno.Type != "chat" || uno.FromDID != "did:xion:peer1abc" ||
		uno.Group != "" || uno.Text != "hola mundo" {
		t.Fatalf("1:1 mal estructurado: %+v", uno)
	}
	if uno.From != "did:xion:peer1abc" {
		t.Fatalf("sin alias, From debería ser el DID completo: %+v", uno)
	}
	dos := got[1]
	if dos.Group != "asado" || dos.Text != "traigan carbón" ||
		dos.FromDID != "did:xion:peer1abc" {
		t.Fatalf("grupo mal estructurado: %+v", dos)
	}
	if PollMessagesJSON() != "[]" {
		t.Fatalf("la cola no quedó drenada tras el poll")
	}
}

func TestPollLegacyYJSONCompartenUnaSolaCola(t *testing.T) {
	drainCola(t)
	handleIncoming("did:xion:peer2xyz", []byte("uno"))
	handleIncoming("did:xion:peer2xyz", []byte("GROUP:fiesta:dos"))

	legacy := PollMessages()
	if !strings.Contains(legacy, `"did:xion:peer2xyz: uno"`) {
		t.Fatalf("display 1:1 mal formateado: %s", legacy)
	}
	if !strings.Contains(legacy, `"[GRUPO:fiesta] did:xion:peer2xyz: dos"`) {
		t.Fatalf("display de grupo mal formateado: %s", legacy)
	}
	// drenar por el legado consume la cola: el JSON NO re-entrega
	if PollMessagesJSON() != "[]" {
		t.Fatalf("doble entrega entre PollMessages y PollMessagesJSON")
	}
}

func TestCapColaEstructurada(t *testing.T) {
	drainCola(t)
	for i := 0; i < msgCap+37; i++ {
		pushInbox(inboxMsg{Type: "chat", FromDID: "did:xion:c", From: "c", Text: "x"})
	}
	out := PollMessagesJSON()
	var got []inboxMsg
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	if len(got) != msgCap {
		t.Fatalf("cap no respetado: esperaba %d entradas, tengo %d", msgCap, len(got))
	}
}
