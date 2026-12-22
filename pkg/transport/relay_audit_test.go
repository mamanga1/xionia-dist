// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Tests de regresión de la auditoría 9.2.1 — relay.
// AUDIT-C1: suplantación de DID vía inner.FromDID.
// AUDIT-C3: reinyección del mismo datagrama dentro de la ventana de 60 s.
package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"golang.org/x/crypto/chacha20poly1305"
)

type fakeFaro struct{ msgs []string }

func (f *fakeFaro) Send(msg string) error { f.msgs = append(f.msgs, msg); return nil }

func testID(t *testing.T, name string) identity.Identity {
	id, err := identity.LoadOrCreate(t.TempDir() + "/" + name)
	if err != nil {
		t.Fatalf("identidad %s: %v", name, err)
	}
	return id
}

// craftRelayPayload arma un datagrama relay tal como lo haría `from`:
// cifra con la clave compartida yo<->from, firma con la clave de `from`
// (o de otro, para el caso de suplantación) y declara FromDID=`declared`.
func craftRelayPayload(t *testing.T, me, signer identity.Identity, fromPubX *[32]byte, declared, cmd string) string {
	t.Helper()
	inner := innerPayload{FromDID: declared, TS: time.Now().Unix(), Cmd: cmd}
	innerJSON, _ := json.Marshal(inner)
	inner.Sig = base64.StdEncoding.EncodeToString(signer.Sign(innerJSON))
	innerJSON, _ = json.Marshal(inner)

	raw, err := identity.DeriveSharedKey(me.PrivKeyX(), fromPubX[:])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := deriveRelayKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.New(shared)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	ct := aead.Seal(nonce, nonce, innerJSON, nil)
	kid := fromPubX[:4]
	return hex.EncodeToString(kid) + "|" + base64.StdEncoding.EncodeToString(ct)
}

// TestAuditSpoofFromDID — un par autorizado firma con SU clave pero declara
// el DID de la víctima como origen. Antes del fix el kernel entregaba el
// mensaje en el conn de la víctima. Ahora: rechazado.
func TestAuditSpoofFromDID(t *testing.T) {
	me := testID(t, "me")
	rogue := testID(t, "rogue")
	victim := testID(t, "victim")

	rt := NewRelayTransport(me, &fakeFaro{}, ACLIndex{
		rogue.DID():  {DID: rogue.DID(), PubKeyEd: rogue.PubKeyEd(), PubKeyX: rogue.PubKeyX()[:]},
		victim.DID(): {DID: victim.DID(), PubKeyEd: victim.PubKeyEd(), PubKeyX: victim.PubKeyX()[:]},
	})

	// El conn de la víctima existe: si el payload suplantado entra, cae ahí.
	victimConn, err := rt.Dial(context.Background(), victim.DID())
	if err != nil {
		t.Fatal(err)
	}

	payload := craftRelayPayload(t, me, rogue, rogue.PubKeyX(), victim.DID(), "rogue-command")
	if rt.HandleIncoming(payload) {
		t.Fatal("AUDIT-C1: el mensaje suplantado fue ACEPTADO — " +
			"el kernel entregaría a la víctima con identidad del rogue")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if p, err := victimConn.Recv(ctx); err == nil {
		t.Fatalf("AUDIT-C1: entrega a la víctima: %q", p)
	}
}

// TestAuditRelayReplay — el mismo datagrama legítimo, reinyectado tal cual
// dentro de la ventana de ±60 s. Antes del fix se entregaba dos veces.
func TestAuditRelayReplay(t *testing.T) {
	me := testID(t, "me")
	rogue := testID(t, "rogue")

	rt := NewRelayTransport(me, &fakeFaro{}, ACLIndex{
		rogue.DID(): {DID: rogue.DID(), PubKeyEd: rogue.PubKeyEd(), PubKeyX: rogue.PubKeyX()[:]},
	})

	payload := craftRelayPayload(t, me, rogue, rogue.PubKeyX(), rogue.DID(), "legit-1")
	if !rt.HandleIncoming(payload) {
		t.Fatal("el mensaje legítimo original fue rechazado")
	}
	if rt.HandleIncoming(payload) {
		t.Fatal("AUDIT-C3: el mismo datagrama se entregó DOS veces (replay)")
	}
	// Un mensaje NUEVO (nuevo nonce → otro ciphertext) sí pasa.
	payload2 := craftRelayPayload(t, me, rogue, rogue.PubKeyX(), rogue.DID(), "legit-2")
	if !rt.HandleIncoming(payload2) {
		t.Fatal("un mensaje nuevo legítimo fue rechazado por el cache")
	}
}

// TestAuditFromDIDLegit — sanity: un mensaje honesto (FromDID = firmante)
// se entrega y llega por el conn del emisor.
func TestAuditFromDIDLegit(t *testing.T) {
	me := testID(t, "me")
	rogue := testID(t, "rogue")

	rt := NewRelayTransport(me, &fakeFaro{}, ACLIndex{
		rogue.DID(): {DID: rogue.DID(), PubKeyEd: rogue.PubKeyEd(), PubKeyX: rogue.PubKeyX()[:]},
	})
	payload := craftRelayPayload(t, me, rogue, rogue.PubKeyX(), rogue.DID(), "hola")
	if !rt.HandleIncoming(payload) {
		t.Fatal("mensaje legítimo rechazado")
	}
	conn, err := rt.Dial(context.Background(), rogue.DID())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := conn.Recv(ctx)
	if err != nil {
		t.Fatalf("no llegó el mensaje legítimo: %v", err)
	}
	if string(got) != "hola" {
		t.Fatalf("payload inesperado: %q", got)
	}
}

// TestRelayBinarioVP1 (0023 · VoIP) — un frame de voz VP1 con bytes
// inválidos como UTF-8 tiene que sobrevivir la ida y vuelta por el
// relay BYTE A BYTE. Antes del fix, json.Marshal reemplazaba esos
// bytes por U+FFFD y el audio llegaba destruido (Z3 imposible).
func TestRelayBinarioVP1(t *testing.T) {
	me := testID(t, "me")
	rogue := testID(t, "rogue")

	faro := &fakeFaro{}
	rtRogue := NewRelayTransport(rogue, faro, ACLIndex{
		me.DID(): {DID: me.DID(), PubKeyEd: me.PubKeyEd(), PubKeyX: me.PubKeyX()[:]},
	})
	connRogue, err := rtRogue.Dial(context.Background(), me.DID())
	if err != nil {
		t.Fatal(err)
	}

	rtMe := NewRelayTransport(me, &fakeFaro{}, ACLIndex{
		rogue.DID(): {DID: rogue.DID(), PubKeyEd: rogue.PubKeyEd(), PubKeyX: rogue.PubKeyX()[:]},
	})
	connMe, err := rtMe.Dial(context.Background(), rogue.DID())
	if err != nil {
		t.Fatal(err)
	}

	// frame VP1 con binario trucha: bytes que NO son UTF-8 válido
	frame := []byte{'V', 'P', '1', 0xFF, 0x80, 0xC0, 0xFE, 0x00, 0x7F, 0xAB, 0xCD, 0xEF}
	if utf8.Valid(frame) {
		t.Fatal("el frame de prueba debería tener bytes no-UTF8")
	}
	if err := connRogue.Send(frame); err != nil {
		t.Fatal(err)
	}
	if len(faro.msgs) != 1 {
		t.Fatalf("el faro no vio el datagrama: %d msgs", len(faro.msgs))
	}

	// extraer "kid|b64" como hace el kernel (RELAY target sender kid|b64|pad)
	fields := strings.Fields(faro.msgs[0])
	if len(fields) < 4 {
		t.Fatalf("datagrama relay mal formado: %q", faro.msgs[0])
	}
	encoded := fields[3]
	if i := strings.LastIndex(encoded, "|"); i >= 0 {
		encoded = encoded[:i] // padding al final
	}
	if !rtMe.HandleIncoming(encoded) {
		t.Fatal("el datagrama binario fue rechazado en el receptor")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	got, err := connMe.Recv(ctx)
	if err != nil {
		t.Fatalf("no llegó nada: %v", err)
	}
	if !bytes.Equal(got, frame) {
		t.Fatalf("frame corrupto por el relay:\n got  %x\n want %x", got, frame)
	}
}
