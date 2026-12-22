// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Tests de regresión de la auditoría 9.2.1 — Gate del faro.
// AUDIT-C6: "ok" fantasma al llegar al cupo de nodos.
// AUDIT-M6: replay concurrente del mismo handshake.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/mr-tron/base58"
)

func gateHS(t *testing.T, name string) ([]byte, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB58 := base58.Encode(pub)
	did := "did:maia:" + pubB58
	nonce := name + "-nonce-1"
	ts := time.Now().Unix()
	msg := fmt.Sprintf("%s|%d|%s", did, ts, nonce)
	sig := ed25519.Sign(priv, []byte(msg))
	hs := gateHandshake{
		DID:   did,
		Pub:   pubB58,
		TS:    ts,
		Nonce: nonce,
		Sig:   base64.StdEncoding.EncodeToString(sig),
	}
	b, _ := json.Marshal(hs)
	return b, did
}

// TestGateCapRejectsExplicit — con el mapa lleno, Verify devolvía (did, nil)
// SIN haber insertado: el nodo recibía ack ok y quedaba zombie (todo su
// tráfico descartado en silencio). Ahora: error explícito.
func TestGateCapRejectsExplicit(t *testing.T) {
	g := newGate(2, time.Hour)

	hs1, did1 := gateHS(t, "n1")
	if _, err := g.Verify(hs1, "1.1.1.1:1000", "udp"); err != nil {
		t.Fatalf("nodo 1 legítimo rechazado: %v", err)
	}
	hs2, _ := gateHS(t, "n2")
	if _, err := g.Verify(hs2, "2.2.2.2:2000", "udp"); err != nil {
		t.Fatalf("nodo 2 legítimo rechazado: %v", err)
	}

	// Cap=2 alcanzado: el tercero debe recibir ERROR, no un ok fantasma.
	hs3, _ := gateHS(t, "n3")
	did, err := g.Verify(hs3, "3.3.3.3:3000", "udp")
	if err == nil {
		t.Fatalf("AUDIT-C6: cupo lleno y Verify devolvió éxito fantasma (did=%s) — el nodo quedaría zombie", did)
	}
	// Y el tercero NO quedó autorizado.
	if _, ok := g.IsAllowed("3.3.3.3:3000"); ok {
		t.Fatal("AUDIT-C6: el nodo rechazado quedó autorizado igual")
	}
	_ = did1
}

// TestGateNonceConcurrent — dos copias simultáneas del mismo handshake:
// el chequeo de nonce era check-then-act (RLock → firma → Lock), ambas
// pasaban. Ahora exactamente una gana.
func TestGateNonceConcurrent(t *testing.T) {
	g := newGate(100, time.Hour)
	hs, _ := gateHS(t, "replay")

	var wg sync.WaitGroup
	results := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, results[i] = g.Verify(hs, fmt.Sprintf("9.9.9.%d:9999", i+1), "udp")
		}(i)
	}
	wg.Wait()

	okCount := 0
	for _, err := range results {
		if err == nil {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("AUDIT-M6: mismo handshake verificado %d veces (esperado: exactamente 1)", okCount)
	}
}

// TestGateRebindReemplaza — CASAMENTERO: el resume de Android cambia el
// puerto NAT. El mismo DID+IP con puerto nuevo REEMPLAZA su entrada vieja:
// reconexión infinita, cero rechazos, cero puertos zombis.
func TestGateRebindReemplaza(t *testing.T) {
	g := newGate(1000, time.Hour)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB58 := base58.Encode(pub)
	did := "did:maia:" + pubB58
	mkHS := func(seq int) []byte {
		nonce := fmt.Sprintf("rebind-nonce-%d", seq)
		ts := time.Now().Unix()
		msg := fmt.Sprintf("%s|%d|%s", did, ts, nonce)
		sig := ed25519.Sign(priv, []byte(msg))
		b, _ := json.Marshal(gateHandshake{
			DID: did, Pub: pubB58, TS: ts, Nonce: nonce,
			Sig: base64.StdEncoding.EncodeToString(sig),
		})
		return b
	}

	for i := 0; i < 50; i++ {
		// ANTIFLUJO 0017 (fix del test de 0016): la muralla anti-flood
		// de la auditoría (MaxHandshakesPerMinute=10 por IP) frenaría
		// la tanda en el rebind 10. Este test prueba la PURGA de
		// rebinds, no la muralla: se resetea la ventana rate por
		// tandas de 8 para no dormir al test ni tocar la muralla.
		if i%8 == 0 && i > 0 {
			g.rateMu.Lock()
			g.rateCounts = make(map[string]int)
			g.rateMu.Unlock()
		}
		addr := fmt.Sprintf("10.0.0.7:%d", 40000+i)
		if _, err := g.Verify(mkHS(i), addr, "udp"); err != nil {
			t.Fatalf("rebind %d rechazado (casamentero roto): %v", i, err)
		}
		if _, ok := g.IsAllowed(addr); !ok {
			t.Fatalf("rebind %d: el puerto nuevo no quedó autorizado", i)
		}
		if i > 0 {
			vieja := fmt.Sprintf("10.0.0.7:%d", 40000+i-1)
			if _, ok := g.IsAllowed(vieja); ok {
				t.Fatalf("rebind %d: el puerto viejo %s sigue vivo (zombi)", i, vieja)
			}
		}
	}
}

// TestGateWSSSobreviveRebindUDP — el resume del teléfono (rebind UDP) no
// puede matar la sesión WSS viva: la purga de rebinds no cruza de red.
func TestGateWSSSobreviveRebindUDP(t *testing.T) {
	g := newGate(1000, time.Hour)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB58 := base58.Encode(pub)
	did := "did:maia:" + pubB58
	mkHS := func(seq int) []byte {
		nonce := fmt.Sprintf("red-nonce-%d", seq)
		ts := time.Now().Unix()
		msg := fmt.Sprintf("%s|%d|%s", did, ts, nonce)
		sig := ed25519.Sign(priv, []byte(msg))
		b, _ := json.Marshal(gateHandshake{
			DID: did, Pub: pubB58, TS: ts, Nonce: nonce,
			Sig: base64.StdEncoding.EncodeToString(sig),
		})
		return b
	}

	if _, err := g.Verify(mkHS(0), "10.0.0.9:1111", "udp"); err != nil {
		t.Fatalf("udp inicial rechazada: %v", err)
	}
	if _, err := g.Verify(mkHS(1), "10.0.0.9:2222", "wss"); err != nil {
		t.Fatalf("wss rechazado con udp vivo: %v", err)
	}
	if _, err := g.Verify(mkHS(2), "10.0.0.9:3333", "udp"); err != nil {
		t.Fatalf("rebind udp rechazado: %v", err)
	}
	if _, ok := g.IsAllowed("10.0.0.9:1111"); ok {
		t.Fatal("la entrada udp vieja sigue viva (el rebind no la purgó)")
	}
	if _, ok := g.IsAllowed("10.0.0.9:2222"); !ok {
		t.Fatal("el wss vivo murió por un rebind udp (la purga cruzó de red)")
	}
	if _, ok := g.IsAllowed("10.0.0.9:3333"); !ok {
		t.Fatal("la udp nueva no quedó autorizada")
	}
}
