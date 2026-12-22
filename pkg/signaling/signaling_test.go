// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

package signaling_test

import (
	"context"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/signaling"
)

// ============================================================
// helpers
// ============================================================

func makeID(t *testing.T) identity.Identity {
	t.Helper()
	id, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("makeID: %v", err)
	}
	return id
}

// ============================================================
// Tests de Config
// ============================================================

func TestConfig_Defaults(t *testing.T) {
	id := makeID(t)

	// Config vacía — New no debe paniquear y debe aplicar defaults
	c := signaling.New(id, signaling.Config{Addr: "192.0.2.1"})
	if c == nil {
		t.Fatal("New retornó nil")
	}
}

// ============================================================
// Tests de estado inicial
// ============================================================

func TestClient_NotConnectedInitially(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{Addr: "192.0.2.1:54321"})

	if c.Connected() {
		t.Error("Connected() debe ser false antes de Connect()")
	}
}

func TestClient_SendBeforeConnect(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{Addr: "192.0.2.1:54321"})

	err := c.Send("ANNOUNCE test")
	if err == nil {
		t.Error("Send antes de Connect debe retornar error")
	}
}

func TestClient_RecvBeforeConnect(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{Addr: "192.0.2.1:54321"})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := c.Recv(ctx)
	if err == nil {
		t.Error("Recv antes de Connect debe retornar error")
	}
}

// ============================================================
// Tests de Connect con host inalcanzable
// ============================================================

func TestClient_ConnectUnreachable(t *testing.T) {
	id := makeID(t)
	// 192.0.2.x es el rango TEST-NET-1 (RFC 5737) — nunca enrutado
	c := signaling.New(id, signaling.Config{
		Addr:        "192.0.2.1:54321",
		DialTimeout: 100 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := c.Connect(ctx)
	if err == nil {
		t.Error("Connect a host inalcanzable debe retornar error")
	}
	if c.Connected() {
		t.Error("Connected() debe ser false después de Connect fallido")
	}
}

func TestClient_ConnectUnreachable_SendFails(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{
		Addr:        "192.0.2.1:54321",
		DialTimeout: 100 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	c.Connect(ctx) // va a fallar

	if err := c.Send("ANNOUNCE test"); err == nil {
		t.Error("Send después de Connect fallido debe retornar error")
	}
}

// ============================================================
// Tests de Close
// ============================================================

func TestClient_CloseBeforeConnect(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{Addr: "192.0.2.1:54321"})

	// Close antes de Connect no debe paniquear
	if err := c.Close(); err != nil {
		t.Errorf("Close antes de Connect: %v", err)
	}
}

func TestClient_CloseIdempotent(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{Addr: "192.0.2.1:54321"})

	// Múltiples Close no deben paniquear
	c.Close()
	c.Close()
	c.Close()
}

func TestClient_ConnectedFalseAfterClose(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{
		Addr:        "192.0.2.1:54321",
		DialTimeout: 50 * time.Millisecond,
	})

	// Intentar conectar (va a fallar), después Close
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	c.Connect(ctx)
	c.Close()

	if c.Connected() {
		t.Error("Connected() debe ser false después de Close")
	}
}

// ============================================================
// Tests de extractHost (indirecto vía Config.Addr)
// ============================================================

func TestClient_AddrFormats(t *testing.T) {
	id := makeID(t)

	cases := []struct {
		addr string
	}{
		{"192.0.2.1"},         // sin puerto
		{"192.0.2.1:54321"},   // con puerto
		{"192.0.2.1:443"},     // puerto 443
		{"faro.xionia:54321"}, // hostname
	}

	for _, tc := range cases {
		c := signaling.New(id, signaling.Config{
			Addr:        tc.addr,
			DialTimeout: 50 * time.Millisecond,
		})
		// New no debe paniquear con ningún formato de addr
		if c == nil {
			t.Errorf("New(%q) retornó nil", tc.addr)
		}
		c.Close()
	}
}

// ============================================================
// Tests de contexto cancelado
// ============================================================

func TestClient_ConnectCancelledContext(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{
		Addr:        "192.0.2.1:54321",
		DialTimeout: 5 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelar inmediatamente

	// Con ctx ya cancelado, Connect debe retornar rápido
	start := time.Now()
	c.Connect(ctx)
	elapsed := time.Since(start)

	// No debe tardar más de 1s (el DialTimeout es 5s pero ctx ya expiró)
	if elapsed > time.Second {
		t.Errorf("Connect con ctx cancelado tardó %v, esperaba < 1s", elapsed)
	}
}

func TestClient_RecvCancelledContext(t *testing.T) {
	id := makeID(t)
	c := signaling.New(id, signaling.Config{Addr: "192.0.2.1:54321"})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := c.Recv(ctx)
	if err == nil {
		t.Error("Recv con ctx cancelado debe retornar error")
	}
}
