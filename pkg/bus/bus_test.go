// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

package bus_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/bus"
)

func TestPublishSubscribe(t *testing.T) {
	b := bus.New()

	var received atomic.Int32
	cancel := b.Subscribe(bus.EvFaroConnected, func(e bus.Event) {
		received.Add(1)
	})
	defer cancel()

	b.Publish(bus.Event{Type: bus.EvFaroConnected})
	b.Publish(bus.Event{Type: bus.EvFaroConnected})

	ctx, cancelCtx := context.WithTimeout(context.Background(), time.Second)
	defer cancelCtx()
	if err := b.Drain(ctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	if got := received.Load(); got != 2 {
		t.Errorf("esperaba 2 eventos, recibí %d", got)
	}
}

func TestSubscribeAll(t *testing.T) {
	b := bus.New()

	var received atomic.Int32
	cancel := b.SubscribeAll(func(e bus.Event) {
		received.Add(1)
	})
	defer cancel()

	b.Publish(bus.Event{Type: bus.EvFaroConnected})
	b.Publish(bus.Event{Type: bus.EvSessionEstablished, PeerDID: "did:maia:abc"})
	b.Publish(bus.Event{Type: bus.EvMessageReceived})

	ctx, cancelCtx := context.WithTimeout(context.Background(), time.Second)
	defer cancelCtx()
	b.Drain(ctx)

	if got := received.Load(); got != 3 {
		t.Errorf("esperaba 3 eventos, recibí %d", got)
	}
}

func TestCancel(t *testing.T) {
	b := bus.New()

	var received atomic.Int32
	cancel := b.Subscribe(bus.EvFaroConnected, func(e bus.Event) {
		received.Add(1)
	})

	b.Publish(bus.Event{Type: bus.EvFaroConnected})
	ctx, cancelCtx := context.WithTimeout(context.Background(), time.Second)
	defer cancelCtx()
	b.Drain(ctx)

	// Cancelar y publicar de nuevo — no debe recibir
	cancel()
	b.Publish(bus.Event{Type: bus.EvFaroConnected})
	b.Drain(ctx)

	if got := received.Load(); got != 1 {
		t.Errorf("esperaba 1 evento (antes del cancel), recibí %d", got)
	}
}

func TestPayloadNeverNil(t *testing.T) {
	b := bus.New()

	cancel := b.Subscribe(bus.EvACLUpdated, func(e bus.Event) {
		if e.Payload == nil {
			t.Error("Payload no debe ser nil")
		}
	})
	defer cancel()

	// Publicar sin Payload explícito
	b.Publish(bus.Event{Type: bus.EvACLUpdated})

	ctx, cancelCtx := context.WithTimeout(context.Background(), time.Second)
	defer cancelCtx()
	b.Drain(ctx)
}

func TestConcurrentPublish(t *testing.T) {
	b := bus.New()

	const goroutines = 50
	const eventsEach = 100

	var received atomic.Int64
	cancel := b.Subscribe(bus.EvMessageReceived, func(e bus.Event) {
		received.Add(1)
	})
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < eventsEach; j++ {
				b.Publish(bus.Event{Type: bus.EvMessageReceived})
			}
		}()
	}
	wg.Wait()

	ctx, cancelCtx := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelCtx()
	b.Drain(ctx)

	expected := int64(goroutines * eventsEach)
	if got := received.Load(); got != expected {
		t.Errorf("esperaba %d eventos, recibí %d", expected, got)
	}
}

func TestHandlerPanicNoKillBus(t *testing.T) {
	b := bus.New()

	// Handler que hace panic — no debe tirar abajo el test
	cancel := b.Subscribe(bus.EvKernelReady, func(e bus.Event) {
		panic("handler intencional")
	})
	defer cancel()

	var ok atomic.Bool
	cancel2 := b.Subscribe(bus.EvKernelReady, func(e bus.Event) {
		ok.Store(true)
	})
	defer cancel2()

	b.Publish(bus.Event{Type: bus.EvKernelReady})

	ctx, cancelCtx := context.WithTimeout(context.Background(), time.Second)
	defer cancelCtx()
	b.Drain(ctx)

	if !ok.Load() {
		t.Error("el segundo handler no se ejecutó después del panic del primero")
	}
}

func TestDrainTimeout(t *testing.T) {
	b := bus.New()

	b.Subscribe(bus.EvKernelShutdown, func(e bus.Event) {
		time.Sleep(500 * time.Millisecond) // handler lento
	})

	b.Publish(bus.Event{Type: bus.EvKernelShutdown})

	// Contexto muy corto — debe retornar error
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	err := b.Drain(ctx)
	if err == nil {
		t.Error("esperaba error de timeout en Drain")
	}
}
