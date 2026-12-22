// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

// Package bus implementa el bus de eventos interno del xionia-kernel.
// Desacopla módulos entre sí: ningún paquete importa directamente a otro,
// solo publican y consumen eventos tipados.
//
// Garantías:
//   - Thread-safe: Publish y Subscribe son concurrentes.
//   - Los handlers se ejecutan en goroutines propias (no bloquean al publicador).
//   - Drain espera que todos los handlers en vuelo terminen antes de retornar.
package bus

import (
	"context"
	"sync"
)

// EventType identifica el tipo de evento del kernel.
type EventType string

const (
	EvFaroConnected      EventType = "faro.connected"
	EvFaroDisconnected   EventType = "faro.disconnected"
	EvSessionEstablished EventType = "session.established"
	EvSessionLost        EventType = "session.lost"
	EvMessageReceived    EventType = "message.received"
	EvRelayFallback      EventType = "transport.relay_fallback"
	EvDirectEstablished  EventType = "transport.direct_established"
	EvIdentityVerified   EventType = "identity.verified"
	EvACLUpdated         EventType = "acl.updated"
	EvKernelReady        EventType = "kernel.ready"
	EvKernelShutdown     EventType = "kernel.shutdown"
)

// Event es un evento del bus interno del kernel.
type Event struct {
	Type    EventType
	PeerDID string                 // DID involucrado (vacío si no aplica)
	Payload map[string]interface{} // Metadata adicional (nunca nil)
}

// Handler procesa un evento. No debe bloquear — se ejecuta en goroutine propia.
type Handler func(Event)

// Bus es el bus de eventos interno del kernel.
type Bus interface {
	// Publish emite un evento a todos los suscriptores de ese tipo
	// y a los suscriptores de todos los eventos (SubscribeAll).
	// No bloquea: cada handler corre en su propia goroutine.
	Publish(event Event)

	// Subscribe registra un handler para un tipo de evento específico.
	// Devuelve cancel para deregistrar el handler.
	Subscribe(eventType EventType, handler Handler) (cancel func())

	// SubscribeAll registra un handler para todos los eventos.
	SubscribeAll(handler Handler) (cancel func())

	// Drain espera que todos los handlers en vuelo terminen.
	// Respetar el contexto: si ctx expira antes, retorna ctx.Err().
	Drain(ctx context.Context) error
}

// subscription representa una suscripción activa.
type subscription struct {
	id      uint64
	handler Handler
}

// bus es la implementación interna de Bus.
type bus struct {
	mu      sync.RWMutex
	nextID  uint64
	subs    map[EventType][]*subscription // por tipo
	allSubs []*subscription               // SubscribeAll

	// FIX AUDIT: Drain marca la muerte del bus; Publish no agrega más
	// handlers (antes: wg.Add(1) con contador en 0 concurrente con
	// Drain→wg.Wait() — violación del contrato de WaitGroup, panic en
	// shutdown: kernel.Stop publica EvKernelShutdown y drena mientras
	// las read-loops pueden seguir publicando).
	draining bool

	// WaitGroup para rastrear handlers en vuelo (para Drain).
	wg sync.WaitGroup
}

// New crea un Bus listo para usar.
func New() Bus {
	return &bus{
		subs: make(map[EventType][]*subscription),
	}
}

func (b *bus) Subscribe(eventType EventType, handler Handler) (cancel func()) {
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	sub := &subscription{id: id, handler: handler}
	b.subs[eventType] = append(b.subs[eventType], sub)
	b.mu.Unlock()

	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		subs := b.subs[eventType]
		for i, s := range subs {
			if s.id == id {
				b.subs[eventType] = append(subs[:i], subs[i+1:]...)
				return
			}
		}
	}
}

func (b *bus) SubscribeAll(handler Handler) (cancel func()) {
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	sub := &subscription{id: id, handler: handler}
	b.allSubs = append(b.allSubs, sub)
	b.mu.Unlock()

	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		for i, s := range b.allSubs {
			if s.id == id {
				b.allSubs = append(b.allSubs[:i], b.allSubs[i+1:]...)
				return
			}
		}
	}
}

func (b *bus) Publish(event Event) {
	// Asegurar que Payload nunca sea nil (simplifica handlers).
	if event.Payload == nil {
		event.Payload = make(map[string]interface{})
	}

	// FIX AUDIT: Lock completo (era RLock): el chequeo de draining y
	// el wg.Add tienen que ser atómicos respecto del Drain que marca
	// draining y luego espera. Add con contador en 0 concurrente con
	// Wait es la violación que paniquea.
	b.mu.Lock()
	if b.draining {
		b.mu.Unlock()
		return // bus en teardown: el evento no se entrega
	}
	// Copiar handlers bajo lock para no bloquear al publicador.
	typed := make([]*subscription, len(b.subs[event.Type]))
	copy(typed, b.subs[event.Type])
	all := make([]*subscription, len(b.allSubs))
	copy(all, b.allSubs)
	b.wg.Add(len(typed) + len(all))
	b.mu.Unlock()

	// Ejecutar handlers en goroutines propias.
	for _, sub := range typed {
		go func(s *subscription) {
			defer b.wg.Done()
			defer func() { recover() }() // handler nunca tira abajo el kernel
			s.handler(event)
		}(sub)
	}
	for _, sub := range all {
		go func(s *subscription) {
			defer b.wg.Done()
			defer func() { recover() }()
			s.handler(event)
		}(sub)
	}
}

func (b *bus) Drain(ctx context.Context) error {
	// FIX AUDIT: marcar draining ANTES de esperar — Publish nuevo
	// no agrega más handlers, así Wait termina de verdad.
	b.mu.Lock()
	b.draining = true
	b.mu.Unlock()

	done := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
