// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.
//
// Commercial use, SaaS deployment, or resale without a commercial license
// agreement is strictly prohibited. Contact Fernando Martin Lopez for licensing.

// Package transport define las interfaces y tipos del sistema de transporte
// de xionia-kernel.
//
// Jerarquía:
//
//	Manager (orquesta)
//	├── DirectTransport  → UDP hole punching + Noise IK (pkg/session)
//	└── RelayTransport   → fallback vía Faro (relay cifrado X25519 estático)
//
// La capa de aplicación (pkg/kernel) solo ve Manager — nunca sabe si el
// paquete viajó por UDP directo o por relay.
package transport

import (
	"context"
	"net"
	"time"
)

// ============================================================
// Conn
// ============================================================

// Conn representa una conexión activa con un peer.
// Es thread-safe. El cifrado Noise IK ya está aplicado — el llamador
// recibe y envía plaintext.
type Conn interface {
	// Send envía payload al peer (ya cifrado internamente).
	Send(payload []byte) error

	// Recv bloquea hasta recibir payload o que ctx expire.
	Recv(ctx context.Context) ([]byte, error)

	// PeerDID devuelve el DID del peer remoto.
	PeerDID() string

	// LocalAddr devuelve la dirección local del socket.
	LocalAddr() net.Addr

	// RemoteAddr devuelve la dirección del peer (puede cambiar en roaming).
	RemoteAddr() net.Addr

	// Kind devuelve el tipo de transporte: "direct" o "relay".
	Kind() string

	// RTT devuelve la latencia estimada del último keepalive.
	// Devuelve 0 si no hay medición disponible.
	RTT() time.Duration

	// Close cierra la conexión limpiamente.
	Close() error
}

// ============================================================
// Transport
// ============================================================

// Transport es la interfaz de un medio de transporte concreto.
// Implementaciones: DirectTransport, RelayTransport.
type Transport interface {
	// Name identifica el tipo: "direct", "relay".
	Name() string

	// Dial intenta establecer una Conn con el peer identificado por peerDID.
	Dial(ctx context.Context, peerDID string) (Conn, error)

	// Close cierra el transporte y todas sus conexiones activas.
	Close() error
}

// ============================================================
// Manager
// ============================================================

// MessageHandler es el callback de mensajes entrantes.
// Se llama desde goroutines internas — debe ser rápido o despachar a canal propio.
type MessageHandler func(peerDID string, payload []byte)

// Manager orquesta múltiples transportes y elige el mejor para cada peer.
// Es el punto de entrada principal para pkg/kernel.
type Manager interface {
	// Send envía payload al peer usando el mejor transporte disponible.
	// Devuelve el kind del transporte usado ("direct", "relay").
	Send(ctx context.Context, peerDID string, payload []byte) (kind string, err error)

	// OnMessage registra el handler de mensajes entrantes.
	// Solo puede llamarse antes de Start.
	OnMessage(handler MessageHandler)

	// Start arranca el Manager: escucha conexiones entrantes y conecta al Faro.
	Start(ctx context.Context) error

	// UpdateACL actualiza el índice de peers autorizados.
	UpdateACL(acl ACLIndex)

	// Stats devuelve métricas del manager.
	Stats() ManagerStats

	// Close cierra todos los transportes y conexiones activas.
	Close() error
}

// ============================================================
// Tipos de datos compartidos
// ============================================================

// ACLIndex es el índice de peers autorizados (DID → claves).
type ACLIndex map[string]PeerKeys

// PeerKeys contiene las claves públicas de un peer (del ACL).
type PeerKeys struct {
	DID      string
	PubKeyEd []byte // Ed25519 — verificación de firma
	PubKeyX  []byte // X25519 — Noise IK handshake
}

// ManagerStats métricas del TransportManager.
type ManagerStats struct {
	DirectConns     int    `json:"direct_conns"`
	RelayConns      int    `json:"relay_conns"`
	BytesSent       uint64 `json:"bytes_sent"`
	BytesReceived   uint64 `json:"bytes_received"`
	HolePunchOK     uint64 `json:"hole_punch_ok"`
	HolePunchFailed uint64 `json:"hole_punch_failed"`
}
