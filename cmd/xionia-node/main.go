// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
// Use of this source code is governed by the GNU AGPL-3.0-only
// license that can be found in the LICENSE file at the root of this repo.

// xionia-node es el daemon CLI que envuelve pkg/kernel para correr como
// nodo headless en servidores Linux.
//
// Uso:
//
//	xionia-node [flags]
//
// Flags:
//
//	-faro     Dirección del Faro (default: 190.220.45.26:54321)
//	-data     Directorio de datos (default: ~/.xion)
//	-debug    Activar logs verbosos
//	-insecure Deshabilitar verificación TLS (solo desarrollo)
//	-version  Mostrar versión y salir
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/bus"
	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/kernel"
	"github.com/mamanga1/xionia-kernel/pkg/signaling"
)

// Variables inyectadas por ldflags en build.sh
var (
	buildVersion = "dev"
	buildCommit  = "unknown"
	buildTime    = "unknown"
)

func main() {
	// ── Flags ─────────────────────────────────────────────────
	faroAddr := flag.String("faro", "190.220.45.26:54321", "Dirección del Faro (host:port)")
	dataDir := flag.String("data", defaultDataDir(), "Directorio de datos del nodo")
	debug := flag.Bool("debug", false, "Activar logs verbosos")
	insecure := flag.Bool("insecure", false, "Deshabilitar verificación TLS (solo desarrollo)")
	version := flag.Bool("version", false, "Mostrar versión y salir")
	flag.Parse()

	if *version {
		fmt.Printf("xionia-node %s (%s) built %s\n", buildVersion, buildCommit, buildTime)
		os.Exit(0)
	}

	// ── Banner ────────────────────────────────────────────────
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Printf(" XIONIA NODE %s (%s)\n", buildVersion, buildCommit)
	fmt.Println(" Kernel de Red Soberano — Fase 2")
	fmt.Printf(" Faro:   %s\n", *faroAddr)
	fmt.Printf(" Data:   %s\n", *dataDir)
	fmt.Printf(" Debug:  %v\n", *debug)
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

	// ── Cargar identidad (para mostrar DID antes de Start) ────
	id, err := identity.LoadOrCreate(*dataDir)
	if err != nil {
		fatalf("cargando identidad: %v", err)
	}
	fmt.Printf(" DID:    %s\n", id.DID())
	fmt.Printf(" PubEd:  %s\n", hex.EncodeToString(id.PubKeyEd()))
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println()
	fmt.Println(" Para agregar este nodo a otro peer:")
	fmt.Printf(" acl import %s %s %s\n",
		id.DID(),
		hex.EncodeToString(id.PubKeyEd()),
		hex.EncodeToString(id.PubKeyX()[:]),
	)
	fmt.Println()

	// ── Signaling client ──────────────────────────────────────
	sigClient := signaling.New(id, signaling.Config{
		Addr:       *faroAddr,
		InsecureWS: *insecure,
	})

	// ── Kernel ────────────────────────────────────────────────
	cfg := kernel.Config{
		FaroAddr:         *faroAddr,
		DataDir:          *dataDir,
		InsecureWS:       *insecure,
		DebugMode:        *debug,
		AnnounceInterval: 10 * time.Second,
		WatchdogInterval: 20 * time.Second,
	}
	k := kernel.New(cfg, sigClient)

	// Handler de mensajes entrantes
	k.OnMessage(func(peerDID string, payload []byte) {
		fmt.Printf("[MSG] %s: %s\n", truncDID(peerDID), string(payload))
	})

	// Suscribir a eventos del bus para logging
	k.Bus().Subscribe(bus.EvFaroConnected, func(e bus.Event) {
		fmt.Printf("[NET] Conectado al Faro %s\n", *faroAddr)
	})
	k.Bus().Subscribe(bus.EvFaroDisconnected, func(e bus.Event) {
		fmt.Println("[NET] Faro desconectado — reconectando...")
	})
	k.Bus().Subscribe(bus.EvDirectEstablished, func(e bus.Event) {
		fmt.Printf("[XTP] Sesión directa con %s (Noise IK)\n", truncDID(e.PeerDID))
	})
	k.Bus().Subscribe(bus.EvSessionLost, func(e bus.Event) {
		fmt.Printf("[XTP] Sesión perdida con %s\n", truncDID(e.PeerDID))
	})
	k.Bus().Subscribe(bus.EvRelayFallback, func(e bus.Event) {
		fmt.Printf("[XTP] Relay fallback con %s\n", truncDID(e.PeerDID))
	})

	// ── Start ─────────────────────────────────────────────────
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := k.Start(ctx); err != nil {
		fatalf("iniciando kernel: %v", err)
	}
	fmt.Println("[OK] Kernel iniciado. Ctrl+C para detener.")

	// ── Stats periódicas (cada 60s en modo debug) ─────────────
	if *debug {
		go func() {
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s := k.Stats()
					fmt.Printf("[STATS] sessions=%d relay=%v uptime=%.0fs\n",
						s.ActiveSessions, s.Transport.RelayConns, s.UptimeSeconds)
				}
			}
		}()
	}

	// ── Shutdown graceful ─────────────────────────────────────
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh

	fmt.Println("\n[STOP] Apagando nodo...")
	cancel()

	stopDone := make(chan struct{})
	go func() {
		k.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
		fmt.Println("[STOP] Nodo apagado limpiamente.")
	case <-time.After(5 * time.Second):
		fmt.Println("[STOP] Timeout — salida forzada.")
	}
}

// ============================================================
// helpers
// ============================================================

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".xion"
	}
	return filepath.Join(home, ".xion")
}

func truncDID(did string) string {
	if len(did) > 20 {
		return did[:10] + "..." + did[len(did)-6:]
	}
	return did
}

func fatalf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "[ERROR] "+format+"\n", args...)
	os.Exit(1)
}
