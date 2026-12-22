// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Tests del ANTIFLUJO 0017: la inundación de kati nació de tres disparadores
// (routeWatcher cada 3 s, watchdog cada 20 s, faroListener) martillando
// Connect sin freno, cada uno con un socket nuevo y puerto efímero nuevo.
// Estos tests fijan el contrato nuevo: máximo un handshake por cooldown,
// socket vivo no re-handshakea, y el puerto local es estable entre
// reconexiones (la misma dirección a los ojos del faro).
package signaling

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
)

// faroFalso — servidor UDP que responde {"ack":"ok"} a cada handshake y
// cuenta cuántos recibió. Con cerrar el channel se apaga limpio.
type faroFalso struct {
	conn      *net.UDPConn
	recibidos atomic.Int64
	done      chan struct{}
}

func nuevoFaroFalso(t *testing.T) *faroFalso {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("faroFalso: %v", err)
	}
	f := &faroFalso{conn: conn, done: make(chan struct{})}
	go func() {
		buf := make([]byte, 1024)
		for {
			_, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case <-f.done:
				return
			default:
			}
			f.recibidos.Add(1)
			_, _ = conn.WriteToUDP([]byte(`{"ack":"ok"}`), from)
		}
	}()
	t.Cleanup(func() {
		close(f.done)
		_ = conn.Close()
	})
	return f
}

func idAntiflujo(t *testing.T) identity.Identity {
	t.Helper()
	id, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("identidad: %v", err)
	}
	return id
}

// La tormenta de reconexiones se frena en el borde del cliente: el primer
// intento es un handshake de verdad; los reintentos inmediatos caen todos
// en el cooldown con un error visible, sin tocar la red.
func TestAntiflujoCooldownFrenaLaTormenta(t *testing.T) {
	c := New(idAntiflujo(t), Config{
		Addr:            "192.0.2.1:54321", // TEST-NET-1: nunca enrutado
		DialTimeout:     50 * time.Millisecond,
		ConnectCooldown: time.Minute, // freno larguísimo para el test
	})
	defer c.Close()

	ctx := context.Background()
	err1 := c.Connect(ctx)
	if err1 == nil {
		t.Fatal("contra TEST-NET-1 el handshake no puede salir OK")
	}
	if strings.Contains(err1.Error(), "antiflujo") {
		t.Fatalf("el primer intento no es antiflujo, es handshake: %v", err1)
	}

	// cinco reconexiones inmediatas: ninguna llega a la red
	for i := 0; i < 5; i++ {
		err := c.Connect(ctx)
		if err == nil || !strings.Contains(err.Error(), "antiflujo") {
			t.Fatalf("reintento inmediato %d no frenado: %v", i, err)
		}
	}
}

// Un disparo espurio (routeWatcher con socket sano) NO re-handshakea:
// el Connect con socket vivo pasa por el passthrough y el faro no ve nada.
func TestAntiflujoSocketVivoNoRehandshakea(t *testing.T) {
	f := nuevoFaroFalso(t)
	c := New(idAntiflujo(t), Config{
		Addr:            f.conn.LocalAddr().String(),
		DialTimeout:     2 * time.Second,
		ConnectCooldown: time.Minute,
	})
	defer c.Close()

	ctx := context.Background()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("primer connect: %v", err)
	}
	if got := f.recibidos.Load(); got != 1 {
		t.Fatalf("handshakes tras el primer connect: %d, quiero 1", got)
	}

	// reconexión inmediata con el socket vivo: passthrough, cero handshakes
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("connect con socket vivo falló: %v", err)
	}
	if !c.Connected() {
		t.Fatal("el passthrough perdió la conexión viva")
	}
	if got := f.recibidos.Load(); got != 1 {
		t.Fatalf("el passthrough re-handshakeó: %d handshakes, quiero 1", got)
	}
}

// El puerto local es estable entre reconexiones: misma dirección a los
// ojos del faro y del NAT. El rebind efímero era el que fabricaba
// "direcciones nuevas" del mismo nodo.
func TestAntiflujoPuertoLocalEstable(t *testing.T) {
	f := nuevoFaroFalso(t)
	c := New(idAntiflujo(t), Config{
		Addr:            f.conn.LocalAddr().String(),
		DialTimeout:     2 * time.Second,
		ConnectCooldown: time.Millisecond,
	})
	defer c.Close()

	ctx := context.Background()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("primer connect: %v", err)
	}
	p1 := c.lastLocalPort

	c.Close()
	time.Sleep(5 * time.Millisecond) // pasar el cooldown de 1 ms

	if err := c.Connect(ctx); err != nil {
		t.Fatalf("reconnect tras Close: %v", err)
	}
	if c.lastLocalPort != p1 {
		t.Fatalf("el puerto local cambió (%d → %d): cada reconexión fabrica una dirección nueva", p1, c.lastLocalPort)
	}
}
