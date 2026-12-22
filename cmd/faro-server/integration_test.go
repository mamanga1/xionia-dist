// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/signaling"
)

// TestGateDID_HandshakeRoundTrip levanta un Faro real en un puerto
// aleatorio y verifica que el signaling completa el handshake Gate DID.
func TestGateDID_HandshakeRoundTrip(t *testing.T) {
	// Crear identidad de prueba
	id, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	// Encontrar puerto libre
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("buscando puerto libre: %v", err)
	}
	port := ln.LocalAddr().(*net.UDPAddr).Port
	ln.Close()

	// Levantar Faro en ese puerto
	cfg := Config{
		UDPPort:  fmt.Sprintf("%d", port),
		WSSPort:  "0",
		TTL:      90 * time.Second,
		MaxNodes: 100,
		Debug:    true,
	}
	f := newFaro(cfg)

	faroReady := make(chan struct{})
	go func() {
		addr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("0.0.0.0:%d", port))
		conn, err := net.ListenUDP("udp4", addr)
		if err != nil {
			t.Errorf("listen UDP: %v", err)
			return
		}
		f.udpConnsMu.Lock()
		f.udpConns[fmt.Sprintf("%d", port)] = conn
		f.udpConnsMu.Unlock()
		close(faroReady)

		buf := make([]byte, 65536)
		for {
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			f.handleUDP(conn, data, from)
		}
	}()

	// Esperar que el Faro esté listo
	select {
	case <-faroReady:
	case <-time.After(2 * time.Second):
		t.Fatal("Faro no arrancó en 2s")
	}
	time.Sleep(10 * time.Millisecond)

	// Conectar con el signaling
	client := signaling.New(id, signaling.Config{
		Addr:        fmt.Sprintf("127.0.0.1:%d", port),
		DialTimeout: 3 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()

	if !client.Connected() {
		t.Fatal("Connected() debe ser true después de Connect exitoso")
	}

	t.Logf("Gate DID handshake OK — DID: %s", id.DID()[:20])
}

// TestGateDID_AnnounceAfterHandshake verifica que después del handshake
// el nodo puede enviar ANNOUNCE y el Faro lo registra.
func TestGateDID_AnnounceAfterHandshake(t *testing.T) {
	id, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	ln, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	port := ln.LocalAddr().(*net.UDPAddr).Port
	ln.Close()

	cfg := Config{
		UDPPort:  fmt.Sprintf("%d", port),
		WSSPort:  "0",
		TTL:      90 * time.Second,
		MaxNodes: 100,
		Debug:    true,
	}
	f := newFaro(cfg)

	go func() {
		addr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("0.0.0.0:%d", port))
		conn, _ := net.ListenUDP("udp4", addr)
		f.udpConnsMu.Lock()
		f.udpConns[fmt.Sprintf("%d", port)] = conn
		f.udpConnsMu.Unlock()
		buf := make([]byte, 65536)
		for {
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			f.handleUDP(conn, data, from)
		}
	}()
	time.Sleep(50 * time.Millisecond)

	client := signaling.New(id, signaling.Config{
		Addr:        fmt.Sprintf("127.0.0.1:%d", port),
		DialTimeout: 3 * time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()

	// Enviar ANNOUNCE
	ts := time.Now().Unix()
	sig := id.Sign([]byte(fmt.Sprintf("%d", ts)))
	announce := fmt.Sprintf("ANNOUNCE %s %d %x", id.DID(), ts, sig[:8])
	if err := client.Send(announce); err != nil {
		t.Fatalf("Send ANNOUNCE: %v", err)
	}

	// Esperar ACK_IP
	recvCtx, recvCancel := context.WithTimeout(ctx, 2*time.Second)
	defer recvCancel()

	msg, err := client.Recv(recvCtx)
	if err != nil {
		t.Fatalf("Recv ACK_IP: %v", err)
	}
	if !strings.HasPrefix(msg, "ACK_IP") {
		t.Errorf("esperaba ACK_IP, got: %s", msg)
	}

	// Verificar que el Faro registró el nodo
	_, registered := f.registry.Get(id.DID())
	if !registered {
		t.Error("Faro debe haber registrado el nodo después del ANNOUNCE")
	}

	t.Logf("ANNOUNCE + ACK_IP OK — nodo registrado en Faro")
}

// TestGateDID_InvalidSignatureRejected verifica que el Faro rechaza
// handshakes con firma inválida.
func TestGateDID_InvalidSignatureRejected(t *testing.T) {
	id, _ := identity.LoadOrCreate(t.TempDir())

	ln, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	port := ln.LocalAddr().(*net.UDPAddr).Port
	ln.Close()

	cfg := Config{
		UDPPort:  fmt.Sprintf("%d", port),
		TTL:      90 * time.Second,
		MaxNodes: 100,
		Debug:    true,
	}
	f := newFaro(cfg)

	go func() {
		addr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("0.0.0.0:%d", port))
		conn, _ := net.ListenUDP("udp4", addr)
		f.udpConnsMu.Lock()
		f.udpConns[fmt.Sprintf("%d", port)] = conn
		f.udpConnsMu.Unlock()
		buf := make([]byte, 65536)
		for {
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			f.handleUDP(conn, data, from)
		}
	}()
	time.Sleep(50 * time.Millisecond)

	// Mandar handshake con firma basura directamente
	conn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	defer conn.Close()

	faroAddr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	badHandshake := []byte(fmt.Sprintf(
		`{"did":"%s","pub":"badpub","ts":%d,"nonce":"abc123","sig":"invalida=="}`,
		id.DID(), time.Now().Unix(),
	))
	conn.WriteToUDP(badHandshake, faroAddr)

	// El Faro no debe registrar este nodo
	time.Sleep(100 * time.Millisecond)
	_, registered := f.registry.Get(id.DID())
	if registered {
		t.Error("Faro no debe registrar nodo con handshake inválido")
	}

	t.Log("Handshake invalido rechazado correctamente")
}
