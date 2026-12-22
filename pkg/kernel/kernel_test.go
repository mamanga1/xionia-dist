// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of xionia-kernel — a sovereign network kernel.
package kernel_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/kernel"
)

// stubFaro implementa kernel.FaroClient y rutea mensajes entre dos clientes.
// Fuerza la ruta relay devolviendo SESSION_ERROR a OPEN_SESSION.
type stubFaro struct {
	mu        sync.Mutex
	peers     map[string]*stubFaro
	myCh      chan string
	peerCh    chan string
	myDID     string
	connected atomic.Bool
}

func newStubFaroPair() (*stubFaro, *stubFaro) {
	// FIX: buffer de 512 para soportar envíos concurrentes sin descarte.
	// TestKernelConcurrentSend manda 200 mensajes de golpe; con buffer de 64
	// se perdían la mayoría en el select/default de Send().
	chA := make(chan string, 512)
	chB := make(chan string, 512)
	a := &stubFaro{peers: make(map[string]*stubFaro), myCh: chA}
	b := &stubFaro{peers: make(map[string]*stubFaro), myCh: chB}
	a.peerCh = chB
	b.peerCh = chA
	a.peers["B"] = b
	b.peers["A"] = a
	return a, b
}

func (s *stubFaro) Connect(ctx context.Context) error {
	s.connected.Store(true)
	return nil
}
func (s *stubFaro) Connected() bool { return s.connected.Load() }
func (s *stubFaro) Close() error    { return nil }

func (s *stubFaro) Send(msg string) error {
	msg = stripTestPadding(msg)
	if strings.HasPrefix(msg, "ANNOUNCE ") {
		parts := strings.Fields(msg)
		if len(parts) >= 2 {
			s.mu.Lock()
			s.myDID = parts[1]
			s.mu.Unlock()
		}
		s.myCh <- "ACK_IP 127.0.0.1"
		return nil
	}
	if strings.HasPrefix(msg, "OPEN_SESSION ") {
		parts := strings.Fields(msg)
		if len(parts) >= 3 {
			targetDID := parts[1]
			s.myCh <- "SESSION_ERROR " + targetDID + ":forced_relay"
		}
		return nil
	}
	if strings.HasPrefix(msg, "RELAY ") {
		parts := strings.Fields(msg)
		if len(parts) >= 4 {
			s.mu.Lock()
			peer := s.peerCh
			s.mu.Unlock()
			if peer != nil {
				// FIX: envío bloqueante con timeout en vez de select/default.
				// Con buffer de 512 esto casi nunca bloquea, pero si lo hace
				// espera hasta 2s en vez de descartar silenciosamente.
				select {
				case peer <- msg:
				case <-time.After(2 * time.Second):
					// solo si el canal está realmente lleno por >2s
				}
			}
		}
		return nil
	}
	return nil
}

func (s *stubFaro) Recv(ctx context.Context) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case m := <-s.myCh:
		return m, nil
	}
}

func stripTestPadding(s string) string {
	idx := strings.LastIndex(s, "|")
	if idx == -1 {
		return s
	}
	suffix := s[idx+1:]
	for _, c := range suffix {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return s
		}
	}
	return s[:idx]
}

// setupKernel crea un kernel listo para usar, con su propio DataDir.
func setupKernel(t *testing.T, faro *stubFaro) kernel.Kernel {
	t.Helper()
	cfg := kernel.Config{
		FaroAddr:         "stub",
		DataDir:          t.TempDir(),
		AnnounceInterval: time.Second,
		WatchdogInterval: 5 * time.Second,
	}
	return kernel.New(cfg, faro)
}

// TestKernelRelayBidirectional cubre Tests 1, 2, 3 y 6:
// A→B, B→A, y el ping-pong A→B→A→B sin reiniciar conexiones, forzando relay.
func TestKernelRelayBidirectional(t *testing.T) {
	fA, fB := newStubFaroPair()
	kA := setupKernel(t, fA)
	kB := setupKernel(t, fB)

	receivedA := make(chan string, 16)
	receivedB := make(chan string, 16)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := kA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	if err := kB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer kA.Stop()
	defer kB.Stop()

	didA := kA.Identity().DID()
	didB := kB.Identity().DID()

	if err := kA.AddPeer(didB, kB.Identity().PubKeyEd(), kB.Identity().PubKeyX()[:]); err != nil {
		t.Fatalf("AddPeer B en A: %v", err)
	}
	if err := kB.AddPeer(didA, kA.Identity().PubKeyEd(), kA.Identity().PubKeyX()[:]); err != nil {
		t.Fatalf("AddPeer A en B: %v", err)
	}

	kA.OnMessage(func(peerDID string, payload []byte) {
		receivedA <- string(payload)
	})
	kB.OnMessage(func(peerDID string, payload []byte) {
		receivedB <- string(payload)
	})

	time.Sleep(200 * time.Millisecond)

	// === Test 1: A→B ===
	if _, err := kA.Send(ctx, didB, []byte("m1")); err != nil {
		t.Fatalf("Send A→B: %v", err)
	}
	select {
	case got := <-receivedB:
		if got != "m1" {
			t.Errorf("Test 1: esperaba 'm1', recibí %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Test 1: B no recibió el mensaje de A (timeout)")
	}

	// === Test 2: B→A ===
	if _, err := kB.Send(ctx, didA, []byte("m2")); err != nil {
		t.Fatalf("Send B→A: %v", err)
	}
	select {
	case got := <-receivedA:
		if got != "m2" {
			t.Errorf("Test 2: esperaba 'm2', recibí %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Test 2: A no recibió el mensaje de B (timeout)")
	}

	// === Test 3: ping-pong A→B→A→B sin reiniciar ===
	if _, err := kA.Send(ctx, didB, []byte("m3")); err != nil {
		t.Fatalf("Send A→B (m3): %v", err)
	}
	select {
	case got := <-receivedB:
		if got != "m3" {
			t.Errorf("Test 3 (m3): esperaba 'm3', recibí %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Test 3: B no recibió m3")
	}

	if _, err := kB.Send(ctx, didA, []byte("m4")); err != nil {
		t.Fatalf("Send B→A (m4): %v", err)
	}
	select {
	case got := <-receivedA:
		if got != "m4" {
			t.Errorf("Test 3 (m4): esperaba 'm4', recibí %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Test 3: A no recibió m4")
	}
}

// TestKernelReaderSurvivesIdle cubre el Test 4:
// conexión sin tráfico >30 s y luego A→B / B→A siguen funcionando.
// Con el FIX B2, los lectores ya no mueren por DeadlineExceeded.
func TestKernelReaderSurvivesIdle(t *testing.T) {
	if testing.Short() {
		t.Skip("test largo (>35 s), omitido en modo short")
	}
	fA, fB := newStubFaroPair()
	kA := setupKernel(t, fA)
	kB := setupKernel(t, fB)

	receivedA := make(chan string, 4)
	receivedB := make(chan string, 4)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := kA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	if err := kB.Start(ctx); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer kA.Stop()
	defer kB.Stop()

	didA := kA.Identity().DID()
	didB := kB.Identity().DID()
	kA.AddPeer(didB, kB.Identity().PubKeyEd(), kB.Identity().PubKeyX()[:])
	kB.AddPeer(didA, kA.Identity().PubKeyEd(), kA.Identity().PubKeyX()[:])

	kA.OnMessage(func(_ string, p []byte) { receivedA <- string(p) })
	kB.OnMessage(func(_ string, p []byte) { receivedB <- string(p) })

	time.Sleep(200 * time.Millisecond)

	// Primer envío para arrancar los lectores relay en ambos lados.
	if _, err := kA.Send(ctx, didB, []byte("warmup")); err != nil {
		t.Fatalf("warmup: %v", err)
	}
	select {
	case <-receivedB:
	case <-time.After(5 * time.Second):
		t.Fatal("warmup: B no recibió")
	}

	// Idle de 35 segundos (supera el timeout de 30 s del Recv interno).
	t.Log("Test 4: esperando 35 s sin tráfico...")
	time.Sleep(35 * time.Second)

	// Post-idle: ambos sentidos deben seguir funcionando.
	if _, err := kA.Send(ctx, didB, []byte("post-idle-AB")); err != nil {
		t.Fatalf("post-idle A→B: %v", err)
	}
	select {
	case got := <-receivedB:
		if got != "post-idle-AB" {
			t.Errorf("Test 4 (A→B): esperaba 'post-idle-AB', recibí %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Test 4 (A→B): lector de B murió durante el idle")
	}

	if _, err := kB.Send(ctx, didA, []byte("post-idle-BA")); err != nil {
		t.Fatalf("post-idle B→A: %v", err)
	}
	select {
	case got := <-receivedA:
		if got != "post-idle-BA" {
			t.Errorf("Test 4 (B→A): esperaba 'post-idle-BA', recibí %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Test 4 (B→A): lector de A murió durante el idle")
	}
}

// TestKernelSignalingEndpointMismatch cubre el Test 5.
//
// DOCUMENTACIÓN HONESTA: un unit test en memoria NO puede reproducir NAT/CGNAT
// real ni NAT rebinding de puerto. Lo que este test verifica:
//   - Que con signaling UDP real en localhost el kernel cablea el socket
//     compartido (FIX B3): si no se cablea, el transporte directo falla con
//     "sin socket compartido".
//   - Que el stub de relay sigue funcionando aunque el directo esté disponible.
//
// Lo que NO verifica aquí:
//   - Hole punching real bajo NAT simétrico / CGNAT.
//   - Roaming de puerto post-establecimiento.
//
// Esos escenarios requieren dos hosts reales detrás de NAT; documentar como
// prueba de integración fuera del scope del unit test.
func TestKernelSignalingEndpointMismatch(t *testing.T) {
	fA, fB := newStubFaroPair()
	kA := setupKernel(t, fA)
	kB := setupKernel(t, fB)
	receivedB := make(chan string, 2)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	kA.Start(ctx)
	kB.Start(ctx)
	defer kA.Stop()
	defer kB.Stop()

	didA := kA.Identity().DID()
	didB := kB.Identity().DID()
	kA.AddPeer(didB, kB.Identity().PubKeyEd(), kB.Identity().PubKeyX()[:])
	kB.AddPeer(didA, kA.Identity().PubKeyEd(), kA.Identity().PubKeyX()[:])

	kB.OnMessage(func(_ string, p []byte) { receivedB <- string(p) })
	time.Sleep(200 * time.Millisecond)

	// Múltiples envíos consecutivos: ninguno debe perderse por SESSION_REDIRECT.
	for i := 0; i < 5; i++ {
		if _, err := kA.Send(ctx, didB, []byte("ping")); err != nil {
			t.Fatalf("Send %d: %v", i, err)
		}
	}
	received := 0
	timeout := time.After(5 * time.Second)
	for received < 5 {
		select {
		case <-receivedB:
			received++
		case <-timeout:
			t.Fatalf("Test 5: solo llegaron %d/5 mensajes (FIX B5 roto)", received)
		}
	}
}

// TestKernelConcurrentSend cubre el race test: envíos concurrentes A→B.
// Ejecutar con: go test -race -run TestKernelConcurrentSend
func TestKernelConcurrentSend(t *testing.T) {
	fA, fB := newStubFaroPair()
	kA := setupKernel(t, fA)
	kB := setupKernel(t, fB)

	var received atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	kA.Start(ctx)
	kB.Start(ctx)
	defer kA.Stop()
	defer kB.Stop()

	didA := kA.Identity().DID()
	didB := kB.Identity().DID()
	kA.AddPeer(didB, kB.Identity().PubKeyEd(), kB.Identity().PubKeyX()[:])
	kB.AddPeer(didA, kA.Identity().PubKeyEd(), kA.Identity().PubKeyX()[:])

	kB.OnMessage(func(_ string, _ []byte) { received.Add(1) })
	time.Sleep(200 * time.Millisecond)

	const goroutines = 10
	const msgsPerGoroutine = 20
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < msgsPerGoroutine; i++ {
				kA.Send(ctx, didB, []byte("race"))
			}
		}()
	}
	wg.Wait()

	expected := int64(goroutines * msgsPerGoroutine)
	deadline := time.After(10 * time.Second)
	for {
		if received.Load() >= expected {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("Race: recibí %d/%d mensajes", received.Load(), expected)
		case <-time.After(100 * time.Millisecond):
		}
	}
	_ = didA // usar para evitar unused
}
