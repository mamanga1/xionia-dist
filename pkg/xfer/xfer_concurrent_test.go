// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package xfer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/kernel"
)

func TestSendFileConcurrentePeersDistintos(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	var mA, mB *Manager
	gate := make(chan struct{})
	defer close(gate)

	dsA := &pairDS{peerName: "peerA", dst: &mB, gate: gate, gated: "peerLento"}
	dsB := &pairDS{peerName: "peerRapido", dst: &mA}

	var err error
	mA, err = New(dsA, dirA, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()
	mB, err = New(dsB, dirB, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mB.Close()

	fileLento := filepath.Join(t.TempDir(), "lento.txt")
	fileRapido := filepath.Join(t.TempDir(), "rapido.txt")
	_ = os.WriteFile(fileLento, []byte("datos peer lento"), 0600)
	_ = os.WriteFile(fileRapido, []byte("datos peer rapido"), 0600)

	go func() { _ = mA.SendFile("peerLento", fileLento) }()
	time.Sleep(50 * time.Millisecond)

	done := make(chan error, 1)
	go func() { done <- mA.SendFile("peerRapido", fileRapido) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SendFile a peerRapido falló: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("SendFile a peerRapido se colgó esperando a peerLento")
	}
}

type lossyDS struct {
	kernel.Kernel
	peerName string
	dst      **Manager
	dropPct  int64
	mu       sync.Mutex
}

func (l *lossyDS) SendDirect(peerDID string, payload []byte) error {
	// Descarta ~dropPct% de paquetes de datos (nunca bloquea, solo simula pérdida UDP)
	if l.dropPct > 0 {
		n, _ := rand.Int(rand.Reader, big.NewInt(100))
		if n.Int64() < l.dropPct {
			return nil
		}
	}
	l.mu.Lock()
	target := *l.dst
	l.mu.Unlock()
	if target != nil {
		cp := append([]byte(nil), payload...)
		go func() {
			time.Sleep(2 * time.Millisecond)
			target.HandleIncoming(l.peerName, cp)
		}()
	}
	return nil
}

var _ DirectSender = (*lossyDS)(nil)
var _ net.Conn = (*sctpPktConn)(nil)

func TestSendFileLossy1MB(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	var mA, mB *Manager
	dsA := &lossyDS{peerName: "peerA", dst: &mB, dropPct: 10}
	dsB := &lossyDS{peerName: "peerB", dst: &mA, dropPct: 10}

	recvPath := make(chan string, 1)
	var err error
	mA, err = New(dsA, dirA, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()
	mB, err = New(dsB, dirB, nil, func(peer, name, path string, size int64) {
		recvPath <- path
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mB.Close()

	raw := make([]byte, 1<<20) // 1 MiB aleatorio
	_, _ = rand.Read(raw)
	wantSum := sha256.Sum256(raw)

	src := filepath.Join(t.TempDir(), "payload_1mb.bin")
	if err := os.WriteFile(src, raw, 0600); err != nil {
		t.Fatal(err)
	}

	if err := mA.SendFile("peerB", src); err != nil {
		t.Fatalf("SendFile 1MB con 10%% pérdida falló: %v", err)
	}
	gotBytes, err := os.ReadFile(<-recvPath)
	if err != nil {
		t.Fatal(err)
	}
	gotSum := sha256.Sum256(gotBytes)
	if !bytes.Equal(wantSum[:], gotSum[:]) {
		t.Fatal("SHA-256 no coincide tras transferencia SCTP con 10% pérdida")
	}
}
