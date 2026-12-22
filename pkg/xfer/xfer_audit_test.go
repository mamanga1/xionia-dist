// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package xfer

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/kernel"
	"github.com/pion/sctp"
)

type pairDS struct {
	kernel.Kernel
	peerName string
	dst      **Manager
	mu       sync.Mutex
	gate     chan struct{}
	gated    string
}

func (p *pairDS) SendDirect(peerDID string, payload []byte) error {
	if p.gated != "" && peerDID == p.gated {
		<-p.gate
		return net.ErrClosed
	}
	p.mu.Lock()
	target := *p.dst
	p.mu.Unlock()
	if target != nil {
		cp := append([]byte(nil), payload...)
		go target.HandleIncoming(p.peerName, cp)
	}
	return nil
}

func makeFakeInitPacket() []byte {
	// Cabecera SCTP mínima (12 B) + chunk type 1 (INIT)
	p := make([]byte, 32)
	p[12] = 1
	return p
}

func TestAuditPathTraversal(t *testing.T) {
	base := t.TempDir()
	var nop kernel.Kernel
	ds := &pairDS{Kernel: nop}
	m, err := New(ds, base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	initPkt := makeFakeInitPacket()
	for _, bad := range []string{"../../escape", "..\\..\\win", "a/b", "a:b", "id.con/../x", ""} {
		pkt := append([]byte("XFER4:"+bad+":"), initPkt...)
		m.HandleIncoming("peerA", pkt)
	}
	time.Sleep(50 * time.Millisecond)

	if _, err := os.Stat(filepath.Join(m.dir, "..", "..", "escape.part")); err == nil {
		t.Fatal("AUDIT-C2: se creó escape.part FUERA del incoming (2 niveles)")
	}
	if _, err := os.Stat(filepath.Join(m.dir, "..", "escape.part")); err == nil {
		t.Fatal("AUDIT-C2: se creó escape.part FUERA del incoming (1 nivel)")
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("AUDIT-C2: ids maliciosos crearon archivos: %v", entries)
	}
}

func TestAuditXferOwnerBinding(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	var mA, mB *Manager
	dsA := &pairDS{peerName: "peerA", dst: &mB}
	dsB := &pairDS{peerName: "peerB", dst: &mA}

	recvCh := make(chan string, 1)
	var err error
	mA, err = New(dsA, dirA, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()
	mB, err = New(dsB, dirB, nil, func(peer, name, path string, size int64) {
		recvCh <- path
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mB.Close()

	src := filepath.Join(t.TempDir(), "secreto.txt")
	want := []byte("contenido legitimo de peerA")
	if err := os.WriteFile(src, want, 0600); err != nil {
		t.Fatal(err)
	}

	// Mientras peerA envía, un atacante peerC intenta inyectar basura SCTP en ids activos
	stopAtk := make(chan struct{})
	go func() {
		junk := makeFakeInitPacket()
		for {
			select {
			case <-stopAtk:
				return
			default:
				var outIDs, inIDs []string
				mA.outMu.Lock()
				for id := range mA.outgoing {
					outIDs = append(outIDs, id)
				}
				mA.outMu.Unlock()
				for _, id := range outIDs {
					mA.HandleIncoming("peerC", append([]byte("XFER4:"+id+":"), junk...))
				}
				mB.inMu.Lock()
				for id := range mB.incoming {
					inIDs = append(inIDs, id)
				}
				mB.inMu.Unlock()
				for _, id := range inIDs {
					mB.HandleIncoming("peerC", append([]byte("XFER4:"+id+":"), junk...))
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	if err := mA.SendFile("peerB", src); err != nil {
		close(stopAtk)
		t.Fatalf("SendFile falló ante ruido de peerC: %v", err)
	}
	close(stopAtk)

	gotPath := <-recvCh
	got, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("contenido corrupto o faltante: err=%v got=%q", err, got)
	}
}

func TestAuditOversizeHeaderRejected(t *testing.T) {
	dirB := t.TempDir()
	var mB *Manager
	// Canal en memoria directo contra mB simulando un emisor malicioso que miente >64 MiB
	var mA *Manager
	dsA := &pairDS{peerName: "peerA", dst: &mB}
	dsB := &pairDS{peerName: "peerB", dst: &mA}
	var err error
	mB, err = New(dsB, dirB, nil, func(peer, name, path string, size int64) {
		t.Errorf("no debía recibir archivo >64 MiB")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mB.Close()

	id := "oversize01"
	conn := newSctpPktConn(dsA, "peerB", id, nil)
	mA = &Manager{
		ds:         dsA,
		incoming:   map[string]*inTransfer{},
		recentDone: map[string]time.Time{},
		outgoing:   map[string]*outTransfer{id: {owner: "peerB", conn: conn}},
		quit:       make(chan struct{}),
	}
	defer conn.Close()

	assoc, err := sctp.ClientWithOptions(sctp.WithNetConn(conn), sctp.WithMTU(ChunkSize))
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()

	stream, err := assoc.OpenStream(0, sctp.PayloadTypeWebRTCBinary)
	if err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 14+4)
	copy(hdr[:4], "XF4H")
	binary.BigEndian.PutUint16(hdr[4:6], 4)
	binary.BigEndian.PutUint64(hdr[6:14], MaxTransferBytes+1)
	copy(hdr[14:], "b.bn")
	_, _ = stream.Write(hdr)
	time.Sleep(100 * time.Millisecond)

	entries, _ := os.ReadDir(mB.dir)
	if len(entries) != 0 {
		t.Fatalf("cabecera >64 MiB dejó archivos en incoming: %v", entries)
	}
}
