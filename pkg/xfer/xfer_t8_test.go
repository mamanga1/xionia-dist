package xfer

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestT8NoOrphanPartAndSafeCleanup(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	var mA, mB *Manager
	dsA := &pairDS{peerName: "peerA", dst: &mB}
	dsB := &pairDS{peerName: "peerB", dst: &mA}

	recvCh := make(chan string, 2)
	var err error
	mA, err = New(dsA, dirA, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()
	mB, err = New(dsB, dirB, nil, func(peer, name, path string, size int64) {
		recvCh <- name
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1) Nombre de 300 chars acotado por safeName -> completa sin dejar .part
	longName := strings.Repeat("a", 210) + ".bin"
	src1 := filepath.Join(t.TempDir(), longName)
	body := bytes.Repeat([]byte("A"), 4096)
	if err := os.WriteFile(src1, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := mA.SendFile("peerB", src1); err != nil {
		t.Fatalf("SendFile nombre largo: %v", err)
	}
	gotName := <-recvCh
	if len(gotName) > 180 {
		t.Fatalf("safeName no acotó nombre: len=%d", len(gotName))
	}
	if stale, _ := filepath.Glob(filepath.Join(mB.dir, "*.part")); len(stale) > 0 {
		t.Fatalf("quedaron .part huérfanos tras nombre largo: %v", stale)
	}

	// 2) Colisión con directorio existente -> uniquePath renombra seguro y borra .part
	if err := os.Mkdir(filepath.Join(mB.dir, "colision.bin"), 0700); err != nil {
		t.Fatal(err)
	}
	src2 := filepath.Join(t.TempDir(), "colision.bin")
	if err := os.WriteFile(src2, []byte("TEST"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := mA.SendFile("peerB", src2); err != nil {
		t.Fatalf("SendFile con colisión falló: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mB.dir, "colision (1).bin")); err != nil {
		t.Fatalf("no se creó nombre único seguro: %v", err)
	}
	if stale, _ := filepath.Glob(filepath.Join(mB.dir, "*.part")); len(stale) > 0 {
		t.Fatalf("quedaron .part huérfanos tras colisión: %v", stale)
	}

	// 3) Close drena y limpia .part residuales
	partLeft := filepath.Join(mB.dir, "inflight1.part")
	if err := os.WriteFile(partLeft, []byte("parcial"), 0600); err != nil {
		t.Fatal(err)
	}
	mB.Close()
	if _, err := os.Stat(partLeft); err == nil {
		t.Fatal("inflight1.part no fue limpiado en Close()")
	}

	// 4) New() barre *.part residuales de crashes previos
	base := t.TempDir()
	inc := filepath.Join(base, "incoming")
	if err := os.MkdirAll(inc, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(inc, "crash99.part")
	if err := os.WriteFile(stale, []byte("residuo"), 0600); err != nil {
		t.Fatal(err)
	}
	m2, err := New(dsB, base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("New() no barrió crash99.part al iniciar")
	}
	_ = time.Millisecond
}
