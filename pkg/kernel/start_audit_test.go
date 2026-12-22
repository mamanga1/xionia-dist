// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
package kernel

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

func TestKernel_StartConcurrenteEsAtomico(t *testing.T) {
	k := New(Config{DataDir: t.TempDir()}, nil)
	ctx := context.Background()

	const workers = 8
	var okCount atomic.Int32
	var errCount atomic.Int32
	startGate := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			if err := k.Start(ctx); err == nil {
				okCount.Add(1)
			} else {
				errCount.Add(1)
			}
		}()
	}

	close(startGate)
	wg.Wait()

	if got := okCount.Load(); got != 1 {
		t.Fatalf("BUG T3-8: esperaba exactamente 1 Start exitoso, got %d", got)
	}
	if got := errCount.Load(); got != workers-1 {
		t.Fatalf("esperaba %d errores de Start concurrente, got %d", workers-1, got)
	}

	if err := k.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := k.Start(ctx); err == nil {
		t.Fatalf("esperaba error al reiniciar kernel ya detenido")
	}
}
