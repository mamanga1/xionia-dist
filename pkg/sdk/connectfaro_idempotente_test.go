// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// ANTIFLUJO 0017 (doctrina): la piel pide "conectar" cada vez que levanta
// la vista. Si el kernel ya está vivo contra ese faro, el pedido es un
// NO-OP: cero restarts, cero sockets, cero handshakes — el gate del faro
// no vuelve a enterarse de que abriste la app. Este test fija ese
// contrato sin levantar un kernel real: el stub sólo sabe si lo pararon.
package sdk

import (
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/kernel"
)

// kStub — kernel de mentira: dice estar conectado y avisa si NADIE lo
// frenó. Nada más hace; ningún método del kernel real se toca.
type kStub struct {
	kernel.Kernel
	detenido bool
}

func (s *kStub) Stop() error         { s.detenido = true; return nil }
func (s *kStub) Stats() kernel.Stats { return kernel.Stats{FaroConnected: true} }

func TestConnectFaroIdempotenteConKernelVivo(t *testing.T) {
	// estado global: kernel "conectado" contra 1.2.3.4:443
	viejo := &kStub{}
	mu.Lock()
	kPrev, faroPrev, dirPrev, cancelPrev := k, faroAddr, dataDir, kCancel
	k, faroAddr, dataDir, kCancel = viejo, "1.2.3.4:443", t.TempDir(), nil
	mu.Unlock()
	antiflujoMu.Lock()
	afPrev := antiflujoUltimo
	antiflujoUltimo = map[string]time.Time{}
	antiflujoMu.Unlock()

	defer func() {
		mu.Lock()
		k, faroAddr, dataDir, kCancel = kPrev, faroPrev, dirPrev, cancelPrev
		mu.Unlock()
		antiflujoMu.Lock()
		antiflujoUltimo = afPrev
		antiflujoMu.Unlock()
	}()

	// la piel insiste tres veces con el mismo faro: todas NO-OP
	for i := 0; i < 3; i++ {
		res := ConnectFaro("1.2.3.4")
		if res != "OK (ya conectado)" {
			t.Fatalf("intento %d: esperaba el NO-OP idempotente, tengo %q", i+1, res)
		}
		if viejo.detenido {
			t.Fatalf("intento %d: frenaron el kernel vivo — el resume sigue siendo bulldozer", i+1)
		}
	}

	// el NO-OP no dejó rastro: ni freno de throttle ni arranque en curso
	antiflujoMu.Lock()
	pend := len(antiflujoUltimo)
	antiflujoMu.Unlock()
	if pend != 0 {
		t.Fatalf("el NO-OP anotó %d arranques en el freno antiflujo — no era un NO-OP", pend)
	}
}
