// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Test de regresión de la auditoría 9.2.1 — C7b (sdk).
// El lock global del SDK protegía el puntero `als` pero las iteraciones
// corrían fuera: un SetAlias/ImportACLPacket solapado con displayName o
// GetContactsJSON (query de la piel Flutter) era un fatal
// "concurrent map iteration and map write" en la frontera cgo.
package sdk

import (
	"fmt"
	"sync"
	"testing"
)

func TestSDKAliasStoreRace(t *testing.T) {
	s := loadAliasStore(t.TempDir())

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) { // simula SetAlias / ImportACLPacket (escritores)
			defer wg.Done()
			for j := 0; j < 150; j++ {
				_ = s.add(fmt.Sprintf("a%d_%d", i, j), fmt.Sprintf("did:maia:%d", j))
				s.removeByDID(fmt.Sprintf("did:maia:%d", j))
			}
		}(i)
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { // simula displayName por mensaje entrante + queries de la piel
			defer wg.Done()
			for j := 0; j < 300; j++ {
				_ = s.reverseLookup("did:maia:1")
				_ = s.list()
				_, _ = s.get("a0_1")
			}
		}()
	}
	wg.Wait()
}
