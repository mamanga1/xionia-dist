// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Test de regresión de la auditoría 9.2.1 — C7a.
// El aliasStore se escribe desde el REPL y se lee desde la goroutine de
// red (displayName ← OnMessage). Sin el RWMutex esto es un
// "concurrent map iteration and map write" fatal; con -race salta ya.
package main

import (
	"fmt"
	"sync"
	"testing"
)

func TestAliasStoreRace(t *testing.T) {
	s := loadAliases(t.TempDir())

	var wg sync.WaitGroup
	// Escritores (simulan el REPL: alias add/remove/reset).
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 150; j++ {
				_ = s.add(fmt.Sprintf("alias%d_%d", i, j), fmt.Sprintf("did:maia:%d", j))
				_ = s.remove(fmt.Sprintf("alias%d_%d", i, j))
			}
		}(i)
	}
	// Lectores (simulan la goroutine de red: displayName por mensaje entrante).
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 300; j++ {
				_ = s.reverseLookup("did:maia:1")
				_ = s.list()
				_, _ = s.get("alias0_1")
			}
		}()
	}
	wg.Wait()
}
