// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Tests del ANTIFLUJO 0017 del faro: la inundación de kati llenó la consola
// del operador con un "[FARO-DBG] Gate rechazo" por cada intento. El rechazo
// sigue siendo un rechazo; el LOG se frena a uno por clave por minuto.
package main

import (
	"fmt"
	"testing"
)

func TestFaroNoInundaElLogDeRechazo(t *testing.T) {
	f := newFaro(Config{})
	e := fmt.Errorf("demasiadas direcciones para este DID (8)")

	// primera vez de esa clave: se loguea
	if !f.deberiaLogRechazo("186.157.*.*", e) {
		t.Fatal("el primer rechazo de la clave no se logueó")
	}
	// insistencia inmediata con la misma clave: silencio
	for i := 0; i < 20; i++ {
		if f.deberiaLogRechazo("186.157.*.*", e) {
			t.Fatalf("intento %d: la misma clave se logueó dos veces en el minuto", i+2)
		}
	}
	// motivo distinto = clave distinta: se loguea
	if !f.deberiaLogRechazo("186.157.*.*", fmt.Errorf("firma no verifica")) {
		t.Fatal("un motivo nuevo no se logueó")
	}
	// IP distinta = clave distinta: se loguea
	if !f.deberiaLogRechazo("190.220.*.*", e) {
		t.Fatal("una IP nueva no se logueó")
	}
}

func TestFaroLogRechazoTrasUnMinuto(t *testing.T) {
	f := newFaro(Config{})
	e := fmt.Errorf("nonce reutilizado")
	if !f.deberiaLogRechazo("10.0.0.*", e) {
		t.Fatal("el primer rechazo no se logueó")
	}
	// envejecer la entrada a mano: la ventana es de 60 s
	f.rejectMu.Lock()
	k := "10.0.0.*|" + e.Error()
	f.rejectLog[k] -= 61
	f.rejectMu.Unlock()
	if !f.deberiaLogRechazo("10.0.0.*", e) {
		t.Fatal("pasado el minuto la clave sigue silenciada")
	}
}
