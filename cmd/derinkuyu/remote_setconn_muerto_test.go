// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// Tests de regresión del FIX AUDIT: setConn JAMÁS
// instala una conexión en un túnel muerto. Es la versión determinista
// del race — close("IDLE") dispara mientras Accept() recién devuelve —
// sin depender de timing ni de que -race lo pesque en la corrida.

package main

import (
	"io"
	"net"
	"testing"
	"time"
)

// Túnel ya muerto: closeLocal ya corrió (close(done) es la marca que
// deja antes de drenar t.conn). setConn debe rechazar Y cerrar la conn:
// si la aceptara queda huérfana, porque closeOnce ya corrió y nadie la
// cerraría jamás (pumpOut colgado en Read para siempre).
func TestSetConnRechazaTunelMuerto(t *testing.T) {
	tt := &tunnel{done: make(chan struct{})}
	close(tt.done) // mismo estado que deja close("IDLE") antes del drenaje

	local, remoto := net.Pipe()
	defer remoto.Close()

	if tt.setConn(local) {
		t.Fatal("setConn aceptó una conn en un túnel muerto (done cerrado)")
	}
	// la conn rechazada tiene que quedar CERRADA, no sólo ignorada
	_ = remoto.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := remoto.Read(buf); err != io.EOF {
		t.Fatalf("la conn rechazada no fue cerrada: %v", err)
	}
}

// Túnel vivo: el comportamiento previo no cambia — la primera conn
// entra, la segunda se rechaza y se cierra (regla de una sola, intacta).
func TestSetConnTunelVivoNoCambia(t *testing.T) {
	tt := &tunnel{done: make(chan struct{})}

	local1, remoto1 := net.Pipe()
	defer remoto1.Close()
	if !tt.setConn(local1) {
		t.Fatal("setConn rechazó la primera conn con el túnel vivo")
	}

	local2, remoto2 := net.Pipe()
	defer remoto2.Close()
	if tt.setConn(local2) {
		t.Fatal("setConn aceptó una segunda conn (regla de una sola rota)")
	}
	_ = remoto2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := remoto2.Read(buf); err != io.EOF {
		t.Fatalf("la segunda conn no fue cerrada: %v", err)
	}
}
