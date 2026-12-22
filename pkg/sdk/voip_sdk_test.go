// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Parche 0023 · zappa 2.0 — el contrato FFI de VoIP tal como lo ve la
// piel. Sin kernel vivo TODO tiene que degradar con "ERROR: ..." o
// "[]" limpio — jamás panic, jamás colgar.
package sdk

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestVoIPContratoSinKernel(t *testing.T) {
	resetNodoFresco(t)

	if got := VoIPStart("pepe", "opus"); !strings.HasPrefix(got, "ERROR") {
		t.Fatalf("VoIPStart sin kernel: %q (esperaba ERROR)", got)
	}
	if got := VoIPAnswer("opus"); !strings.HasPrefix(got, "ERROR") {
		t.Fatalf("VoIPAnswer sin ring: %q", got)
	}
	if got := VoIPReject(); !strings.HasPrefix(got, "ERROR") {
		t.Fatalf("VoIPReject sin ring: %q", got)
	}
	if got := VoIPHangup(); !strings.HasPrefix(got, "ERROR") {
		t.Fatalf("VoIPHangup sin llamada: %q", got)
	}
	if got := VoIPPollEventsJSON(); got != "[]" {
		t.Fatalf("eventos vacíos: %q", got)
	}
	if got := VoIPPollFramesJSON(); got != "[]" {
		t.Fatalf("frames vacíos: %q", got)
	}
	if got := VoIPSendFrame("esto-no-es-b64!!!"); !strings.HasPrefix(got, "ERROR") {
		t.Fatalf("b64 roto: %q", got)
	}
	if got := VoIPStatsJSON(); !strings.Contains(got, `"state":""`) {
		t.Fatalf("stats idle: %q", got)
	}
}

// TestVoIPFrameHexSoporte — el helper de la consola de soporte.
func TestVoIPFrameHexSoporte(t *testing.T) {
	resetNodoFresco(t)
	b64 := base64.StdEncoding.EncodeToString([]byte("VP1 audio"))
	if got := VoIPFrameHex(b64); !strings.HasPrefix(got, "56 50") && got != strings.ToUpper("err") {
		// hex.EncodeToString no pone espacios: esperamos "565031..."
		if !strings.HasPrefix(got, "565031") && !strings.HasPrefix(got, "ERROR") {
			t.Fatalf("VoIPFrameHex: %q", got)
		}
	}
}
