// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"
)

// TestBuildVars verifica que las variables de build están definidas.
func TestBuildVars(t *testing.T) {
	if buildVersion == "" {
		t.Error("buildVersion no debe estar vacío")
	}
	if buildCommit == "" {
		t.Error("buildCommit no debe estar vacío")
	}
	if buildTime == "" {
		t.Error("buildTime no debe estar vacío")
	}
}
