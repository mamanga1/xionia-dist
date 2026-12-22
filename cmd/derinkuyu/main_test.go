package main

import "testing"

func TestBuildVars(t *testing.T) {
	if buildVersion == "" {
		t.Error("buildVersion no debe estar vacío")
	}
	// buildCommit y buildTime se inyectan con -ldflags en producción
}
