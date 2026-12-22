// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateSSHUser(t *testing.T) {
	validos := []string{"", "root", "mamanga", "admin_01", "_sys-user"}
	for _, u := range validos {
		if err := validateSSHUser(u); err != nil {
			t.Errorf("usuario válido %q rechazado: %v", u, err)
		}
	}
	invalidos := []string{
		"-oProxyCommand=id",
		"--help",
		"-v",
		"Root",
		"user@host",
		"a b",
		strings.Repeat("a", 33),
	}
	for _, u := range invalidos {
		if err := validateSSHUser(u); err == nil {
			t.Errorf("usuario inválido %q fue aceptado", u)
		}
	}
}

func TestGenOpenSSHKeypairValidoConSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen no disponible")
	}
	privPEM, pubLine, fp, err := genOpenSSHKeypair("test@xionia")
	if err != nil {
		t.Fatalf("genOpenSSHKeypair error: %v", err)
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("fingerprint inesperado: %s", fp)
	}
	tmpKey := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(tmpKey, privPEM, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	outPub, err := exec.Command("ssh-keygen", "-y", "-f", tmpKey).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -y rechazó la clave: %v (%s)", err, string(outPub))
	}
	gotFields := strings.Fields(string(outPub))
	wantFields := strings.Fields(pubLine)
	if len(gotFields) < 2 || len(wantFields) < 2 || gotFields[0] != wantFields[0] || gotFields[1] != wantFields[1] {
		t.Fatalf("pública derivada no coincide:\ngot:  %s\nwant: %s", strings.TrimSpace(string(outPub)), strings.TrimSpace(pubLine))
	}

	outFP, err := exec.Command("ssh-keygen", "-l", "-f", tmpKey).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -l falló: %v (%s)", err, string(outFP))
	}
	if !strings.Contains(string(outFP), fp) {
		t.Fatalf("huella no coincide: ssh-keygen devolvió %q, esperaba contener %q", strings.TrimSpace(string(outFP)), fp)
	}
}
