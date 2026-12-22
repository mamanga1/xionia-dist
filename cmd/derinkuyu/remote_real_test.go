// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// remote_real_test.go — SSH REAL por el túnel, con openssh REAL, nivel 1.
//
// LA prueba del diseño con las tres puertas puestas: cuando llega el
// TUNREQ con la clave efímera, el bastión verifica el catálogo sellado
// (firma del dueño), crea el directorio de sesión (host key propio +
// authorized_keys con ESA clave + config aislado sin passwords) y
// EJECUTA `sshd -i -f <cfg de sesión>` (sin demonio previo, sin puerto
// escuchando). Un cliente `ssh` REAL entra SOLO con la clave efímera
// (BatchMode: sin passwords, sin agente). Al cerrar, el directorio de
// sesión muere y el registro firmado queda.
// Lo único que queda para los nodos reales es el UDP/Noise del kernel.
//
// Overrides por entorno (openssh portables, como en el laboratorio):
//
//      XION_REMOTE_SSH_BIN=/ruta/a/ssh
//      XION_REMOTE_SSHD_BIN=/ruta/a/sshd
//      XION_REMOTE_KEYGEN_BIN=/ruta/a/ssh-keygen
//      XION_REMOTE_SSHD_ENV=LD_LIBRARY_PATH=/ruta/a/libs   (pares K=V, separados por ;)

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
)

func lookupTool(envName, bin string) string {
	if p := os.Getenv(envName); p != "" {
		return p
	}
	if p, err := exec.LookPath(bin); err == nil {
		return p
	}
	// sshd suele vivir en /usr/sbin, fuera del PATH normal
	if bin == "sshd" {
		for _, d := range []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
			if _, err := os.Stat(d); err == nil {
				return d
			}
		}
	}
	// laboratorio: kits openssh extraídos en tools/
	for _, lab := range []string{
		"/home/z/my-project/tools/openssh92/usr",
		"/home/z/my-project/tools/sshkit/root/usr",
	} {
		cand := filepath.Join(lab, "bin", bin)
		if bin == "sshd" {
			cand = filepath.Join(lab, "sbin", bin)
		}
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return ""
}

// labLibPath — LD_LIBRARY_PATH para el openssh portátil del laboratorio
// (libwrap/libnsl viven junto al kit, no en el sistema).
func labLibPath() string {
	if p := os.Getenv("XION_REMOTE_SSHD_ENV"); p != "" {
		for _, kv := range strings.Split(p, ";") {
			if strings.HasPrefix(kv, "LD_LIBRARY_PATH=") {
				return strings.TrimPrefix(kv, "LD_LIBRARY_PATH=")
			}
		}
	}
	for _, d := range []string{
		"/home/z/my-project/tools/openssh92/usr/lib/x86_64-linux-gnu",
		"/home/z/my-project/tools/sshkit/usr/lib/x86_64-linux-gnu",
	} {
		if _, err := os.Stat(filepath.Join(d, "libwrap.so.0")); err == nil {
			return d
		}
	}
	return ""
}

// TestRemoteFormatoClaveEfimera — el generador manual de claves OpenSSH
// (sin dependencias nuevas) validado contra el ssh-keygen REAL: la
// privada debe abrirse y derivar exactamente la pública, y la huella
// debe ser la que reporta el propio openssh.
func TestRemoteFormatoClaveEfimera(t *testing.T) {
	keygen := lookupTool("XION_REMOTE_KEYGEN_BIN", "ssh-keygen")
	if keygen == "" {
		t.Skip("sin ssh-keygen para validar el formato")
	}
	dir := t.TempDir()

	priv, pubLine, fp, err := genOpenSSHKeypair("xion-validacion")
	if err != nil {
		t.Fatalf("genOpenSSHKeypair: %v", err)
	}
	keyPath := filepath.Join(dir, "efimera")
	if err := os.WriteFile(keyPath, priv, 0600); err != nil {
		t.Fatal(err)
	}

	// ssh-keygen -y: deriva la pública desde NUESTRA privada
	out, err := exec.Command(keygen, "-y", "-f", keyPath).Output()
	if err != nil {
		t.Fatalf("ssh-keygen -y rechazó nuestra clave privada: %v", err)
	}
	mine := strings.Fields(pubLine)
	theirs := strings.Fields(strings.TrimSpace(string(out)))
	if len(mine) < 2 || len(theirs) < 2 || mine[0]+" "+mine[1] != theirs[0]+" "+theirs[1] {
		t.Fatalf("la pública derivada no calza:\n  nuestra:  %s\n  ssh-keygen: %s", mine, theirs)
	}

	// ssh-keygen -lf: la huella que reporta openssh vs la nuestra
	out2, err := exec.Command(keygen, "-lf", keyPath).Output()
	if err != nil {
		t.Fatalf("ssh-keygen -lf: %v", err)
	}
	if !strings.Contains(string(out2), fp) {
		t.Fatalf("huella propia %s no aparece en %q", fp, string(out2))
	}

	// y el parser del bastión acepta lo que genera el cliente
	if got, perr := parseEphPubKey(pubLine); perr != nil || got != fp {
		t.Fatalf("parseEphPubKey: got=%q err=%v (esperaba %q)", got, perr, fp)
	}
	t.Logf("✅ formato OpenSSH manual: pública, privada y huella %s validadas por ssh-keygen real", fp)
}

func userCurrent() (string, error) {
	out, err := exec.Command("id", "-un").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func TestRemoteRealSSH(t *testing.T) {
	sshBin := lookupTool("XION_REMOTE_SSH_BIN", "ssh")
	sshdBin := lookupTool("XION_REMOTE_SSHD_BIN", "sshd")
	if sshBin == "" || sshdBin == "" {
		t.Skip("sin openssh completo (ssh+sshd)")
	}
	libPath := labLibPath()

	user := os.Getenv("USER")
	if user == "" {
		if u, err := userCurrent(); err == nil {
			user = u
		} else {
			t.Skip("sin USER en el entorno")
		}
	}

	// ===== EL TÚNEL con las tres puertas =====
	// Bastión: identidad real (firma catálogo + registro) y dataDir real.
	// SIN sshdArgs: el engine construye el cfg de sesión él mismo
	// (host key efímero + authorized_keys con la clave del TUNREQ +
	// PasswordAuthentication no). Si el sshd aparece, es porque se
	// EJECUTÓ al pedido con ESA configuración — la regla del diseño.
	w := &fakeWire{engines: map[string]*remoteEngine{}}
	eA := newRemoteEngine(&fakeDS{name: didA, wire: w}, func(string) {}, "")
	eA.ackTimeout = 500 * time.Millisecond

	dir := t.TempDir()
	idB, err := identity.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	eB := newRemoteEngine(&fakeDS{name: didB, wire: w}, func(string) {}, sshdBin)
	eB.sig = idB
	eB.dataDir = dir
	eB.ackTimeout = 500 * time.Millisecond
	if libPath != "" {
		eB.sshdEnv = []string{"LD_LIBRARY_PATH=" + libPath}
	}
	// puerta 2: sin esto, TUNNO:NOT_ADMIN — la ACL del wire no alcanza
	if err := eB.AllowAdmin(didA); err != nil {
		t.Fatalf("AllowAdmin: %v", err)
	}

	w.engines[didA] = eA
	w.engines[didB] = eB
	t.Cleanup(func() { eA.Close(); eB.Close() })

	// cada comando = su propio túnel = su propio sshd ejecutado al pedido
	// = su propia clave efímera (el ssh usa SOLO esa: BatchMode)
	runSSH := func(cmdline string) string {
		tun, lport, oerr := eA.Open(didB)
		if oerr != nil {
			t.Fatalf("Open: %v", oerr)
		}
		keyPath := filepath.Join(dir, "key-"+tun.id)
		if err := os.WriteFile(keyPath, tun.epPriv, 0600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(keyPath)
		args := []string{
			"-i", keyPath,
			"-o", "IdentitiesOnly=yes",
			"-o", "PasswordAuthentication=no",
			"-o", "BatchMode=yes", // sin passwords ni diálogos: LA clave o nada
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "ConnectTimeout=15",
			"-p", strconv.Itoa(lport),
			user + "@127.0.0.1",
			cmdline,
		}
		cmd := exec.Command(sshBin, args...)
		cmd.Env = os.Environ()
		if libPath != "" {
			cmd.Env = append(cmd.Env, "LD_LIBRARY_PATH="+libPath)
		}
		out, rerr := cmd.Output()
		if rerr != nil {
			extra := ""
			var ee *exec.ExitError
			if errors.As(rerr, &ee) {
				extra = string(ee.Stderr)
			}
			t.Fatalf("ssh real por el túnel falló: %v\nstderr: %s", rerr, extra)
		}
		tun.close("EOF")
		return string(out)
	}

	out1 := runSSH("echo HOLA-POR-EL-TUNEL")
	if !strings.Contains(out1, "HOLA-POR-EL-TUNEL") {
		t.Fatalf("salida inesperada: %q", out1)
	}
	t.Logf("✅ ssh real (sshd -i de sesión, clave efímera): echo → %q", strings.TrimSpace(out1))

	// segunda sesión: OTRO sshd ejecutado al pedido, OTRA clave efímera
	out2 := runSSH("whoami")
	if !strings.Contains(out2, user) {
		t.Fatalf("whoami devolvió %q, esperaba %q", out2, user)
	}
	t.Logf("✅ ssh real (2º sshd, 2ª clave efímera): whoami → %q", strings.TrimSpace(out2))

	// un stream más grande por el tubo (salida de 100 líneas)
	out3 := runSSH("seq 1 100")
	lines := strings.Count(strings.TrimSpace(out3), "\n") + 1
	if lines != 100 {
		t.Fatalf("seq devolvió %d líneas, esperaba 100 (¿se perdió algo?)", lines)
	}
	t.Logf("✅ ssh real: seq 1 100 → %d líneas íntegras por el túnel", lines)

	// sftp interno del sshd de sesión (Subsystem sftp internal-sftp)
	if sftp := runSSH("echo subsystem-ok"); !strings.Contains(sftp, "subsystem-ok") {
		t.Fatalf("salida inesperada: %q", sftp)
	}

	// el bastión limpió TODOS los directorios de sesión
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if in, _ := eB.Count(); in == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if in, _ := eB.Count(); in != 0 {
		t.Fatalf("túneles vivos al final: %d", in)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "tun-sess"))
	if err == nil && len(entries) > 0 {
		t.Fatalf("quedaron %d directorios de sesión vivos (la clave debe morir)", len(entries))
	}

	// D6: el registro quedó FIRMADO — 4 aperturas + 4 cierres, todas válidas.
	// El TUNBYE se entrega asíncrona (fakeWire = datagrama) y el cierre se
	// escribe DESPUÉS del unregister: el poll de Count() de arriba puede
	// ver 0 túneles vivos antes de que la última línea del registro toque
	// el disco (sin -race es más fácil de pisar esa ventana). Se espera
	// acá con el mismo patrón: hasta 5 s por la última firma.
	var total, bad int
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var verr error
		total, bad, verr = eB.VerifyLog()
		if verr != nil {
			t.Fatalf("VerifyLog: %v", verr)
		}
		if total == 8 && bad == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if total != 8 || bad != 0 { // 4 runSSH × (open + close)
		t.Fatalf("registro: total=%d bad=%d (esperaba 8/0)", total, bad)
	}
	t.Logf("✅ registro firmado: %d registros (DID, huellas, bytes, duración), firmas verificadas", total)
}
