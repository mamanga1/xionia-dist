// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// Derinkuyu Shell — REPL soberana con readline

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/chzyer/readline"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/kernel"
	"github.com/mamanga1/xionia-kernel/pkg/pq" // v9.2 · PQ: huella del paquete de públicas
	"github.com/mamanga1/xionia-kernel/pkg/signaling"
	"github.com/mamanga1/xionia-kernel/pkg/xfer" // v9.1 · XFER

	"crypto/ed25519"         // v9.2 · Jaula: verify de firmas
	"crypto/sha256"          // v9.2 · Jaula: hash de archivos
	"github.com/go-pdf/fpdf" // v9.2 · Jaula: exportar PDF
)

var (
	buildVersion = "dev"
	buildCommit  = ""
	buildTime    = ""
)

var (
	styleBanner = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205"))
	styleOK     = lipgloss.NewStyle().Foreground(lipgloss.Color("46"))
	styleErr    = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	styleInfo   = lipgloss.NewStyle().Foreground(lipgloss.Color("33"))
	styleWarn   = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	styleDIM    = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	styleGreen  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("46"))
	styleYellow = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("226"))
)

// ============================================================
// aliasStore — persistido en aliases.json
// ============================================================
// FIX AUDIT: escrituras desde el REPL (alias add/remove/clear, reset
// total) contra lecturas desde la goroutine de red (displayName ←
// OnMessage, por cada mensaje entrante) sobre un map[string]string pelado
// = fatal error: concurrent map iteration and map write. RWMutex en todo.

type aliasStore struct {
	path    string
	mu      sync.RWMutex // FIX AUDIT
	aliases map[string]string
}

func loadAliases(dataDir string) *aliasStore {
	s := &aliasStore{
		path:    filepath.Join(dataDir, "aliases.json"),
		aliases: make(map[string]string),
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return s
	}
	// FIX AUDIT: parse-error ignorado = crash a mitad de escritura →
	// arranque con aliases vacíos y silencio total. Ahora: backup visible.
	if err := json.Unmarshal(data, &s.aliases); err != nil {
		fmt.Fprintf(os.Stderr, "aliases.json corrupto (%v) — respaldo en aliases.json.bad, arranque vacío\n", err)
		_ = os.Rename(s.path, s.path+".bad")
		s.aliases = make(map[string]string)
	}
	return s
}

// writeAtomicFile — FIX AUDIT: jamás truncar el archivo definitivo.
// tmp + fsync + rename + fsync del directorio. Si algo falla, el original
// queda intacto.
func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// saveSnapshot — llamada con s.mu sostenido (lectura o escritura).
func (s *aliasStore) saveSnapshot() error {
	data, err := json.MarshalIndent(s.aliases, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(s.path, data, 0600)
}

func (s *aliasStore) add(name, did string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aliases[name] = did
	return s.saveSnapshot()
}

func (s *aliasStore) remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.aliases, name)
	return s.saveSnapshot()
}

func (s *aliasStore) get(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.aliases[name]
	return d, ok
}

func (s *aliasStore) list() []struct{ name, did string } {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]struct{ name, did string }, 0, len(s.aliases))
	for n, d := range s.aliases {
		out = append(out, struct{ name, did string }{n, d})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func (s *aliasStore) reverseLookup(did string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for n, d := range s.aliases {
		if d == did {
			return n
		}
	}
	return ""
}

func (s *aliasStore) clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aliases = make(map[string]string)
	return s.saveSnapshot()
}

// ============================================================
// shellCtx
// ============================================================

type shellCtx struct {
	k         kernel.Kernel
	als       *aliasStore
	dataDir   string
	faroAddr  string
	myDID     string
	pubKeyEd  string
	pubKeyX   string
	pubKeyKem string // v9.2 · PQ: hex 1184 B (vacío solo si node.key no migró)
	pqFP      string // v9.2 · PQ: huella X25519+ML-KEM a ojo (comparar por voz)
	chatWith  string
	xferM     *xfer.Manager             // v9.1: archivos por los túneles
	remoteM   *remoteEngine             // v9.3: túneles SSH por DID (remote.go)
	spawn     sshSpawn                  // v9.3: ssh en primer plano + eventos enjaulados
	multi     atomic.Pointer[multiPlex] // multitask (multi.go): ssh ↔ chat en vivo
	id        identity.Identity         // v9.2 · Jaula: firmar con la clave del nodo
	rl        *readline.Instance        // v9.2 · Jaula: el editor usa el readline vivo
	wsCwd     string                    // v9.2 · Jaula: directorio actual (relativo)
	ctx       context.Context
}

func truncDID(did string) string {
	if len(did) > 22 {
		return did[:10] + "…" + did[len(did)-8:]
	}
	return did
}

func (sc *shellCtx) displayName(did string) string {
	if name := sc.als.reverseLookup(did); name != "" {
		return name
	}
	return truncDID(did)
}

func (sc *shellCtx) resolveDID(aliasOrDID string) string {
	if did, ok := sc.als.get(aliasOrDID); ok {
		return did
	}
	return aliasOrDID
}

func copyToClipboardOSC52(text string) error {
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	_, err := fmt.Fprintf(os.Stdout, "\x1b]52;c;%s\x07", b64)
	return err
}

// ============================================================
// Banner
// ============================================================

func (sc *shellCtx) printBanner() {
	stats := sc.k.Stats()
	faroState := styleOK.Render("● CONECTADO")
	if !stats.FaroConnected {
		faroState = styleErr.Render("○ DESCONECTADO")
	}
	// v9.2 · PQ: el share ahora lleva las 4 claves cuando el nodo tiene
	// semilla ML-KEM (node.key v2). Con 3 claves sigue siendo válido:
	// ese peer queda legado y habla IK clásico con este nodo.
	shareCmd := fmt.Sprintf("acl import %s %s %s", sc.myDID, sc.pubKeyEd, sc.pubKeyX)
	if sc.pubKeyKem != "" {
		shareCmd = fmt.Sprintf("acl import %s %s %s %s", sc.myDID, sc.pubKeyEd, sc.pubKeyX, sc.pubKeyKem)
	}
	sep := styleDIM.Render(strings.Repeat("━", 72))

	fmt.Println(sep)
	fmt.Printf("  %s  |  Kernel XionIA  |  Jaula: %s\n",
		styleBanner.Render("DERINKUYU "+buildVersion),
		styleOK.Render("✓ ACTIVA"),
	)
	fmt.Println(sep)
	fmt.Println()
	fmt.Println(styleBanner.Render("  🆔 IDENTIDAD"))
	fmt.Printf("  DID:    %s\n", styleInfo.Render(sc.myDID))
	fmt.Printf("  PubEd:  %s\n", styleDIM.Render(sc.pubKeyEd))
	fmt.Printf("  PubX:   %s\n", styleDIM.Render(sc.pubKeyX))
	if sc.pqFP != "" {
		fmt.Printf("  Huella PQ (X25519+ML-KEM-768): %s\n", styleGreen.Render(sc.pqFP))
	}
	fmt.Println()
	fmt.Println(styleBanner.Render("  📡 RED"))
	fmt.Printf("  Faro:   %s  %s\n", styleInfo.Render(sc.faroAddr), faroState)
	fmt.Printf("  Peers:  %d en ACL  |  Aliases: %d\n",
		len(sc.k.ACL().List()), len(sc.als.list()))
	fmt.Println()
	fmt.Println(styleBanner.Render("  📋 PARA AGREGAR ESTE NODO:"))
	fmt.Println()
	fmt.Printf("  %s\n", styleYellow.Render(shareCmd))
	fmt.Println()
	fmt.Println(sep)
	fmt.Println(styleDIM.Render("  Tab: autocompletar  |  ↑↓: historial  |  'help': comandos"))
	fmt.Println(sep)
	fmt.Println()

}

// ============================================================
// Autocompletado
// ============================================================

func (sc *shellCtx) getCompleter() *readline.PrefixCompleter {
	aliasItems := make([]readline.PrefixCompleterInterface, 0)
	for _, a := range sc.als.list() {
		aliasItems = append(aliasItems, readline.PcItem(a.name))
	}

	// v9.4: remote <alias|DID> [usuario] + subcomandos del dueño
	remoteItems := []readline.PrefixCompleterInterface{
		readline.PcItem("allow", aliasItems...),
		readline.PcItem("revoke", aliasItems...),
		readline.PcItem("admins"),
		readline.PcItem("list"),
		readline.PcItem("close"),
		readline.PcItem("log"),
	}
	remoteItems = append(remoteItems, aliasItems...)

	return readline.NewPrefixCompleter(
		readline.PcItem("share"),
		readline.PcItem("whoami"),
		readline.PcItem("status"),
		readline.PcItem("peers"),
		readline.PcItem("to", aliasItems...),
		readline.PcItem("send", aliasItems...),
		readline.PcItem("xfer", aliasItems...),
		readline.PcItem("remote", remoteItems...),
		readline.PcItem("ping", aliasItems...),
		readline.PcItem("acl",
			readline.PcItem("import"),
			readline.PcItem("list"),
			readline.PcItem("remove", aliasItems...),
		),
		readline.PcItem("alias",
			readline.PcItem("add"),
			readline.PcItem("list"),
			readline.PcItem("remove", aliasItems...),
		),
		readline.PcItem("reset",
			readline.PcItem("acl"),
			readline.PcItem("aliases"),
			readline.PcItem("did"),
			readline.PcItem("total"),
		),
		readline.PcItem("faro"),
		readline.PcItem("pwd"),
		readline.PcItem("ls"),
		readline.PcItem("cd"),
		readline.PcItem("mkdir"),
		readline.PcItem("rm"),
		readline.PcItem("rmdir"),
		readline.PcItem("mv"),
		readline.PcItem("cp"),
		readline.PcItem("touch"),
		readline.PcItem("cat"),
		readline.PcItem("head"),
		readline.PcItem("tail"),
		readline.PcItem("grep"),
		readline.PcItem("edit"),
		readline.PcItem("import"),
		readline.PcItem("export"),
		readline.PcItem("sign"),
		readline.PcItem("verify"),
		readline.PcItem("pdf"),
		readline.PcItem("clear"),
		readline.PcItem("help"),
		readline.PcItem("version"),
		readline.PcItem("exit"),
	)
}

// ============================================================
// handleCommand
// ============================================================

// isShellCommand — true si cmd es alguno de los nombres (sin "/") que
// reconoce el switch de abajo. FIX AUDIT: handleCommand decidía "esto es
// chat, no comando" contra una lista escrita a mano que vivía DUPLICADA
// del switch real y se desincronizó en cuanto se agregaron los comandos
// de la Jaula (ls/cat/cd/mkdir/rm/...) y varios alias (send/cls/q/?):
// con "to <peer>" activo, escribir "cat secreto.txt" no leía el archivo
// — mandaba el texto literal "cat secreto.txt" como mensaje de chat al
// peer. El help ya documentaba "en chat activo usá /ls /cat ... (con
// barra)" como el escape soportado; el bug era que las formas SIN barra
// no quedaban excluidas como las demás (acl/alias/reset/...). Esta
// función es ahora la ÚNICA lista, y TestIsShellCommandCubreElSwitch la
// valida contra el switch real en cada corrida: si se agrega un comando
// acá y no ahí (o viceversa), el test lo detecta solo.
func isShellCommand(cmd string) bool {
	switch cmd {
	case "share", "whoami", "to", "send", "xfer", "remote", "ping",
		"acl", "peers", "alias", "reset", "status", "faro",
		"pwd", "ls", "cd", "mkdir", "rm", "rmdir", "mv", "cp", "touch",
		"cat", "head", "tail", "grep", "edit", "import", "export",
		"sign", "verify", "pdf",
		"clear", "cls", "version", "help", "?", "exit", "quit", "q":
		return true
	}
	return false
}

func (sc *shellCtx) handleCommand(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" {
		return true
	}
	parts := strings.Fields(line)
	cmd := strings.ToLower(parts[0])

	// chatWith activo → enviar mensaje directo, salvo que sea un comando
	// reconocido (con o sin "/").
	if sc.chatWith != "" && !strings.HasPrefix(cmd, "/") && !isShellCommand(cmd) {

		ctx, cancel := context.WithTimeout(sc.ctx, 10*time.Second)
		defer cancel()
		kind, err := sc.k.Send(ctx, sc.chatWith, []byte(line))
		ts := time.Now().Format("15:04:05")
		if err != nil {
			fmt.Println(styleErr.Render("❌ Error enviando: " + err.Error()))
		} else {
			fmt.Println(styleOK.Render(fmt.Sprintf("[%s] 📤 Vos → %s via %s: %s",
				ts, sc.displayName(sc.chatWith), kind, line)))
		}
		return true
	}

	switch cmd {

	case "share", "/share":
		shareCmd := fmt.Sprintf("acl import %s %s %s", sc.myDID, sc.pubKeyEd, sc.pubKeyX)
		if sc.pubKeyKem != "" {
			shareCmd = fmt.Sprintf("acl import %s %s %s %s", sc.myDID, sc.pubKeyEd, sc.pubKeyX, sc.pubKeyKem)
		}
		clipErr := copyToClipboardOSC52(shareCmd)
		sharePath := filepath.Join(sc.dataDir, "share.txt")
		_ = os.WriteFile(sharePath, []byte(shareCmd+"\n"), 0600)
		fmt.Println(styleBanner.Render("── SHARE ──"))
		// FIX AUDIT: se afirmaba "Copiado al clipboard" sin mirar
		// el resultado — en terminales sin OSC52 el mensaje mentía y solo
		// quedaba el backup en share.txt.
		if clipErr == nil {
			fmt.Println(styleOK.Render("⚡ Copiado al clipboard (OSC52)."))
		} else {
			fmt.Println(styleWarn.Render("⚠️  Terminal sin OSC52 confirmado — copiá a mano:"))
		}
		fmt.Printf("  %s\n", styleYellow.Render(shareCmd))
		fmt.Println(styleDIM.Render("  Backup: " + sharePath))

	case "whoami", "/whoami":
		stats := sc.k.Stats()
		conn := styleErr.Render("desconectado")
		if stats.FaroConnected {
			conn = styleOK.Render("conectado")
		}
		fmt.Println(styleBanner.Render("MI IDENTIDAD"))
		fmt.Println(styleInfo.Render("  DID:    ") + sc.myDID)
		fmt.Println(styleInfo.Render("  PubEd:  ") + sc.pubKeyEd)
		fmt.Println(styleInfo.Render("  PubX:   ") + sc.pubKeyX)
		if sc.pubKeyKem != "" {
			fmt.Println(styleInfo.Render("  PubKem: ") + sc.pubKeyKem[:24] + "…" + sc.pubKeyKem[len(sc.pubKeyKem)-16:])
			fmt.Println(styleInfo.Render("  Huella PQ: ") + sc.pqFP)
		} else {
			fmt.Println(styleWarn.Render("  PubKem: (sin semilla ML-KEM — reiniciar el nodo para migrar node.key a v2)"))
		}
		fmt.Println(styleInfo.Render("  Faro:   ") + sc.faroAddr + "  " + conn)
		fmt.Println(styleInfo.Render("  Peers:  ") + fmt.Sprintf("%d en ACL", len(sc.k.ACL().List())))

	case "to", "/to":
		if len(parts) < 2 {
			fmt.Println(styleWarn.Render("Uso: to <alias|DID>  ó  to off"))
			return true
		}
		if parts[1] == "off" {
			sc.chatWith = ""
			fmt.Println(styleInfo.Render("Chat desactivado."))
			return true
		}
		sc.chatWith = sc.resolveDID(parts[1])
		fmt.Println(styleOK.Render(fmt.Sprintf(
			"💬 Chat con '%s'. Escribí y Enter. ('to off' para salir)", parts[1])))

	case "send", "/send":
		if len(parts) < 3 {
			fmt.Println(styleWarn.Render("Uso: send <alias|DID> <mensaje>"))
			return true
		}
		target := sc.resolveDID(parts[1])
		msg := strings.Join(parts[2:], " ")
		ctx, cancel := context.WithTimeout(sc.ctx, 10*time.Second)
		defer cancel()
		kind, err := sc.k.Send(ctx, target, []byte(msg))
		ts := time.Now().Format("15:04:05")
		if err != nil {
			fmt.Println(styleErr.Render("❌ Send: " + err.Error()))
		} else {
			fmt.Println(styleOK.Render(fmt.Sprintf("[%s] 📤 → %s via %s: %s",
				ts, sc.displayName(target), kind, msg)))
		}

	case "xfer", "/xfer":
		if len(parts) < 3 {
			fmt.Println(styleWarn.Render("Uso: xfer <alias|DID> <archivo>"))
			return true
		}
		target := sc.resolveDID(parts[1])
		path := strings.Join(parts[2:], " ")
		if sc.xferM == nil {
			fmt.Println(styleErr.Render("XFER no disponible (sin SendDirect)"))
			return true
		}
		fmt.Println(styleInfo.Render(fmt.Sprintf("📤 XFER %s → %s ...", path, sc.displayName(target))))
		go func() {
			if err := sc.xferM.SendFile(target, path); err != nil {
				fmt.Printf("\n%s\n", styleErr.Render("❌ XFER: "+err.Error()))
			}
		}()

	case "remote", "/remote":
		sc.cmdRemote(parts)

	case "ping", "/ping":
		if len(parts) < 2 {
			fmt.Println(styleWarn.Render("Uso: ping <alias|DID>"))
			return true
		}
		target := sc.resolveDID(parts[1])
		ctx, cancel := context.WithTimeout(sc.ctx, 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := sc.k.Send(ctx, target, []byte("__PING__"))
		rtt := time.Since(start)
		if err != nil {
			fmt.Println(styleErr.Render(fmt.Sprintf("❌ ping %s: %v", truncDID(target), err)))
		} else {
			fmt.Println(styleOK.Render(fmt.Sprintf("🏓 pong de %s  rtt=%v",
				sc.displayName(target), rtt.Round(time.Millisecond))))
		}

	case "acl":
		if len(parts) < 2 {
			sc.cmdPeers()
			return true
		}
		switch strings.ToLower(parts[1]) {
		case "import":
			// v9.2 · PQ: 3 claves = peer legado (IK clásico), 4 claves =
			// peer híbrido (IKpsk2 con ML-KEM-768). Ambos conviven.
			if len(parts) < 5 {
				fmt.Println(styleWarn.Render("Uso: acl import <did> <pubkey_ed_hex> <pubkey_x_hex> [pubkey_kem_hex]"))
				return true
			}
			edBytes, err1 := hex.DecodeString(parts[3])
			xBytes, err2 := hex.DecodeString(parts[4])
			if err1 != nil || err2 != nil {
				fmt.Println(styleErr.Render("❌ Claves hexadecimales inválidas."))
				return true
			}
			var kemBytes []byte
			if len(parts) >= 6 {
				kb, err3 := hex.DecodeString(parts[5])
				if err3 != nil {
					fmt.Println(styleErr.Render("❌ PubKeyKem hexadecimal inválida."))
					return true
				}
				kemBytes = kb
			}
			// AddPeerPQ si el kernel lo trae (v9.2); si no, degrada a
			// AddPeer legado — la shell nunca revienta por esto.
			var err error
			added := false
			if kAdd, ok := sc.k.(interface {
				AddPeerPQ(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
			}); ok {
				err = kAdd.AddPeerPQ(parts[2], edBytes, xBytes, kemBytes)
				added = true
			} else {
				err = sc.k.AddPeer(parts[2], edBytes, xBytes)
			}
			if err != nil {
				fmt.Println(styleErr.Render("❌ AddPeer: " + err.Error()))
			} else {
				if len(kemBytes) > 0 && added {
					fmt.Println(styleOK.Render("✅ Peer importado con híbrido PQ: " + truncDID(parts[2])))
					fmt.Println(styleDIM.Render("   (handshake IKpsk2: msg1 1218 B con blob ML-KEM-768)"))
				} else {
					fmt.Println(styleOK.Render("✅ Peer importado (legado — IK clásico): " + truncDID(parts[2])))
				}
				fmt.Println(styleDIM.Render("   Tip: alias add <nombre> " + parts[2]))
			}
		case "list":
			sc.cmdPeers()
		case "remove":
			if len(parts) < 3 {
				fmt.Println(styleWarn.Render("Uso: acl remove <alias|DID>"))
				return true
			}
			target := sc.resolveDID(parts[2])
			if err := sc.k.RemovePeer(target); err != nil {
				fmt.Println(styleErr.Render("❌ RemovePeer: " + err.Error()))
			} else {
				if sc.chatWith == target {
					sc.chatWith = ""
				}
				fmt.Println(styleOK.Render("✅ Peer removido: " + truncDID(target)))
			}
		default:
			fmt.Println(styleWarn.Render("acl: import | list | remove"))
		}

	case "peers", "/peers":
		sc.cmdPeers()

	case "alias", "/alias":
		if len(parts) < 2 {
			sc.cmdAliasList()
			return true
		}
		switch strings.ToLower(parts[1]) {
		case "add":
			if len(parts) < 4 {
				fmt.Println(styleWarn.Render("Uso: alias add <nombre> <DID>"))
				return true
			}
			if err := sc.als.add(parts[2], parts[3]); err != nil {
				fmt.Println(styleErr.Render("❌ " + err.Error()))
			} else {
				fmt.Println(styleOK.Render(fmt.Sprintf("✅ Alias '%s' → %s", parts[2], truncDID(parts[3]))))
			}
		case "list":
			sc.cmdAliasList()
		case "remove", "del", "rm":
			if len(parts) < 3 {
				fmt.Println(styleWarn.Render("Uso: alias remove <nombre>"))
				return true
			}
			if err := sc.als.remove(parts[2]); err != nil {
				fmt.Println(styleErr.Render("❌ " + err.Error()))
			} else {
				fmt.Println(styleOK.Render(fmt.Sprintf("✅ Alias '%s' eliminado", parts[2])))
			}
		default:
			fmt.Println(styleWarn.Render("alias: add | list | remove"))
		}

	case "reset", "/reset":
		if len(parts) < 2 {
			fmt.Println(styleBanner.Render("RESET:"))
			fmt.Println("  reset acl      Borrar todos los peers")
			fmt.Println("  reset aliases  Borrar todos los alias")
			fmt.Println(styleErr.Render("  reset did      Borrar identidad ⚠️ IRREVERSIBLE"))
			fmt.Println(styleErr.Render("  reset total    Borrar TODO ⚠️ IRREVERSIBLE"))
			return true
		}
		switch strings.ToLower(parts[1]) {
		case "acl":
			if len(parts) < 3 || (strings.ToLower(parts[2]) != "confirmar" && strings.ToLower(parts[2]) != "si") {
				fmt.Println(styleWarn.Render("⚠️  Esto revoca todos los peers de la ACL en memoria y disco."))
				fmt.Println(styleWarn.Render("   Para confirmar ejecutá: reset acl confirmar"))
				return true
			}
			if cleaner, ok := sc.k.(interface{ ClearACL() }); ok {
				cleaner.ClearACL()
			} else {
				aclPath := filepath.Join(sc.dataDir, "acl.json")
				if err := os.Remove(aclPath); err != nil && !os.IsNotExist(err) {
					fmt.Println(styleErr.Render("❌ " + err.Error()))
					return true
				}
			}
			sc.chatWith = ""
			fmt.Println(styleOK.Render("✅ ACL borrada en memoria y disco."))
			fmt.Println(styleWarn.Render("⚠️  Sesiones o túneles ya abiertos siguen activos hasta reiniciar."))
		case "aliases":
			if err := sc.als.clear(); err != nil {
				fmt.Println(styleErr.Render("❌ " + err.Error()))
			} else {
				fmt.Println(styleOK.Render("✅ Aliases eliminados."))
			}
		case "did":
			keyPath := filepath.Join(sc.dataDir, "node.key")
			if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
				fmt.Println(styleErr.Render("❌ " + err.Error()))
				return true
			}
			fmt.Println(styleOK.Render("✅ Identidad eliminada."))
			fmt.Println(styleWarn.Render("⚠️  Al reiniciar tendrás un DID nuevo. IRREVERSIBLE."))
		case "total":
			if cleaner, ok := sc.k.(interface{ ClearACL() }); ok {
				cleaner.ClearACL()
			}
			for _, f := range []string{"node.key", "acl.json", "aliases.json"} {
				path := filepath.Join(sc.dataDir, f)
				_ = os.Remove(path)
			}
			_ = sc.als.clear()
			sc.chatWith = ""
			fmt.Println(styleOK.Render("✅ Reset total. Salí y volvé a entrar."))
		default:
			fmt.Println(styleWarn.Render("reset: acl | aliases | did | total"))
		}

	case "status", "/status":
		stats := sc.k.Stats()
		faroOK := styleErr.Render("NO")
		if stats.FaroConnected {
			faroOK = styleOK.Render("SÍ")
		}
		fmt.Println(styleBanner.Render("ESTADO"))
		fmt.Printf("  Faro:      %s  [%s]\n", sc.faroAddr, faroOK)
		fmt.Printf("  Peers ACL: %d\n", len(sc.k.ACL().List()))
		fmt.Printf("  Aliases:   %d\n", len(sc.als.list()))
		fmt.Printf("  Sesiones:  %d\n", stats.ActiveSessions)
		fmt.Printf("  TX: %d  RX: %d\n", stats.MessagesSent, stats.MessagesRecv)
		fmt.Printf("  Uptime:    %.0fs\n", stats.UptimeSeconds)

	case "faro", "/faro":
		if len(parts) < 2 {
			stats := sc.k.Stats()
			conn := styleErr.Render("desconectado")
			if stats.FaroConnected {
				conn = styleOK.Render("conectado")
			}
			fmt.Printf("  Faro activo: %s  [%s]\n", sc.faroAddr, conn)
			return true
		}
		sc.faroAddr = parts[1]
		fmt.Println(styleOK.Render("✅ Faro configurado a " + parts[1]))
		fmt.Println(styleDIM.Render("   Reiniciá con: ./derinkuyu -faro " + parts[1]))

	case "pwd", "/pwd":
		fmt.Println(styleInfo.Render("📂 " + sc.wsPwd()))

	case "ls", "/ls":
		sc.cmdLS(parts[1:])

	case "cd", "/cd":
		sc.cmdCD(parts[1:])

	case "mkdir", "/mkdir":
		sc.cmdMkdir(parts[1:])

	case "rm", "/rm":
		sc.cmdRemove(parts[1:], false)

	case "rmdir", "/rmdir":
		sc.cmdRemove(parts[1:], true)

	case "mv", "/mv":
		sc.cmdMvCp(parts[1:], true)

	case "cp", "/cp":
		sc.cmdMvCp(parts[1:], false)

	case "touch", "/touch":
		sc.cmdTouch(parts[1:])

	case "cat", "/cat":
		sc.cmdCat(parts[1:])

	case "head", "/head":
		sc.cmdHeadTail(parts[1:], true)

	case "tail", "/tail":
		sc.cmdHeadTail(parts[1:], false)

	case "grep", "/grep":
		sc.cmdGrep(parts[1:])

	case "edit", "/edit":
		sc.cmdEdit(parts[1:])

	case "import", "/import":
		sc.cmdImport(parts[1:])

	case "export", "/export":
		sc.cmdExport(parts[1:])

	case "sign", "/sign":
		sc.cmdSign(parts[1:])

	case "verify", "/verify":
		sc.cmdVerify(parts[1:])

	case "pdf", "/pdf":
		sc.cmdPDF(parts[1:])
	case "clear", "cls":
		fmt.Print("\033[H\033[2J")

	case "version", "/version":
		fmt.Printf("Derinkuyu %s  commit:%s  built:%s\n", buildVersion, buildCommit, buildTime)

	case "help", "/help", "?":
		fmt.Println(styleBanner.Render("DERINKUYU — COMANDOS"))
		fmt.Println(styleDIM.Render("────────────────────────────────────────────────"))
		fmt.Println("  share                      Copiar acl import al clipboard")
		fmt.Println("  whoami                     Ver DID y claves completas")
		fmt.Println("  status                     Estado de red")
		fmt.Println("  peers / acl list           Ver peers en ACL")
		fmt.Println("  to <alias|DID>             Chat continuo (to off para salir)")
		fmt.Println("  send <alias|DID> <msg>     Enviar mensaje")
		fmt.Println("  xfer <alias|DID> <archivo>  Enviar archivo (solo direct)")
		fmt.Println("  remote <alias|DID> [usuario] SSH al nodo por DID (clave efímera por sesión)")
		fmt.Println("  remote allow|revoke <a|DID>  Habilitar/revocar ROOT_ADMIN (dueño del nodo)")
		fmt.Println("  remote admins|list|log       Catálogo sellado · túneles vivos · registro firmado")
		fmt.Println("  ping <alias|DID>           Medir latencia E2E")
		fmt.Println("  acl import <did> <ed> <x> [kem]  Agregar peer (hex; con kem = híbrido PQ)")
		fmt.Println("  acl remove <alias|DID>     Eliminar peer")
		fmt.Println("  alias add <nombre> <DID>   Crear alias")
		fmt.Println("  alias list                 Ver aliases")
		fmt.Println("  alias remove <nombre>      Eliminar alias")
		fmt.Println("  reset acl                  Borrar peers")
		fmt.Println("  reset aliases              Borrar aliases")
		fmt.Println(styleErr.Render("  reset did                  Borrar identidad ⚠️"))
		fmt.Println(styleErr.Render("  reset total                Borrar TODO ⚠️"))
		fmt.Println("  faro [addr]                Ver/cambiar faro")
		fmt.Println(styleDIM.Render("  ── JAULA (workspace soberano) ──"))
		fmt.Println("  ls cat pwd cd mkdir rm rmdir mv cp touch     Archivos en la Jaula")
		fmt.Println("  head tail grep                              Leer y buscar")
		fmt.Println("  edit <archivo>                              Editor de texto")
		fmt.Println("  import <ruta_host> / export <arch> [dest]   Host <-> Jaula")
		fmt.Println("  sign <archivo> / verify <archivo>           Firma Ed25519")
		fmt.Println("  pdf <archivo> [título]                      Exportar a PDF")
		fmt.Println(styleDIM.Render("  En chat activo: usá /ls /edit ... (con barra)"))
		fmt.Println("  clear                      Limpiar pantalla")
		fmt.Println("  version / exit")
		fmt.Println(styleDIM.Render("────────────────────────────────────────────────"))

	case "exit", "quit", "q":
		fmt.Println(styleInfo.Render("Cerrando Derinkuyu..."))
		return false

	default:
		fmt.Println(styleErr.Render(fmt.Sprintf("❌ Comando desconocido: '%s'. Usá 'help' o Tab.", cmd)))
	}
	return true
}

func (sc *shellCtx) cmdPeers() {
	peers := sc.k.ACL().List()
	if len(peers) == 0 {
		fmt.Println(styleInfo.Render("ACL vacía. Usá: acl import <did> <pubkey_ed> <pubkey_x>"))
		return
	}
	fmt.Println(styleBanner.Render(fmt.Sprintf("PEERS (%d)", len(peers))))
	for i, p := range peers {
		name := sc.als.reverseLookup(p.DID)
		nameStr := ""
		if name != "" {
			nameStr = styleOK.Render(" [" + name + "]")
		}
		fmt.Printf("  %d.%s\n", i+1, nameStr)
		fmt.Println(styleDIM.Render("     " + p.DID))
	}
}

func (sc *shellCtx) cmdAliasList() {
	aliases := sc.als.list()
	if len(aliases) == 0 {
		fmt.Println(styleInfo.Render("Sin aliases. Usá: alias add <nombre> <DID>"))
		return
	}
	fmt.Println(styleBanner.Render(fmt.Sprintf("ALIASES (%d)", len(aliases))))
	for _, a := range aliases {
		fmt.Printf("  %-16s  %s\n", styleOK.Render(a.name), styleDIM.Render(truncDID(a.did)))
	}
}

// ============================================================
// LA JAULA (v9.2) — el workspace soberano
// ============================================================
// Todo opera dentro de <dataDir>/workspace/ (0700). No hay escape:
// rutas relativas, todo ".." que salga se rechaza. El paso host<->Jaula
// es SIEMPRE explícito: import / export.

func (sc *shellCtx) wsRoot() string { return filepath.Join(sc.dataDir, "workspace") }

func (sc *shellCtx) wsEnsure() { _ = os.MkdirAll(sc.wsRoot(), 0700) }

func (sc *shellCtx) wsPwd() string {
	if sc.wsCwd == "" || sc.wsCwd == "." {
		return sc.wsRoot()
	}
	return filepath.Join(sc.wsRoot(), sc.wsCwd)
}

// wsResolve — ruta dentro de la Jaula o error. NADA escapa.
// FIX AUDIT: el primer chequeo miraba el nombre CRUDO antes de
// unirlo con wsCwd, así que "cd .." desde un subdirectorio (que termina
// DENTRO de la Jaula) rebalsaba con "fuera de la Jaula". El único
// chequeo necesario es sobre la ruta FINAL unida — que sigue abajo.
func (sc *shellCtx) wsResolve(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("falta el nombre del archivo")
	}
	if filepath.IsAbs(name) {
		return "", fmt.Errorf("la Jaula es relativa: sin rutas absolutas")
	}
	clean := filepath.Clean(name)
	base := filepath.Clean(filepath.Join(sc.wsCwd, clean))
	if base == ".." || strings.HasPrefix(base, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("fuera de la Jaula")
	}
	return filepath.Join(sc.wsRoot(), base), nil
}

func humanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	}
}

func (sc *shellCtx) cmdLS(args []string) {
	sc.wsEnsure()
	rel := ""
	if len(args) > 0 {
		rel = args[0]
	}
	dir := sc.wsRoot()
	var err error
	if rel != "" {
		dir, err = sc.wsResolve(rel)
		if err != nil {
			fmt.Println(styleErr.Render("❌ " + err.Error()))
			return
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleBanner.Render("📂 " + dir))
	for _, e := range entries {
		if e.IsDir() {
			fmt.Printf("  %s %s\n", styleInfo.Render("📁"), e.Name()+"/")
			continue
		}
		info, ierr := e.Info()
		sz := ""
		if ierr == nil {
			sz = " (" + humanSize(info.Size()) + ")"
		}
		fmt.Printf("  %s %s%s\n", styleDIM.Render("📄"), e.Name(), styleDIM.Render(sz))
	}
}

func (sc *shellCtx) cmdCD(args []string) {
	sc.wsEnsure()
	if len(args) == 0 || args[0] == "/" || args[0] == "~" {
		sc.wsCwd = ""
		fmt.Println(styleInfo.Render("📂 " + sc.wsRoot()))
		return
	}
	if _, err := sc.wsResolve(args[0]); err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	base := filepath.Clean(filepath.Join(sc.wsCwd, args[0]))
	if base == ".." || strings.HasPrefix(base, ".."+string(filepath.Separator)) {
		fmt.Println(styleErr.Render("❌ fuera de la Jaula"))
		return
	}
	full := filepath.Join(sc.wsRoot(), base)
	fi, err := os.Stat(full)
	if err != nil || !fi.IsDir() {
		fmt.Println(styleErr.Render("❌ no es un directorio: " + args[0]))
		return
	}
	sc.wsCwd = base
	fmt.Println(styleInfo.Render("📂 " + sc.wsPwd()))
}

func (sc *shellCtx) cmdMkdir(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: mkdir <carpeta>"))
		return
	}
	sc.wsEnsure()
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	if err := os.MkdirAll(p, 0700); err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleOK.Render("✅ Directorio creado: " + args[0]))
}

func (sc *shellCtx) cmdRemove(args []string, dirOnly bool) {
	if len(args) == 0 {
		if dirOnly {
			fmt.Println(styleWarn.Render("Uso: rmdir <carpeta vacía>"))
		} else {
			fmt.Println(styleWarn.Render("Uso: rm <archivo>"))
		}
		return
	}
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fi, err := os.Stat(p)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	if dirOnly && !fi.IsDir() {
		fmt.Println(styleErr.Render("❌ rmdir es para carpetas (usá rm para archivos)"))
		return
	}
	if !dirOnly && fi.IsDir() {
		fmt.Println(styleErr.Render("❌ rm es para archivos (usá rmdir para carpetas vacías)"))
		return
	}
	if err := os.Remove(p); err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleOK.Render("✅ Eliminado: " + args[0]))
}

func (sc *shellCtx) cmdMvCp(args []string, isMove bool) {
	verbo := "copiado"
	uso := "cp <origen> <destino>"
	if isMove {
		verbo = "movido"
		uso = "mv <origen> <destino>"
	}
	if len(args) < 2 {
		fmt.Println(styleWarn.Render("Uso: " + uso))
		return
	}
	src, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ origen: " + err.Error()))
		return
	}
	dst, err := sc.wsResolve(args[1])
	if err != nil {
		fmt.Println(styleErr.Render("❌ destino: " + err.Error()))
		return
	}
	if isMove {
		if err := os.Rename(src, dst); err != nil {
			fmt.Println(styleErr.Render("❌ " + err.Error()))
			return
		}
	} else {
		data, err := os.ReadFile(src)
		if err != nil {
			fmt.Println(styleErr.Render("❌ " + err.Error()))
			return
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			fmt.Println(styleErr.Render("❌ " + err.Error()))
			return
		}
	}
	fmt.Println(styleOK.Render("✅ " + args[0] + " " + verbo + " → " + args[1]))
}

func (sc *shellCtx) cmdTouch(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: touch <archivo>"))
		return
	}
	sc.wsEnsure()
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	f.Close()
	fmt.Println(styleOK.Render("✅ " + args[0] + " listo"))
}

func (sc *shellCtx) cmdCat(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: cat <archivo>"))
		return
	}
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleDIM.Render("📄 --- " + args[0] + " ---"))
	fmt.Print(string(data))
	if len(data) > 0 && data[len(data)-1] != '\n' {
		fmt.Println()
	}
	fmt.Println(styleDIM.Render("--- FIN ---"))
}

func (sc *shellCtx) cmdHeadTail(args []string, isHead bool) {
	n := 10
	var name string
	switch {
	case len(args) >= 3 && args[0] == "-n":
		fmt.Sscanf(args[1], "%d", &n)
		name = args[2]
	case len(args) >= 1:
		name = args[0]
	default:
		fmt.Println(styleWarn.Render("Uso: head|tail [-n N] <archivo>"))
		return
	}
	if n <= 0 {
		n = 10
	}
	p, err := sc.wsResolve(name)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	out := lines
	if isHead && len(lines) > n {
		out = lines[:n]
	}
	if !isHead && len(lines) > n {
		out = lines[len(lines)-n:]
	}
	for _, l := range out {
		fmt.Println("  " + l)
	}
}

func (sc *shellCtx) cmdGrep(args []string) {
	if len(args) < 2 {
		fmt.Println(styleWarn.Render("Uso: grep \"patrón\" <archivo>"))
		return
	}
	p, err := sc.wsResolve(args[len(args)-1])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	pat := strings.Join(args[:len(args)-1], " ")
	pat = strings.Trim(pat, `"`)
	data, err := os.ReadFile(p)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	for i, l := range strings.Split(string(data), "\n") {
		if strings.Contains(l, pat) {
			fmt.Printf("  %s %s\n", styleDIM.Render(fmt.Sprintf("%d:", i+1)), l)
		}
	}
}

// cmdEdit — el editor de la Jaula: multilinea, línea "." termina y guarda,
// Ctrl+C o Ctrl+D descartan. Usa el readline vivo.
func (sc *shellCtx) cmdEdit(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: edit <archivo>"))
		return
	}
	if sc.rl == nil {
		fmt.Println(styleErr.Render("❌ editor no disponible (sin readline)"))
		return
	}
	sc.wsEnsure()
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
		fmt.Println(styleDIM.Render("── contenido actual (la edición lo REEMPLAZA) ──"))
		for i, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			fmt.Printf("  %s %s\n", styleDIM.Render(fmt.Sprintf("%3d", i+1)), l)
		}
		fmt.Println(styleDIM.Render("── ──"))
	}
	fmt.Println(styleInfo.Render("✍️  Escribí. Una línea con solo . termina y guarda · Ctrl+C descarta"))
	var lines []string
	for {
		sc.rl.SetPrompt(styleDIM.Render("│ "))
		line, err := sc.rl.Readline()
		if err != nil {
			fmt.Println()
			fmt.Println(styleWarn.Render("✋ Edición descartada."))
			return
		}
		if strings.TrimSpace(line) == "." {
			break
		}
		lines = append(lines, line)
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleOK.Render(fmt.Sprintf("✅ Guardado: %s (%d líneas)", args[0], len(lines))))
}

// expandHome — el readline no expande ~: lo hacemos nosotos.
func expandHome(p string) string {
	if strings.HasPrefix(p, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// cmdImport — host → Jaula. El único camino de entrada.
func (sc *shellCtx) cmdImport(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: import <ruta_en_el_host>"))
		return
	}
	sc.wsEnsure()
	src := expandHome(strings.Join(args, " "))
	in, err := os.Open(src)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	defer in.Close()
	dst := filepath.Join(sc.wsRoot(), filepath.Base(src))
	out, err := os.Create(dst)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	n, err := io.Copy(out, in)
	cerr := out.Close()
	if err != nil || cerr != nil {
		// FIX AUDIT: si solo falla Close, err es nil y err.Error()
		// paniqueaba — el error path escrito para cubrir Close era el que
		// rompía. Reportar el error que de verdad ocurrió.
		real := err
		if real == nil {
			real = cerr
		}
		fmt.Println(styleErr.Render("❌ copiando: " + real.Error()))
		return
	}
	_ = os.Chmod(dst, 0600)
	fmt.Println(styleOK.Render("✅ Archivo ingresado a la Jaula:"))
	fmt.Println("   " + styleDIM.Render("├── Origen: "+src))
	fmt.Println("   " + styleDIM.Render("├── Destino: "+dst))
	fmt.Printf("   %s\n", styleDIM.Render("└── "+humanSize(n)+" · permisos 0600"))
}

// cmdExport — Jaula → host. El único camino de salida.
func (sc *shellCtx) cmdExport(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: export <archivo> [ruta_destino]"))
		return
	}
	src, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	dst := "./" + filepath.Base(args[0])
	if len(args) > 1 {
		dst = expandHome(args[1])
		if strings.HasSuffix(dst, "/") || strings.HasSuffix(dst, string(filepath.Separator)) {
			dst = filepath.Join(dst, filepath.Base(args[0]))
		}
	}
	in, err := os.Open(src)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	n, err := io.Copy(out, in)
	cerr := out.Close()
	if err != nil || cerr != nil {
		real := err // FIX AUDIT: ídem cmdImport
		if real == nil {
			real = cerr
		}
		fmt.Println(styleErr.Render("❌ copiando: " + real.Error()))
		return
	}
	_ = os.Chmod(dst, 0644)
	fmt.Println(styleOK.Render("✅ Archivo exportado de la Jaula:"))
	fmt.Println("   " + styleDIM.Render("├── Origen (Jaula): "+src))
	fmt.Printf("   %s\n", styleDIM.Render("└── Destino (host): "+dst+" · "+humanSize(n)))
}

// cmdSign — firma el archivo con la clave del nodo (Ed25519 sobre SHA256).
// Genera <archivo>.sig junto al archivo: JSON con did, hash, firma y fecha.
func (sc *shellCtx) cmdSign(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: sign <archivo>"))
		return
	}
	if sc.id == nil {
		fmt.Println(styleErr.Render("❌ sin identidad cargada"))
		return
	}
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	sum := sha256.Sum256(data)
	sig := sc.id.Sign(sum[:])
	doc := map[string]string{
		"did":  sc.myDID,
		"pub":  sc.pubKeyEd,
		"hash": hex.EncodeToString(sum[:]),
		"sig":  hex.EncodeToString(sig),
		"ts":   time.Now().Format(time.RFC3339),
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(p+".sig", b, 0600); err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	fmt.Println(styleOK.Render("✅ Archivo firmado criptográficamente:"))
	fmt.Println("   " + styleDIM.Render("├── Archivo: "+args[0]))
	fmt.Println("   " + styleDIM.Render("├── Hash SHA256: "+doc["hash"][:16]+"…"))
	fmt.Println("   " + styleDIM.Render("├── Firma: "+args[0]+".sig"))
	fmt.Println("   " + styleDIM.Render("└── Firmante: "+sc.myDID))
}

// cmdVerify — valida hash + firma contra la clave pública del firmante,
// que YA está en la ACL (la del túnel). Sin infraestructura.
func (sc *shellCtx) cmdVerify(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: verify <archivo>"))
		return
	}
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	sigData, err := os.ReadFile(p + ".sig")
	if err != nil {
		fmt.Println(styleErr.Render("❌ sin firma: no encuentro " + args[0] + ".sig"))
		return
	}
	var doc map[string]string
	if err := json.Unmarshal(sigData, &doc); err != nil {
		fmt.Println(styleErr.Render("❌ .sig corrupto: " + err.Error()))
		return
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != doc["hash"] {
		fmt.Println(styleErr.Render("❌ INTEGRIDAD ROTA: el archivo cambió desde la firma"))
		return
	}
	var pubEd ed25519.PublicKey
	if doc["did"] == sc.myDID {
		pubEd = sc.id.PubKeyEd()
	} else {
		fromACL, _, err := sc.k.ACL().GetKeys(doc["did"])
		if err != nil {
			fmt.Println(styleErr.Render("❌ el firmante no está en tu ACL: " + doc["did"]))
			return
		}
		pubEd = fromACL
	}
	sig, err := hex.DecodeString(doc["sig"])
	if err != nil || !ed25519.Verify(pubEd, sum[:], sig) {
		fmt.Println(styleErr.Render("❌ FIRMA INVÁLIDA"))
		return
	}
	firmante := "Tú mismo"
	if doc["did"] != sc.myDID {
		firmante = sc.displayName(doc["did"])
	}
	fmt.Println(styleOK.Render("✅ VERIFICACIÓN EXITOSA:"))
	fmt.Println("   " + styleDIM.Render("├── Integridad: hash válido"))
	fmt.Println("   " + styleDIM.Render("├── Autenticidad: firma Ed25519 válida"))
	fmt.Printf("   %s\n", styleDIM.Render("└── Firmante: "+firmante))
}

// latin1 — sanitiza a Latin-1 para las core fonts del PDF (Helvetica).
// Residuo declarado: lo curvo → ASCII, lo exótico → ?. DejaVu embebida: pendiente.
func latin1(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case 0x2014, 0x2013: // rayas
			return '-'
		case 0x2018, 0x2019: // comillas simples curvas
			return 39 // apóstrofe
		case 0x201C, 0x201D: // comillas dobles curvas
			return '"'
		case 0x2026: // puntos suspensivos
			return '.'
		case '\t':
			return ' '
		}
		if r > 255 {
			return '?'
		}
		return r
	}, s)
}

// cmdPDF — arma el PDF con pie de procedencia: DID + fecha + página.
func (sc *shellCtx) cmdPDF(args []string) {
	if len(args) == 0 {
		fmt.Println(styleWarn.Render("Uso: pdf <archivo> [título]"))
		return
	}
	p, err := sc.wsResolve(args[0])
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		fmt.Println(styleErr.Render("❌ " + err.Error()))
		return
	}
	titulo := strings.TrimSuffix(args[0], filepath.Ext(args[0]))
	if len(args) > 1 {
		titulo = strings.Join(args[1:], " ")
	}
	dest := strings.TrimSuffix(p, filepath.Ext(p)) + ".pdf"

	doc := fpdf.New("P", "mm", "A4", "")
	doc.SetTitle(titulo, false)
	doc.SetAuthor(sc.myDID, false)
	doc.AliasNbPages("")
	doc.SetFooterFunc(func() {
		doc.SetY(-15)
		doc.SetFont("Helvetica", "I", 8)
		doc.SetTextColor(130, 130, 130)
		doc.CellFormat(0, 10, fmt.Sprintf("Autor: %s · %s · Página %d de {nb}",
			truncDID(sc.myDID), time.Now().Format("02/01/2006"), doc.PageNo()),
			"", 0, "C", false, 0, "")
	})
	doc.AddPage()
	doc.SetFont("Helvetica", "B", 18)
	doc.SetTextColor(20, 20, 20)
	doc.MultiCell(0, 10, latin1(titulo), "", "L", false)
	doc.Ln(2)
	doc.SetFont("Helvetica", "", 9)
	doc.SetTextColor(120, 120, 120)
	doc.MultiCell(0, 5, latin1("SanJorge · Derinkuyu — documento generado en la Jaula"), "", "L", false)
	doc.Ln(4)
	doc.SetDrawColor(43, 48, 29)
	doc.SetLineWidth(0.3)
	doc.Line(15, doc.GetY(), 195, doc.GetY())
	doc.Ln(6)
	doc.SetFont("Helvetica", "", 12)
	doc.SetTextColor(30, 30, 30)
	for _, l := range strings.Split(strings.TrimRight(latin1(string(data)), "\n"), "\n") {
		if strings.TrimSpace(l) == "" {
			doc.Ln(4)
			continue
		}
		doc.MultiCell(0, 6, l, "", "L", false)
	}
	if err := doc.OutputFileAndClose(dest); err != nil {
		fmt.Println(styleErr.Render("❌ PDF: " + err.Error()))
		return
	}
	fmt.Println(styleOK.Render("✅ PDF generado: " + filepath.Base(dest)))
	fmt.Println(styleDIM.Render("   Pie de página con tu DID. Ahora: sign " + args[0] + " → prueba criptográfica."))
}

// ============================================================
// Main
// ============================================================

func main() {
	faroAddr := flag.String("faro", "190.220.45.26:55123", "Dirección del Faro")
	dataDir := flag.String("data", "", "Directorio de datos (default: ~/.xion)")
	debug := flag.Bool("debug", false, "Logs verbosos")
	ver := flag.Bool("version", false, "Mostrar versión y salir")
	flag.Parse()

	if *ver {
		fmt.Printf("Derinkuyu %s  commit:%s  built:%s\n", buildVersion, buildCommit, buildTime)
		os.Exit(0)
	}

	if *dataDir == "" {
		home, _ := os.UserHomeDir()
		*dataDir = home + "/.xion"
	}
	_ = os.MkdirAll(*dataDir, 0700)

	id, err := identity.LoadOrCreate(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error cargando identidad: %v\n", err)
		os.Exit(1)
	}

	faroClient := signaling.New(id, signaling.Config{Addr: *faroAddr})

	k := kernel.New(kernel.Config{
		FaroAddr:         *faroAddr,
		DataDir:          *dataDir,
		AnnounceInterval: 30 * time.Second,
		WatchdogInterval: 20 * time.Second,
		DebugMode:        *debug,
	}, faroClient)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := k.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Error arrancando kernel: %v\n", err)
		os.Exit(1)
	}
	defer k.Stop()

	edHex := hex.EncodeToString(id.PubKeyEd())
	xHex := hex.EncodeToString(id.PubKeyX()[:])
	// v9.2 · PQ: públicas híbridas del node.key v2 (migrado al cargar).
	kemHex := ""
	pqFP := ""
	if ks, ok := id.(identity.KEMSource); ok && ks.PQIdentity() != nil {
		kemHex = hex.EncodeToString(ks.PQIdentity().PubKem())
		pqFP = pq.FingerprintOf(id.PubKeyX()[:], ks.PQIdentity().PubKem())
	}
	als := loadAliases(*dataDir)

	sc := &shellCtx{
		k:         k,
		als:       als,
		dataDir:   *dataDir,
		faroAddr:  *faroAddr,
		myDID:     id.DID(),
		pubKeyEd:  edHex,
		pubKeyX:   xHex,
		pubKeyKem: kemHex,
		pqFP:      pqFP,
		id:        id,
		ctx:       ctx,
	}

	// XFER — archivos por los túneles (v9.1).
	xferM, xerr := xfer.New(k, *dataDir,
		func(msg string) { fmt.Printf("\n%s\n", styleInfo.Render(msg)) },
		func(peer, name, p string, sz int64) {
			fmt.Printf("\n%s\n", styleGreen.Render(fmt.Sprintf(
				"📎 %s te envió %s (%d B) → %s", sc.displayName(peer), name, sz, p)))
		})
	if xerr != nil {
		fmt.Fprintf(os.Stderr, "xfer: %v\n", xerr)
	}
	sc.xferM = xferM

	// v9.4 — Túneles SSH por DID (remote.go), NIVEL 1: las tres puertas.
	// Hermano del XFER: mismo SendDirect (jamás relay), mismo demux por
	// prefijo en OnMessage. El bastión ejecuta `sshd -i` de sesión SOLO
	// si el catálogo sellado (remote allow, firmado por el dueño) lo
	// habilita, y admite únicamente la clave efímera del pedido.
	remoteM, rerr := newRemoteFromKernel(k, id, *dataDir, sc.spawn.print)
	if rerr != nil {
		fmt.Fprintf(os.Stderr, "remote: %v\n", rerr)
	}
	sc.remoteM = remoteM
	if remoteM != nil {
		defer remoteM.Close()
	}

	// Mensajes entrantes — XFER primero, luego TUN (remote), luego ping, luego chat.
	k.OnMessage(func(peerDID string, payload []byte) {
		if sc.remoteM != nil && sc.remoteM.HandleIncoming(peerDID, payload) {
			return
		}
		if sc.xferM != nil && sc.xferM.HandleIncoming(peerDID, payload) {
			return
		}
		if string(payload) == "__PING__" {
			return
		}
		// MULTITAREA (multi.go): si hay una sesión viva, el mensaje
		// entra por el multiplexor (con re-eco de la línea en curso).
		if m := sc.multi.Load(); m != nil && m.alive() {
			m.incoming(peerDID, string(payload))
			return
		}
		ts := time.Now().Format("15:04:05")
		name := sc.displayName(peerDID)
		fmt.Printf("\n%s\n",
			styleGreen.Render(fmt.Sprintf("[%s] 💬 %s: %s", ts, name, string(payload))))
	})

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		for sig := range sigs {
			// v9.3: mientras corre un ssh en primer plano, el ^C es DEL SSH
			// (la consola sobrevive). SIGTERM siempre mata.
			if sig == syscall.SIGINT && sc.spawn.active() {
				continue
			}
			cancel()
			os.Exit(0)
		}
	}()

	sc.printBanner()

	histPath := filepath.Join(*dataDir, "history.txt")

	rl, err := readline.NewEx(&readline.Config{
		Prompt:          styleGreen.Render("xion") + styleDIM.Render("@") + styleYellow.Render("DerinKuyu") + styleGreen.Render(":~$ "),
		HistoryFile:     histPath,
		AutoComplete:    sc.getCompleter(),
		InterruptPrompt: "^C",
		EOFPrompt:       "exit",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error iniciando readline: %v\n", err)
		os.Exit(1)
	}
	sc.rl = rl
	defer rl.Close()

	for {
		if sc.chatWith != "" {
			rl.SetPrompt(styleGreen.Render("chat[") +
				styleYellow.Render(sc.displayName(sc.chatWith)) +
				styleGreen.Render("]:~$ "))
		} else {
			rl.SetPrompt(styleGreen.Render("xion") +
				styleDIM.Render("@") +
				styleYellow.Render("DerinKuyu") +
				styleGreen.Render(":~$ "))
		}

		line, err := rl.Readline()
		if err == readline.ErrInterrupt {
			if len(line) == 0 {
				break
			}
			continue
		} else if err == io.EOF {
			break
		}

		if !sc.handleCommand(line) {
			break
		}

		rl.Config.AutoComplete = sc.getCompleter()
	}
}
