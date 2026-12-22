// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Package sdk — LA FRONTERA entre la app (FFI) y el kernel.
//
// Reglas de la casa:
//
//	· las claves privadas JAMÁS cruzan esta frontera
//	· la UI jamás importa kernel/ice/signaling directo
//	· mobile.go solo traduce cgo — toda la lógica vive acá
//
// El wiring es calca de cmd/derinkuyu/main.go (el consumidor de
// referencia). El contrato de strings ("OK", "OK:N", "ERROR: ...",
// "📤 Enviado (direct|relay)") es el que la piel Flutter parsea.
package sdk

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/kernel"
	"github.com/mamanga1/xionia-kernel/pkg/pq"
	"github.com/mamanga1/xionia-kernel/pkg/signaling"
	"github.com/mamanga1/xionia-kernel/pkg/voip"
)

const (
	seedFaro = "190.220.45.26:443"
	// msgCap: 1000 desde 9.2.3 (antes 200). Con la app en background
	// nadie drena la cola hasta que la piel vuelve a correr; 1000
	// banca un día de chat sin descarte silencioso. Es paliativo:
	// el drain nativo en background es diseño de la 2.0.
	msgCap    = 1000
	pingMagic = "__PING__"
)

var (
	mu      sync.Mutex // serializa arranque/Reset y protege id/als/faroAddr
	dataDir string

	id      identity.Identity
	k       kernel.Kernel
	kCancel context.CancelFunc

	als  *aliasStore
	grps *groupStore

	msgMu sync.Mutex
	inbox []inboxMsg // estructurada, cap 1000, drena al leer

	faroAddr string

	// peers importados antes del arranque (onboarding por QR):
	// se aplican con AddPeerPQ apenas el kernel nace. La 4ta clave
	// (PubKem) es opcional y vacía para pares legados (0022).
	pending []pendingPeer
)

// pendingPeer — un par en cola de onboarding. Kem vacío = par legado
// (línea de 3 claves, era 1.6): entra igual, habla IK clásico.
type pendingPeer struct {
	did, edHex, xHex, kemHex string
}

var grpMu sync.Mutex // protege grps

// ANTIFLUJO 0017: ConnectFaro crea un signaling.Client NUEVO en cada
// llamada (el cooldown de señalizacion vive dentro del cliente y un cliente
// recién nacido no recuerda). Este freno es del SDK: máximo un arranque de
// kernel contra el MISMO faro cada 15 s, sobreviva el que sobreviva al
// cliente. Un faro distinto (QR nuevo) arranca en el acto.
var (
	antiflujoMu     sync.Mutex
	antiflujoUltimo = map[string]time.Time{} // faro → último arranque
)

const antiflujoVentana = 15 * time.Second

// ── log (el soporte de la app lee este archivo) ──────────────

func logf(format string, args ...interface{}) {
	dir := dataDir
	if dir == "" {
		dir = "."
	}
	f, err := os.OpenFile(filepath.Join(dir, "xionia.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	fmt.Fprintf(f, time.Now().Format("15:04:05")+" "+format+"\n", args...)
	f.Close()
}

func dataDirOrDot() string {
	if dataDir == "" {
		return "."
	}
	return dataDir
}

// ── política de faros ─────────────────────────────────────────

// normalizeFaro: el faro dado; si viene vacío, el último persistido
// (faros.json); si nada, la semilla. Sin puerto → :443.
func normalizeFaro(addr string) string {
	if addr == "" {
		addr = readSavedFaro()
	}
	if addr == "" {
		addr = seedFaro
	}
	if !strings.Contains(addr, ":") {
		addr += ":443"
	}
	return addr
}

func readSavedFaro() string {
	b, err := os.ReadFile(filepath.Join(dataDirOrDot(), "faros.json"))
	if err != nil {
		return ""
	}
	var m map[string]string
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	return m["faro"]
}

func saveFaro(addr string) {
	_ = os.WriteFile(filepath.Join(dataDirOrDot(), "faros.json"),
		[]byte(fmt.Sprintf(`{"faro":%q}`, addr)), 0600)
}

// ── ciclo de vida ──────────────────────────────────────────────

// SetDataDir fija el hogar del nodo (storage privado de la app).
// Jubila el os.Chdir del shim viejo: rutas explícitas siempre.
func SetDataDir(path string) {
	mu.Lock()
	defer mu.Unlock()
	if path == "" {
		path = "."
	}
	_ = os.MkdirAll(path, 0700)
	dataDir = path
	os.Setenv("XION_HOME", path)

	if id == nil {
		if idd, err := identity.LoadOrCreate(path); err == nil {
			id = idd
		} else {
			logf("sdk: identidad ERROR: %v", err)
		}
	}
	als = loadAliasStore(path)
	grpMu.Lock()
	grps = loadGroupStore(path)
	grpMu.Unlock()
	logf("sdk: DataDir %s", path)
}

func ensureIdentity() identity.Identity {
	mu.Lock()
	defer mu.Unlock()
	if id != nil {
		return id
	}
	if dataDir == "" {
		return nil
	}
	idd, err := identity.LoadOrCreate(dataDir)
	if err != nil {
		logf("sdk: identidad ERROR: %v", err)
		return nil
	}
	id = idd
	return id
}

func currentKernel() kernel.Kernel {
	mu.Lock()
	defer mu.Unlock()
	return k
}

func currentIdentity() identity.Identity {
	mu.Lock()
	defer mu.Unlock()
	return id
}

// ConnectFaro arranca el kernel contra el faro dado.
// Retorna "OK" o "ERROR: ..." — contrato de la piel.
func ConnectFaro(addr string) string {
	mu.Lock()
	defer mu.Unlock()

	addr = normalizeFaro(addr)

	// ANTIFLUJO 0017 (doctrina: el nodo decide): la piel pide "conectar"
	// cada vez que levanta la vista (minimizar y abrir, activity
	// recreada, paranoia del resume). Si el kernel ya está vivo contra
	// ESTE faro, no hay nada que hacer: ni socket nuevo, ni handshake,
	// ni "Gate OK" en el faro. Antes cada pedido era stopKernel +
	// kernel de cero + puerto nuevo + handshake — el churn de ver
	// el gate registrarse cada vez que abrís SanJorge.
	if k != nil && addr == faroAddr && k.Stats().FaroConnected {
		return "OK (ya conectado)"
	}

	// ANTIFLUJO 0017: la piel que insiste no arranca kernels en rafaga.
	// Cada arranque es un socket nuevo con puerto nuevo y un handshake
	// nuevo — exactamente lo que llenó el gate de kati. Por faro y por
	// proceso: máximo uno cada 15 s.
	antiflujoMu.Lock()
	if t, ok := antiflujoUltimo[addr]; ok && time.Since(t) < antiflujoVentana {
		antiflujoMu.Unlock()
		return "ERROR: antiflujo — ese faro ya arrancó hace menos de 15 s; esperá"
	}
	antiflujoUltimo[addr] = time.Now()
	antiflujoMu.Unlock()

	stopKernelLocked()

	idd := id
	if idd == nil {
		var err error
		idd, err = identity.LoadOrCreate(dataDir)
		if err != nil {
			return "ERROR: identidad: " + err.Error()
		}
		id = idd
	}

	faroClient := signaling.New(idd, signaling.Config{Addr: addr})

	kern := kernel.New(kernel.Config{
		FaroAddr:  addr,
		DataDir:   dataDir,
		DebugMode: os.Getenv("XIONIA_SDK_DEBUG") != "",
	}, faroClient)

	// JAMÁS ctx con timeout — bug #1 histórico. WithCancel para Stop/Reset.
	ctx, cancel := context.WithCancel(context.Background())
	if err := kern.Start(ctx); err != nil {
		cancel()
		return "ERROR: kernel: " + err.Error()
	}
	kern.OnMessage(handleIncoming)

	k = kern
	kCancel = cancel
	faroAddr = addr
	saveFaro(addr)

	// onboarding tardío: peers importados antes del arranque
	for _, p := range pending {
		ed, e1 := hex.DecodeString(p.edHex)
		x, e2 := hex.DecodeString(p.xHex)
		if e1 != nil || e2 != nil {
			continue
		}
		if p.kemHex != "" {
			if kem, e3 := hex.DecodeString(p.kemHex); e3 == nil && len(kem) == pq.PubKemSize {
				if kp, ok := kern.(interface {
					AddPeerPQ(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
				}); ok {
					_ = kp.AddPeerPQ(p.did, ed, x, kem)
				} else {
					_ = kern.AddPeer(p.did, ed, x) // kernel sin PQ: legado
				}
				continue
			}
		}
		_ = kern.AddPeer(p.did, ed, x)
	}
	pending = nil

	logf("sdk: kernel iniciado — faro %s", addr)
	return "OK"
}

func stopKernelLocked() {
	if k != nil {
		_ = k.Stop()
		k = nil
	}
	if kCancel != nil {
		kCancel()
		kCancel = nil
	}
	// 0023 · VoIP: kernel abajo = llamada muerta. Evento "ended" con
	// motivo para que la piel cierre la pantalla de llamada.
	xferStopManager()
	voipResetLocked("conexión perdida")
}

// GetFaroAddr — "addr (estado)": la piel parsea el "(off)" para
// reconectar al resume. El "(conectado)" es el faro vivo.
func GetFaroAddr() string {
	kern := currentKernel()
	mu.Lock()
	addr := faroAddr
	mu.Unlock()
	if addr == "" {
		addr = readSavedFaro()
	}
	if addr == "" {
		addr = seedFaro
	}
	state := "off"
	if kern != nil && kern.Stats().FaroConnected {
		state = "conectado"
	}
	return fmt.Sprintf("%s (%s)", addr, state)
}

// ── identidad ─────────────────────────────────────────────────

func GetMyDID() string {
	idd := ensureIdentity()
	if idd == nil {
		return "ERROR: sin identidad"
	}
	return idd.DID()
}

// GetMyIdentity — formato multilínea exacto del contrato:
// "DID: ...\nPubEd: ...\nPubX: ...\nPubKem: ..." (0022: la 4ta línea
// solo aparece si el nodo tiene identidad PQ — un node.key v1 migrado
// la gana solo; uno corrupto cae a legado y muestra las 3 de siempre).
func GetMyIdentity() string {
	idd := ensureIdentity()
	if idd == nil {
		return "ERROR: sin identidad"
	}
	base := fmt.Sprintf("DID: %s\nPubEd: %s\nPubX: %s",
		idd.DID(),
		hex.EncodeToString(idd.PubKeyEd()),
		hex.EncodeToString(idd.PubKeyX()[:]))
	if kemID, ok := idd.(identity.KEMSource); ok {
		if pqID := kemID.PQIdentity(); pqID != nil {
			base += "\nPubKem: " + hex.EncodeToString(pqID.PubKem())
		}
	}
	return base
}

// GetMyPQJSON (0022 · PQ en la piel): el estado PQ del nodo para la
// UI. Contrato:
//
//	{"pq":true,"fingerprint":"a1b2-c3d4-e5f6-a7b8"}
//	{"pq":false,"reason":"legado"}
//
// La huella son 8 bytes de SHA-256(PubX||PubKem) en 4 grupos — la
// misma que se compara por teléfono/voz contra la del otro extremo.
func GetMyPQJSON() string {
	idd := ensureIdentity()
	if idd == nil {
		return `{"pq":false,"reason":"sin identidad"}`
	}
	pqID := pqIdentityOf(idd)
	if pqID == nil {
		return `{"pq":false,"reason":"legado"}`
	}
	b, _ := json.Marshal(map[string]string{
		"pq":          "true",
		"fingerprint": pqID.Fingerprint(),
	})
	return string(b)
}

// ExportACLPacket — LA LÍNEA DE 4 CLAVES (0022): con identidad PQ el
// paquete gana la pública ML-KEM-768 al final. Un par 2.0 que la
// importa queda habilitado para IKpsk2 híbrido; un nodo viejo que
// reciba la misma línea ignora el 5to campo (len>=5) y sigue igual.
func ExportACLPacket() string {
	idd := ensureIdentity()
	if idd == nil {
		return "ERROR: sin identidad"
	}
	base := fmt.Sprintf("acl import %s %s %s",
		idd.DID(),
		hex.EncodeToString(idd.PubKeyEd()),
		hex.EncodeToString(idd.PubKeyX()[:]))
	if pqID := pqIdentityOf(idd); pqID != nil {
		base += " " + hex.EncodeToString(pqID.PubKem())
	}
	return base
}

// pqIdentityOf — la PQ propia vía type assertion (KEMSource): la
// interface Identity de toda la vida no cambia (regla de la casa).
func pqIdentityOf(idd identity.Identity) *pq.Identity {
	if ks, ok := idd.(identity.KEMSource); ok {
		return ks.PQIdentity()
	}
	return nil
}

// ── ACL ────────────────────────────────────────────────────────

// ImportACLPacket — paquete multilínea: "acl import <did> <ed> <x>",
// "alias add <nombre> <did>", o un QR de grupo completo
// ("xion-group:<alias>:<nombre>:<aclDelAdmin>" — el flujo que la piel
// anuncia y nunca tuvo: acá vive).
func ImportACLPacket(packet string) {
	if rest, ok := strings.CutPrefix(strings.TrimSpace(packet), "xion-group:"); ok {
		joinGroupByQR(rest)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	for _, line := range strings.Split(packet, "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		// 0022: "acl import did ed x [kem]" — la 4ta clave es
		// opcional para no romper los QR de la era 1.6.
		if strings.HasPrefix(line, "acl import ") && len(fields) >= 5 {
			kem := ""
			if len(fields) >= 6 {
				kem = fields[5]
			}
			importPeerLocked(fields[2], fields[3], fields[4], kem)
		} else if strings.HasPrefix(line, "alias add ") && len(fields) >= 4 {
			if als == nil {
				als = loadAliasStore(dataDir)
			}
			_ = als.add(fields[2], fields[3])
		}
	}
}

// importPeerLocked — alta de un par con o sin clave PQ (0022). La
// PubKem (hex de 1184 B) solo entra si el kernel la acepta; vacía o
// corrupta = alta legada, nunca error duro.
func importPeerLocked(did, edHex, xHex, kemHex string) {
	if k != nil {
		ed, e1 := hex.DecodeString(edHex)
		x, e2 := hex.DecodeString(xHex)
		if e1 != nil || e2 != nil {
			logf("sdk: import peer hex inválido: %s", did)
			return
		}
		var kem []byte
		if kemHex != "" {
			k2, e3 := hex.DecodeString(kemHex)
			if e3 != nil || len(k2) != pq.PubKemSize {
				logf("sdk: PubKem de %s inválida — alta legada", did)
			} else {
				kem = k2
			}
		}
		if len(kem) == pq.PubKemSize {
			if kp, ok := k.(interface {
				AddPeerPQ(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
			}); ok {
				if err := kp.AddPeerPQ(did, ed, x, kem); err != nil {
					logf("sdk: AddPeerPQ %s: %v", did, err)
				}
				return
			}
		}
		if err := k.AddPeer(did, ed, x); err != nil {
			logf("sdk: AddPeer %s: %v", did, err)
		}
		return
	}
	pending = append(pending, pendingPeer{did: did, edHex: edHex, xHex: xHex, kemHex: kemHex})
	logf("sdk: peer %s en cola (kernel no iniciado)", did)
}

// joinGroupByQR — la unión que el QR de grupo promete ("al escanearlo
// se unirá automáticamente"): importa la ACL del admin, arma el grupo
// local (el admin manda; el GROUP_SYNC lo reconciliará) y le avisa con
// GROUP_JOIN — que dispara su lado de la distribución.
// Residuo: escaneado con kernel apagado, el aviso no se repite al
// conectar (el sync del admin lo reconcilia apenas hable).
func joinGroupByQR(rest string) {
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) < 3 {
		return
	}
	alias, name, adminPacket := parts[0], parts[1], parts[2]

	// 1) la ACL del admin viene adentro del QR
	ImportACLPacket(adminPacket)

	adminDID := ""
	if fields := strings.Fields(adminPacket); len(fields) >= 3 {
		adminDID = fields[2] // "acl import <did> ..."
	}
	idd := ensureIdentity()
	if adminDID == "" || idd == nil || adminDID == idd.DID() {
		return
	}

	// 2) grupo local — el admin manda
	grpMu.Lock()
	if grps == nil {
		grps = loadGroupStore(dataDirOrDot())
	}
	if grps.groups[alias] == nil {
		grps.groups[alias] = &Group{
			Alias:   alias,
			Name:    name,
			Members: []string{adminDID, idd.DID()},
			Admin:   adminDID,
		}
		_ = grps.save()
	}
	grpMu.Unlock()

	// 3) el aviso al admin — dispara GROUP_ACL_SHARE + GROUP_SYNC
	kern := currentKernel()
	if kern == nil {
		logf("sdk: unido a '%s' localmente (kernel off)", alias)
		return
	}
	myPacket := ExportACLPacket() // 0022: 4 claves si hay PQ — el grupo entero habla híbrido
	if strings.HasPrefix(myPacket, "ERROR") {
		return
	}
	join := fmt.Sprintf("GROUP_JOIN:%s:%s", alias, myPacket)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := kern.Send(ctx, adminDID, []byte(join)); err != nil {
		logf("sdk: GROUP_JOIN '%s': %v", alias, err)
	} else {
		logf("sdk: GROUP_JOIN enviado — '%s'", alias)
	}
}

// ReloadACL — en el kernel nuevo la ACL vive en vivo: AddPeer persiste
// al instante. Se conserva por contrato de la piel: no-op consciente.
func ReloadACL() {
	logf("sdk: ReloadACL — la ACL vive en vivo en el kernel")
}

// ── aliases (aliases.json — formato del CLI, byte compatible) ─

type aliasStore struct {
	path    string
	mu      sync.RWMutex      // FIX AUDIT: iteraciones bajo lock — ver nota abajo
	aliases map[string]string // alias → DID
}

// FIX AUDIT: el lock global del SDK (mu) protege el PUNTERO als, no el
// mapa que apunta: ListAliases/GetContactsJSON/displayName hacían
// mu.Lock(); a := als; mu.Unlock() y recién ahí iteraban a.list() /
// a.reverseLookup() sin protección. Contra un SetAlias o ImportACLPacket
// simultáneo es un fatal concurrent map iteration and map write — en la
// frontera cgo tumba la app Flutter completa. El mutex vive DENTRO.

func loadAliasStore(dir string) *aliasStore {
	s := &aliasStore{
		path:    filepath.Join(dir, "aliases.json"),
		aliases: map[string]string{},
	}
	b, err := os.ReadFile(s.path)
	if err == nil {
		_ = json.Unmarshal(b, &s.aliases)
	}
	return s
}

func (s *aliasStore) saveLocked() error {
	b, err := json.MarshalIndent(s.aliases, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, b, 0600)
}

func (s *aliasStore) add(name, did string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aliases[name] = did
	return s.saveLocked()
}

func (s *aliasStore) remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.aliases, name)
	return s.saveLocked()
}

func (s *aliasStore) removeByDID(did string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, d := range s.aliases {
		if d == did {
			delete(s.aliases, n)
		}
	}
	_ = s.saveLocked()
}

func (s *aliasStore) get(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.aliases[name]
	return d, ok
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

type aliasPair struct{ name, did string }

func (s *aliasStore) list() []aliasPair {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]aliasPair, 0, len(s.aliases))
	for n, d := range s.aliases {
		out = append(out, aliasPair{n, d})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func SetAlias(did, alias string) {
	mu.Lock()
	defer mu.Unlock()
	if als == nil {
		als = loadAliasStore(dataDir)
	}
	_ = als.add(alias, did)
}

func RemoveAlias(did string) {
	mu.Lock()
	defer mu.Unlock()
	if als == nil {
		return
	}
	als.removeByDID(did)
}

func ListAliases() string {
	mu.Lock()
	a := als
	mu.Unlock()
	if a == nil {
		return "[]"
	}
	type entry struct {
		Alias string `json:"alias"`
		DID   string `json:"did"`
	}
	out := make([]entry, 0)
	for _, p := range a.list() {
		out = append(out, entry{p.name, p.did})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// ── contactos ──────────────────────────────────────────────────

type contactEntry struct {
	DID           string `json:"did"`
	Alias         string `json:"alias"`
	PQ            bool   `json:"pq"`             // 0022: el par tiene PubKem → sesión IKpsk2 híbrida
	PQFingerprint string `json:"pq_fingerprint"` // 0022: huella de 16 chars para comparar de oído
}

func GetContactsJSON() string {
	kern := currentKernel()
	if kern != nil {
		mu.Lock()
		a := als
		mu.Unlock()
		peers := kern.ACL().List()
		out := make([]contactEntry, 0, len(peers))
		for _, p := range peers {
			alias := ""
			if a != nil {
				alias = a.reverseLookup(p.DID)
			}
			e := contactEntry{DID: p.DID, Alias: alias}
			// 0022 · PQ: huella del par desde su PubX+PubKem
			// de ACL. Sin PubKem = par legado (pq=false).
			if p.PubKeyKem != "" {
				if x, err := hex.DecodeString(p.PubKeyX); err == nil {
					if kem, err2 := hex.DecodeString(p.PubKeyKem); err2 == nil {
						e.PQ = true
						e.PQFingerprint = pq.FingerprintOf(x, kem)
					}
				}
			}
			out = append(out, e)
		}
		b, _ := json.Marshal(out)
		return string(b)
	}
	// Instalación fresca: QR escaneado ANTES de conectar el faro —
	// el contacto ya tiene que verse. Sin kernel: archivo + pendientes.
	b, _ := json.Marshal(contactsNoKernel())
	return string(b)
}

// contactsNoKernel — sin kernel andando: acl.json (si existe, escrito
// por un kernel anterior) + los pendientes en memoria. Residuo: si el
// usuario escanea, mata la app y la reabre SIN conectar jamás, el
// pendiente se pierde — el kernel lo persiste apenas arranca.
func contactsNoKernel() []contactEntry {
	mu.Lock()
	a := als
	pend := append([]pendingPeer(nil), pending...)
	mu.Unlock()

	seen := map[string]bool{}
	out := []contactEntry{}

	b, err := os.ReadFile(filepath.Join(dataDirOrDot(), "acl.json"))
	if err == nil {
		var raw map[string]json.RawMessage
		if json.Unmarshal(b, &raw) == nil {
			var peersRaw json.RawMessage
			for key, val := range raw {
				if strings.EqualFold(key, "peers") { // tolerante al esquema
					peersRaw = val
					break
				}
			}
			if peersRaw != nil {
				var peers map[string]json.RawMessage
				if json.Unmarshal(peersRaw, &peers) == nil {
					for did := range peers {
						if seen[did] {
							continue
						}
						seen[did] = true
						alias := ""
						if a != nil {
							alias = a.reverseLookup(did)
						}
						out = append(out, contactEntry{DID: did, Alias: alias})
					}
				}
			}
		}
	}
	for _, p := range pend {
		if seen[p.did] {
			continue
		}
		seen[p.did] = true
		alias := ""
		if a != nil {
			alias = a.reverseLookup(p.did)
		}
		e := contactEntry{DID: p.did, Alias: alias}
		if p.kemHex != "" {
			if x, err := hex.DecodeString(p.xHex); err == nil && len(x) == pq.EphXSize {
				if kem, err2 := hex.DecodeString(p.kemHex); err2 == nil && len(kem) == pq.PubKemSize {
					e.PQ = true
					e.PQFingerprint = pq.FingerprintOf(x, kem)
				}
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DID < out[j].DID })
	return out
}

// ── baja individual (parche 0019 · zappa 2.0) ──────────────────

// RemoveContact — borrar UN contacto sin reset total (el pedido de campo
// del 23/11: "poder borrar un contacto sin necesidad de hacer un reset
// total desde el menú"). Baja de la ACL (en vivo si hay kernel, en disco
// si no), de los alias que apunten al DID, de las membresías de grupos,
// de los pendientes de onboarding y del inbox dirigido. La identidad
// propia, el resto de los contactos y los grupos quedan intactos.
// Contrato de la piel: "OK" o "ERROR: ...".
func RemoveContact(did string) string {
	did = strings.TrimSpace(did)
	if did == "" {
		return "ERROR: DID vacío"
	}
	if idd := currentIdentity(); idd != nil && did == idd.DID() {
		return "ERROR: no podés eliminarte a vos mismo"
	}

	mu.Lock()
	kern := k
	dir := dataDir
	a := als
	mu.Unlock()

	if kern != nil {
		// En vivo: RemovePeer baja la ACL (persiste al instante),
		// reconstruye el índice del relay y las rutas de ICE — el par
		// deja de existir para el nodo SIN reiniciar nada.
		if err := kern.RemovePeer(did); err != nil {
			return "ERROR: " + err.Error()
		}
	} else {
		// Sin kernel: la baja va directa al archivo. LoadACL con acl.json
		// ausente devuelve una ACL vacía (sin error) — borrar un DID que
		// solo vivía en `pending` no falla: reescribe igual y sigue.
		if dir == "" {
			dir = "."
		}
		if acl, err := identity.LoadACL(dir); err == nil {
			if err := acl.Remove(did); err != nil {
				return "ERROR: " + err.Error()
			}
		} else {
			logf("sdk: RemoveContact: LoadACL: %v (sigo con alias/grupos/pending)", err)
		}
	}

	// alias que apunten al DID → fuera
	if a != nil {
		a.removeByDID(did)
	}

	// membresías: sale de todas las listas de miembros; los grupos
	// siguen vivos (si quedó vacío, se borra aparte si quiere)
	grpMu.Lock()
	if grps != nil {
		dirty := false
		for _, g := range grps.groups {
			out := make([]string, 0, len(g.Members))
			for _, m := range g.Members {
				if m != did {
					out = append(out, m)
				}
			}
			if len(out) != len(g.Members) {
				g.Members = out
				dirty = true
			}
		}
		if dirty {
			_ = grps.save()
		}
	}
	grpMu.Unlock()

	// pendientes de onboarding (QR escaneado antes de conectar el faro)
	mu.Lock()
	if len(pending) > 0 {
		out := make([]pendingPeer, 0, len(pending))
		for _, p := range pending {
			if p.did != did {
				out = append(out, p)
			}
		}
		pending = out
	}
	mu.Unlock()

	// inbox dirigido: sus mensajes ya no interesan
	msgMu.Lock()
	if len(inbox) > 0 {
		out := make([]inboxMsg, 0, len(inbox))
		for _, m := range inbox {
			if m.FromDID != did {
				out = append(out, m)
			}
		}
		inbox = out
	}
	msgMu.Unlock()

	logf("sdk: contacto eliminado: %s", did)
	return "OK"
}

// ── chat ───────────────────────────────────────────────────────

// SendChat — resuelve alias→DID y envía por el kernel.
// Retorna "📤 Enviado (direct|relay)" o "ERROR: ..." — contrato.
func SendChat(target, msg string) string {
	kern := currentKernel()
	if kern == nil {
		return "ERROR: kernel no iniciado (ConnectFaro primero)"
	}
	mu.Lock()
	a := als
	mu.Unlock()

	did := target
	if a != nil {
		if d, ok := a.get(target); ok {
			did = d
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kind, err := kern.Send(ctx, did, []byte(msg))
	if err != nil {
		return "ERROR: " + err.Error()
	}
	return fmt.Sprintf("📤 Enviado (%s)", kind)
}

// ── cola de entrada (estructurada + display legado) ────────────

// inboxMsg — entrada de la cola de entrada. Los campos estructurados
// son el contrato nuevo (PollMessagesJSON, piel 1.6): enrutado por
// identidad exacta (from_did / group) sin parsear strings formateados.
// El display() es el formato legado que PollMessages sigue entregando.
type inboxMsg struct {
	Type    string `json:"type"`     // hoy siempre "chat"; 2.0 agrega call/pq
	FromDID string `json:"from_did"` // DID real del remitente (no el alias)
	From    string `json:"from"`     // display: alias si existe, si no el DID
	Group   string `json:"group"`    // alias del grupo, vacío si es 1:1
	Text    string `json:"text"`     // texto crudo, sin formato
}

func (m inboxMsg) display() string {
	if m.Group != "" {
		return fmt.Sprintf("[GRUPO:%s] %s: %s", m.Group, m.From, m.Text)
	}
	return fmt.Sprintf("%s: %s", m.From, m.Text)
}

// PollMessagesJSON — drena la cola como JSON estructurado (contrato
// de la piel 1.6): [{"type","from_did","from","group","text"},...]
func PollMessagesJSON() string {
	msgMu.Lock()
	defer msgMu.Unlock()
	if len(inbox) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(inbox)
	inbox = nil
	return string(b)
}

// PollMessages — drena la cola en formato legado (strings display).
// Es LA MISMA cola que PollMessagesJSON: leer por una consume de la
// otra — no hay doble entrega entre pieles vieja y nueva.
func PollMessages() string {
	msgMu.Lock()
	defer msgMu.Unlock()
	if len(inbox) == 0 {
		return "[]"
	}
	out := make([]string, 0, len(inbox))
	for _, m := range inbox {
		out = append(out, m.display())
	}
	inbox = nil
	b, _ := json.Marshal(out)
	return string(b)
}

func pushInbox(m inboxMsg) {
	msgMu.Lock()
	inbox = append(inbox, m)
	if len(inbox) > msgCap {
		inbox = inbox[len(inbox)-msgCap:]
	}
	msgMu.Unlock()
	pushMsgAlert(m)
}

// displayName — alias si existe, DID COMPLETO si no. La piel 1.6
// enruta por from_did exacto (PollMessagesJSON) y usa esto sólo para
// mostrar; la piel vieja filtraba con contains(alias) || contains(did)
// y un DID truncado la rompía. (Hallazgo del main.dart.)
func displayName(did string) string {
	mu.Lock()
	a := als
	mu.Unlock()
	if a != nil {
		if n := a.reverseLookup(did); n != "" {
			return n
		}
	}
	return did
}

// ── recepción ──────────────────────────────────────────────────

// handleIncoming — el kernel entrega (peerDID, payload).
// El display es directo (solo toca la cola local); el CONTROL de grupos
// puede llamar a Send → corre en goroutine aparte, JAMÁS en el hilo de
// recepción del kernel (regla anti-deadlock).
func handleIncoming(peerDID string, payload []byte) {
	// 0023 · VoIP: la voz y su señalización se rutear ANTES del chat.
	// Frames VP1: binarios, path rápido sin red (hilo de recepción
	// seguro). CALL:*: control, en goroutine propia porque puede
	// responder por la red (regla anti-deadlock).
	if voip.IsFrame(payload) {
		voipHandleFrame(peerDID, payload)
		return
	}
	cmd := string(payload)
	if voip.IsControl(payload) {
		go voipHandleControl(peerDID, cmd)
		return
	}
	if cmd == pingMagic {
		return
	}
	if xferHandleIncoming(peerDID, payload) {
		return
	}
	if !strings.HasPrefix(cmd, "GROUP") {
		pushInbox(inboxMsg{Type: "chat", FromDID: peerDID, From: displayName(peerDID), Text: cmd})
		return
	}
	if strings.HasPrefix(cmd, "GROUP:") { // mensaje de grupo
		parts := strings.SplitN(cmd, ":", 3)
		if len(parts) == 3 {
			pushInbox(inboxMsg{Type: "chat", FromDID: peerDID, From: displayName(peerDID), Group: parts[1], Text: parts[2]})
		}
		return
	}
	go handleGroupControl(peerDID, cmd)
}

func handleGroupControl(peerDID, cmd string) {
	switch {
	case strings.HasPrefix(cmd, "GROUP_SYNC:"):
		parts := strings.SplitN(cmd, ":", 3)
		if len(parts) < 3 {
			return
		}
		var g Group
		if json.Unmarshal([]byte(parts[2]), &g) != nil {
			return
		}
		if g.Admin != peerDID {
			logf("sdk: GROUP_SYNC rechazado — %s no es admin", peerDID)
			return
		}
		grpMu.Lock()
		if grps == nil {
			grps = loadGroupStore(dataDirOrDot())
		}
		grps.groups[g.Alias] = &g
		_ = grps.save()
		grpMu.Unlock()
		logf("sdk: grupo '%s' sincronizado (%d miembros)", g.Alias, len(g.Members))

	case strings.HasPrefix(cmd, "GROUP_DELETE:"):
		deleteGroup(strings.TrimPrefix(cmd, "GROUP_DELETE:"))
		logf("sdk: grupo eliminado por admin")

	case strings.HasPrefix(cmd, "GROUP_KICKED:"):
		deleteGroup(strings.TrimPrefix(cmd, "GROUP_KICKED:"))
		logf("sdk: expulsado del grupo")

	case strings.HasPrefix(cmd, "GROUP_LEAVE:"):
		parts := strings.SplitN(cmd, ":", 3)
		if len(parts) < 3 {
			return
		}
		removeMember(parts[1], parts[2])
		logf("sdk: %s salió del grupo '%s'", parts[2], parts[1])

	case strings.HasPrefix(cmd, "GROUP_JOIN:"):
		handleGroupJoin(peerDID, cmd)

	case strings.HasPrefix(cmd, "GROUP_ACL_SHARE:"):
		parts := strings.SplitN(cmd, ":", 3)
		if len(parts) < 3 {
			return
		}
		importPacketLive(parts[2])
		logf("sdk: ACL compartida importada")
	}
}

// handleGroupJoin — el nuevo miembro manda su ACL al grupo.
// Si soy admin: agrego, distribuyo su ACL a todos, y re-sincronizo.
// RESIDUO (paso 3 del flujo viejo — mandarle al nuevo las ACLs de los
// demás): lo cubre el QR de grupo; para automatizarlo falta verificar
// si identity.Peer expone las claves públicas.
func handleGroupJoin(peerDID, cmd string) {
	parts := strings.SplitN(cmd, ":", 3)
	if len(parts) < 3 {
		return
	}
	alias, aclPacket := parts[1], parts[2]

	importPacketLive(aclPacket)
	logf("sdk: GROUP_JOIN — %s → '%s'", peerDID, alias)

	idd := currentIdentity()
	if idd == nil {
		return
	}

	var (
		syncPayload string
		members     []string
		isAdmin     bool
	)
	grpMu.Lock()
	if grps != nil {
		g := grps.groups[alias]
		if g != nil {
			isAdmin = g.Admin == idd.DID()
			if isAdmin {
				found := false
				for _, m := range g.Members {
					if m == peerDID {
						found = true
						break
					}
				}
				if !found {
					g.Members = append(g.Members, peerDID)
				}
				_ = grps.save()
			}
			members = append([]string(nil), g.Members...)
			if b, err := json.Marshal(g); err == nil {
				syncPayload = fmt.Sprintf("GROUP_SYNC:%s:%s", alias, string(b))
			}
		}
	}
	grpMu.Unlock()

	kern := currentKernel()
	if kern == nil || !isAdmin {
		return
	}

	// su ACL a todos los demás
	share := fmt.Sprintf("GROUP_ACL_SHARE:%s:%s", alias, aclPacket)
	for _, m := range members {
		if m == idd.DID() || m == peerDID {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = kern.Send(ctx, m, []byte(share))
		cancel()
	}
	// re-sincronización del grupo
	for _, m := range members {
		if m == idd.DID() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = kern.Send(ctx, m, []byte(syncPayload))
		cancel()
	}
}

// importPacketLive — import de ACL desde una goroutine del kernel.
func importPacketLive(packet string) {
	for _, line := range strings.Split(packet, "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if strings.HasPrefix(line, "acl import ") && len(fields) >= 5 {
			kern := currentKernel()
			if kern == nil {
				continue
			}
			ed, e1 := hex.DecodeString(fields[3])
			x, e2 := hex.DecodeString(fields[4])
			if e1 != nil || e2 != nil {
				continue
			}
			// 0022: la 4ta clave viaja con el mismo paquete.
			if len(fields) >= 6 {
				if kem, e3 := hex.DecodeString(fields[5]); e3 == nil && len(kem) == pq.PubKemSize {
					if kp, ok := kern.(interface {
						AddPeerPQ(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
					}); ok {
						_ = kp.AddPeerPQ(fields[2], ed, x, kem)
						continue
					}
				}
			}
			_ = kern.AddPeer(fields[2], ed, x)
		} else if strings.HasPrefix(line, "alias add ") && len(fields) >= 4 {
			mu.Lock()
			if als == nil {
				als = loadAliasStore(dataDir)
			}
			_ = als.add(fields[2], fields[3])
			mu.Unlock()
		}
	}
}

// ── grupos ─────────────────────────────────────────────────────

type Group struct {
	Alias   string   `json:"alias"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
	Admin   string   `json:"admin"`
}

type groupStore struct {
	path   string
	groups map[string]*Group
}

func loadGroupStore(dir string) *groupStore {
	s := &groupStore{
		path:   filepath.Join(dir, "groups.json"),
		groups: map[string]*Group{},
	}
	b, err := os.ReadFile(s.path)
	if err == nil {
		_ = json.Unmarshal(b, &s.groups)
	}
	return s
}

func (s *groupStore) save() error {
	b, err := json.MarshalIndent(s.groups, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, b, 0600)
}

func deleteGroup(alias string) {
	grpMu.Lock()
	defer grpMu.Unlock()
	if grps == nil {
		return
	}
	delete(grps.groups, alias)
	_ = grps.save()
}

func removeMember(alias, did string) {
	grpMu.Lock()
	defer grpMu.Unlock()
	if grps == nil {
		return
	}
	g := grps.groups[alias]
	if g == nil {
		return
	}
	out := make([]string, 0, len(g.Members))
	for _, m := range g.Members {
		if m != did {
			out = append(out, m)
		}
	}
	g.Members = out
	_ = grps.save()
}

// 0046 · S-03 · bajas de grupo expuestas
func GroupDelete(alias string) string {
	idd := ensureIdentity()
	grpMu.Lock()
	var adminDID string
	var members []string
	if grps != nil && grps.groups[alias] != nil {
		adminDID = grps.groups[alias].Admin
		members = append([]string(nil), grps.groups[alias].Members...)
	}
	grpMu.Unlock()

	deleteGroup(alias)

	if kern := currentKernel(); kern != nil && idd != nil {
		if adminDID == idd.DID() {
			for _, m := range members {
				if m != idd.DID() {
					ctx, c := context.WithTimeout(context.Background(), 4*time.Second)
					_, _ = kern.Send(ctx, m, []byte("GROUP_DELETE:"+alias))
					c()
				}
			}
		} else if adminDID != "" {
			ctx, c := context.WithTimeout(context.Background(), 4*time.Second)
			_, _ = kern.Send(ctx, adminDID, []byte(fmt.Sprintf("GROUP_LEAVE:%s:%s", alias, idd.DID())))
			c()
		}
	}
	return "OK"
}

func CreateGroup(alias, name string) string {
	if alias == "" {
		return "ERROR: alias vacío"
	}
	idd := ensureIdentity()
	if idd == nil {
		return "ERROR: sin identidad"
	}
	grpMu.Lock()
	defer grpMu.Unlock()
	if grps == nil {
		grps = loadGroupStore(dataDirOrDot())
	}
	if _, exists := grps.groups[alias]; exists {
		return "ERROR: el grupo ya existe"
	}
	grps.groups[alias] = &Group{
		Alias:   alias,
		Name:    name,
		Members: []string{idd.DID()},
		Admin:   idd.DID(),
	}
	_ = grps.save()
	return "OK"
}

func GroupSend(alias, message string) string {
	idd := ensureIdentity()
	if idd == nil {
		return "ERROR: sin identidad"
	}
	grpMu.Lock()
	var g *Group
	if grps != nil {
		g = grps.groups[alias]
	}
	grpMu.Unlock()
	if g == nil {
		return "ERROR: grupo '" + alias + "' no existe"
	}
	kern := currentKernel()
	if kern == nil {
		return "ERROR: kernel no iniciado"
	}
	sent := 0
	payload := fmt.Sprintf("GROUP:%s:%s", alias, message)
	for _, m := range g.Members {
		if m == idd.DID() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := kern.Send(ctx, m, []byte(payload))
		cancel()
		if err == nil {
			sent++
		}
	}
	if sent == 0 {
		return "ERROR: sin destinatarios alcanzados"
	}
	return fmt.Sprintf("OK:%d", sent)
}

func ListGroups() string {
	grpMu.Lock()
	defer grpMu.Unlock()
	if grps == nil {
		return "[]"
	}
	out := make([]*Group, 0, len(grps.groups))
	for _, g := range grps.groups {
		out = append(out, g)
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func GroupAddMember(alias, targetDID string) string {
	idd := ensureIdentity()
	if idd == nil {
		return "ERROR: sin identidad"
	}
	var syncPayload string
	grpMu.Lock()
	if grps == nil {
		grps = loadGroupStore(dataDirOrDot())
	}
	g := grps.groups[alias]
	if g == nil {
		grpMu.Unlock()
		return "ERROR: grupo '" + alias + "' no existe"
	}
	if g.Admin != idd.DID() {
		grpMu.Unlock()
		return "ERROR: solo el admin puede agregar miembros"
	}
	found := false
	for _, m := range g.Members {
		if m == targetDID {
			found = true
			break
		}
	}
	if !found {
		g.Members = append(g.Members, targetDID)
		_ = grps.save()
	}
	if b, err := json.Marshal(g); err == nil {
		syncPayload = fmt.Sprintf("GROUP_SYNC:%s:%s", alias, string(b))
	}
	members := append([]string(nil), g.Members...)
	grpMu.Unlock()

	kern := currentKernel()
	if kern == nil {
		return "OK" // guardado local; sincroniza al conectar
	}
	for _, m := range members {
		if m == idd.DID() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = kern.Send(ctx, m, []byte(syncPayload))
		cancel()
	}
	return "OK"
}

// ── reset total (contrato de fábrica de la piel) ──────────────

func Reset() {
	mu.Lock()
	defer mu.Unlock()
	stopKernelLocked()

	// ANTIFLUJO 0017: Reset es "empezar de cero" — también para el freno.
	antiflujoMu.Lock()
	antiflujoUltimo = make(map[string]time.Time)
	antiflujoMu.Unlock()

	msgMu.Lock()
	inbox = nil
	msgMu.Unlock()
	grpMu.Lock()
	grps = nil
	grpMu.Unlock()

	dir := dataDirOrDot()
	for _, f := range []string{"node.key", "acl.json", "aliases.json", "groups.json", "faros.json", "xionia.log"} {
		_ = os.Remove(filepath.Join(dir, f))
	}
	_ = os.RemoveAll(filepath.Join(dir, ".xion")) // huella del formato viejo

	pending = nil
	id = nil
	als = nil
	faroAddr = ""
	logf("sdk: RESET total")
}

// ── el puntapié de despertar (v8.9.1) ──────────────────────────

// Wake: la piel lo llama al volver de background. El kernel renegocia
// faro y túneles TODO en background — nada de trabajo pesado en el
// hilo de la interfaz. Devuelve "OK" o "ERROR: ..." (contrato de la piel).
func Wake() string {
	kern := currentKernel()
	if kern == nil {
		return "ERROR: kernel no iniciado"
	}
	// Assert opcional (patrón ClearACL): si el binario es viejo y no
	// tiene Wake, lo decimos claro en vez de romper.
	w, ok := kern.(interface{ Wake() })
	if !ok {
		return "ERROR: kernel sin Wake (binario viejo)"
	}
	w.Wake()
	return "OK"
}

// ForceRedial: escape hatch manual desde la UI para reenganchar ruta ICE/Noise muerta.
func ForceRedial(peerDID string) string {
	kern := currentKernel()
	if kern == nil {
		return "ERROR: kernel no iniciado"
	}
	if err := kern.ForceRedial(peerDID); err != nil {
		return "ERROR: " + err.Error()
	}
	return "OK"
}

// TunnelStatus (v9.0 · PIEL): "direct" / "relay" / "offline".
// El testigo de la piel — lo polea el timer de 2s que ya existe.
func TunnelStatus(peerDID string) string {
	kern := currentKernel()
	if kern == nil {
		return "offline"
	}
	t, ok := kern.(interface{ TunnelStatus(string) string })
	if !ok {
		return "offline"
	}
	return t.TunnelStatus(peerDID)
}

// IceDebug (0030-fix · OJOS): el diagnóstico del directo para la piel.
// JSON compacto de esquema SIEMPRE completo:
// {"phase":"gathering","stun":"stun:190.220.45.26:443","cands":2,
// "srflx":true,"remoto":"3s","conn":false} — dice POR QUÉ el testigo
// no enciende, no solo que no encendió. Los fallbacks también traen el
// esquema entero: "offline" no puede leerse como "SIN SRFLX".
func IceDebug(peerDID string) string {
	kern := currentKernel()
	if kern == nil {
		return `{"phase":"offline","stun":"","cands":0,"srflx":false,"remoto":"","conn":false}`
	}
	d, ok := kern.(interface{ IceDebug(string) string })
	if !ok {
		return `{"phase":"kernel-viejo","stun":"","cands":0,"srflx":false,"remoto":"","conn":false}`
	}
	return d.IceDebug(peerDID)
}
