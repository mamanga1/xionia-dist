// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package ice

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pionice "github.com/pion/ice/v4"
	"github.com/pion/transport/v3"
	"github.com/pion/transport/v3/stdnet"
)

// ── v8.3 · AUTO-HEAL (zombi) + OBSERVABILIDAD ─────────────────────────────
//
// ufrag NUEVO en un ICE_INFO = el peer reinició → reset total y renegociación.
// Un mensaje por relay = la directa está rota → Redial.
// REGLA DE PROPIEDAD: cada cleanup solo limpia su propio estado.
// OBSERVABILIDAD: XIONIA_ICE_DEBUG=1.

// ── v8.4.1 · NET ARTESANAL (Android) ──────────────────────────────────────
//
// pion arma su Net DENTRO de NewAgent y pregunta por las interfaces — en
// Android esa pregunta muere ("failed to create network: netlinkrib:
// permission denied"). LA CURA: no preguntar. La IP viva se DESCUBRE con un
// socket UDP conectado al faro (DialUDP no envía paquetes). Linux: stdnet.

var sharedNet transport.Net

func init() {
	if runtime.GOOS == "android" {
		sharedNet = &probeNet{Net: &stdnet.Net{}}
		iceLogf("net artesanal: listo (Android)")
		return
	}
	n, err := stdnet.NewNet()
	if err != nil {
		log.Printf("[ice] net propia (init): FALLÓ: %v", err)
		return
	}
	sharedNet = n
	if iceDebugOn {
		if ifs, e := n.Interfaces(); e == nil {
			iceLogf("net propia: %d interfaces al arranque", len(ifs))
		}
	}
}

// probeNet: transport.Net artesanal para Android. Hereda de stdnet todo lo
// demás y redefine SOLO Interfaces(): la IP que la tabla de rutas elige hoy.
type probeNet struct {
	*stdnet.Net
}

// v9.3 · PROBE ALINEADO AL FARO: el probe descubre la IP de la ruta por
// defecto marcando un UDP al faro (DialUDP no envía nada). Antes estaba
// clavado a la IP de fábrica: con otro faro (propio, federado, fallback)
// el probe seguía marcando al viejo — candidatos y watchRoute mirando la
// ruta equivocada.
var (
	probeTargetMu   sync.Mutex
	probeTargetAddr = &net.UDPAddr{IP: net.ParseIP("190.220.45.26"), Port: 443}
)

// SetProbeTarget alinea el probe con el faro en uso. Acepta host:puerto,
// host desnudo (→443) e IPv6 entre corchetes. IP literal: inmediato.
// Hostname: resuelve en background (no bloquea el arranque). Toda falla
// se loguea — el probe nunca vuelve a fallar a ciegas.
func SetProbeTarget(addr string) {
	if addr == "" {
		return
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "443" // sin puerto: el host es la dirección completa
	}
	if port == "" {
		port = "443"
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		iceEventf("probe: faro vacio (%q) — sigo con %s", addr, probeTarget())
		return
	}

	target := &net.UDPAddr{Port: 443}
	if p, e := strconv.Atoi(port); e == nil && p > 0 && p < 65536 {
		target.Port = p
	} else {
		iceEventf("probe: puerto invalido %q — uso 443", port)
	}

	if ip := net.ParseIP(host); ip != nil {
		v4 := ip.To4()
		if v4 == nil {
			iceEventf("probe: %s es IPv6 y el probe es udp4 — sigo con %s", host, probeTarget())
			return
		}
		target.IP = v4
		probeTargetMu.Lock()
		probeTargetAddr = target
		probeTargetMu.Unlock()
		iceEventf("probe: alineado al faro %s", target.String())
		return
	}

	go func(h string, base net.UDPAddr) {
		ips, e := net.LookupIP(h)
		if e != nil {
			iceEventf("probe: no resuelvo %s (%v) — sigo con %s", h, e, probeTarget())
			return
		}
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				base.IP = v4
				probeTargetMu.Lock()
				probeTargetAddr = &base
				probeTargetMu.Unlock()
				iceEventf("probe: alineado a %s (%s)", h, base.String())
				return
			}
		}
		iceEventf("probe: %s sin registro A — sigo con %s", h, probeTarget())
	}(host, *target)
}

// probeTarget devuelve una COPIA: ningún caller puede mutar el estado
// compartido fuera del mutex.
func probeTarget() *net.UDPAddr {
	probeTargetMu.Lock()
	defer probeTargetMu.Unlock()
	cp := *probeTargetAddr
	return &cp
}

func (p *probeNet) Interfaces() ([]*transport.Interface, error) {
	c, err := net.DialUDP("udp4", nil, probeTarget())
	if err != nil {
		// v9.3: en frío (kernel arrancando antes que la red de Android)
		// esto era INVISIBLE — pion se quedaba sin interfaces ni
		// candidatos host y el directo moría sin una línea en logcat.
		iceEventf("probe: sin ruta al faro todavia (Interfaces): %v", err)
		return nil, fmt.Errorf("probe: %w", err)
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || la.IP == nil || la.IP.IsUnspecified() {
		iceEventf("probe: sin IP local util (Interfaces)")
		return nil, fmt.Errorf("probe: sin IP local útil")
	}
	ifc := transport.NewInterface(net.Interface{
		Index: 1,
		Name:  "xionia",
		Flags: net.FlagUp,
	})
	ifc.AddAddress(&net.IPNet{IP: la.IP})
	// 0041 · IPv6: probe de ruta v6 — DialUDP no envía paquetes, solo
	// consulta la tabla de rutas. Con IPv6 real (típico 4G/5G de
	// Argentina: GUA por teléfono, SIN NAT), la interfaz sintética
	// también lleva esa IP → pion arma candidatos host v6 → el punch
	// directo puede esquivar el CGNAT por completo. Sin ruta v6 (WiFi
	// sólo-v4): nada cambia, udp4 como siempre.
	if c6, err6 := net.DialUDP("udp6", nil, probeV6Target()); err6 == nil {
		if la6, ok6 := c6.LocalAddr().(*net.UDPAddr); ok6 && la6.IP != nil &&
			!la6.IP.IsUnspecified() && !la6.IP.IsLoopback() && !la6.IP.IsLinkLocalUnicast() {
			ifc.AddAddress(&net.IPNet{IP: la6.IP})
			iceEventf("probe: IPv6 local %s — candidatos v6 activos", la6.IP)
		}
		_ = c6.Close()
	}
	return []*transport.Interface{ifc}, nil
}

// ── v8.5 · WATCHER DE RUTA (roaming WiFi↔datos) ───────────────────────────
//
// Al cambiar de red, la directa NO muere — queda zombi en los DOS lados y
// ningún gatillo dispara (deadlock). LA CURA: cada 5s se consulta la IP de
// la ruta por defecto (DialUDP al faro, no envía nada). Si cambia: reset
// total + renegociación inmediata. El nuevo ICE_INFO (ufrag nuevo) cura al
// otro lado por la rama zombi.

func probeLocalIP() net.IP {
	c, err := net.DialUDP("udp4", nil, probeTarget())
	if err != nil {
		return nil
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || la.IP == nil {
		return nil
	}
	return la.IP
}

func (a *Agent) watchRoute() {
	last := probeLocalIP()
	nilStreak := 0
	for {
		time.Sleep(5 * time.Second)
		a.mu.RLock()
		closed := a.closed
		a.mu.RUnlock()
		if closed {
			return
		}
		cur := probeLocalIP()

		if cur == nil {
			// v9.3: red caída ES evento — antes el nil se tragaba y la
			// vuelta con la MISMA IP (WiFi que reaparece, CGNAT que
			// reasigna la misma privada) no reseteaba nada: túnel zombi
			// con conn viva. 0035: tolerancia de 30 s — el blip del DialUDP
			// (y el Doze frenando el probe) ya no alcanza para disparar.
			if last != nil {
				nilStreak++
				// 0035: seis nils (30 s). Con la pantalla apagada Doze frena el
				// probe del watchRoute y dos nils (10 s) invalidaban directas
				// perfectamente sanas — el cirujano era el enfermo.
				if nilStreak >= 6 {
					iceEventf("red local caida (ultima %s) — directas invalidadas", last)
					last = nil
					nilStreak = 0
					a.NetworkChanged()
				}
			}
			continue
		}
		nilStreak = 0
		if last == nil {
			iceEventf("red local de vuelta (%s) — reset de directas", cur)
			last = cur
			a.NetworkChanged()
			continue
		}
		if cur.Equal(last) {
			continue
		}
		iceEventf("red local cambio (%s -> %s) — reset de todas las directas", last, cur)
		last = cur
		a.NetworkChanged()
	}
}

// NetworkChanged: la red local cambió. Toda directa es zombi por definición.
func (a *Agent) NetworkChanged() {
	a.mu.RLock()
	if a.closed {
		a.mu.RUnlock()
		return
	}
	type ref struct {
		id string
		p  *peerState
	}
	refs := make([]ref, 0, len(a.peers))
	for id, p := range a.peers {
		refs = append(refs, ref{id, p})
	}
	a.mu.RUnlock()

	for _, r := range refs {
		r.p.mu.Lock()
		// 0035 · EL CIRUJANO NO ES EL ENFERMO: tráfico entrante fresco =
		// el túnel SIGUE vivo pese al cambio de red — los paquetes llegan
		// igual por el camino viejo. Resetearlo a ciegas era la causa de la
		// caída a relay con la app abierta.
		respira := !r.p.lastRx.IsZero() && time.Since(r.p.lastRx) < 12*time.Second
		if !respira && (r.p.conn != nil || r.p.agent != nil || r.p.connecting) {
			iceLogf("%s: red cambió — reset de directa (zombi por definición)", r.id)
			resetPeerLocked(r.p)
		}
		r.p.mu.Unlock()
		if respira {
			iceLogf("%s: red cambió pero el túnel respira — no se toca", r.id)
			continue
		}
		// 0033 · DOCTRINA: golpe directo primero. El mapping del PAR
		// no murió con nuestra red: sus endpoints grabados pueden ser
		// alcanzables desde la ruta nueva (prflx). Solo si la ventana
		// se vence, el Faro como buzón puntual.
		if !a.punchPeer(r.id) {
			_ = a.Connect(context.Background(), r.id)
		}
	}
}

// ── v8.6 · LIVENESS — EL LATIDO (la cura de la ceguera asimétrica) ───────
//
// UDP es fire-and-forget: un túnel puede estar MEDIO muerto (ida viva,
// vuelta cadáver — mapping NAT vencido mientras el proceso estuvo frenado)
// y NINGÚN Send falla. Nadie disparaba: ni el gatillo relay (los sends van
// por direct) ni el watcher de ruta (la IP local no cambió — venció el
// mapping público, no la ruta).
//
// EL LATIDO: cada 8s un __PING__ por túnel establecido; el peer contesta
// __PONG__ (interceptado en el read-loop — invisible para arriba: ni el
// kernel ni la piel ven un solo ping). Sin PONG por ~24s = camino de
// vuelta muerto → reset + renegociación. Gatillo #3, independiente.
//
// REGLA DE COMPATIBILIDAD (v8.6.1 — la lección de la tormenta): el latido
// SOLO mata a peers que UNA VEZ contestaron (ponged=true). Nodos viejos
// (v8.5.1: tvbox, TCLs) nunca contestan → jamás son muertos por el latido
// → conviven sin tormenta. Un protocolo de gatillo solo mata a quien habla
// el protocolo — compat por comportamiento, no por versión.
//
// Bonus estructural: el ping ALIMENTA el mapping del NAT — el mismo
// latido que detecta la muerte también la previene.
func (a *Agent) livenessLoop() {
	for {
		time.Sleep(8 * time.Second)
		a.mu.RLock()
		closed := a.closed
		ids := make([]string, 0, len(a.peers))
		for id := range a.peers {
			ids = append(ids, id)
		}
		a.mu.RUnlock()
		if closed {
			return
		}
		for _, id := range ids {
			a.mu.RLock()
			p := a.peers[id]
			a.mu.RUnlock()
			if p == nil {
				continue
			}
			p.mu.Lock()
			conn := p.conn
			last := p.lastPong
			ponged := p.ponged
			lastRx := p.lastRx
			p.mu.Unlock()
			if conn == nil {
				continue
			}
			// 0035: la voz que fluye ES la prueba de vida del túnel — sin
			// esta guarda, PONGs perdidos con la llamada sonando mataban
			// un túnel sano y renegociaban en mitad de la llamada.
			if ponged && time.Since(last) > 24*time.Second && time.Since(lastRx) > 24*time.Second {
				iceEventf("%s: liveness — sin PONG (vuelta muerta) — reset y renegociación", shortPeer(id))
				p.mu.Lock()
				if p.conn == conn { // REGLA DE PROPIEDAD
					resetPeerLocked(p)
				}
				p.mu.Unlock()
				go a.Connect(context.Background(), id)
				continue
			}
			// v9.3: los que NUNCA contestaron el latido (v8.5.1) ya no son
			// inmortales: sin PONG y sin NINGÚN paquete entrante en 90 s el
			// túnel se presume zombi y se renegocia. Con tráfico entrante
			// sigue vivo — ventana larga para no revivir la tormenta v8.6.1.
			if !ponged && !lastRx.IsZero() && time.Since(lastRx) > 90*time.Second {
				iceEventf("%s: liveness — peer mudo (sin PONG ni trafico en %s) — reset y renegociación", shortPeer(id), time.Since(lastRx).Round(time.Second))
				p.mu.Lock()
				if p.conn == conn { // REGLA DE PROPIEDAD
					resetPeerLocked(p)
				}
				p.mu.Unlock()
				go a.Connect(context.Background(), id)
				continue
			}
			_, _ = conn.Write([]byte("__PING__"))
		}
	}
}

var iceDebugOn = os.Getenv("XIONIA_ICE_DEBUG") != ""

func iceLogf(format string, args ...interface{}) {
	if iceDebugOn {
		log.Printf("[ice] "+format, args...)
	}
}

const iceLogMaxBytes = 512 * 1024 // 0030-fix: techo del acta — red-caída/vuelta cada 10s son miles de líneas por día

// iceEventf: eventos raros e importantes — SIEMPRE visibles (iceLogf
// queda para XIONIA_ICE_DEBUG). En Android el env no está seteado: sin
// esto el ICE es una caja negra en logcat.
// 0030-fix: además al acta — <LogDir>/ice.log con timestamp y UNA
// rotación (ice.log.1): logcat rota, el archivo también; la historia
// queda junto al xionia.log que el soporte ya lee (run-as ... cat
// app_flutter/ice.log).
func iceEventf(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("[ice] %s", msg)

	dir, _ := iceLogDir.Load().(string)
	if dir == "" {
		return
	}
	iceFileMu.Lock()
	defer iceFileMu.Unlock()

	path := filepath.Join(dir, "ice.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > iceLogMaxBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("01-02 15:04:05"), msg)
}

var (
	iceFileMu sync.Mutex
	iceLogDir atomic.Value // string — hogar de ice.log ("" = sin acta)
)

// setPhase (0030 · OJOS): transición de fase de un peer. El testigo de la
// piel dice QUE no hay DIRECT; la fase dice POR QUÉ — la lee XioniaIceDebug.
func (a *Agent) setPhase(peerDID, phase string) {
	a.mu.RLock()
	p := a.peers[peerDID]
	a.mu.RUnlock()
	if p == nil {
		return
	}
	p.mu.Lock()
	p.phase = phase
	p.mu.Unlock()
}

// shortPeer: el DID completo en logcat es el grafo social del usuario.
func shortPeer(did string) string {
	if len(did) <= 12 {
		return did
	}
	return did[:12] + "..."
}

type Config struct {
	StunServers []string
	MyDID       string
	LogDir      string // 0030 · OJOS: si no vacío, acta en LogDir/ice.log
	DataDir     string // 0033 · MEMORIA: si no vacío, pares-ice.json junto a las claves
}

type Signaler interface {
	SendSignal(peerDID string, data []byte) error
}

type ICEInfo struct {
	Ufrag      string   `json:"u"`
	Pwd        string   `json:"p"`
	Candidates []string `json:"c"`
}

type peerState struct {
	agent      *pionice.Agent
	conn       net.Conn
	connecting bool
	mu         sync.Mutex

	remoteUfrag   string
	lastRedial    time.Time
	lastPong      time.Time // v8.6: el latido del túnel
	ponged        bool      // v8.6.1: ¿contestó alguna vez? — compat con viejos
	lastRx        time.Time // v9.3: cualquier paquete entrante — cura de zombis mudos
	lastSignal    time.Time // 0030: el último ICE_INFO del par — la piel lo lee
	phase         string    // 0030: gathering → signaled±srflx → checking → connected
	everConnected bool      // 0031: supo tener túnel — el Wake lo revive tras el deshielo
	lastPunch     time.Time // 0033: el último golpe directo — enfriamiento propio de 10 s
	lastForce     time.Time // escape hatch: anti-doble-toque del ForceRedial manual
}

func resetPeerLocked(p *peerState) {
	if p.conn != nil {
		p.conn.Close()
	}
	if p.agent != nil {
		p.agent.Close()
	}
	p.conn = nil
	p.agent = nil
	p.connecting = false
	p.remoteUfrag = ""
	p.lastPong = time.Time{}
	p.ponged = false
	p.lastRx = time.Time{}
	p.lastSignal = time.Time{} // 0030-fix: "par hace Xs" no sobrevive a un reset
	p.phase = "reset"
}

type Agent struct {
	mu       sync.RWMutex
	cfg      Config
	signaler Signaler
	acl      map[string]struct{}
	peers    map[string]*peerState
	store    *endpointStore // 0033 · MEMORIA: endpoints/creds del par, grabadas en el nodo

	onMessage func(peerDID string, data []byte)
	onEvent   func(peerDID string, event string)

	closed bool
}

func NewAgent(cfg Config, signaler Signaler) *Agent {
	if cfg.LogDir != "" {
		iceLogDir.Store(cfg.LogDir)
	}
	a := &Agent{
		cfg:      cfg,
		signaler: signaler,
		peers:    make(map[string]*peerState),
		acl:      make(map[string]struct{}),
		store:    newEndpointStore(cfg.DataDir), // 0033: la memoria del nodo carga antes de la primera señal
	}
	go a.watchRoute()   // v8.5: la red puede cambiar bajo los pies
	go a.livenessLoop() // v8.6: el latido — cura la ceguera asimétrica
	return a
}

func (a *Agent) UpdateACL(acl map[string]struct{}) {
	var revoked []*peerState
	a.mu.Lock()
	a.acl = acl
	store := a.store
	for did, p := range a.peers {
		if _, ok := acl[did]; !ok {
			revoked = append(revoked, p)
			delete(a.peers, did)
		}
	}
	a.mu.Unlock()

	for _, p := range revoked {
		p.mu.Lock()
		if p.conn != nil {
			_ = p.conn.Close()
			p.conn = nil
		}
		if p.agent != nil {
			_ = p.agent.Close()
			p.agent = nil
		}
		p.phase = "revoked"
		p.mu.Unlock()
	}

	if store != nil {
		store.prune(acl)
	}
}

func (a *Agent) SetMessageCallback(cb func(peerDID string, data []byte)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onMessage = cb
}

func (a *Agent) SetEventCallback(cb func(peerDID string, event string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onEvent = cb
}

func parseStunUrls(servers []string) []*pionice.URL {
	var urls []*pionice.URL
	for _, s := range servers {
		if u, err := pionice.ParseURL(s); err == nil {
			urls = append(urls, u)
		}
	}
	return urls
}

// emptyOnCandidate: pion v4 exige el hook registrado — sin él, GatherCandidates aborta.
func emptyOnCandidate(pionice.Candidate) {}

// 0041 · IPv6: blanco del probe de ruta v6. DialUDP NO envía paquetes —
// solo pregunta a la tabla de rutas "por dónde saldría un paquete v6".
// Sin ruta v6 el probe falla y el nodo queda en udp4 puro: el
// comportamiento de toda la vida. (Blanco anycast público; si algún día
// el faro tiene AAAA, cambiar acá.)
var probeV6TargetAddr = &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}

func probeV6Target() *net.UDPAddr { return probeV6TargetAddr }

// iceNetworkTypes (0041 · SIN CACHE desde 0043): familias de red para
// cada agente pion, calculadas con la red VIVA del momento. udp4 SIEMPRE
// (compatibilidad total: los candidatos v4 nunca dejan de armarse y los
// pares viejos no notan nada); udp6 solo si el SO tiene ruta IPv6
// (probe sin paquetes: DialUDP solo consulta la tabla de rutas).
//
// 0041 cacheaba con sync.Once: un proceso nacido en WiFi solo-v4 y
// migrado después a 4G con v6 quedaba helado en udp4 PARA SIEMPRE —
// justo el roaming que es el corazón del proyecto (bug detectado en
// revisión externa). El probe es barato (una consulta de ruta, cero
// paquetes) y se hace por agente: cada negociación ve la red de HOY.
//
// El log es de TRANSICIÓN (no de resultado): silencio en estado
// estable, una línea cuando el roaming cambia la realidad de la red.
var iceNetTypesV6 atomic.Bool // ¿el último probe vio ruta v6? (solo para el log)

func iceNetworkTypes() []pionice.NetworkType {
	nt := []pionice.NetworkType{pionice.NetworkTypeUDP4}
	if c, err := net.DialUDP("udp6", nil, probeV6Target()); err == nil {
		_ = c.Close()
		nt = append(nt, pionice.NetworkTypeUDP6)
	}
	if has6 := len(nt) > 1; has6 != iceNetTypesV6.Load() {
		iceNetTypesV6.Store(has6)
		if has6 {
			iceEventf("ipv6: ruta v6 disponible — agentes ICE con udp4+udp6")
		} else {
			iceEventf("ipv6: sin ruta v6 — udp4 puro (comportamiento de siempre)")
		}
	}
	return nt
}

// gatherAndSignal: gather + espera srflx-aware + señal con TODOS los candidatos.
func (a *Agent) gatherAndSignal(agent *pionice.Agent, peerDID string) error {
	if err := agent.GatherCandidates(); err != nil {
		iceEventf("%s: gather fallo: %v", shortPeer(peerDID), err)
		a.setPhase(peerDID, "gather-error")
		return err
	}

	ufrag, pwd, _ := agent.GetLocalUserCredentials()

	deadline := time.Now().Add(3 * time.Second)
	prevCount := -1
	stable := 0
	for time.Now().Before(deadline) {
		cs, _ := agent.GetLocalCandidates()
		hasSrflx := false
		for _, c := range cs {
			if c.Type() == pionice.CandidateTypeServerReflexive {
				hasSrflx = true
				break
			}
		}
		if hasSrflx {
			break
		}
		if len(cs) == prevCount {
			stable++
			if stable >= 5 { // ~1.2s sin candidatos nuevos
				break
			}
		} else {
			prevCount = len(cs)
			stable = 0
		}
		time.Sleep(250 * time.Millisecond)
	}

	cands, _ := agent.GetLocalCandidates()
	var candStrs []string
	for _, c := range cands {
		candStrs = append(candStrs, c.Marshal())
	}
	info := ICEInfo{Ufrag: ufrag, Pwd: pwd, Candidates: candStrs}
	b, _ := json.Marshal(info)
	eHost, eSrflx, eRelay := 0, 0, 0
	for _, c := range candStrs {
		switch {
		case strings.Contains(c, "typ srflx"):
			eSrflx++
		case strings.Contains(c, "typ relay"):
			eRelay++
		case strings.Contains(c, "typ host"):
			eHost++
		}
	}
	iceEventf("%s: ICE_INFO enviado (ufrag=%s, candidatos host=%d srflx=%d relay=%d)", shortPeer(peerDID), ufrag, eHost, eSrflx, eRelay)
	if err := a.signaler.SendSignal(peerDID, b); err != nil {
		iceEventf("%s: SendSignal fallo (el faro no quiere la senalizacion?): %v", shortPeer(peerDID), err)
		a.setPhase(peerDID, "signal-error")
		return err
	}
	// 0033 · MEMORIA: grabar a fuego NUESTRAS creds de esta señal — solo
	// si el par las recibió (SendSignal OK): son las que valida en el punch.
	if a.store != nil {
		a.store.recordSignal(peerDID, nil, ufrag, pwd)
	}
	if eSrflx > 0 {
		a.setPhase(peerDID, "signaled+srflx")
	} else {
		a.setPhase(peerDID, "signaled-srflx") // 0030: sin srflx no hay hueco NAT
	}
	return nil
}

func (a *Agent) Connect(ctx context.Context, peerDID string) error {
	a.mu.RLock()
	if a.closed {
		a.mu.RUnlock()
		return fmt.Errorf("agent closed")
	}
	_, allowed := a.acl[peerDID]
	a.mu.RUnlock()
	if !allowed {
		return fmt.Errorf("peer %s not in ACL", peerDID)
	}

	a.mu.Lock()
	p, exists := a.peers[peerDID]
	if !exists {
		p = &peerState{}
		a.peers[peerDID] = p
	}
	a.mu.Unlock()

	p.mu.Lock()
	if p.conn != nil || p.agent != nil {
		iceLogf("%s: connect omitido: ya hay agente o conexión en curso", peerDID)
		p.mu.Unlock()
		return nil
	}
	agent, err := pionice.NewAgent(&pionice.AgentConfig{
		NetworkTypes:     iceNetworkTypes(),
		Urls:             parseStunUrls(a.cfg.StunServers),
		MulticastDNSMode: pionice.MulticastDNSModeDisabled, // FIX: hosts como IP literal
		Net:              sharedNet,                        // v8.4 · NET PROPIA — pion nunca crea su network
	})
	if err != nil {
		iceEventf("%s: connect: NewAgent fallo: %v", shortPeer(peerDID), err)
		p.phase = "error-agente"
		p.mu.Unlock()
		return err
	}
	agent.OnCandidate(emptyOnCandidate)
	p.agent = agent
	p.phase = "gathering"
	p.mu.Unlock()

	iceLogf("%s: connect — agente nuevo", peerDID)

	go func() {
		agent.OnConnectionStateChange(func(state pionice.ConnectionState) {
			if state == pionice.ConnectionStateFailed || state == pionice.ConnectionStateClosed {
				a.mu.RLock()
				cb := a.onEvent
				a.mu.RUnlock()
				if cb != nil {
					cb(peerDID, "session.lost")
				}
			}
		})

		if err := a.gatherAndSignal(agent, peerDID); err != nil {
			iceEventf("%s: connect: gatherAndSignal fallo: %v", shortPeer(peerDID), err)
			p.mu.Lock()
			if p.agent == agent { // REGLA DE PROPIEDAD
				p.agent.Close()
				p.agent = nil
			}
			p.mu.Unlock()
		}
	}()

	return nil
}

// Redial (v8.3 · AUTO-HEAL): re-negociación forzada. La llama el kernel con
// EVIDENCIA de que la directa está rota. Guardas: negociaciones en vuelo +
// cooldown 15s.
// Cooldowns de Redial (HackerAI)
const (
	redialCooldown      = 15 * time.Second
	redialForceCooldown = 2 * time.Second
	// forceRedialFloor: piso del escape hatch manual. No es anti-oscilación
	// (ningún timer lo llama): es anti-doble-toque — dos dedos nerviosos no
	// pueden pisar la negociación que acaba de nacer.
	forceRedialFloor = 3 * time.Second
)

// Redial (v8.3 · AUTO-HEAL): re-negociación forzada. La llama el kernel con
// EVIDENCIA de que la directa está rota. Guardas: negociaciones en vuelo +
// cooldown 15s.
func (a *Agent) Redial(peerDID string) { a.redial(peerDID, redialCooldown, false) }

// RedialNow — vía de prioridad para acciones interactivas (SendFile /
// VoIPStart). No elimina el enfriamiento: lo baja a 2 s y conserva el
// single-flight (connecting) y la guarda de túnel sano con tráfico fresco.
func (a *Agent) RedialNow(peerDID string) { a.redial(peerDID, redialForceCooldown, false) }

// RedialHard — evidencia de capa superior (la sesión Noise se cerró): el
// túnel ICE puede seguir con conn != nil y lastRx fresco, pero ya no lleva
// tráfico útil. Salta SOLO la guarda de túnel sano; conserva el cooldown y
// el single-flight de connecting. No lo llama ningún timer: lo llama
// SendDirect cuando sessOK == false.
func (a *Agent) RedialHard(peerDID string) { a.redial(peerDID, redialForceCooldown, true) }

func (a *Agent) redial(peerDID string, cooldown time.Duration, hard bool) {
	iceLogf("%s: redial pedido", peerDID)
	a.mu.RLock()
	if a.closed {
		a.mu.RUnlock()
		return
	}
	_, allowed := a.acl[peerDID]
	p, exists := a.peers[peerDID]
	a.mu.RUnlock()
	if !allowed {
		return
	}
	if !exists {
		_ = a.Connect(context.Background(), peerDID)
		return
	}

	p.mu.Lock()
	if p.connecting || time.Since(p.lastRedial) < cooldown {
		desde := "primera"
		if !p.lastRedial.IsZero() {
			desde = time.Since(p.lastRedial).Round(time.Second).String()
		}
		iceLogf("%s: redial en espera (connecting=%v, última: %s)", peerDID, p.connecting, desde)
		p.mu.Unlock()
		return
	}
	// 0033 · REGLA 3 (histeresis): con túnel vivo y tráfico fresco no se
	// toca NADA — ni resets por timers, ni renegociación sobre una conn
	// que está latiendo. Un Redial sobre túnel sano es el defecto que
	// fabrica la oscilación RELAY↔DIRECT que se ve en la piel.
	if !hard && p.conn != nil && (p.lastRx.IsZero() || time.Since(p.lastRx) < 12*time.Second) {
		iceLogf("%s: redial cancelado: túnel vivo con tráfico fresco", peerDID)
		p.mu.Unlock()
		return
	}
	p.lastRedial = time.Now()
	if p.conn != nil || p.agent != nil {
		iceLogf("%s: redial — cerrando estado previo", peerDID)
		resetPeerLocked(p)
	}
	p.mu.Unlock()

	// 0033 · GOLPE DIRECTO PRIMERO (con enfriamiento propio de punchPeer):
	// los endpoints grabados en el nodo valen por una negociación entera
	// si el camino sigue vivo. Solo si la ventana se vence, la vía del
	// Faro — que sigue siendo el punto de encuentro, no la niñera.
	// 0035: punch solo con ficha FRESCA (tráfico válido en los últimos
	// 5 min) — con el proceso vivo y la ficha vieja, el camino grabado
	// casi seguro ya no sirve: directo al Faro, sin quemar la ventana
	// de 6 s del punch.
	if a.store.fresh(peerDID, 5*time.Minute) && a.punchPeer(peerDID) {
		return
	}
	if err := a.Connect(context.Background(), peerDID); err != nil {
		iceEventf("%s: redial: connect: %v", shortPeer(peerDID), err)
	}
}

// ForceRedial (escape hatch manual): destruye el estado del peer — conn,
// agente, relojes de histéresis — purga su ficha del endpointStore y
// negocia desde cero por el Faro (agente nuevo = ufrag nuevo = ICE_INFO
// fresco). El par reconoce el ufrag nuevo sobre su estado viejo y también
// se resetea: la cura es asimétrica, alcanza con que un lado la pida.
//
// NO es un timer ni un camino automático: lo llama una acción explícita
// del usuario (ForceRedial del kernel). Por eso no viola la Regla 3: la
// histéresis automática (15 s pasivo / 2 s interactivo / guarda de túnel
// sano) queda intacta para todo lo que no sea este botón. El piso de 3 s
// por peer es anti-doble-toque: no se pisa la negociación recién nacida.
//
// Sin punch a propósito: la ficha murió, golpear endpoints viejos es
// quemar la ventana de 6 s creyéndole a un camino que el usuario declaró
// muerto. El Faro es el punto de encuentro.
func (a *Agent) ForceRedial(peerDID string) error {
	a.mu.RLock()
	if a.closed {
		a.mu.RUnlock()
		return fmt.Errorf("agent closed")
	}
	_, allowed := a.acl[peerDID]
	p, exists := a.peers[peerDID]
	a.mu.RUnlock()
	if !allowed {
		return fmt.Errorf("peer %s not in ACL", peerDID)
	}
	if !exists {
		a.mu.Lock()
		p = &peerState{}
		a.peers[peerDID] = p
		a.mu.Unlock()
	}

	p.mu.Lock()
	if !p.lastForce.IsZero() && time.Since(p.lastForce) < forceRedialFloor {
		p.mu.Unlock()
		iceLogf("%s: force-redial en espera (piso %s)", peerDID, forceRedialFloor)
		return nil
	}
	p.lastForce = time.Now()
	resetPeerLocked(p)
	p.mu.Unlock()

	if a.store != nil {
		a.store.purge(peerDID)
	}

	iceEventf("%s: FORCE REDIAL — peer destruido, ficha purgada, ICE_INFO fresco por el Faro", shortPeer(peerDID))
	return a.Connect(context.Background(), peerDID)
}

// RedialAll (v9.4 · PUNTAPIÉ): renegocia todos los peers que tenían
// túnel directo. Lo llama kernel.Wake() cuando el usuario abre la app
// que estuvo en background: mientras dormía los pings se detuvieron,
// las NATs vencieron y los túneles quedaron zombis.
//
// v9.4 — LA LECCIÓN DEL DESHIELO: al reabrir la app, la limpieza del
// túnel muerto (read-loop → "lost"; dial 15s → "failed") ya dejó a
// TODOS los peers con conn=nil y agent=nil — el filtro viejo
// (conn/agent vivos) los volvía invisibles justo cuando el Wake venía
// a buscarlos, y el directo solo volvía si un mensaje caía a relay y
// disparaba el Redial del send. Ahora el filtro mira TAMBIÉN
// everConnected: el peer que supo tener túnel en esta vida del proceso
// despierta con la app.
// Las guardas internas de Redial (cooldown de 15s por peer + respeto
// por negociaciones ya en vuelo) evitan tormentas.
func (a *Agent) RedialAll() {
	a.mu.RLock()
	ids := make([]string, 0, len(a.peers))
	for id, p := range a.peers {
		p.mu.Lock()
		teniaTunel := p.conn != nil || p.agent != nil || p.everConnected
		p.mu.Unlock()
		if teniaTunel {
			ids = append(ids, id)
		}
	}
	a.mu.RUnlock()
	for _, id := range ids {
		a.Redial(id)
	}
}

// ── 0033 · GOLPE DIRECTO — Doctrina de Soberanía de Transporte ───────────
//
// "Si el socket local o la ruta aún sigue viva o alcanzable, reenganchar
// directo sin rebotes de ICE_INFO en el Faro ni reintentos repetitivos
// contra el servidor." El nodo reusa las credenciales de la última sesión
// (grabadas por la memoria de nodos) y golpea los endpoints conocidos del
// par con binding requests. Si el mapping del par sigue vivo, ICE cierra
// en <2 s — cero Faro. Si no, la ventana se vence y el caller cae a la vía
// del Faro (punto de encuentro, buzón mínimo).

// PunchAll (0033 · GOLPE MASIVO SIN FARO): lo llama kernel.Wake() ANTES de
// tocar al Faro. Una sola pasada en paralelo contra todos los pares con
// memoria; con WaitGroup para que el Wake no pise los punches en vuelo con
// el RedialAll de después. Los que revivan acá jamás emiten un ICE_INFO;
// los que no, caen al RedialAll de siempre por el faro vivo (0031).
func (a *Agent) PunchAll() {
	a.mu.RLock()
	if a.closed {
		a.mu.RUnlock()
		return
	}
	ids := make([]string, 0, len(a.peers))
	for id, p := range a.peers {
		p.mu.Lock()
		vale := p.conn == nil && p.agent == nil && !p.connecting && p.everConnected
		p.mu.Unlock()
		if vale {
			ids = append(ids, id)
		}
	}
	a.mu.RUnlock()

	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(peerDID string) {
			defer wg.Done()
			a.punchPeer(peerDID)
		}(id)
	}
	wg.Wait()
}

// punchPeer: el golpe con enfriamiento propio de 10 s por par — Wake,
// watchRoute y el Redial del send no se fusilan el mismo par.
func (a *Agent) punchPeer(peerDID string) bool {
	// 0035 · LIBRO DE DEFUNCIONES: ficha con 3 toques fallidos no se
	// golpea más — espera el ICE_INFO de la renegociación por el Faro,
	// que la revive (recordSignal pone Fails en cero).
	if a.store.fails(peerDID) >= 3 {
		return false
	}
	a.mu.RLock()
	p := a.peers[peerDID]
	a.mu.RUnlock()
	if p == nil {
		return false
	}
	p.mu.Lock()
	// 0035 · escalera de re-punch: 2/5/15 s según toques fallidos (tope
	// 30 s). El primer golpe es ansioso — un blip no espera; si el camino
	// no contesta, cada reintento toma más distancia.
	if !p.lastPunch.IsZero() && time.Since(p.lastPunch) < punchCooldown(a.store.fails(peerDID)) {
		p.mu.Unlock()
		return false
	}
	p.lastPunch = time.Now()
	p.mu.Unlock()
	return a.punchDirect(peerDID)
}

// punchCooldown (0035): la escalera de enfriamiento del golpe directo.
func punchCooldown(fails int) time.Duration {
	switch {
	case fails <= 0:
		return 2 * time.Second
	case fails == 1:
		return 5 * time.Second
	case fails == 2:
		return 15 * time.Second
	default:
		return 30 * time.Second
	}
}

// punchDirect: el golpe en sí. Devuelve true si quedó conectado (conn
// instalada, tunnelLoop corriendo); false si no hay memoria o la ventana
// de 6 s se venció.
func (a *Agent) punchDirect(peerDID string) bool {
	if a.store == nil {
		return false
	}
	cred := a.store.get(peerDID)
	// 0035 · LIBRO DE DEFUNCIONES: ficha con 3 toques fallidos no se
	// golpea más — que el ICE_INFO de la renegociación la revive.
	if cred.Fails >= 3 {
		iceLogf("%s: punch: ficha difunta (3 toques) — vía del faro", shortPeer(peerDID))
		return false
	}
	if cred.Ufrag == "" || cred.Pwd == "" || cred.LocalUfrag == "" || cred.LocalPwd == "" || len(cred.Candidates) == 0 {
		iceLogf("%s: punch: sin memoria del par — vía normal", shortPeer(peerDID))
		return false
	}

	a.mu.RLock()
	p := a.peers[peerDID]
	a.mu.RUnlock()
	if p == nil {
		return false
	}

	p.mu.Lock()
	if p.conn != nil || p.agent != nil || p.connecting {
		p.mu.Unlock()
		return false // ya hay negociación o túnel — no se pisa
	}
	p.connecting = true
	p.phase = "punch"
	p.mu.Unlock()

	// ventana corta: el punch no es una negociación completa — si el
	// camino grabado no contesta en 6 s, está muerto de verdad.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	fallar := func(err error) {
		// 0035 · LIBRO DE DEFUNCIONES: anotar el toque fallido — a la
		// tercera, la ficha deja de quemar ventanas de punch.
		a.store.fail(peerDID)
		p.mu.Lock()
		if p.agent == nil && p.connecting {
			p.connecting = false
			p.phase = "punch-failed"
		}
		p.mu.Unlock()
		iceEventf("%s: punch fallo (%v) — cae a la vía del faro", shortPeer(peerDID), err)
	}

	// Sin STUN: golpe directo a lo conocido (host-only gather — rápido).
	agent, err := pionice.NewAgent(&pionice.AgentConfig{
		NetworkTypes:     iceNetworkTypes(),
		Urls:             nil,
		MulticastDNSMode: pionice.MulticastDNSModeDisabled,
		Net:              sharedNet,
		LocalUfrag:       cred.LocalUfrag, // las mismas que el par ya validó
		LocalPwd:         cred.LocalPwd,
	})
	if err != nil {
		fallar(err)
		return false
	}
	agent.OnCandidate(emptyOnCandidate)
	if err := agent.GatherCandidates(); err != nil {
		_ = agent.Close()
		fallar(err)
		return false
	}
	for _, candStr := range cred.Candidates {
		if c, err := pionice.UnmarshalCandidate(candStr); err == nil {
			_ = agent.AddRemoteCandidate(c)
		}
	}

	iceEventf("%s: punch directo contra %d endpoints grabados (sin faro)", shortPeer(peerDID), len(cred.Candidates))
	conn, err := agent.Dial(ctx, cred.Ufrag, cred.Pwd)
	if err != nil {
		_ = agent.Close()
		fallar(err)
		return false
	}

	p.mu.Lock()
	if p.conn != nil || p.agent != nil {
		// llegó una negociación por el faro en paralelo — gana ella
		p.mu.Unlock()
		_ = conn.Close()
		_ = agent.Close()
		return false
	}
	p.agent = agent
	p.mu.Unlock()

	a.tunnelLoop(peerDID, p, agent, conn)
	return true
}

// DirectBreathing (0040 · FARO EN REPOSO): ¿TODOS los pares conocidos
// tienen túnel DIRECT respirando (tráfico entrante en los últimos 90 s)?
// El kernel lo pregunta antes de cada announce: true = el círculo ya se
// conoce y no necesita al faro para hablar — el latido se estira.
// Ventana de 90 s alineada con la cura de zombis de livenessLoop: un
// túnel mudo-vivo no saca al nodo del reposo; uno muerto de verdad lo
// devuelve al ritmo pleno a los 90 s. Sin pares (arranque en frío) =
// false: el nodo necesita al faro para que lo encuentren.
func (a *Agent) DirectBreathing() bool {
	a.mu.RLock()
	if len(a.peers) == 0 {
		a.mu.RUnlock()
		return false
	}
	ids := make([]string, 0, len(a.peers))
	for id := range a.peers {
		ids = append(ids, id)
	}
	a.mu.RUnlock()
	for _, id := range ids {
		a.mu.RLock()
		p := a.peers[id]
		a.mu.RUnlock()
		if p == nil {
			return false
		}
		p.mu.Lock()
		conn := p.conn
		lastRx := p.lastRx
		p.mu.Unlock()
		if conn == nil || lastRx.IsZero() || time.Since(lastRx) > 90*time.Second {
			return false
		}
	}
	return true
}

// IsConnected (v9.0 · PIEL): ¿hay túnel directo establecido con este peer?
// Lo consulta el kernel para el testigo DIRECT/BLIND RELAY de la piel.
func (a *Agent) IsConnected(peerDID string) bool {
	a.mu.RLock()
	p := a.peers[peerDID]
	a.mu.RUnlock()
	if p == nil {
		return false
	}
	p.mu.Lock()
	conn := p.conn
	p.mu.Unlock()
	return conn != nil
}

// DebugInfo (0030-fix · OJOS): ficha del directo hacia un peer. El
// esquema JSON es SIEMPRE completo: "todavía no negoció" no puede
// leerse como "sin srflx" — ese falso positivo mandaba a tocar el faro
// cuando el peer ni siquiera había negociado. Ninguna llamada a pion
// bajo p.mu: se toma el puntero del agente y se suelta el lock antes
// (el polling de la piel es cada 2s por peer abierto).
func (a *Agent) DebugInfo(peerDID string) string {
	a.mu.RLock()
	p := a.peers[peerDID]
	stun := ""
	if len(a.cfg.StunServers) > 0 {
		stun = a.cfg.StunServers[0]
	}
	a.mu.RUnlock()

	if p == nil {
		return fmt.Sprintf(`{"phase":"idle","stun":%q,"cands":0,"srflx":false,"remoto":"","conn":false}`, stun)
	}

	p.mu.Lock()
	phase := p.phase
	if phase == "" {
		phase = "idle" // 0030-fix: peer recién creado, antes de NewAgent
	}
	conn := p.conn != nil
	ag := p.agent
	lastSignal := p.lastSignal
	p.mu.Unlock()

	if conn {
		phase = "connected"
	}

	nCand, hasSrflx := 0, false
	if ag != nil {
		if cs, err := ag.GetLocalCandidates(); err == nil {
			nCand = len(cs)
			for _, c := range cs {
				if c.Type() == pionice.CandidateTypeServerReflexive {
					hasSrflx = true
					break
				}
			}
		}
	}

	remoto := ""
	if !lastSignal.IsZero() {
		remoto = time.Since(lastSignal).Round(time.Second).String()
	}
	return fmt.Sprintf(`{"phase":%q,"stun":%q,"cands":%d,"srflx":%v,"remoto":%q,"conn":%v}`,
		phase, stun, nCand, hasSrflx, remoto, conn)
}

// HandleSignal (v8.3 · rama zombi).
func (a *Agent) HandleSignal(peerDID string, data []byte) error {
	a.mu.RLock()
	if a.closed {
		a.mu.RUnlock()
		return nil
	}
	_, allowed := a.acl[peerDID]
	a.mu.RUnlock()
	if !allowed {
		return fmt.Errorf("signal rejected: peer %s not in ACL", peerDID)
	}

	var info ICEInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return err
	}

	// v9.3: el desglose manda — "4 candidatos" todos host es lo mismo
	// que ningún candidato útil detrás de un CGNAT.
	nHost, nSrflx, nRelay := 0, 0, 0
	for _, c := range info.Candidates {
		switch {
		case strings.Contains(c, "typ srflx"):
			nSrflx++
		case strings.Contains(c, "typ relay"):
			nRelay++
		case strings.Contains(c, "typ host"):
			nHost++
		}
	}
	iceEventf("%s: ICE_INFO recibido (ufrag=%s, candidatos host=%d srflx=%d relay=%d)", shortPeer(peerDID), info.Ufrag, nHost, nSrflx, nRelay)

	// 0033 · MEMORIA: grabar a fuego lo que el par anunció — creds y
	// candidatos de su lado. La memoria del camino vive en el nodo, no
	// en el Faro (amnésico por ley).
	if a.store != nil {
		a.store.recordSignal(peerDID, &info, "", "")
	}

	a.mu.Lock()
	p, exists := a.peers[peerDID]
	if !exists {
		p = &peerState{}
		a.peers[peerDID] = p
	}
	a.mu.Unlock()

	p.mu.Lock()
	if p.conn != nil || p.connecting {
		if p.remoteUfrag != "" && info.Ufrag != p.remoteUfrag {
			iceLogf("%s: ufrag NUEVO sobre estado viejo — reset y renegociación", peerDID)
			resetPeerLocked(p)
		} else {
			p.lastSignal = time.Now() // 0030: el par sigue negociando
			if p.agent != nil {
				for _, candStr := range info.Candidates {
					if c, err := pionice.UnmarshalCandidate(candStr); err == nil {
						p.agent.AddRemoteCandidate(c)
					}
				}
			}
			p.mu.Unlock()
			return nil
		}
	}
	p.connecting = true
	p.remoteUfrag = info.Ufrag
	p.lastSignal = time.Now() // 0030: el par vive y negocia
	isControlling := a.cfg.MyDID < peerDID

	needsInit := p.agent == nil
	if needsInit {
		agent, err := pionice.NewAgent(&pionice.AgentConfig{
			NetworkTypes:     iceNetworkTypes(),
			Urls:             parseStunUrls(a.cfg.StunServers),
			MulticastDNSMode: pionice.MulticastDNSModeDisabled, // FIX: idem
			Net:              sharedNet,                        // v8.4 · NET PROPIA — idem
		})
		if err != nil {
			iceEventf("%s: handleSignal: NewAgent fallo: %v", shortPeer(peerDID), err)
			p.phase = "error-agente"
			p.connecting = false
			p.mu.Unlock()
			return err
		}
		agent.OnCandidate(emptyOnCandidate)
		p.agent = agent
	}
	p.mu.Unlock()

	if needsInit {
		go func() {
			p.mu.Lock()
			ag := p.agent
			p.mu.Unlock()

			if err := a.gatherAndSignal(ag, peerDID); err != nil {
				iceEventf("%s: handleSignal: gatherAndSignal fallo: %v", shortPeer(peerDID), err)
				p.mu.Lock()
				if p.agent == ag { // REGLA DE PROPIEDAD
					p.connecting = false
					p.agent.Close()
					p.agent = nil
				}
				p.mu.Unlock()
				return
			}

			p.mu.Lock()
			// FIX AUDIT: regla de propiedad como en el error path de
			// arriba. Si corrió un resetPeerLocked durante el gather
			// (1,2–3 s con el lock soltado: NetworkChanged, ufrag
			// nuevo, NewAgent fallido), p.agent es nil u otro agente
			// → panic que tumba el proceso entero.
			if p.agent == ag {
				for _, candStr := range info.Candidates {
					if c, err := pionice.UnmarshalCandidate(candStr); err == nil {
						ag.AddRemoteCandidate(c)
					}
				}
			}
			p.mu.Unlock()

			go a.startICE(peerDID, p, info.Ufrag, info.Pwd, isControlling)
		}()
		return nil
	}

	p.mu.Lock()
	// FIX AUDIT: entre el unlock de arriba y este lock pudo correr
	// un reset — nunca desreferenciar p.agent sin mirar.
	agLocal := p.agent
	if agLocal != nil {
		for _, candStr := range info.Candidates {
			if c, err := pionice.UnmarshalCandidate(candStr); err == nil {
				agLocal.AddRemoteCandidate(c)
			}
		}
	}
	p.mu.Unlock()

	go a.startICE(peerDID, p, info.Ufrag, info.Pwd, isControlling)
	return nil
}

func (a *Agent) startICE(peerDID string, p *peerState, remoteUfrag, remotePwd string, isControlling bool) {
	var conn net.Conn
	var err error

	// v8.5.1 · 45s → 15s: una negociación sin candidatos alcanzables (sin
	// srflx en 4G) bloqueaba connecting=true 45s y fusillaba los rediales.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	p.mu.Lock()
	ag := p.agent
	p.phase = "checking"
	p.mu.Unlock()

	if ag == nil {
		p.mu.Lock()
		if p.agent == nil { // REGLA DE PROPIEDAD: nadie instaló uno nuevo
			p.connecting = false
		}
		p.mu.Unlock()
		return
	}

	if isControlling {
		conn, err = ag.Dial(ctx, remoteUfrag, remotePwd)
	} else {
		conn, err = ag.Accept(ctx, remoteUfrag, remotePwd)
	}

	if err != nil {
		iceEventf("%s: dial/accept fallo: %v — estado limpio", shortPeer(peerDID), err)
		p.mu.Lock()
		if p.agent == ag { // REGLA DE PROPIEDAD
			p.connecting = false
			p.agent.Close()
			p.agent = nil
			p.phase = "failed"
		}
		p.mu.Unlock()
		return
	}

	a.tunnelLoop(peerDID, p, ag, conn)
}

// tunnelLoop (0033): instala la conn verificando propiedad y corre el
// read-loop hasta la muerte del túnel. Compartido por startICE (negociación
// por el Faro) y punchDirect (golpe directo contra endpoints grabados) —
// una sola instalación, un solo read-loop, un solo par de eventos.
func (a *Agent) tunnelLoop(peerDID string, p *peerState, ag *pionice.Agent, conn net.Conn) {
	p.mu.Lock()
	// FIX AUDIT: el Dial/Accept pudo tardar hasta 15 s — si en esa
	// ventana corrió un reset (NetworkChanged, ufrag nuevo), esta conn
	// pertenece a un agente ya muerto: NO se instala (antes quedaba una
	// conn huérfana de un agente cerrado + doble negociación viva +
	// session.lost espurios).
	if p.agent != ag {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	p.connecting = false
	p.conn = conn
	p.phase = "connected"
	p.everConnected = true  // 0031: este peer supo tener túnel — tras un deshielo, RedialAll lo busca acá
	p.lastPong = time.Now() // v8.6: gracia inicial del latido
	p.lastRx = time.Now()   // v9.3: ídem para la cura de zombis mudos
	p.mu.Unlock()

	// 0033 · MEMORIA: el túnel acaba de nacer — grabar la ficha en seco
	// para que el próximo deshielo tenga con qué golpear sin el Faro.
	if a.store != nil {
		a.store.revive(peerDID) // 0035: el camino acaba de probar que vive
		a.store.flush(true)
	}

	iceEventf("%s: direct establecida", shortPeer(peerDID))

	a.mu.RLock()
	cb := a.onEvent
	a.mu.RUnlock()
	if cb != nil {
		cb(peerDID, "transport.direct_established")
	}

	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		data := make([]byte, n)
		copy(data, buf[:n])

		// v9.3: cualquier paquete entrante alimenta lastRx — un peer
		// que manda tráfico (aunque nunca conteste el latido) no es
		// zombi.
		p.mu.Lock()
		if p.conn == conn { // REGLA DE PROPIEDAD
			p.lastRx = time.Now()
			// 0033 · MEMORIA: tráfico válido = el camino grabado
			// sigue siendo el bueno (art. 2 de la doctrina).
			if a.store != nil {
				a.store.touch(peerDID)
			}
		}
		p.mu.Unlock()

		// v8.6 · LIVENESS: el latido vive acá, invisible para arriba —
		// ni el kernel ni la piel ven un solo __PING__/__PONG__.
		switch string(data) {
		case "__PING__":
			_, _ = conn.Write([]byte("__PONG__"))
			continue
		case "__PONG__":
			p.mu.Lock()
			if p.conn == conn { // REGLA DE PROPIEDAD
				p.lastPong = time.Now()
				p.ponged = true
			}
			p.mu.Unlock()
			continue
		}

		a.mu.RLock()
		_, allowed := a.acl[peerDID]
		mcb := a.onMessage
		a.mu.RUnlock()
		if !allowed {
			continue
		}
		if mcb != nil {
			mcb(peerDID, data)
		}
	}

	p.mu.Lock()
	if p.conn == conn {
		p.conn = nil
		if p.agent == ag {
			p.agent.Close()
			p.agent = nil
		}
		p.phase = "lost"
	}
	p.mu.Unlock()

	a.mu.RLock()
	cb = a.onEvent
	a.mu.RUnlock()
	if cb != nil {
		cb(peerDID, "session.lost")
	}
}

func (a *Agent) Send(peerDID string, data []byte) error {
	a.mu.RLock()
	_, allowed := a.acl[peerDID]
	p, exists := a.peers[peerDID]
	a.mu.RUnlock()

	if !allowed {
		return fmt.Errorf("direct: peer not in ACL")
	}

	if !exists {
		return fmt.Errorf("direct: no agent for peer")
	}

	p.mu.Lock()
	conn := p.conn
	p.mu.Unlock()

	if conn == nil {
		return fmt.Errorf("direct: ice connection not established yet")
	}

	_, err := conn.Write(data)
	return err
}

func (a *Agent) Close() error {
	a.mu.Lock()
	a.closed = true

	peersToClose := make([]*peerState, 0, len(a.peers))
	for _, p := range a.peers {
		peersToClose = append(peersToClose, p)
	}
	a.mu.Unlock()

	for _, p := range peersToClose {
		p.mu.Lock()
		if p.conn != nil {
			p.conn.Close()
		}
		if p.agent != nil {
			p.agent.Close()
		}
		p.mu.Unlock()
	}
	// 0033 · MEMORIA: grabar en seco al cerrar — la próxima apertura
	// arranca con los endpoints de la última sesión viva.
	if a.store != nil {
		a.store.close()
	}
	return nil
}
