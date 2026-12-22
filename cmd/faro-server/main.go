// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mr-tron/base58"
	"github.com/pion/stun/v3"
)

var (
	buildVersion = "dev"
	buildCommit  = "unknown"
	buildTime    = "unknown"
)

type Config struct {
	UDPPort  string
	WSSPort  string
	CertFile string
	KeyFile  string
	TTL      time.Duration
	MaxNodes int
	Debug    bool
}

const numShards = 16

type nodeEntry struct {
	DID       string
	Addr      *net.UDPAddr
	WS        *websocket.Conn
	Endpoint  string
	LastSeen  time.Time
	wsWriteMu sync.Mutex
}

func (e *nodeEntry) WriteWS(messageType int, data []byte) error {
	e.wsWriteMu.Lock()
	defer e.wsWriteMu.Unlock()
	if e.WS == nil {
		return fmt.Errorf("ws nil")
	}
	// FIX AUDIT: sin deadline, un cliente WSS que deja de leer (móvil que
	// perdió red sin RST, o un atacante que conecta y no lee) bloquea para
	// siempre un worker del pool UDP sosteniendo wsWriteMu. Con 8 paquetes
	// hacia ese target los 8 workers quedan colgados → cola 8192 llena →
	// se descarta TODO el UDP del faro (STUN, gate, announces, relays).
	_ = e.WS.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return e.WS.WriteMessage(messageType, data)
}

type shard struct {
	mu      sync.RWMutex
	entries map[string]*nodeEntry
}

type Registry struct {
	shards [numShards]*shard
	ttl    time.Duration
}

func newRegistry(ttl time.Duration) *Registry {
	r := &Registry{ttl: ttl}
	for i := range r.shards {
		r.shards[i] = &shard{entries: make(map[string]*nodeEntry)}
	}
	return r
}

func (r *Registry) shard(did string) *shard {
	h := fnv.New32a()
	h.Write([]byte(did))
	return r.shards[h.Sum32()%numShards]
}

func (r *Registry) Set(e *nodeEntry) {
	s := r.shard(e.DID)
	s.mu.Lock()
	s.entries[e.DID] = e
	s.mu.Unlock()
}

func (r *Registry) Get(did string) (*nodeEntry, bool) {
	s := r.shard(did)
	s.mu.RLock()
	e, ok := s.entries[did]
	if !ok {
		s.mu.RUnlock()
		return nil, false
	}
	expired := time.Since(e.LastSeen) > r.ttl
	s.mu.RUnlock()
	if expired {
		// FIX AUDIT: el Delete corría fuera del lock — una carrera con
		// Set borraba un registro recién renovado (blackhole ~TTL).
		s.mu.Lock()
		if e2, ok2 := s.entries[did]; ok2 && e2 == e {
			delete(s.entries, did)
		}
		s.mu.Unlock()
		return nil, false
	}
	return e, true
}

func (r *Registry) Delete(did string) {
	s := r.shard(did)
	s.mu.Lock()
	delete(s.entries, did)
	s.mu.Unlock()
}

func (r *Registry) Cleanup() int {
	expired := 0
	for _, s := range r.shards {
		s.mu.Lock()
		for did, e := range s.entries {
			if time.Since(e.LastSeen) > r.ttl {
				delete(s.entries, did)
				expired++
			}
		}
		s.mu.Unlock()
	}
	return expired
}

func (r *Registry) Count() int {
	total := 0
	for _, s := range r.shards {
		s.mu.RLock()
		total += len(s.entries)
		s.mu.RUnlock()
	}
	return total
}

type Gate struct {
	mu         sync.RWMutex
	allowed    map[string]gateDIDEntry
	nonces     map[string]int64
	maxNodes   int
	ttl        time.Duration
	rateMu     sync.Mutex
	rateCounts map[string]int
	rateWindow int64
}

type gateDIDEntry struct {
	DID       string
	ExpiresAt time.Time
	red       string // udp | wss: la purga de rebinds solo toca la misma red
}

const MaxHandshakesPerMinute = 10
const MaxHandshakeSizeBytes = 512

func newGate(maxNodes int, ttl time.Duration) *Gate {
	return &Gate{
		allowed:    make(map[string]gateDIDEntry),
		nonces:     make(map[string]int64),
		maxNodes:   maxNodes,
		ttl:        ttl,
		rateCounts: make(map[string]int),
	}
}

type gateHandshake struct {
	DID   string `json:"did"`
	Pub   string `json:"pub"`
	TS    int64  `json:"ts"`
	Nonce string `json:"nonce"`
	Sig   string `json:"sig"`
}

func (g *Gate) Verify(data []byte, remoteAddr, red string) (string, error) {
	if len(data) > MaxHandshakeSizeBytes {
		return "", fmt.Errorf("handshake demasiado grande")
	}
	g.rateMu.Lock()
	now := time.Now().Unix()
	currentWindow := now / 60
	if g.rateWindow != currentWindow {
		g.rateCounts = make(map[string]int)
		g.rateWindow = currentWindow
	}
	ip := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		ip = h
	}
	// FIX AUDIT: el conteo corre ANTES de validar firma — un flood con
	// IPs spoofeadas inflaba rateCounts sin cota → OOM peor que el flood.
	// Tope de entradas: IPs nuevas fuera del mapa cuando está saturado.
	if _, seenIP := g.rateCounts[ip]; !seenIP && len(g.rateCounts) >= 65536 {
		g.rateMu.Unlock()
		return "", fmt.Errorf("rate limit saturado (demasiadas IPs)")
	}
	g.rateCounts[ip]++
	count := g.rateCounts[ip]
	g.rateMu.Unlock()

	if count > MaxHandshakesPerMinute {
		return "", fmt.Errorf("rate limit excedido")
	}

	var hs gateHandshake
	if err := json.Unmarshal(data, &hs); err != nil {
		return "", fmt.Errorf("json invalido")
	}
	if abs(time.Now().Unix()-hs.TS) > 60 {
		return "", fmt.Errorf("timestamp fuera de ventana")
	}
	g.mu.RLock()
	_, nonceUsed := g.nonces[hs.Nonce]
	g.mu.RUnlock()
	if nonceUsed {
		return "", fmt.Errorf("nonce reutilizado")
	}
	v := identity.StdVerifier{}
	msg := fmt.Sprintf("%s|%d|%s", hs.DID, hs.TS, hs.Nonce)
	sigBytes, err := base64.StdEncoding.DecodeString(hs.Sig)
	if err != nil {
		return "", fmt.Errorf("sig base64 invalida")
	}
	pubBytes, err := base58.Decode(hs.Pub)
	if err != nil || len(pubBytes) != 32 {
		return "", fmt.Errorf("pubkey invalida (len=%d)", len(pubBytes))
	}
	if !v.Verify(pubBytes, []byte(msg), sigBytes) {
		return "", fmt.Errorf("firma no verifica")
	}
	expectedDID := fmt.Sprintf("did:maia:%s", base58.Encode(pubBytes))
	if hs.DID != expectedDID {
		return "", fmt.Errorf("DID no coincide con pubkey")
	}
	g.mu.Lock()
	// FIX AUDIT: re-chequear el nonce bajo el lock de escritura. El check
	// de arriba era check-then-act (RLock → verificar firma → Lock): dos
	// copias del mismo handshake pasaban ambas y el replay re-autorizaba.
	if _, nonceUsedNow := g.nonces[hs.Nonce]; nonceUsedNow {
		g.mu.Unlock()
		return "", fmt.Errorf("nonce reutilizado")
	}
	g.nonces[hs.Nonce] = now + 120
	// CASAMENTERO, NO ÁRBITRO: un DID que firma bien reconecta infinitas
	// veces. El resume de Android cambia el puerto NAT (rebind): el puerto
	// nuevo del mismo DID+IP+red REEMPLAZA sus entradas viejas — jamás se
	// rechaza por reconectar ni se acumulan puertos muertos. La purga corre
	// ANTES del chequeo de cupo: el rebind de un nodo propio libera su
	// entrada vieja y entra aunque el gate esté lleno de extraños.
	if host, _, hpErr := net.SplitHostPort(remoteAddr); hpErr == nil {
		for a, e := range g.allowed {
			if a == remoteAddr {
				continue
			}
			ah, _, aErr := net.SplitHostPort(a)
			if aErr == nil && ah == host && e.DID == hs.DID && e.red == red {
				delete(g.allowed, a)
			}
		}
	}
	// FIX AUDIT: nunca un "ok" fantasma. Antes: si len(allowed) >= maxNodes
	// no se insertaba NADA pero Verify devolvía (did, nil) — el cliente
	// recibía {"ack":"ok"}, logueaba "Gate OK" y después cada ANNOUNCE/RELAY
	// se descartaba en silencio porque IsAllowed fallaba. Nodo zombie.
	if len(g.allowed) >= g.maxNodes {
		g.mu.Unlock()
		return "", fmt.Errorf("cupo de nodos alcanzado (%d)", g.maxNodes)
	}
	g.allowed[remoteAddr] = gateDIDEntry{
		DID:       hs.DID,
		ExpiresAt: time.Now().Add(g.ttl),
		red:       red,
	}
	g.mu.Unlock()
	return hs.DID, nil
}

func (g *Gate) IsAllowed(remoteAddr string) (string, bool) {
	g.mu.RLock()
	e, ok := g.allowed[remoteAddr]
	g.mu.RUnlock()
	if !ok || time.Now().After(e.ExpiresAt) {
		return "", false
	}
	return e.DID, true
}

func (g *Gate) Cleanup() {
	g.mu.Lock()
	now := time.Now()
	for addr, e := range g.allowed {
		if now.After(e.ExpiresAt) {
			delete(g.allowed, addr)
		}
	}
	nowUnix := now.Unix()
	for nonce, exp := range g.nonces {
		if nowUnix > exp {
			delete(g.nonces, nonce)
		}
	}
	g.mu.Unlock()
}

type Faro struct {
	cfg      Config
	registry *Registry
	gate     *Gate

	udpConns   map[string]*net.UDPConn
	udpConnsMu sync.RWMutex

	rejectMu  sync.Mutex
	rejectLog map[string]int64 // ANTIFLUJO 0017: último log (unix) por clave de rechazo

	statsRelays  atomic.Int64
	statsDropped atomic.Int64
	startedAt    time.Time
}

func newFaro(cfg Config) *Faro {
	return &Faro{
		cfg:       cfg,
		registry:  newRegistry(cfg.TTL),
		gate:      newGate(cfg.MaxNodes, 2*time.Hour),
		udpConns:  make(map[string]*net.UDPConn),
		rejectLog: make(map[string]int64), // ANTIFLUJO 0017
		startedAt: time.Now(),
	}
}

func (f *Faro) primaryUDPConn() *net.UDPConn {
	f.udpConnsMu.RLock()
	defer f.udpConnsMu.RUnlock()
	for _, c := range f.udpConns {
		return c
	}
	return nil
}

func (f *Faro) logf(format string, args ...interface{}) {
	fmt.Printf("[FARO] "+format+"\n", args...)
}

func (f *Faro) debugf(format string, args ...interface{}) {
	if f.cfg.Debug {
		fmt.Printf("[FARO-DBG] "+format+"\n", args...)
	}
}

// deberiaLogRechazo — ANTIFLUJO 0017: un cliente que insiste a lo bestia no
// puede inundar NI el log del operador. Un "Gate rechazo" por clave (IP
// enmascarada + motivo) por minuto; el resto cae en silencio. El rechazo
// sigue siendo un rechazo — solo se acalla la consola.
func (f *Faro) deberiaLogRechazo(clave string, err error) bool {
	f.rejectMu.Lock()
	defer f.rejectMu.Unlock()
	k := clave + "|" + err.Error()
	ahora := time.Now().Unix()
	if ahora-f.rejectLog[k] >= 60 {
		if len(f.rejectLog) > 1024 { // higiene: el mapa no crece sin techo
			f.rejectLog = make(map[string]int64, 1)
		}
		f.rejectLog[k] = ahora
		return true
	}
	return false
}

func (f *Faro) handleUDP(conn *net.UDPConn, data []byte, from *net.UDPAddr) {
	// 1. STUN Binario (RFC 5389) ANTES del Gate — pion habla desde sockets
	//    efímeros sin pasar por el gate.
	if stun.IsMessage(data) {
		msg := &stun.Message{Raw: make([]byte, len(data))}
		copy(msg.Raw, data)
		if err := msg.Decode(); err == nil {
			if msg.Type.Class == stun.ClassRequest && msg.Type.Method == stun.MethodBinding {
				res := new(stun.Message)
				res.Build(msg, stun.BindingSuccess, stun.NewSoftware("XionIA Faro"), &stun.XORMappedAddress{
					IP:   from.IP,
					Port: from.Port,
				})
				conn.WriteToUDP(res.Raw, from)
			}
		}
		return
	}

	// 2. Gate Handshake (firma Ed25519)
	if isHandshake(data) {
		did, err := f.gate.Verify(data, from.String(), "udp")
		if err != nil {
			if f.deberiaLogRechazo(maskAddr(from), err) {
				f.debugf("Gate rechazo %s: %v", maskAddr(from), err)
			}
			return
		}
		ack := fmt.Sprintf(`{"ack":"ok","did":"%s","ts":%d}`, did, time.Now().Unix())
		conn.WriteToUDP([]byte(ack), from)
		f.logf("Gate OK: %s desde %s", truncDID(did), maskAddr(from))
		return
	}

	// 3. Protocolo XionIA Autorizado
	gateDID, ok := f.gate.IsAllowed(from.String())
	if !ok {
		return
	}
	msg := strings.TrimSpace(string(data))
	parts := strings.Fields(msg)
	if len(parts) < 2 {
		return
	}
	switch parts[0] {
	case "ANNOUNCE":
		f.handleAnnounce(conn, parts, gateDID, from)
	case "ICE_INFO":
		f.handleIceInfo(conn, parts, gateDID)
	case "RELAY":
		f.handleRelay(conn, parts, gateDID, from, false)
	case "WHERE_IS":
		f.handleWhereIs(conn, parts, from, nil)
	case "STATS":
		f.handleStats(conn, from, nil)
	}
}

func (f *Faro) handleAnnounce(conn *net.UDPConn, parts []string, gateDID string, from *net.UDPAddr) {
	if len(parts) < 4 {
		return
	}
	did := parts[1]
	if did != gateDID {
		f.debugf("ANNOUNCE rechazado: DID %s != Gate %s", truncDID(did), truncDID(gateDID))
		return
	}
	f.registry.Set(&nodeEntry{
		DID:      did,
		Addr:     from,
		Endpoint: from.String(),
		LastSeen: time.Now(),
	})
	ack := fmt.Sprintf("ACK_IP %s", from.IP.String())
	conn.WriteToUDP([]byte(ack), from)
	f.debugf("ANNOUNCE: %s desde %s", truncDID(did), maskAddr(from))
}

// handleIceInfo: el Faro IGNORA el sender declarado y estampa el gateDID.
func (f *Faro) handleIceInfo(conn *net.UDPConn, parts []string, gateDID string) {
	if len(parts) < 4 {
		return
	}
	targetDID := parts[1]
	payload := parts[3] // blob base64 opaco

	targetEntry, ok := f.registry.Get(targetDID)
	if !ok {
		f.debugf("ICE_INFO: target %s NO registrado", truncDID(targetDID))
		return
	}
	f.debugf("ICE_INFO forward: %s → %s", truncDID(gateDID), truncDID(targetDID))

	infoMsg := fmt.Sprintf("ICE_INFO %s %s %s", targetDID, gateDID, payload)

	if targetEntry.Addr != nil && conn != nil {
		conn.WriteToUDP([]byte(infoMsg), targetEntry.Addr)
	} else if targetEntry.WS != nil {
		// FIX AUDIT: WSS muerto → desregistrar (el write ahora vence a 5 s)
		if err := targetEntry.WriteWS(websocket.TextMessage, []byte(infoMsg)); err != nil {
			f.registry.Delete(targetDID)
		}
	}
}

func (f *Faro) handleRelay(conn *net.UDPConn, parts []string, gateDID string, from *net.UDPAddr, fromWS bool) {
	if len(parts) < 4 {
		return
	}
	targetDID := parts[1]
	senderDID := parts[2]
	payload := parts[3]
	if senderDID != gateDID {
		return
	}

	f.statsRelays.Add(1)
	targetEntry, ok := f.registry.Get(targetDID)
	if !ok {
		return
	}
	if targetEntry.Addr != nil && conn != nil {
		conn.WriteToUDP([]byte(payload), targetEntry.Addr)
	} else if targetEntry.WS != nil {
		if err := targetEntry.WriteWS(websocket.TextMessage, []byte(payload)); err != nil {
			f.registry.Delete(targetDID) // FIX AUDIT
		}
	}
	ack := fmt.Sprintf("ACK %s %s", senderDID, targetDID)
	if !fromWS && conn != nil && from != nil {
		conn.WriteToUDP([]byte(ack), from)
	}
}

func (f *Faro) handleWhereIs(conn *net.UDPConn, parts []string, from *net.UDPAddr, ws *websocket.Conn) {
	if len(parts) < 2 {
		return
	}
	did := stripPadding(parts[1])
	_, ok := f.registry.Get(did)
	var resp string
	if ok {
		resp = "READY"
	} else {
		resp = "NOT_FOUND"
	}
	if ws != nil {
		ws.WriteMessage(websocket.TextMessage, []byte(resp))
	} else if conn != nil && from != nil {
		conn.WriteToUDP([]byte(resp), from)
	}
}

func (f *Faro) handleStats(conn *net.UDPConn, from *net.UDPAddr, ws *websocket.Conn) {
	resp := fmt.Sprintf(
		`{"nodes":%d,"relays":%d,"dropped":%d,"uptime_s":%.0f,"version":"%s","commit":"%s"}`,
		f.registry.Count(),
		f.statsRelays.Load(),
		f.statsDropped.Load(),
		time.Since(f.startedAt).Seconds(),
		buildVersion, buildCommit,
	)
	if ws != nil {
		ws.WriteMessage(websocket.TextMessage, []byte(resp))
	} else if conn != nil && from != nil {
		conn.WriteToUDP([]byte(resp), from)
	}
}

type udpPacket struct {
	data []byte
	from *net.UDPAddr
}

func (f *Faro) serveUDP(port string) error {
	addr, err := net.ResolveUDPAddr("udp4", "0.0.0.0:"+port)
	if err != nil {
		return fmt.Errorf("resolviendo UDP %s: %w", port, err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return fmt.Errorf("listen UDP %s: %w", port, err)
	}
	f.udpConnsMu.Lock()
	f.udpConns[port] = conn
	f.udpConnsMu.Unlock()
	f.logf("UDP escuchando en 0.0.0.0:%s", port)

	const workers = 8
	queue := make(chan udpPacket, 8192)
	for i := 0; i < workers; i++ {
		go func() {
			for pkt := range queue {
				func() {
					defer func() { recover() }()
					f.handleUDP(conn, pkt.data, pkt.from)
				}()
			}
		}()
	}

	buf := make([]byte, 65536)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		select {
		case queue <- udpPacket{data: data, from: from}:
		default:
			dropped := f.statsDropped.Add(1)
			if dropped%1000 == 0 {
				f.logf("WARNING: %d paquetes descartados (buffer lleno)", dropped)
			}
		}
	}
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}
		origin = strings.TrimPrefix(origin, "https://")
		origin = strings.TrimPrefix(origin, "http://")
		origin = strings.TrimPrefix(origin, "wss://")
		origin = strings.TrimPrefix(origin, "ws://")
		if idx := strings.Index(origin, "/"); idx != -1 {
			origin = origin[:idx]
		}
		return origin == r.Host
	},
}

func (f *Faro) handleWS(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			f.debugf("panic en handleWS: %v", rec)
		}
	}()
	hsJSON, err := buildGateHandshakeFromHeaders(r)
	if err != nil {
		http.Error(w, "", 403)
		return
	}
	gateDID, err := f.gate.Verify(hsJSON, r.RemoteAddr, "wss")
	if err != nil {
		http.Error(w, "", 403)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(65536)
	f.logf("WSS Gate OK: %s desde %s", truncDID(gateDID), maskRemoteAddr(r.RemoteAddr))

	var myDID string
	defer func() {
		if myDID != "" {
			f.registry.Delete(myDID)
		}
	}()

	for {
		_, message, err := conn.ReadMessage()
		if err != nil {
			break
		}
		msg := strings.TrimSpace(string(message))
		parts := strings.Fields(msg)
		if len(parts) < 2 {
			continue
		}
		switch parts[0] {
		case "ANNOUNCE":
			if len(parts) >= 4 {
				did := parts[1]
				if did != gateDID {
					continue
				}
				myDID = did
				f.registry.Set(&nodeEntry{
					DID:      did,
					WS:       conn,
					Endpoint: "ws",
					LastSeen: time.Now(),
				})
				f.debugf("WSS ANNOUNCE: %s", truncDID(did))
			}
		case "ICE_INFO":
			f.handleIceInfo(nil, parts, gateDID)
		case "RELAY":
			if len(parts) >= 4 {
				targetDID := parts[1]
				senderDID := parts[2]
				payload := parts[3]
				if senderDID != gateDID {
					continue
				}
				f.statsRelays.Add(1)
				targetEntry, ok := f.registry.Get(targetDID)
				if !ok {
					conn.WriteMessage(websocket.TextMessage,
						[]byte(fmt.Sprintf("ERROR %s: not_found", targetDID)))
					continue
				}
				if targetEntry.WS != nil {
					if err := targetEntry.WriteWS(websocket.TextMessage, []byte(payload)); err != nil {
						f.registry.Delete(targetDID) // FIX AUDIT
					}
				} else if targetEntry.Addr != nil {
					if udp := f.primaryUDPConn(); udp != nil {
						udp.WriteToUDP([]byte(payload), targetEntry.Addr)
					}
				}
				conn.WriteMessage(websocket.TextMessage,
					[]byte(fmt.Sprintf("ACK %s %s", senderDID, targetDID)))
			}
		case "WHERE_IS":
			f.handleWhereIs(nil, parts, nil, conn)
		case "STATS":
			f.handleStats(nil, nil, conn)
		}
	}
}

func (f *Faro) serveWSS(port, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("cargando certificados: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", f.handleWS)
	srv := &http.Server{
		Addr:      ":" + port,
		Handler:   mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	f.logf("WSS escuchando en 0.0.0.0:%s", port)
	return srv.ListenAndServeTLS("", "")
}

func (f *Faro) startCleaner(ctx context.Context) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			expired := f.registry.Cleanup()
			f.gate.Cleanup()
			if expired > 0 {
				f.logf("Cleaner: %d entradas expiradas", expired)
			}
		}
	}
}

func main() {
	udpPort := flag.String("udp", "55123", "Puerto UDP")
	wssPort := flag.String("wss", "8444", "Puerto WSS/TLS")
	certFile := flag.String("cert", "cert.pem", "Certificado TLS")
	keyFile := flag.String("key", "key.pem", "Clave TLS privada")
	ttlSec := flag.Int("ttl", 300, "TTL de registro (segundos)")
	maxNodes := flag.Int("max", 10000, "Maximo de nodos registrados")
	debug := flag.Bool("debug", false, "Logs verbosos")
	version := flag.Bool("version", false, "Mostrar version y salir")
	flag.Parse()

	if *version {
		fmt.Printf("faro-server %s (%s) built %s\n", buildVersion, buildCommit, buildTime)
		os.Exit(0)
	}

	cfg := Config{
		UDPPort:  *udpPort,
		WSSPort:  *wssPort,
		CertFile: *certFile,
		KeyFile:  *keyFile,
		TTL:      time.Duration(*ttlSec) * time.Second,
		MaxNodes: *maxNodes,
		Debug:    *debug,
	}
	f := newFaro(cfg)

	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Printf(" FARO SERVER %s (%s)\n", buildVersion, buildCommit)
	fmt.Println(" Signaling soberano — XionIA Kernel")
	fmt.Printf(" UDP:  0.0.0.0:%s\n", cfg.UDPPort)
	fmt.Printf(" WSS:  0.0.0.0:%s\n", cfg.WSSPort)
	fmt.Printf(" TTL:  %s\n", cfg.TTL)
	fmt.Printf(" Max:  %d nodos\n", cfg.MaxNodes)
	fmt.Println(" Gate DID: Ed25519 obligatorio")
	fmt.Println(" STUN: binario RFC 5389 en el mismo puerto UDP")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.startCleaner(ctx)
	go func() {
		if err := f.serveUDP(cfg.UDPPort); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] UDP %s: %v\n", cfg.UDPPort, err)
		}
	}()
	go func() {
		if err := f.serveUDP("55125"); err != nil {
			f.debugf("UDP 55125 no disponible: %v", err)
		}
	}()
	// Trampa 443: el puerto que ningún ISP puede cerrar sin romper la web.
	// No fatal: sin privilegios para bindear por debajo de 1024 el faro
	// sigue en 55123/55125 y el log lo dice (root o cap_net_bind_service).
	go func() {
		if err := f.serveUDP("443"); err != nil {
			f.logf("UDP 443 no disponible: %v (trampa 443 inactiva: root o cap_net_bind_service)", err)
		}
	}()
	go func() {
		if err := f.serveWSS(cfg.WSSPort, cfg.CertFile, cfg.KeyFile); err != nil {
			f.logf("WSS no disponible: %v (solo UDP activo)", err)
		}
	}()

	fmt.Println("[OK] Faro iniciado. Ctrl+C para detener.")
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	fmt.Println("\n[STOP] Apagando Faro...")
	cancel()
	fmt.Printf("[STOP] Nodos registrados al cierre: %d\n", f.registry.Count())
	fmt.Println("[STOP] Faro apagado limpiamente.")
}

func isHandshake(data []byte) bool {
	if len(data) < 10 || data[0] != '{' {
		return false
	}
	s := string(data)
	return strings.Contains(s, `"did"`) &&
		strings.Contains(s, `"sig"`) &&
		strings.Contains(s, `"nonce"`)
}

func buildGateHandshakeFromHeaders(r *http.Request) ([]byte, error) {
	did := r.Header.Get("X-Xionia-DID")
	pub := r.Header.Get("X-Xionia-Pub")
	tsStr := r.Header.Get("X-Xionia-TS")
	nonce := r.Header.Get("X-Xionia-Nonce")
	sig := r.Header.Get("X-Xionia-Sig")
	if did == "" || sig == "" {
		return nil, fmt.Errorf("headers Gate DID incompletos")
	}
	var ts int64
	fmt.Sscanf(tsStr, "%d", &ts)
	hs := gateHandshake{DID: did, Pub: pub, TS: ts, Nonce: nonce, Sig: sig}
	return json.Marshal(hs)
}

func stripPadding(s string) string {
	idx := strings.LastIndex(s, "|")
	if idx == -1 {
		return s
	}
	suffix := s[idx+1:]
	for _, c := range suffix {
		if !isAlnum(byte(c)) {
			return s
		}
	}
	return s[:idx]
}

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func truncDID(s string) string {
	if len(s) > 20 {
		return s[:10] + "..." + s[len(s)-6:]
	}
	return s
}

func maskAddr(addr *net.UDPAddr) string {
	if addr == nil {
		return "?"
	}
	if ip4 := addr.IP.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.*.*", ip4[0], ip4[1])
	}
	// FIX AUDIT: IPv6 comprimido (::1) mide menos de 8 → [:8] paniqueaba
	// (recuperado por el recover del worker, pero desconectaba/moría el path).
	s := addr.IP.String()
	if len(s) > 8 {
		s = s[:8]
	}
	return s + "..."
}

func maskRemoteAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "***"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "***"
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.*.*", ip4[0], ip4[1])
	}
	// FIX AUDIT: ídem maskAddr — host[:8] paniqueaba con IPv6 corto.
	if len(host) > 8 {
		host = host[:8]
	}
	return host + "..."
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
