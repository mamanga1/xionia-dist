// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package kernel

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/bus"
	"github.com/mamanga1/xionia-kernel/pkg/ice"
	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mamanga1/xionia-kernel/pkg/session"
	"github.com/mamanga1/xionia-kernel/pkg/transport"
)

type Config struct {
	FaroAddr         string
	DataDir          string
	InsecureWS       bool
	DebugMode        bool
	AnnounceInterval time.Duration
	ReposoInterval   time.Duration // 0040 · REPOSO: latido estirado cuando TODO el círculo va por DIRECT
	ReposoMax        time.Duration // 0043 · REPOSO PROFUNDO: tope de la escalada por racha (50→100→150)
	WatchdogInterval time.Duration
}

func (c *Config) withDefaults() Config {
	out := *c
	if out.AnnounceInterval == 0 {
		out.AnnounceInterval = 10 * time.Second
	}
	// 0040 · REPOSO: default 50 s — por debajo del timeout UDP típico del
	// NAT (el mapping hacia el faro SIGUE vivo: un par nuevo, un relay o
	// un ICE_INFO te encuentran igual) y por encima del ritmo pleno. La
	// guardia de announceLoop garantiza que el reposo SOLO estira: si el
	// operador configuró un AnnounceInterval más largo, gana el suyo.
	if out.ReposoInterval == 0 {
		out.ReposoInterval = 50 * time.Second
	}
	// 0043 · REPOSO PROFUNDO: con el círculo estable en DIRECT, la racha
	// escala el latido un escalón por ciclo hasta este tope. El faro
	// deja de ser niñera de pares que no lo necesitan; el precio honesto
	// es latencia de re-encuentro (un par NUEVO o uno que caiga a RELAY
	// espera como mucho un ciclo — el mapping NAT muerto se repone solo
	// con el próximo announce, y DirectBreathing devuelve el ritmo pleno
	// a los ~90 s de morir un túnel). ReposoMax == ReposoInterval
	// desactiva la escalada (comportamiento 0040 puro).
	if out.ReposoMax == 0 {
		out.ReposoMax = out.ReposoInterval
	}
	if out.WatchdogInterval == 0 {
		out.WatchdogInterval = 20 * time.Second
	}
	if out.DataDir == "" {
		out.DataDir = ".xionia"
	}
	return out
}

type Stats struct {
	Identity       string                 `json:"identity"`
	FaroAddr       string                 `json:"faro_addr"`
	FaroConnected  bool                   `json:"faro_connected"`
	Transport      transport.ManagerStats `json:"transport"`
	ActiveSessions int                    `json:"active_sessions"`
	UptimeSeconds  float64                `json:"uptime_seconds"`
	MessagesRecv   uint64                 `json:"messages_recv"`
	MessagesSent   uint64                 `json:"messages_sent"`
}

type MessageHandler func(peerDID string, payload []byte)

type Kernel interface {
	Start(ctx context.Context) error
	Stop() error
	Send(ctx context.Context, peerDID string, payload []byte) (kind string, err error)
	SendVoice(peerDID string, payload []byte) error // 0035 · Z3 con histeresis
	OnMessage(handler MessageHandler)
	Identity() identity.Identity
	ACL() identity.ACL
	Bus() bus.Bus
	Stats() Stats
	AddPeer(did string, pubKeyEd, pubKeyX []byte) error
	RemovePeer(did string) error
	ClearACL()
	ForceRedial(peerDID string) error
}

type FaroClient interface {
	Connect(ctx context.Context) error
	Send(msg string) error
	Recv(ctx context.Context) (string, error)
	Connected() bool
	Close() error
}

type kernel struct {
	mu  sync.RWMutex
	cfg Config

	id       identity.Identity
	acl      identity.ACL
	sessMgr  *session.Manager
	relayRT  *transport.RelayTransport // TRANSICIÓN — ELIMINAR CUANDO TURN ESTÉ OPERATIVO
	iceAgent *ice.Agent
	eventBus bus.Bus
	faro     FaroClient

	msgHandler MessageHandler

	started       bool
	starting      bool
	stopped       bool
	faroConnected atomic.Bool
	startedAt     time.Time

	messagesRecv atomic.Uint64
	messagesSent atomic.Uint64

	voiceOK sync.Map // 0035 · Z3: último frame VP1 salido por directo, por peer

	quit     chan struct{}
	quitOnce sync.Once
	wg       sync.WaitGroup

	reconnectBackoffNs atomic.Int64 // FIX AUDIT: faroListener, watchdog y routeWatcher lo leían/escribían sin ningún lock
	relayReaders       map[string]struct{}

	announceCurNs atomic.Int64 // 0040 · REPOSO: intervalo de announce vigente (sin lock: lo escribe announceLoop, lo lee faroListener)

	handshakers map[string]*session.Handshaker

	decryptFails map[string]int // v8.9 · SIESTA: descifrados fallidos consecutivos → auto-cura
}

func New(cfg Config, faroClient FaroClient) Kernel {
	c := cfg.withDefaults()
	return &kernel{
		cfg:          c,
		faro:         faroClient,
		eventBus:     bus.New(),
		quit:         make(chan struct{}),
		handshakers:  make(map[string]*session.Handshaker),
		decryptFails: make(map[string]int),
	}
}

func (k *kernel) Start(ctx context.Context) error {
	k.mu.Lock()
	if k.started || k.starting {
		k.mu.Unlock()
		return fmt.Errorf("kernel: ya iniciado")
	}
	if k.stopped {
		k.mu.Unlock()
		return fmt.Errorf("kernel: ya detenido")
	}
	k.starting = true
	k.mu.Unlock()

	commitStart := false
	defer func() {
		if !commitStart {
			k.mu.Lock()
			k.starting = false
			k.mu.Unlock()
		}
	}()

	id, err := identity.LoadOrCreate(k.cfg.DataDir)
	if err != nil {
		return fmt.Errorf("kernel: cargando identidad: %w", err)
	}
	acl, err := identity.LoadACL(k.cfg.DataDir)
	if err != nil {
		return fmt.Errorf("kernel: cargando ACL: %w", err)
	}
	sessMgr := session.NewManager(id, acl)
	aclIdx := k.buildACLIndex(acl, id)

	var faroSender faroSenderAdapter
	if k.faro != nil {
		faroSender = faroSenderAdapter{faro: k.faro, myDID: id.DID()}
	}

	relayRT := transport.NewRelayTransport(id, faroSender, aclIdx)

	// STUN soberano: derivado del propio Faro. Nunca terceros hardcodeados.
	stunServers := []string{}
	if k.cfg.FaroAddr != "" {
		host, port, _ := net.SplitHostPort(k.cfg.FaroAddr)
		if host == "" {
			host = k.cfg.FaroAddr
		}
		if port == "" {
			port = "443"
		}
		stunServers = []string{"stun:" + host + ":" + port}
	}

	// v9.3 · PROBE ALINEADO: el probe de interfaces (Android) y el
	// watchRoute marcan un UDP al MISMO faro del kernel — no a la IP de
	// fábrica del probe. Con faro propio/federado/fallback, candidates y
	// detección de roaming miran la ruta correcta.
	ice.SetProbeTarget(k.cfg.FaroAddr)

	iceCfg := ice.Config{
		StunServers: stunServers,
		MyDID:       id.DID(),
		LogDir:      k.cfg.DataDir, // 0030 · OJOS: ice.log junto al xionia.log
		DataDir:     k.cfg.DataDir, // 0033 · MEMORIA: pares-ice.json junto a las claves
	}
	iceAgent := ice.NewAgent(iceCfg, faroSender)

	// WIRING DE ACL — sin esto, la ACL del agente ICE nace vacía y
	// rechaza todo peer para siempre.
	validDIDs := make(map[string]struct{})
	for _, p := range acl.List() {
		validDIDs[p.DID] = struct{}{}
	}
	iceAgent.UpdateACL(validDIDs)

	k.mu.Lock()
	if k.stopped {
		k.mu.Unlock()
		return fmt.Errorf("kernel: detenido durante el arranque")
	}
	k.id = id
	k.acl = acl
	k.sessMgr = sessMgr
	k.relayRT = relayRT
	k.iceAgent = iceAgent
	k.started = true
	k.starting = false
	k.startedAt = time.Now()
	commitStart = true
	k.mu.Unlock()

	iceAgent.SetMessageCallback(func(peerDID string, data []byte) {
		k.handleICEMessage(peerDID, data)
	})
	iceAgent.SetEventCallback(func(peerDID string, event string) {
		if event == "transport.direct_established" {
			k.eventBus.Publish(bus.Event{
				Type:    bus.EvDirectEstablished,
				PeerDID: peerDID,
			})
			k.startNoiseHandshake(peerDID)
		} else if event == "session.lost" {
			k.eventBus.Publish(bus.Event{
				Type:    bus.EvSessionLost,
				PeerDID: peerDID,
			})
		}
	})

	if k.faro != nil {
		if err := k.faro.Connect(ctx); err != nil {
			k.debugf("kernel: faro no disponible: %v (modo relay desactivado)", err)
		} else {
			k.faroConnected.Store(true)
			k.eventBus.Publish(bus.Event{
				Type:    bus.EvFaroConnected,
				Payload: map[string]interface{}{"addr": k.cfg.FaroAddr},
			})
		}
	}

	if k.faroConnected.Load() {
		k.sendAnnounce()
	}

	k.wg.Add(4)
	go k.faroListener()
	go k.announceLoop()
	go k.watchdog()
	go k.routeWatcher() // v8.6: el ojo de ruta — cambio de ISP → reload YA

	k.eventBus.Publish(bus.Event{Type: bus.EvKernelReady})
	k.debugf("kernel: iniciado (DID=%s, faro=%s)", id.DID(), k.cfg.FaroAddr)
	return nil
}

func (k *kernel) Stop() error {
	k.mu.Lock()
	if k.stopped {
		k.mu.Unlock()
		return nil
	}
	k.stopped = true
	k.mu.Unlock()

	k.quitOnce.Do(func() { close(k.quit) })

	done := make(chan struct{})
	go func() {
		k.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}

	k.mu.RLock()
	relayRT := k.relayRT
	iceAgent := k.iceAgent
	sessMgr := k.sessMgr
	faro := k.faro
	k.mu.RUnlock()

	if iceAgent != nil {
		iceAgent.Close()
	}
	if relayRT != nil {
		relayRT.Close()
	}
	if sessMgr != nil {
		sessMgr.Close()
	}
	if faro != nil {
		faro.Close()
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	k.eventBus.Publish(bus.Event{Type: bus.EvKernelShutdown})
	k.eventBus.Drain(drainCtx)
	return nil
}

// Send: fast path directo si hay sesión Noise; si no, relay inmediato
// para ESTE mensaje + Connect en background. JAMÁS espera la conexión ICE.
//
// FIX CONTEXTO (la causa raíz del "ICE nunca despertaba"):
// antes, el Connect heredaba el ctx del mensaje — que la UI cancela con
// defer cancel() apenas Send retorna "via relay" — y pion abortaba el
// GatherCandidates antes de emitir un solo paquete STUN. Cero ICE_INFO
// en el faro, todo en silencio. Ahora el establecimiento ICE vive con
// SU PROPIO contexto de 60s, desacoplado del ciclo de vida del mensaje.
// El fix vive en el KERNEL (no en la shell) para que ningún cliente
// futuro (SDK, UI de Windows) pueda resucitar la trampa: la API de Send
// significa lo mismo para siempre, pase el contexto que pase el llamador.
func (k *kernel) Send(ctx context.Context, peerDID string, payload []byte) (string, error) {
	k.mu.RLock()
	if !k.started || k.stopped {
		k.mu.RUnlock()
		return "", fmt.Errorf("kernel: no iniciado o detenido")
	}
	iceAgent := k.iceAgent
	relayRT := k.relayRT
	sessMgr := k.sessMgr
	k.mu.RUnlock()

	sess := sessMgr.Get(peerDID)
	if sess != nil && sess.IsActive() {
		ct, err := sess.Encrypt(payload)
		if err == nil {
			pkt := append([]byte{0x02}, ct...)
			if err := iceAgent.Send(peerDID, pkt); err == nil {
				k.messagesSent.Add(1)
				return "direct", nil
			}
		}
	}

	// v8.3 — GATILLO DE ENVÍO (AUTO-HEAL): caí a relay = la directa no
	// sirve (o no existe). Redial en background: reset de estado zombi +
	// renegociación. Con cooldown interno (15s por peer) y respeto por
	// negociaciones en vuelo — no bloquea el relay de ESTE mensaje.
	go iceAgent.Redial(peerDID)

	return k.sendRelay(ctx, peerDID, payload, relayRT)
}

// SendDirect (v9.1 · XFER): envío SOLO por la sesión Noise sobre el
// túnel directo — SIN caída a relay. Para XFER (y VoIP después).
const (
	directWaitBudget = 6 * time.Second
	directWaitPoll   = 200 * time.Millisecond
)

// SendDirect (v9.3): envío SOLO por sesión Noise sobre túnel directo —
// sin caída a relay. Espera acotada a las DOS compuertas (sesión activa
// + ICE conectado) con un único empuje de Redial de fondo. El error
// final dice CUÁL compuerta quedó cerrada — eso solo ya diagnostica en
// campo.
func (k *kernel) SendDirect(peerDID string, payload []byte) error {
	k.mu.RLock()
	if !k.started || k.stopped {
		k.mu.RUnlock()
		return fmt.Errorf("kernel: no iniciado")
	}
	iceAgent := k.iceAgent
	sessMgr := k.sessMgr
	k.mu.RUnlock()

	if sessMgr == nil || iceAgent == nil {
		return fmt.Errorf("direct: subsistemas no listos (sesiones=%v ice=%v)",
			sessMgr != nil, iceAgent != nil)
	}

	deadline := time.Now().Add(directWaitBudget)
	pushed := false

	for {
		sess := sessMgr.Peek(peerDID)
		sessOK := sess != nil && sess.IsActive()
		iceOK := iceAgent.IsConnected(peerDID)

		if sessOK && iceOK {
			ct, err := sess.Encrypt(payload)
			if err != nil {
				return fmt.Errorf("direct: cifrado: %w", err)
			}
			pkt := append([]byte{0x02}, ct...)
			if err := iceAgent.Send(peerDID, pkt); err != nil {
				return fmt.Errorf("direct: envío: %w", err)
			}
			return nil
		}

		if (!sessOK || !iceOK) && !pushed {
			pushed = true
			go iceAgent.RedialHard(peerDID) // prioridad interactiva (2s en vez de 15s)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("direct: sin vía con %s tras %s (sesion=%v ice=%v)",
				shortDID(peerDID), directWaitBudget, sessOK, iceOK)
		}
		time.Sleep(directWaitPoll)
	}
}

func (k *kernel) sendRelay(ctx context.Context, peerDID string, payload []byte, relayRT *transport.RelayTransport) (string, error) {
	conn, err := relayRT.Dial(ctx, peerDID)
	if err != nil {
		return "", fmt.Errorf("kernel: send relay: %w", err)
	}
	k.attachRelayReader(peerDID, conn)
	if err := conn.Send(payload); err != nil {
		return "", fmt.Errorf("kernel: send relay: %w", err)
	}
	k.messagesSent.Add(1)
	return "relay", nil
}

// SendVoice (0035 · Z3 CON HISTERESIS) — el camino de los frames VP1.
//
// El defecto de campo: cada frame de voz que fallaba el directo caía al
// relay al instante (el Send dual) — un Write perdido a mitad de llamada
// y la voz se iba al faro: lag, reordenación y la oscilación
// DIRECT↔RELAY que se ve en la piel. Encima, el gatillo de Redial se
// disparaba con cada frame (50 Hz sobre un cooldown de 15 s).
//
// La regla nueva: un frame VP1 cuyo directo acaba de latir (<3 s) NO cae
// al relay — se descarta en silencio (20 ms de audio que el colchón del
// otro lado absorbe) y queda UN Redial de fondo buscando la cura. Si el
// directo lleva >3 s sin latir, la caída es real: la voz sigue por el
// relay (Z3) hasta que el directo renegocie.
func (k *kernel) SendVoice(peerDID string, payload []byte) error {
	k.mu.RLock()
	if !k.started || k.stopped {
		k.mu.RUnlock()
		return fmt.Errorf("kernel: no iniciado")
	}
	iceAgent := k.iceAgent
	relayRT := k.relayRT
	sessMgr := k.sessMgr
	k.mu.RUnlock()
	if sessMgr == nil || iceAgent == nil {
		return fmt.Errorf("voz: subsistemas no listos")
	}

	if sess := sessMgr.Peek(peerDID); sess != nil && sess.IsActive() {
		if ct, err := sess.Encrypt(payload); err == nil {
			pkt := append([]byte{0x02}, ct...)
			if err := iceAgent.Send(peerDID, pkt); err == nil {
				k.voiceOK.Store(peerDID, time.Now())
				return nil
			}
		}
	}

	// El directo no sirvió para ESTE frame. ¿Hace cuánto no late?
	latio, hace := false, time.Duration(0)
	if v, ok := k.voiceOK.Load(peerDID); ok {
		if t, ok2 := v.(time.Time); ok2 {
			latio, hace = true, time.Since(t)
		}
	}
	go iceAgent.Redial(peerDID) // cooldown 15 s + histeresis: sin ametralladora
	if latio && hace < 3*time.Second {
		return nil // blip: el frame se cae, el túnel se defiende solo
	}
	_, err := k.sendRelay(context.Background(), peerDID, payload, relayRT) // Z3 real
	return err
}

// Wake (v9.4 · PUNTAPIÉ v3): la piel lo llama al volver de background.
// La app estuvo dormida — para el kernel, faro y túneles son zombis.
//
// v2 — LA LECCIÓN DEL LAG: la cadena pasiva (announce → falla → esperar
// al watchdog → 20s) era la cola del despertar. Ahora: SIEMPRE socket
// fresco del faro (Connect = 1-2s) y los túneles renegocian DESPUÉS —
// en secuencia — para que su ICE_INFO viaje por el faro nuevo, no por
// el muerto. Despertar total: ~3-5 segundos.
//
// v3 — LA LECCIÓN DEL DESHIELO: si el proceso rena antes que la red
// (WiFi que todavía no valida, red que cambió mientras dormía), el
// Connect fallaba, el RedialAll le hablaba a un faro muerto y los
// peers quedaban en signal-error — varados hasta que un mensaje
// disparara el Redial del send. Ahora: hasta 3 intentos de socket
// fresco (esperando más que el antiflujo de 15s del signaling entre
// falla y falla) y recién entonces RedialAll — que desde v9.4 también
// despierta a los peers en lost/failed que ya no tienen conn ni
// agente (everConnected).
// Todo en una goroutine de fondo — el Wake retorna al instante y la
// interfaz jamás se bloquea.
func (k *kernel) Wake() {
	k.mu.RLock()
	iceAgent := k.iceAgent
	k.mu.RUnlock()

	go func() {
		// 0033 · DOCTRINA (golpe directo y faro en paralelo)
		var wg sync.WaitGroup
		if iceAgent != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				iceAgent.PunchAll()
			}()
		}

		faroListo := make(chan struct{})
		go func() {
			defer close(faroListo)
			for intento := 1; intento <= 3; intento++ {
				k.reconnectFaro()
				if k.faroConnected.Load() {
					break
				}
				if intento < 3 {
					time.Sleep(2 * time.Second)
				}
			}
		}()

		wg.Wait()
		<-faroListo
		if iceAgent != nil && k.faroConnected.Load() {
			iceAgent.RedialAll()
		}
	}()
}

// ForceRedial (escape hatch manual): la vía limpia para matar un peer
// congelado sin pasar por Modo Avión. Cierra la sesión Noise local (una
// sesión cerrada no puede ganarle al handshake nuevo), limpia el contador
// de podredumbre y delega en ICE el reset + purge + ICE_INFO fresco.
//
// Si el Faro está caído, primero se reconecta (1-2 s): un ICE_INFO a un
// buzón muerto no reengancha nada. Como Wake, no bloquea la piel.
func (k *kernel) ForceRedial(peerDID string) error {
	k.mu.RLock()
	started, stopped := k.started, k.stopped
	iceAgent, sessMgr := k.iceAgent, k.sessMgr
	k.mu.RUnlock()
	if !started || stopped {
		return fmt.Errorf("kernel: no iniciado")
	}
	if iceAgent == nil {
		return fmt.Errorf("force-redial: ICE no disponible")
	}

	if sessMgr != nil {
		if s := sessMgr.Peek(peerDID); s != nil {
			s.Close()
		}
	}
	k.mu.Lock()
	delete(k.decryptFails, peerDID)
	k.mu.Unlock()

	if !k.faroConnected.Load() {
		go func() {
			k.reconnectFaro()
			if err := iceAgent.ForceRedial(peerDID); err != nil {
				k.eventf("force-redial %s: %v", shortDID(peerDID), err)
			}
		}()
		return nil
	}
	return iceAgent.ForceRedial(peerDID)
}

// TunnelStatus (v9.0 · PIEL): el estado del camino hacia un peer.
// "direct" = sesión Noise + túnel ICE vivo.
// "relay" = sesión viva pero túnel ICE muerto.
// "offline" = sin sesión. Lo polea la piel cada 2s para el testigo.
func (k *kernel) TunnelStatus(peerDID string) string {
	k.mu.RLock()
	sessMgr := k.sessMgr
	iceAgent := k.iceAgent
	k.mu.RUnlock()

	if sessMgr == nil {
		return "offline"
	}
	// v9.3: Peek — una consulta de estado no debe mutar el mapa. Y el
	// log de transiciones responde EN CAMPO la pregunta "¿por qué no
	// direct?": dice qué compuerta está cerrada. Solo en transiciones:
	// la piel polea esto cada 2 s por peer.
	sess := sessMgr.Peek(peerDID)
	sessOK := sess != nil && sess.IsActive()
	iceOK := iceAgent != nil && iceAgent.IsConnected(peerDID)

	st := "offline"
	if sessOK {
		if iceOK {
			st = "direct"
		} else {
			st = "relay"
		}
	}
	if prev, loaded := lastTunnelStatus.LoadOrStore(peerDID, st); !loaded || prev != st {
		lastTunnelStatus.Store(peerDID, st)
		k.eventf("tunnel %s -> %s (sesion=%v ice=%v)", shortDID(peerDID), st, sessOK, iceOK)
	}
	return st
}

// IceDebug (0030-fix · OJOS): la ficha de diagnóstico del directo hacia
// un peer — fase ICE, STUN derivado, candidatos, srflx. La consume el SDK
// (XioniaIceDebug); TunnelStatus y su contrato quedan intactos.
// 0030-fix: el fallback también trae el esquema completo — "sin-agente"
// no puede leerse como "SIN SRFLX" en la piel.
func (k *kernel) IceDebug(peerDID string) string {
	k.mu.RLock()
	iceAgent := k.iceAgent
	k.mu.RUnlock()
	if iceAgent == nil {
		return `{"phase":"sin-agente","stun":"","cands":0,"srflx":false,"remoto":"","conn":false}`
	}
	return iceAgent.DebugInfo(peerDID)
}

// startNoiseHandshake: se dispara al establecerse la conexión ICE.
// Initiator = DID lexicográficamente menor — MISMA comparación que usa
// pkg/ice para Dial/Accept. Coherencia garantizada en ambas capas.
//
// v9.2 · PQ: si la ACL conoce la PubKem del par, el híbrido se arma
// solo — msg1 de 1218 B con blob KEM (IKpsk2). Sin PubKem: IK clásico
// de toda la vida. El respondedor decide por el largo del msg1 que le
// llegue; este lado solo prepara SU vista (la del initiator).
func (k *kernel) startNoiseHandshake(peerDID string) {
	k.mu.RLock()
	_, pubX, err := k.acl.GetKeys(peerDID)
	myDID := k.id.DID()
	acl := k.acl
	k.mu.RUnlock()

	if err != nil {
		return
	}

	var pubKem []byte
	if kacl, ok := acl.(identity.KEMACL); ok {
		pubKem, _ = kacl.GetKEM(peerDID) // nil = par legado → IK clásico
	}

	isInitiator := myDID < peerDID

	hs, err := k.sessMgr.NewHandshake(isInitiator, peerDID, pubX, pubKem)
	if err != nil {
		k.eventf("handshake %s: no se pudo armar: %v", shortDID(peerDID), err)
		return
	}
	k.eventf("handshake %s: iniciado (initiator=%v, pq=%v)", shortDID(peerDID), isInitiator, len(pubKem) > 0)

	k.mu.Lock()
	k.handshakers[peerDID] = hs
	k.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)

	err = hs.Start(ctx, func(msg []byte) error {
		pkt := append([]byte{0x01}, msg...)
		k.mu.RLock()
		ag := k.iceAgent
		k.mu.RUnlock()
		return ag.Send(peerDID, pkt)
	})
	if err != nil {
		k.eventf("handshake %s: Start: %v", shortDID(peerDID), err)
	}

	go func() {
		<-ctx.Done()
		cancel()
		k.mu.Lock()
		if k.handshakers[peerDID] == hs {
			delete(k.handshakers, peerDID)
		}
		k.mu.Unlock()
	}()
}

// handleICEMessage: demux del discriminador interno del kernel sobre el
// ice.Conn. 0x01 = handshake Noise IK. 0x02 = datos de aplicación.
// REGLA: el discriminador NO crece. Un 0x03 futuro = U2P renaciendo.
func (k *kernel) handleICEMessage(peerDID string, data []byte) {
	if len(data) < 1 {
		return
	}
	typ := data[0]
	payload := data[1:]

	if typ == 0x01 {
		k.mu.RLock()
		hs := k.handshakers[peerDID]
		k.mu.RUnlock()

		if hs == nil {
			return
		}
		resp, done, err := hs.HandleMessage(payload)
		if err != nil {
			return
		}
		if resp != nil {
			pkt := append([]byte{0x01}, resp...)
			k.mu.RLock()
			ag := k.iceAgent
			k.mu.RUnlock()
			_ = ag.Send(peerDID, pkt)
		}
		if done {
			// VERIFICACIÓN DE IDENTIDAD: la clave estática aprendida en el
			// handshake debe coincidir con la PubKeyX de la ACL para ese DID.
			// Cerrado de fábrica del lado initiator (IK enclava la estática
			// del responder); del lado responder, esta comparación es la
			// única defensa contra suplantación de DID.
			k.mu.RLock()
			_, expectedPubX, err := k.acl.GetKeys(peerDID)
			k.mu.RUnlock()
			if err == nil && bytes.Equal(hs.PeerStatic(), expectedPubX) {
				sess := hs.Session()
				if regErr := k.sessMgr.Register(sess); regErr != nil {
					if sess != nil {
						sess.Close()
					}
					k.debugf("kernel: sesión Noise rechazada al registrar para %s: %v", peerDID, regErr)
				} else {
					k.debugf("kernel: sesión Noise validada y registrada para %s", peerDID)
				}
			} else {
				if sess := hs.Session(); sess != nil {
					sess.Close()
				}
				k.debugf("kernel: IMPOSTOR detectado de %s: PeerStatic no coincide con ACL — sesión descartada", peerDID)
			}
			k.mu.Lock()
			delete(k.handshakers, peerDID)
			k.mu.Unlock()
		}
	} else if typ == 0x02 {
		sess := k.sessMgr.Get(peerDID)
		if sess != nil && sess.IsActive() {
			plain, err := sess.Decrypt(payload)
			if err == nil {
				k.mu.Lock()
				delete(k.decryptFails, peerDID)
				k.mu.Unlock()
				k.messagesRecv.Add(1)
				k.dispatchMessage(peerDID, plain)
			} else {
				// v8.9 · SIESTA: acá estaba el agujero negro — todo mensaje
				// cuyo descifrado fallaba se descartaba EN SILENCIO (así
				// moría media sesión sin que nadie lo viera). Ahora se ve;
				// y a los 3 fallos CONSECUTIVOS la sesión se declara
				// podrida: se cierra y se renegocia por la maquinaria v8.3
				// (handshake nuevo = claves frescas en AMBAS puntas, ~3s).
				// Gatillo #4, independiente. Nada nuevo viaja por relay: el
				// mensaje del usuario cae a relay como el primero de toda
				// charla mientras vuelve el direct — mismo camino de siempre.
				k.mu.Lock()
				k.decryptFails[peerDID]++
				fails := k.decryptFails[peerDID]
				k.mu.Unlock()
				k.debugf("kernel: decrypt falló de %s (intento %d/3) — sesión desincronizada", peerDID, fails)
				if fails >= 3 {
					k.mu.Lock()
					delete(k.decryptFails, peerDID)
					k.mu.Unlock()
					sess.Close()
					k.mu.RLock()
					ag := k.iceAgent
					k.mu.RUnlock()
					if ag != nil {
						go ag.Redial(peerDID)
					}
				}
			}
		} else {
			k.debugf("kernel: dato de %s sin sesión activa — descartado", peerDID)
		}
	}
}

func (k *kernel) AddPeer(did string, pubKeyEd, pubKeyX []byte) error {
	return k.addPeer(did, pubKeyEd, pubKeyX, nil)
}

// AddPeerPQ (v9.2 · PQ): agrega un peer con su pública ML-KEM-768.
// pubKeyKem nil/vacía = entrada legada (equivalente a AddPeer). La
// interface Kernel de toda la vida NO cambia: la shell la consume por
// type assertion para no romper ningún mock o implementación existente.
func (k *kernel) AddPeerPQ(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error {
	return k.addPeer(did, pubKeyEd, pubKeyX, pubKeyKem)
}

func (k *kernel) addPeer(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error {
	k.mu.RLock()
	acl := k.acl
	relayRT := k.relayRT
	id := k.id
	iceAgent := k.iceAgent
	k.mu.RUnlock()

	var err error
	if kacl, ok := acl.(interface {
		AddKEM(did string, pubKeyEd, pubKeyX, pubKeyKem []byte) error
	}); ok {
		err = kacl.AddKEM(did, pubKeyEd, pubKeyX, pubKeyKem)
	} else {
		err = acl.Add(did, pubKeyEd, pubKeyX) // ACL sin KEM: degrada a legado, nunca error
	}
	if err != nil {
		return fmt.Errorf("kernel: AddPeer: %w", err)
	}
	newIdx := k.buildACLIndex(acl, id)
	if relayRT != nil {
		relayRT.UpdateACL(newIdx)
	}

	validDIDs := make(map[string]struct{})
	for _, p := range acl.List() {
		validDIDs[p.DID] = struct{}{}
	}
	if iceAgent != nil {
		iceAgent.UpdateACL(validDIDs)
	}

	k.eventBus.Publish(bus.Event{
		Type:    bus.EvACLUpdated,
		PeerDID: did,
		Payload: map[string]interface{}{"action": "add"},
	})
	return nil
}

func (k *kernel) RemovePeer(did string) error {
	k.mu.RLock()
	acl := k.acl
	relayRT := k.relayRT
	id := k.id
	iceAgent := k.iceAgent
	sessMgr := k.sessMgr
	k.mu.RUnlock()

	if err := acl.Remove(did); err != nil {
		return fmt.Errorf("kernel: RemovePeer: %w", err)
	}
	newIdx := k.buildACLIndex(acl, id)
	if relayRT != nil {
		relayRT.UpdateACL(newIdx)
	}

	validDIDs := make(map[string]struct{})
	for _, p := range acl.List() {
		validDIDs[p.DID] = struct{}{}
	}
	if sessMgr != nil {
		sessMgr.Remove(did)
	}
	if iceAgent != nil {
		iceAgent.UpdateACL(validDIDs)
	}

	k.eventBus.Publish(bus.Event{
		Type:    bus.EvACLUpdated,
		PeerDID: did,
		Payload: map[string]interface{}{"action": "remove"},
	})
	return nil
}

// ClearACL es usado por derinkuyu en los resets (reset acl / reset total).
func (k *kernel) ClearACL() {
	k.mu.RLock()
	acl := k.acl
	relayRT := k.relayRT
	id := k.id
	iceAgent := k.iceAgent
	sessMgr := k.sessMgr
	k.mu.RUnlock()

	if acl != nil {
		if err := acl.Clear(); err != nil {
			log.Printf("[KERNEL] ClearACL: error limpiando ACL: %v", err)
		}
	}

	validDIDs := make(map[string]struct{})
	if acl != nil {
		for _, p := range acl.List() {
			validDIDs[p.DID] = struct{}{}
		}
	}
	if relayRT != nil {
		relayRT.UpdateACL(k.buildACLIndex(acl, id))
	}
	if sessMgr != nil {
		sessMgr.PruneExcept(validDIDs)
	}
	if iceAgent != nil {
		iceAgent.UpdateACL(validDIDs)
	}
}

func (k *kernel) OnMessage(handler MessageHandler) {
	k.mu.Lock()
	k.msgHandler = handler
	k.mu.Unlock()
}

func (k *kernel) Identity() identity.Identity {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.id
}

func (k *kernel) ACL() identity.ACL {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.acl
}

func (k *kernel) Bus() bus.Bus {
	return k.eventBus
}

func (k *kernel) Stats() Stats {
	k.mu.RLock()
	id := k.id
	sessMgr := k.sessMgr
	startedAt := k.startedAt
	k.mu.RUnlock()

	s := Stats{
		FaroAddr:      k.cfg.FaroAddr,
		FaroConnected: k.faroConnected.Load(),
		MessagesRecv:  k.messagesRecv.Load(),
		MessagesSent:  k.messagesSent.Load(),
	}
	if id != nil {
		s.Identity = id.DID()
	}
	if sessMgr != nil {
		s.ActiveSessions = sessMgr.ActiveCount()
	}
	if !startedAt.IsZero() {
		s.UptimeSeconds = time.Since(startedAt).Seconds()
	}
	return s
}

// faroListener (v8.3 LADRILLO + v8.6.1 afinado): UDP no tira error cuando
// la red muere físicamente — se calla. Este detector es la RED DE SEGURIDAD:
// al cambio de ruta lo ataja el routeWatcher en ~3s. Acá solo cae lo que
// ese ojo no ve: faro caído de verdad, o red muerta sin cambio de IP local.
// El umbral RESPETA el AnnounceInterval (un announce cada 30s del CLI es
// salud — matarlo a los 16s era romper el modelo) y un socket cerrado por
// otro gatillo NO es "faro perdido" (era la doble recarga ruidosa).
func (k *kernel) faroListener() {
	defer k.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			k.debugf("kernel: panic en faroListener: %v", r)
		}
	}()
	silent := 0
	for {
		select {
		case <-k.quit:
			return
		default:
		}
		if k.faro == nil || !k.faroConnected.Load() {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		raw, err := k.faro.Recv(ctx)
		cancel()
		if err != nil {
			select {
			case <-k.quit:
				return
			default:
			}
			// v8.6.1: socket recargado por otro gatillo (routeWatcher/
			// watchdog) mientras este Recv esperaba — NO es "faro
			// perdido": el loop leerá el socket nuevo.
			if errors.Is(err, net.ErrClosed) ||
				strings.Contains(err.Error(), "closed network connection") {
				continue
			}
			isSilence := errors.Is(err, context.DeadlineExceeded)
			if isSilence {
				silent++
			}
			// v8.6.1: umbral = intervalo vigente + margen — nunca matar sano.
			// 0040: con el círculo en DIRECT el latido entra en REPOSO (50 s
			// default) — el umbral sigue al intervalo REAL, si no el listener
			// mataría un faro sano en plena siesta.
			curIntervalo := time.Duration(k.announceCurNs.Load())
			if curIntervalo <= 0 {
				curIntervalo = k.cfg.AnnounceInterval
			}
			silentNeeded := int((curIntervalo+16*time.Second)/(8*time.Second)) + 1
			if silentNeeded < 2 {
				silentNeeded = 2
			}
			if isSilence && silent < silentNeeded {
				continue
			}
			k.debugf("kernel: faro perdido (err=%v, silencio=%d) — reload de socket", err, silent)
			silent = 0
			k.faroConnected.Store(false)
			// FIX AUDIT: el backoff lo tocaban 3 goroutines sin lock
			// (faroListener ×2, reconnectFaro desde watchdog y routeWatcher):
			// data race de manual y backoff corrupto en el peor momento.
			bo := time.Duration(k.reconnectBackoffNs.Load())
			if bo == 0 {
				bo = 2 * time.Second
			}
			time.Sleep(bo)
			bo *= 2
			if bo > 60*time.Second {
				bo = 60 * time.Second
			}
			k.reconnectBackoffNs.Store(int64(bo))
			k.reconnectFaro()
			continue
		}
		silent = 0
		k.reconnectBackoffNs.Store(0)
		k.handleFaroMessage(raw)
	}
}

func (k *kernel) handleFaroMessage(raw string) {
	raw = stripRelayPadding(raw)
	raw = extractPayload(raw)
	switch {
	case hasPrefix(raw, "ICE_INFO "):
		parts := strings.SplitN(raw, " ", 4)
		if len(parts) == 4 {
			peerDID := parts[2] // el DID estampado por el gate del Faro
			b64 := parts[3]
			data, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				k.eventf("ICE_INFO de %s: base64 roto (%v) — descartado", shortDID(peerDID), err)
			} else {
				k.mu.RLock()
				ag := k.iceAgent
				k.mu.RUnlock()
				if ag != nil {
					if serr := ag.HandleSignal(peerDID, data); serr != nil {
						k.eventf("ICE_INFO de %s: HandleSignal: %v", shortDID(peerDID), serr)
					}
				}
			}
		}
	case hasPrefix(raw, "ACK_IP "):
		// ACK de ANNOUNCE — confirmación de registro. No roaming por sí solo.
	case hasPrefix(raw, "ACK"):
		// ACK de relay: ignorar
	default:
		k.mu.RLock()
		rt := k.relayRT
		k.mu.RUnlock()
		if rt != nil {
			if rt.HandleIncoming(raw) {
				k.messagesRecv.Add(1)
			}
			conns := rt.ActiveConns()
			for peerDID, conn := range conns {
				k.attachRelayReader(peerDID, conn)
			}
		}
	}
}

func (k *kernel) dispatchMessage(peerDID string, payload []byte) {
	k.mu.RLock()
	handler := k.msgHandler
	k.mu.RUnlock()
	if handler != nil {
		handler(peerDID, payload)
	}
	k.eventBus.Publish(bus.Event{
		Type:    bus.EvMessageReceived,
		PeerDID: peerDID,
		Payload: map[string]interface{}{"size": len(payload)},
	})
}

// reposoEscalon (0043): cuánto se estira el latido por cada ciclo de
// racha de reposo continuado — 50 → 100 → 150 (tope ReposoMax).
const reposoEscalon = 50 * time.Second

func (k *kernel) announceLoop() {
	defer k.wg.Done()
	reposo := 0 // 0043 · racha: ciclos CONSECUTIVOS con el círculo 100% DIRECT
	for {
		// 0040 · FARO EN REPOSO: el latido se ADAPTA al círculo. Con TODOS
		// los pares conocidos DIRECT y respirando, el nodo no necesita al
		// faro para hablar con nadie: el announce se estira a
		// ReposoInterval (default 50 s). El mapping UDP hacia el faro
		// SIGUE vivo (por debajo del timeout típico del NAT): un par
		// nuevo, un relay o un ICE_INFO te encuentran igual — solo que el
		// faro deja de recibir el bombardeo de siempre. Cualquier otra
		// cosa (par en relay, túnel muerto, cero pares, renegociación)
		// vuelve al ritmo pleno. La guardia > garantiza que el reposo
		// SOLO estira: jamás acelera el ritmo que configuró el operador.
		// Cambio de IP: el routeWatcher (3 s) ya reconecta y announcea
		// inmediato — esa vía queda intacta.
		intervalo := k.cfg.AnnounceInterval
		k.mu.RLock()
		ag := k.iceAgent
		k.mu.RUnlock()
		if ag != nil && ag.DirectBreathing() && k.cfg.ReposoInterval > intervalo {
			// 0043 · REPOSO PROFUNDO: mientras el círculo siga 100% DIRECT
			// y respirando, cada ciclo de racha estira el latido un
			// escalón: 50 → 100 → 150 (tope ReposoMax). El umbral de
			// silencio del faroListener sigue a announceCurNs — un faro
			// sano duerme profundo sin que el listener lo mate. Cualquier
			// ciclo fuera de reposo (par en relay, túnel muerto, cero
			// pares) resetea la racha y vuelve al ritmo de 0040.
			reposo++
			tope := k.cfg.ReposoMax
			if tope < k.cfg.ReposoInterval {
				tope = k.cfg.ReposoInterval // el tope jamás queda debajo del reposo base
			}
			switch reposo {
			case 1: // primer ciclo: el latido de reposo de 0040
				intervalo = k.cfg.ReposoInterval
			case 2: // segundo: un escalón más
				intervalo = k.cfg.ReposoInterval + reposoEscalon
				if intervalo > tope {
					intervalo = tope
				}
			default: // racha larga: profundidad máxima
				intervalo = tope
			}
		} else {
			reposo = 0
		}
		k.announceCurNs.Store(int64(intervalo))
		timer := time.NewTimer(intervalo)
		select {
		case <-k.quit:
			timer.Stop()
			return
		case <-timer.C:
			if k.faroConnected.Load() {
				k.sendAnnounce()
			}
		}
	}
}

func (k *kernel) watchdog() {
	defer k.wg.Done()
	ticker := time.NewTicker(k.cfg.WatchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-k.quit:
			return
		case <-ticker.C:
			if !k.faroConnected.Load() {
				k.reconnectFaro()
			}
		}
	}
}

// routeWatcher (v8.6 · VELOCIDAD): vigila cada 3s la IP local con la que
// la tabla de rutas alcanzaría al faro. Si cambia (WiFi↔datos, ISP, red
// nueva), el socket del faro quedó marcado a la red muerta — NO se espera
// al agujero negro: recarga AHORA. El primer probe inicializa el mapa sin
// disparar (v8.6.1 — el hueco que logueaba "ruta cambió ()" al arrancar).
func (k *kernel) routeWatcher() {
	defer k.wg.Done()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	var last string
	for {
		select {
		case <-k.quit:
			return
		case <-ticker.C:
			addr := k.probeRoute()
			if addr == "" {
				continue
			}
			if last == "" {
				last = addr // primer probe = inicializar, NO disparar
				continue
			}
			if addr == last {
				continue
			}
			k.debugf("kernel: ruta cambió (%s → %s) — reload de faro YA", last, addr)
			last = addr
			k.faroConnected.Store(false)
			k.reconnectFaro()
		}
	}
}

// probeRoute: la IP local que el SO elegiría para llegar al faro.
// DialTimeout sobre UDP no envía paquetes — solo consulta la tabla de
// rutas (el mismo truco del probeNet de la v8.4). Cero costo de red.
func (k *kernel) probeRoute() string {
	c, err := net.DialTimeout("udp4", k.cfg.FaroAddr, 2*time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	if udp, ok := c.LocalAddr().(*net.UDPAddr); ok && udp.IP != nil {
		return udp.IP.String()
	}
	return ""
}

func (k *kernel) reconnectFaro() {
	if k.faro == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := k.faro.Connect(ctx); err != nil {
		// v9.4: un Connect fallido ES un faro caído. Antes la bandera
		// quedaba en true de antes del deshielo: el announceLoop le
		// seguía hablando a un socket muerto, el faro descartaba esos
		// paquetes en silencio (gate por dirección NAT) y el Wake
		// creía que todo estaba bien. Ahora el watchdog (20s) y el
		// propio Wake (reintentos) ven la verdad y reintentan de
		// verdad.
		k.eventf("faro: reconnect fallo: %v — el watchdog y el Wake reintentaran", err)
		k.faroConnected.Store(false)
		return
	}
	k.faroConnected.Store(true)
	k.reconnectBackoffNs.Store(0) // FIX AUDIT
	k.sendAnnounce()
	k.eventBus.Publish(bus.Event{Type: bus.EvFaroConnected})
}

// sendAnnounce (v8.3 — LADRILLO, gatillo de corte abrupto): el error del
// Send YA NO se descarta. En Android el socket queda marcado a la red donde
// nació; al morir el WiFi, sendto falla (ENETUNRECH) para siempre — ese
// error ES el certificado de defunción de la red. Se baja la bandera y el
// watchdog existente renace el socket (faro.Connect = socket NUEVO,
// enrutable por la red viva) + re-announce → el faro re-registra la
// dirección nueva. El teléfono deja de ser un ladrillo al salir de casa.
func (k *kernel) sendAnnounce() {
	if k.faro == nil || k.id == nil {
		return
	}
	ts := fmt.Sprintf("%d", time.Now().Unix())
	sig := k.id.Sign([]byte(ts))
	sigB64 := encodeBase64(sig)
	msg := fmt.Sprintf("ANNOUNCE %s %s %s", k.id.DID(), ts, sigB64)
	if err := k.faro.Send(addPadding(msg)); err != nil {
		k.debugf("kernel: announce falló: %v — faro marcado caído", err)
		k.faroConnected.Store(false)
	}
}

func (k *kernel) buildACLIndex(acl identity.ACL, myID identity.Identity) transport.ACLIndex {
	peers := acl.List()
	idx := make(transport.ACLIndex, len(peers))
	for _, p := range peers {
		pubEd, pubX, err := acl.GetKeys(p.DID)
		if err != nil {
			continue
		}
		idx[p.DID] = transport.PeerKeys{
			DID:      p.DID,
			PubKeyEd: pubEd,
			PubKeyX:  pubX,
		}
	}
	return idx
}

func (k *kernel) debugf(format string, args ...interface{}) {
	if k.cfg.DebugMode {
		fmt.Printf("[kernel] "+format+"\n", args...)
	}
}

// eventf: eventos raros e importantes — SIEMPRE visibles (debugf queda
// para el modo debug). Una línea por evento, no por poll: en logcat es
// esto lo que dice qué compuerta está cerrada.
func (k *kernel) eventf(format string, args ...interface{}) {
	fmt.Printf("[kernel] "+format+"\n", args...)
}

// shortDID: el DID completo en logcat es el grafo social del usuario en
// su propio teléfono. Para diagnosticar alcanzan 12 caracteres.
func shortDID(did string) string {
	if len(did) <= 12 {
		return did
	}
	return did[:12] + "..."
}

// lastTunnelStatus: último estado reportado por peer — TunnelStatus
// loguea SOLO transiciones (la piel polea cada 2 s por peer).
var lastTunnelStatus sync.Map

type faroSenderAdapter struct {
	faro  FaroClient
	myDID string
}

func (a faroSenderAdapter) Send(msg string) error {
	if a.faro == nil {
		return fmt.Errorf("faro no configurado")
	}
	return a.faro.Send(msg)
}

// SendSignal: base64 obligatorio — los candidatos de pion contienen
// espacios; base64 devuelve al Faro su opacidad total (línea → blob).
func (a faroSenderAdapter) SendSignal(peerDID string, data []byte) error {
	if a.faro == nil {
		return fmt.Errorf("faro no configurado")
	}
	b64 := base64.StdEncoding.EncodeToString(data)
	msg := fmt.Sprintf("ICE_INFO %s %s %s", peerDID, a.myDID, b64)
	return a.faro.Send(addPadding(msg))
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

func extractPayload(raw string) string {
	if hasPrefix(raw, "RELAY ") {
		parts := splitFields(raw)
		if len(parts) >= 4 {
			return parts[3]
		}
	}
	return raw
}

func splitFields(s string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ' ' || s[i] == '\t' {
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	return out
}

func stripRelayPadding(s string) string {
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

func addPadding(payload string) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	// FIX AUDIT: antes llamaba time.Now() por CADA byte —
	// 50–200 syscalls por mensaje, en cada announce, señalización y relay.
	// Una sola lectura + LCG alcanza: el padding es de longitud, no criptográfico.
	seed := time.Now().UnixNano()
	size := 50 + int(seed%150)
	padding := make([]byte, size)
	for i := range padding {
		seed = seed*6364136223846793005 + 1442695040888963407
		padding[i] = charset[int(uint64(seed)>>33)%len(charset)]
	}
	return fmt.Sprintf("%s|%s", payload, string(padding))
}

// FIX AUDIT: implementación manual de base64 con la stdlib YA
// importada en este archivo — pura liability de mantenimiento. La tabla
// manual se usaba para firmar el ANNOUNCE.
func encodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func (k *kernel) attachRelayReader(peerDID string, conn transport.Conn) {
	if conn == nil || conn.Kind() != "relay" {
		return
	}
	k.mu.Lock()
	if k.relayReaders == nil {
		k.relayReaders = make(map[string]struct{})
	}
	if _, exists := k.relayReaders[peerDID]; exists {
		k.mu.Unlock()
		return
	}
	k.relayReaders[peerDID] = struct{}{}
	k.mu.Unlock()

	k.wg.Add(1)
	go func() {
		defer k.wg.Done()
		defer func() {
			k.mu.Lock()
			delete(k.relayReaders, peerDID)
			k.mu.Unlock()
		}()
		for {
			select {
			case <-k.quit:
				return
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			payload, err := conn.Recv(ctx)
			cancel()
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					continue
				}
				return
			}
			// 0042 · visibilidad de campo: todo lo que llega por RELAY deja
			// UNA línea — salvo frames de voz (VP1: 50 Hz en una llamada
			// relay sería una manguera contra el log). eventf, no debugf:
			// tiene que verse SIEMPRE. Así "no me llegan notificaciones en
			// relay" se cierra en un minuto: línea presente y sin notificación
			// = la piel o Doze se la comieron; línea ausente = faro/NAT.
			if !bytes.HasPrefix(payload, []byte("VP1")) {
				k.eventf("relay: payload de %s (%d B)", shortDID(peerDID), len(payload))
			}
			k.mu.RLock()
			h := k.msgHandler
			k.mu.RUnlock()
			if h != nil {
				h(peerDID, payload)
			}
			// v8.3 — GATILLO DE RECEPCIÓN (AUTO-HEAL): me habló por relay =
			// la directa está rota (si viviera, habría llegado directa).
			// Redial en background con cooldown interno — no bloquea la
			// recepción ni fusilla negociaciones en vuelo.
			k.mu.RLock()
			ag := k.iceAgent
			k.mu.RUnlock()
			if ag != nil {
				go ag.Redial(peerDID)
			}
		}
	}()
}
