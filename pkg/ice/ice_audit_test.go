// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// Tests de regresión de la regla de propiedad del agente ICE (FIX AUDIT,
// C4+M2): ningún success-path instala conn ni agrega candidatos de un
// agente que ya no es el dueño del estado del peer. El de M2 es
// determinista — el Dial queda PENDIENTE hasta que el test suelta los
// candidatos del remoto, así el reemplazo de dueño ocurre con la
// negociación demostrablemente en vuelo, sin depender de timing ni de
// que -race pise la ventana.

package ice

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	pionice "github.com/pion/ice/v4"
	"github.com/pion/transport/v3/stdnet"
)

// agentePion: agente real de pion para el test, con net propia y sin
// STUN — candidatos host de 127.0.0.1, sin tocar el exterior.
func agentePion(t *testing.T) *pionice.Agent {
	t.Helper()
	net, err := stdnet.NewNet()
	if err != nil {
		t.Fatalf("stdnet.NewNet: %v", err)
	}
	ag, err := pionice.NewAgent(&pionice.AgentConfig{
		NetworkTypes:     []pionice.NetworkType{pionice.NetworkTypeUDP4},
		Urls:             nil,
		MulticastDNSMode: pionice.MulticastDNSModeDisabled,
		Net:              net,
	})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	ag.OnCandidate(emptyOnCandidate) // pion v4 exige el hook para poder gather
	return ag
}

func candidatosDe(ag *pionice.Agent) []pionice.Candidate {
	cs, _ := ag.GetLocalCandidates()
	return cs
}

// signalRecorder: la interfaz Signaler del paquete, grabando cada
// ICE_INFO para que el test pueda contar el flujo de la negociación.
type signalRecorder struct {
	recibidos chan string
}

func (s *signalRecorder) SendSignal(peerDID string, data []byte) error {
	s.recibidos <- string(data)
	return nil
}

// ── M2 ────────────────────────────────────────────────────────────────────
//
// La conn que Dial devuelve pertenece al agente que la negoció. Si el
// estado del peer cambió de dueño mientras la negociación estaba en
// vuelo (reset por roaming, ufrag nuevo), esa conn es huérfana: NO se
// instala y se cierra. Antes del fix quedaba instalada de un agente
// cerrado: doble negociación viva + session.lost espurios.
//
// El handshake REAL completa (el Accept del remoto devuelve OK) y aun
// así la conn local no se instala: es exactamente el caso que el fix
// tiene que descartar.
func TestM2ConnDeAgenteReemplazadoNoSeInstala(t *testing.T) {
	a := &Agent{
		cfg:   Config{MyDID: "did-local"},
		peers: make(map[string]*peerState),
		acl:   map[string]struct{}{"did-remoto": {}},
	}
	var eventos []string
	a.onEvent = func(did, ev string) { eventos = append(eventos, ev) }

	local := agentePion(t)  // controlling: el que Dial
	remoto := agentePion(t) // controlled: el que Accept
	defer local.Close()
	defer remoto.Close()

	if err := local.GatherCandidates(); err != nil {
		t.Fatalf("gather local: %v", err)
	}
	if err := remoto.GatherCandidates(); err != nil {
		t.Fatalf("gather remoto: %v", err)
	}

	aUfrag, aPwd, _ := local.GetLocalUserCredentials()
	rUfrag, rPwd, _ := remoto.GetLocalUserCredentials()

	// El remoto ya ve los candidatos del local (para poder responder).
	// El local NO ve todavía los del remoto: así Dial queda pendiendo
	// hasta que el test decida soltarlos.
	for _, c := range candidatosDe(local) {
		_ = remoto.AddRemoteCandidate(c)
	}

	acceptRes := make(chan error, 1)
	go func() {
		_, err := remoto.Accept(context.Background(), aUfrag, aPwd)
		acceptRes <- err
	}()

	// Estado del peer: dueño = agente local, negociación en vuelo.
	p := &peerState{agent: local, connecting: true, remoteUfrag: rUfrag}
	a.peers["did-remoto"] = p

	go a.startICE("did-remoto", p, rUfrag, rPwd, true) // Dial pende

	time.Sleep(300 * time.Millisecond) // negociación demostrablemente en vuelo

	// REEMPLAZO DE DUEÑO: lo que hace un reset que instala otro agente.
	nuevo := agentePion(t)
	defer nuevo.Close()
	p.mu.Lock()
	p.agent = nuevo
	p.mu.Unlock()

	// AHORA soltamos los candidatos del remoto: el handshake REAL completa.
	for _, c := range candidatosDe(remoto) {
		_ = local.AddRemoteCandidate(c)
	}

	select {
	case err := <-acceptRes:
		if err != nil {
			t.Fatalf("el handshake real no completó: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("el handshake real no completó a tiempo")
	}

	// Y a pesar del handshake OK, la conn huérfana NO quedó instalada.
	time.Sleep(300 * time.Millisecond) // margen para que startICE resuelva
	p.mu.Lock()
	instalada := p.conn
	dueño := p.agent
	p.mu.Unlock()

	if instalada != nil {
		t.Fatal("la conn de un agente reemplazado QUEDÓ instalada (M2 roto)")
	}
	if dueño != nuevo {
		t.Fatal("el dueño del estado ya no es el agente de reemplazo")
	}
	for _, ev := range eventos {
		if ev == "transport.direct_established" {
			t.Fatal("se anunció direct_established con una conn huérfana")
		}
	}
}

// ── M2 (variante de estado puro, instantánea) ─────────────────────────────
//
// startICE con agente nil (reset corrió antes de entrar): no hay nada
// que negociar y el estado no puede quedar colgado en connecting=true.
func TestStartICEAgenteNilLimpiaConnecting(t *testing.T) {
	a := &Agent{peers: make(map[string]*peerState)}
	p := &peerState{connecting: true}
	a.peers["did-remoto"] = p

	a.startICE("did-remoto", p, "ufrag", "pwd", true)

	p.mu.Lock()
	quedo := p.connecting
	p.mu.Unlock()
	if quedo {
		t.Fatal("startICE con agente nil dejó connecting=true colgado para siempre")
	}
}

// ── C4 ────────────────────────────────────────────────────────────────────
//
// Reset en plena negociación: la goroutine de la señal 1 queda en
// gather/espera (≥1.2 s) y a los 300 ms el estado cambia de dueño — el
// escenario del hallazgo: roaming WiFi<->datos, watcher de ruta, Redial
// concurrente. Cuando la goroutine vieja vuelve del gather, ya NO es la
// dueña: con el fix salta el success-path sin tocar nada; sin el fix,
// el panic se lleva el proceso entero. Después la renegociación nueva
// tiene que seguir fluyendo.
func TestResetEnPlenaNegociacionNoTumbaElProceso(t *testing.T) {
	sig := &signalRecorder{recibidos: make(chan string, 8)}
	a := NewAgent(Config{MyDID: "did-local"}, sig)
	a.UpdateACL(map[string]struct{}{"did-remoto": {}})

	info1, _ := json.Marshal(ICEInfo{Ufrag: "UAAAA", Pwd: "pwd-una-primera-negociacion"})
	if err := a.HandleSignal("did-remoto", info1); err != nil {
		t.Fatalf("signal 1: %v", err)
	}

	// La goroutine de la señal 1 está en gather/espera (determinista:
	// la espera estable sola son ~1.2 s). El reset entra a los 300 ms,
	// antes de que vuelva — y deja el estado LIBRE, sin dueño nuevo.
	time.Sleep(300 * time.Millisecond)
	a.mu.RLock()
	p := a.peers["did-remoto"]
	a.mu.RUnlock()
	p.mu.Lock()
	if p.agent != nil {
		p.agent.Close()
		p.agent = nil
	}
	p.connecting = false
	p.mu.Unlock()

	// Margen amplio para que la goroutine vieja vuelva del gather y
	// pase por el success-path que era el panic.
	time.Sleep(1500 * time.Millisecond)

	// La renegociación nueva arranca después del reset y fluye completa.
	info2, _ := json.Marshal(ICEInfo{Ufrag: "UBBBB", Pwd: "pwd-otra-negociacion-nueva"})
	if err := a.HandleSignal("did-remoto", info2); err != nil {
		t.Fatalf("signal 2 tras el reset: %v", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	vistas := 0
	for vistas < 2 && time.Now().Before(deadline) {
		select {
		case <-sig.recibidos:
			vistas++
		case <-time.After(500 * time.Millisecond):
		}
	}
	if vistas < 2 {
		t.Fatalf("el flujo de señales se cortó tras el reset: %d/2 ICE_INFO", vistas)
	}
}
