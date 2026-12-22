// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// 0031 · REENGANCHE — la lección del deshielo. Tras minimizar en Android,
// el proceso se congela; al volver, la limpieza deja a TODOS los peers en
// lost/failed (conn=nil, agent=nil). El filtro viejo de RedialAll los
// volvía invisibles: el directo solo volvía si un mensaje de chat caía a
// relay y disparaba el Redial del send. everConnected los devuelve al
// radar del Wake — y SOLO a los que alguna vez tuvieron túnel.

package ice

import (
	"testing"
	"time"
)

// TestRedialAllDespiertaPeerPerdido: un peer en el estado EXACTO de
// post-deshielo (tuvo túnel, el read-loop ya limpió conn/agent, no está
// negociando) recibe una negociación nueva cuando llega el RedialAll
// del Wake. Es la regresión del bug de campo: "el DIRECT solo vuelve si
// mandás un mensaje".
func TestRedialAllDespiertaPeerPerdido(t *testing.T) {
	rec := &signalRecorder{recibidos: make(chan string, 4)}
	a := &Agent{
		cfg:      Config{MyDID: "did-local"},
		signaler: rec,
		peers:    make(map[string]*peerState),
		acl:      map[string]struct{}{"did-remoto": {}},
	}

	// Estado post-deshielo: phase "lost", sin conn, sin agente, pero
	// everConnected (tuvo túnel antes de que Android congelara todo).
	p := &peerState{phase: "lost", everConnected: true}
	a.peers["did-remoto"] = p

	a.RedialAll()

	// Redial → Connect → gather → SendSignal: el ICE_INFO tiene que
	// llegar al signaler (canal con buffer — no bloquea el gather).
	select {
	case <-rec.recibidos:
		// llegó: el peer muerto volvió a negociar sin que nadie
		// mandara un mensaje.
	case <-time.After(5 * time.Second):
		t.Fatalf("RedialAll no despertó al peer perdido: sin ICE_INFO tras 5s " +
			"(el filtro viejo solo veía conn/agent != nil y este peer ya no tiene ninguno)")
	}

	// Y el estado del peer refleja la negociación en marcha.
	p.mu.Lock()
	fase := p.phase
	p.mu.Unlock()
	switch fase {
	case "gathering", "signaled-srflx", "signaled+srflx":
		// correcto: negociación viva.
	default:
		t.Fatalf("fase del peer tras RedialAll: %q (quería una fase de negociación)", fase)
	}
}

// TestRedialAllIgnoraPeerQueNuncaTuvoTunel: la contrapartida — un peer
// importado que nunca conectó (contacto apagado, nodo v8.5.1) NO debe
// recibir tráfico del Wake: everConnected existe justamente para no
// fabricar tormentas de ICE_INFO con contactos muertos.
func TestRedialAllIgnoraPeerQueNuncaTuvoTunel(t *testing.T) {
	rec := &signalRecorder{recibidos: make(chan string, 4)}
	a := &Agent{
		cfg:      Config{MyDID: "did-local"},
		signaler: rec,
		peers:    make(map[string]*peerState),
		acl:      map[string]struct{}{"did-apagado": {}},
	}

	a.peers["did-apagado"] = &peerState{phase: "idle"}

	a.RedialAll()

	select {
	case got := <-rec.recibidos:
		t.Fatalf("RedialAll despertó a un peer que nunca tuvo túnel "+
			"(ICE_INFO inesperado de %d bytes)", len(got))
	case <-time.After(300 * time.Millisecond):
		// silencio: correcto — el Wake no fabrica negociaciones nuevas
		// con contactos que nunca conectaron.
	}
}

func TestRedialNowSaltaCooldownPasivo(t *testing.T) {
	rec := &signalRecorder{recibidos: make(chan string, 4)}
	a := &Agent{
		cfg:      Config{MyDID: "did-local"},
		signaler: rec,
		peers:    make(map[string]*peerState),
		acl:      map[string]struct{}{"did-remoto": {}},
	}
	a.peers["did-remoto"] = &peerState{
		phase:         "lost",
		everConnected: true,
		lastRedial:    time.Now().Add(-3 * time.Second),
	}

	a.RedialNow("did-remoto")

	select {
	case <-rec.recibidos:
	case <-time.After(5 * time.Second):
		t.Fatalf("RedialNow no negocio: el cooldown pasivo seguia bloqueando")
	}
}

func TestRedialPasivoRespetaCooldown(t *testing.T) {
	rec := &signalRecorder{recibidos: make(chan string, 4)}
	a := &Agent{
		cfg:      Config{MyDID: "did-local"},
		signaler: rec,
		peers:    make(map[string]*peerState),
		acl:      map[string]struct{}{"did-remoto": {}},
	}
	a.peers["did-remoto"] = &peerState{
		phase:         "lost",
		everConnected: true,
		lastRedial:    time.Now().Add(-3 * time.Second),
	}

	a.Redial("did-remoto")

	select {
	case <-rec.recibidos:
		t.Fatalf("Redial pasivo ignoro el cooldown de 15 s")
	case <-time.After(300 * time.Millisecond):
	}
}
