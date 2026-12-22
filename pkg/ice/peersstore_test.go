// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
//
// 0033 · MEMORIA DE NODO — la condición del golpe directo sin Faro.
// La doctrina manda: el nodo graba a fuego los endpoints del par y los
// actualiza con cada tráfico válido; el Faro queda amnésico. Estos tests
// cuidan que la memoria sobreviva al reinicio, no se pasee con permisos
// de mundo y no martille el flash del teléfono.

package ice

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestMemoriaNodosRoundtrip: la ficha del par sobrevive al reinicio del
// proceso — sin esto no hay punch al despertar y el Wake volvería a
// depender del Faro para TODO.
func TestMemoriaNodosRoundtrip(t *testing.T) {
	dir := t.TempDir()

	s1 := newEndpointStore(dir)
	s1.recordSignal("did:maia:par", &ICEInfo{
		Ufrag: "ufrag-par",
		Pwd:   "pwd-par-larga",
		Candidates: []string{
			"candidate:1 1 UDP 2122194687 190.220.1.2 54321 typ srflx",
		},
	}, "ufrag-mias", "pwd-mias-larga")

	s2 := newEndpointStore(dir)
	c := s2.get("did:maia:par")
	if c.Ufrag != "ufrag-par" || c.Pwd != "pwd-par-larga" {
		t.Fatalf("creds del par no sobrevivieron al reinicio: %+v", c)
	}
	if c.LocalUfrag != "ufrag-mias" || c.LocalPwd != "pwd-mias-larga" {
		t.Fatalf("creds propias no sobrevivieron al reinicio: %+v", c)
	}
	if len(c.Candidates) != 1 {
		t.Fatalf("candidatos perdidos: %d", len(c.Candidates))
	}

	// merge: la segunda señal solo trae nuestras creds nuevas — las del
	// par no se pisan (cada lado escribe su libro).
	s2.recordSignal("did:maia:par", nil, "ufrag-mias2", "pwd-mias2")
	c2 := s2.get("did:maia:par")
	if c2.Ufrag != "ufrag-par" || c2.LocalUfrag != "ufrag-mias2" {
		t.Fatalf("merge de señales roto: %+v", c2)
	}
}

// TestMemoriaNodosPermisos: el archivo vive junto a las claves de
// identidad — 0600 o nada.
func TestMemoriaNodosPermisos(t *testing.T) {
	dir := t.TempDir()
	s := newEndpointStore(dir)
	s.recordSignal("did:maia:par", &ICEInfo{Ufrag: "u", Pwd: "p"}, "lu", "lp")
	s.flush(true)
	fi, err := os.Stat(filepath.Join(dir, peersStoreFile))
	if err != nil {
		t.Fatalf("pares-ice.json no existe tras flush(true): %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("permisos de pares-ice.json: %v — quería 0600", fi.Mode().Perm())
	}
}

// TestMemoriaNodosTouchThrottle: el toque por tráfico válido es RAM
// barata; el disco solo se toca cuando vence el plazo de 30 s (o con
// flush forzado).
func TestMemoriaNodosTouchThrottle(t *testing.T) {
	dir := t.TempDir()
	s := newEndpointStore(dir)
	s.recordSignal("did:maia:par", &ICEInfo{Ufrag: "u", Pwd: "p"}, "lu", "lp")

	fi1, _ := os.Stat(filepath.Join(dir, peersStoreFile))
	mod1 := fi1.ModTime()
	time.Sleep(20 * time.Millisecond)
	s.touch("did:maia:par")
	fi2, _ := os.Stat(filepath.Join(dir, peersStoreFile))
	if !fi2.ModTime().Equal(mod1) {
		t.Fatalf("touch dentro del plazo escribió a disco (throttle de 30s roto)")
	}

	// flush forzado: escribe en seco y el LastSeen llega al archivo.
	s.flush(true)
	s2 := newEndpointStore(dir)
	c := s2.get("did:maia:par")
	if c.LastSeen == 0 {
		t.Fatalf("LastSeen no llegó a disco tras flush(true)")
	}
}

// TestPunchSinMemoriaNoFabrica: sin ficha del par el golpe no se intenta
// y el Redial cae a la vía del Faro — el punch nunca inventa nada.
func TestPunchSinMemoriaNoFabrica(t *testing.T) {
	rec := &signalRecorder{recibidos: make(chan string, 4)}
	a := &Agent{
		cfg:      Config{MyDID: "did-local"},
		signaler: rec,
		peers:    make(map[string]*peerState),
		acl:      map[string]struct{}{"did-remoto": {}},
		// store nil: agente construido a mano, como en los tests 0031
	}
	p := &peerState{phase: "lost", everConnected: true}
	a.peers["did-remoto"] = p

	if a.punchDirect("did-remoto") {
		t.Fatalf("punchDirect pretendió golpear sin memoria del par")
	}
	// y el Redial sigue su curso normal hacia el Faro (0031 intacto)
	a.Redial("did-remoto")
	select {
	case <-rec.recibidos:
		// ICE_INFO llegó: vía del Faro operando como siempre
	case <-time.After(5 * time.Second):
		t.Fatalf("Redial sin memoria no cayó a la vía del Faro: sin ICE_INFO tras 5s")
	}
}

// TestUpdateACLPurgaPeersRevocadosDeMemoriaYDisco: al sacar un peer de la ACL
// (RemovePeer o ClearACL), sus credenciales y candidatos ICE deben borrarse
// de RAM y de pares-ice.json para no intentar punchDirect contra revocados.
func TestUpdateACLPurgaPeersRevocadosDeMemoriaYDisco(t *testing.T) {
	dir := t.TempDir()
	a := &Agent{
		peers: make(map[string]*peerState),
		acl:   make(map[string]struct{}),
		store: newEndpointStore(dir),
	}

	a.store.recordSignal("did:maia:activo", &ICEInfo{
		Ufrag:      "ufrag-activo",
		Pwd:        "pwd-activo-larga",
		Candidates: []string{"candidate:1 1 UDP 2122194687 190.220.1.10 54321 typ srflx"},
	}, "lu-1", "lp-1")

	a.store.recordSignal("did:maia:revocado", &ICEInfo{
		Ufrag:      "ufrag-revocado",
		Pwd:        "pwd-revocado-larga",
		Candidates: []string{"candidate:1 1 UDP 2122194687 190.220.1.20 54322 typ srflx"},
	}, "lu-2", "lp-2")

	// Revocamos did:maia:revocado dejando solo did:maia:activo en la ACL
	a.UpdateACL(map[string]struct{}{
		"did:maia:activo": {},
	})

	if c := a.store.get("did:maia:revocado"); c.Ufrag != "" || len(c.Candidates) != 0 {
		t.Fatalf("peer revocado sigue en RAM tras UpdateACL: %+v", c)
	}
	if c := a.store.get("did:maia:activo"); c.Ufrag != "ufrag-activo" {
		t.Fatalf("peer activo afectado por UpdateACL: %+v", c)
	}

	// Recargar desde disco (pares-ice.json) debe reflejar la purga
	reloaded := newEndpointStore(dir)
	if c := reloaded.get("did:maia:revocado"); c.Ufrag != "" || len(c.Candidates) != 0 {
		t.Fatalf("peer revocado sobrevivió en pares-ice.json: %+v", c)
	}
	if c := reloaded.get("did:maia:activo"); c.Ufrag != "ufrag-activo" {
		t.Fatalf("peer activo no persistió en pares-ice.json: %+v", c)
	}

	// ClearACL (mapa vacío) limpia todo el store
	a.UpdateACL(map[string]struct{}{})
	reloadedEmpty := newEndpointStore(dir)
	if c := reloadedEmpty.get("did:maia:activo"); c.Ufrag != "" {
		t.Fatalf("ClearACL no vació pares-ice.json: %+v", c)
	}
}
