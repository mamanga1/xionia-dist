// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package ice

// 0033 · MEMORIA DE NODO — Doctrina de Soberanía de Transporte, art. 2:
// "Corresponde exclusivamente a los propios nodos que, al adherirse e
// intercambiar sus claves (DID / Ed25519 / Noise IK-PQ) y saludarse, graben
// a fuego en su almacenamiento local la IP:puerto y endpoints conocidos del
// par (y los actualicen cada vez que el túnel DIRECT reciba tráfico válido)."
//
// El Faro es amnésico por ley: no sabe, no aprende, no persiste rutas.
// La memoria del camino vive EN EL NODO. Con las credenciales y candidatos
// de la última sesión grabados acá, el nodo puede GOLPEAR DIRECTO al par al
// despertar (punchDirect) sin preguntarle nada al Faro. El Faro queda como
// punto de encuentro inicial / buzón mínimo — cero ping-pong.
//
// Qué se graba: las credenciales ICE de la última sesión con el par
// (ufrag/pwd de ambos lados + candidatos que el par anunció). Son efímeras
// por diseño — mueren con la sesión, no son claves de identidad. El archivo
// vive en DataDir (0600) junto a las claves: mismo dominio de confianza.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const peersStoreFile = "pares-ice.json"

// peerCreds: la ficha de la última sesión DIRECT con un par.
type peerCreds struct {
	// Del par: lo que anunció por ICE_INFO (HandleSignal).
	Ufrag      string   `json:"u"`
	Pwd        string   `json:"p"`
	Candidates []string `json:"c"` // marshaled — host y srflx del par
	// Nuestros: los que anunciamos por ICE_INFO (gatherAndSignal) —
	// el par ya los conoce y su agente los valida en el punch.
	LocalUfrag string `json:"lu"`
	LocalPwd   string `json:"lp"`
	// Última señal de vida del túnel (tráfico válido entrante) — unix.
	LastSeen int64 `json:"ls"`
	// 0035 · LIBRO DE DEFUNCIONES: golpes directos fallidos seguidos.
	// A la tercera la ficha no se golpea más; un ICE_INFO nuevo la revive.
	Fails int `json:"fk"`
}

// endpointStore: la memoria de nodos. El toque es en RAM por cada paquete
// válido (barato); el disco solo cuando cambió algo y venció el plazo de
// 30 s — grabar a fuego sin martillar el flash del teléfono.
type endpointStore struct {
	mu        sync.Mutex
	path      string
	data      map[string]*peerCreds
	dirty     bool
	lastFlush time.Time
}

func newEndpointStore(dataDir string) *endpointStore {
	s := &endpointStore{data: make(map[string]*peerCreds)}
	if dataDir == "" {
		return s
	}
	s.path = filepath.Join(dataDir, peersStoreFile)
	if b, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(b, &s.data)
		if s.data == nil {
			s.data = make(map[string]*peerCreds)
		}
	}
	return s
}

// get: copia defensiva — el caller nunca muta la memoria por detrás.
func (s *endpointStore) get(peerDID string) peerCreds {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil || s.data[peerDID] == nil {
		return peerCreds{}
	}
	cp := *s.data[peerDID]
	return cp
}

// fresh (0035): ¿la ficha latió tráfico válido dentro de la ventana?
// Nil-safe: sin store no hay frescura — Redial cae a la vía del Faro.
func (s *endpointStore) fresh(peerDID string, window time.Duration) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.data[peerDID]
	return c != nil && c.LastSeen > 0 && time.Since(time.Unix(c.LastSeen, 0)) < window
}

// purge (escape hatch): elimina la ficha del par. Sin memoria no hay
// punch contra endpoints viejos: el único camino posible es el Faro.
// La llama ForceRedial, nunca un timer.
func (s *endpointStore) purge(peerDID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.data != nil {
		delete(s.data, peerDID)
	}
	s.dirty = true
	s.mu.Unlock()
	s.flush(true) // la muerte de la ficha se graba YA: no puede resucitar de un reinicio
}

// fails (0035): toques fallidos consecutivos de la ficha. Nil-safe.
func (s *endpointStore) fails(peerDID string) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.data[peerDID]; c != nil {
		return c.Fails
	}
	return 0
}

// fail (0035): un golpe directo más que no llegó — devuelve el contador.
// La muerte de una ficha también se graba (flush por el throttle de siempre).
func (s *endpointStore) fail(peerDID string) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	if s.data == nil {
		s.mu.Unlock()
		return 0
	}
	c := s.data[peerDID]
	if c == nil {
		s.mu.Unlock()
		return 0
	}
	c.Fails++
	n := c.Fails
	s.dirty = true
	s.mu.Unlock()
	s.flush(false)
	return n
}

// revive (0035): la ficha volvió a la vida — nació un túnel por este
// camino. El libro de defunciones arranca en cero.
func (s *endpointStore) revive(peerDID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if c := s.data[peerDID]; c != nil && c.Fails != 0 {
		c.Fails = 0
		s.dirty = true
	}
	s.mu.Unlock()
}

// recordSignal: guarda lo anunciado en la última señal. Del par entra por
// HandleSignal (remote != nil); el nuestro por gatherAndSignal
// (localUfrag/localPwd). Merge sobre la misma ficha: los dos lados de la
// conversación escriben el libro que les pertenece.
func (s *endpointStore) recordSignal(peerDID string, remote *ICEInfo, localUfrag, localPwd string) {
	s.mu.Lock()
	if s.data == nil {
		s.data = make(map[string]*peerCreds)
	}
	c := s.data[peerDID]
	if c == nil {
		c = &peerCreds{}
		s.data[peerDID] = c
	}
	if remote != nil {
		c.Ufrag = remote.Ufrag
		c.Pwd = remote.Pwd
		c.Candidates = remote.Candidates
	}
	if localUfrag != "" {
		c.LocalUfrag = localUfrag
		c.LocalPwd = localPwd
	}
	// 0035: señal nueva = vida nueva — la renegociación revive la ficha.
	c.Fails = 0
	s.dirty = true
	s.mu.Unlock()
	s.flush(false)
}

// touch: tráfico válido entrante por el túnel — el camino grabado sigue
// siendo el bueno. En RAM SIEMPRE; al disco solo si pasó el plazo.
func (s *endpointStore) touch(peerDID string) {
	s.mu.Lock()
	if s.data == nil {
		s.mu.Unlock()
		return
	}
	c := s.data[peerDID]
	if c == nil {
		s.mu.Unlock()
		return
	}
	c.LastSeen = time.Now().Unix()
	c.Fails = 0 // 0035: tráfico válido = el camino grabado sigue vivo
	if time.Since(s.lastFlush) < 30*time.Second {
		s.mu.Unlock()
		return
	}
	s.dirty = true
	s.mu.Unlock()
	s.flush(false)
}

// flush: persiste si hay cambios. force=true para direct_established y Close.
func (s *endpointStore) flush(force bool) {
	s.mu.Lock()
	if s.path == "" || (!s.dirty && !force) {
		s.mu.Unlock()
		return
	}
	b, err := json.Marshal(s.data)
	if err != nil {
		s.mu.Unlock()
		return
	}
	s.dirty = false
	s.lastFlush = time.Now()
	path := s.path
	s.mu.Unlock()

	// 0600: junto a las claves de identidad — mismo dominio de confianza,
	// mismo trato. Si falla la escritura, la memoria queda solo en RAM
	// (el nodo no deja de funcionar por eso).
	if err := os.WriteFile(path, b, 0600); err != nil {
		iceEventf("memoria de nodos: no se pudo grabar %s: %v", path, err)
	}
}

// prune: elimina de memoria y disco las fichas de peers revocados de la ACL.
func (s *endpointStore) prune(validDIDs map[string]struct{}) {
	if s == nil {
		return
	}
	s.mu.Lock()
	removed := false
	for did := range s.data {
		if _, ok := validDIDs[did]; !ok {
			delete(s.data, did)
			removed = true
		}
	}
	if removed {
		s.dirty = true
	}
	s.mu.Unlock()
	if removed {
		s.flush(true)
	}
}

func (s *endpointStore) close() { s.flush(true) }
