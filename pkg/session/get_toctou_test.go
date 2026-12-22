package session

import "testing"

func TestManagerGetNoSpuriousDelete(t *testing.T) {
	did := "did:maia:toctoupeer123456"
	oldSess := &Session{peerDID: did, state: StateClosed}
	newSess := &Session{peerDID: did, state: StateActive}

	m := &Manager{
		sessions:    map[string]*Session{did: oldSess},
		maxSessions: 10,
	}

	if got := m.Get(did); got != nil {
		t.Fatalf("esperaba nil para sesion cerrada, got=%v", got)
	}
	if err := m.Register(newSess); err != nil {
		t.Fatalf("Register fallo: %v", err)
	}
	if got := m.Get(did); got != newSess {
		t.Fatalf("esperaba newSess activa, got=%v", got)
	}
}
