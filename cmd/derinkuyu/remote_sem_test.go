package main

import "testing"

type nopDirectSender struct{}

func (nopDirectSender) SendDirect(string, []byte) error { return nil }

func TestTunReqSemNoLeakOnClosing(t *testing.T) {
	e := newRemoteEngine(nopDirectSender{}, nil, "/bin/true")
	e.mu.Lock()
	e.closing = true
	e.mu.Unlock()

	validID := "0123456789abcdef0123456789abcdef"
	payload := []byte("TUNREQ:" + validID + "\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl")

	for i := 0; i < 32; i++ {
		e.HandleIncoming("did:maia:testpeer123", payload)
	}

	if got := len(e.reqSem); got != 0 {
		t.Fatalf("fuga en reqSem tras closing=true: len=%d, esperaba 0", got)
	}
}
