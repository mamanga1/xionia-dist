package ice

import (
	"net"
	"testing"
)

func TestRevocationCutsActiveICEConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	did := "did:maia:testrevokedpeer123456"
	a := &Agent{
		peers: map[string]*peerState{
			did: {conn: c1, phase: "connected"},
		},
		acl: map[string]struct{}{
			did: {},
		},
	}

	a.UpdateACL(map[string]struct{}{})

	if err := a.Send(did, []byte("hola")); err == nil {
		t.Fatalf("esperaba error en Send tras revocar ACL, pero devolvio nil")
	}
	buf := make([]byte, 1)
	if _, err := c2.Read(buf); err == nil {
		t.Fatalf("esperaba EOF/error en extremo remoto porque c1 debio cerrarse al revocar")
	}
}
