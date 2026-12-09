package sockserve

import (
	"net"
	"testing"
)

func TestPeerIsMeRejectsNonUnix(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := peerIsMe(a); err == nil {
		t.Error("accepted a non-Unix connection")
	}
}
