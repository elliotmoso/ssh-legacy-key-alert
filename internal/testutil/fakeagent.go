package testutil

import (
	"net"
	"sync"
	"testing"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
)

// FakeAgent is an SSH agent that records requests and answers with Reply.
type FakeAgent struct {
	mu    sync.Mutex
	got   [][]byte
	reply func(req []byte) []byte
}

// AgentReply behaves like an agent that accepts everything.
func AgentReply(req []byte) []byte {
	if req[0] == agentproto.MsgSignRequest {
		return []byte{agentproto.MsgSignResponse, 0, 0, 0, 0}
	}
	return []byte{agentproto.MsgSuccess}
}

// RefuseReply behaves like an agent that refuses everything.
func RefuseReply([]byte) []byte { return []byte{agentproto.MsgFailure} }

// StartFakeAgent listens on path until the test ends.
func StartFakeAgent(t testing.TB, path string, reply func([]byte) []byte) *FakeAgent {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	fa := &FakeAgent{reply: reply}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go fa.serveConn(c)
		}
	}()
	return fa
}

func (f *FakeAgent) serveConn(c net.Conn) {
	defer c.Close()
	for {
		req, err := agentproto.ReadFrame(c)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.got = append(f.got, req)
		f.mu.Unlock()
		if agentproto.WriteFrame(c, f.reply(req)) != nil {
			return
		}
	}
}

// Received returns a copy of the requests seen so far.
func (f *FakeAgent) Received() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.got...)
}

func Dial(t testing.TB, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// RoundTrip sends one request and returns the reply.
func RoundTrip(t testing.TB, c net.Conn, msg []byte) []byte {
	t.Helper()
	if err := agentproto.WriteFrame(c, msg); err != nil {
		t.Fatal(err)
	}
	resp, err := agentproto.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}
