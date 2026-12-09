// Package proxy sits between ssh and the real ssh-agent. It forwards every
// request unchanged and tells the watcher about each signature the real agent
// makes, with the session-binds the real agent accepted.
package proxy

import (
	"errors"
	"io"
	"log"
	"net"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/watch"
)

type Proxy struct {
	Upstream string // socket of the real agent
	Watch    *watch.Watcher
}

// Handle serves one client. It opens its own connection to the real agent:
// session-bind is tied to the connection, so the real agent must see the
// same sequence of requests.
func (p *Proxy) Handle(client net.Conn) {
	up, err := net.Dial("unix", p.Upstream)
	if err != nil {
		log.Printf("real agent unavailable (%s): %v", p.Upstream, err)
		refuseAll(client)
		return
	}
	defer up.Close()
	var binds []ap.SessionBind
	for {
		req, err := ap.ReadFrame(client)
		if err != nil {
			logUnlessEOF("client", err)
			return
		}
		if err := ap.WriteFrame(up, req); err != nil {
			log.Printf("real agent: %v", err)
			return
		}
		resp, err := ap.ReadFrame(up)
		if err != nil {
			logUnlessEOF("real agent", err)
			return
		}
		if err := ap.WriteFrame(client, resp); err != nil {
			logUnlessEOF("client", err)
			return
		}
		binds = p.observe(req, resp, binds)
	}
}

// refuseAll answers "failure" to everything, so ssh moves on to its other
// keys instead of hanging.
func refuseAll(c net.Conn) {
	for {
		if _, err := ap.ReadFrame(c); err != nil {
			return
		}
		if err := ap.WriteFrame(c, []byte{ap.MsgFailure}); err != nil {
			return
		}
	}
}

// observe looks at each request together with the real agent's answer, which
// has already been passed to the client, and only counts what the agent
// accepted. A server holding a forwarded agent therefore cannot invent a
// destination (the real agent verifies each bind), and a refused signature
// does not raise a false alert.
func (p *Proxy) observe(req, resp []byte, binds []ap.SessionBind) []ap.SessionBind {
	switch {
	case req[0] == ap.MsgExtension && resp[0] == ap.MsgSuccess:
		b, err := ap.ParseSessionBind(req[1:])
		if err != nil {
			log.Printf("invalid session-bind: %v", err)
		}
		if b != nil && len(binds) < watch.MaxBinds {
			return append(binds, *b)
		}
	case req[0] == ap.MsgSignRequest && resp[0] == ap.MsgSignResponse:
		sr, err := ap.ParseSignRequest(req[1:])
		if err != nil {
			log.Printf("invalid sign request: %v", err)
			return binds
		}
		p.Watch.Signed(sr.KeyBlob, sr.Data, binds)
	}
	return binds
}

func logUnlessEOF(who string, err error) {
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		log.Printf("%s: %v", who, err)
	}
}
