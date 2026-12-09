// Package proxy sits between ssh and the real ssh-agent. It forwards every
// request unchanged and reports when the agent signs with a legacy key.
package proxy

import (
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
)

// MaxBinds is the most session-binds kept per connection, the same limit
// ssh-agent applies.
const MaxBinds = 16

// HostNamer turns a host key into a server name ("" if unknown).
type HostNamer interface {
	Lookup(hostKey []byte) string
}

type Proxy struct {
	Upstream string // socket of the real agent
	Legacy   sshkeys.LegacySet
	Hosts    HostNamer
	Report   func(notify.Event)

	wg sync.WaitGroup
}

// Serve accepts connections until the listener is closed. An accept error
// (for example, too many open files) does not bring the agent down: it retries.
func (p *Proxy) Serve(l net.Listener) error {
	backoff := 5 * time.Millisecond
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("accept: %v (retrying in %v)", err, backoff)
			time.Sleep(backoff)
			backoff = min(backoff*2, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(c)
		}()
	}
}

// Wait waits for open connections for at most timeout; false if some remain.
func (p *Proxy) Wait(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// handle opens one connection to the real agent per client: session-bind is
// tied to the connection, so the real agent must see the same sequence.
func (p *Proxy) handle(client net.Conn) {
	defer client.Close()
	if err := peerIsMe(client); err != nil {
		log.Printf("connection refused: %v", err)
		return
	}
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
// destination, and a refused signature does not raise a false alert.
func (p *Proxy) observe(req, resp []byte, binds []ap.SessionBind) []ap.SessionBind {
	switch {
	case req[0] == ap.MsgExtension && resp[0] == ap.MsgSuccess:
		b, err := ap.ParseSessionBind(req[1:])
		if err != nil {
			log.Printf("invalid session-bind: %v", err)
		}
		if b != nil && len(binds) < MaxBinds {
			return append(binds, *b)
		}
	case req[0] == ap.MsgSignRequest && resp[0] == ap.MsgSignResponse:
		sr, err := ap.ParseSignRequest(req[1:])
		if err != nil {
			log.Printf("invalid sign request: %v", err)
			return binds
		}
		fp := ap.Fingerprint(ap.PlainKey(sr.KeyBlob))
		if label, ok := p.Legacy[fp]; ok {
			p.Report(p.describe(label, fp, sr, binds))
		}
	}
	return binds
}

// describe builds the event: forwarding binds are the intermediate hops and
// the last non-forwarding bind is the destination server.
func (p *Proxy) describe(label, fp string, sr ap.SignRequest, binds []ap.SessionBind) notify.Event {
	e := notify.Event{
		Time:        time.Now(),
		Key:         label + " (" + ap.KeyType(sr.KeyBlob) + ")",
		Fingerprint: fp,
		User:        ap.UserFromSignData(sr.Data),
	}
	if ns, ok := ap.SSHSIGNamespace(sr.Data); ok {
		e.Purpose = "signing for " + ns
		return e
	}
	for _, b := range binds {
		name := ""
		if p.Hosts != nil {
			name = p.Hosts.Lookup(b.HostKey)
		}
		if name == "" {
			name = "host key " + ap.Fingerprint(b.HostKey)[7:19]
		}
		if b.Forwarding {
			e.Via = append(e.Via, name)
		} else {
			e.Host = name
		}
	}
	return e
}

func logUnlessEOF(who string, err error) {
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		log.Printf("%s: %v", who, err)
	}
}
