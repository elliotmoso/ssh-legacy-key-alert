package main

import (
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

const maxBinds = 16 // the same limit ssh-agent applies

// proxy sits in front of the real agent: it forwards every request
// unchanged and reports when the agent signs with a legacy key.
type proxy struct {
	upstream string
	legacy   legacySet
	hosts    *knownHosts
	report   func(event)
	wg       sync.WaitGroup
}

// serve accepts connections until the listener is closed. An accept error
// (for example, too many open files) does not bring the agent down: it retries.
func (p *proxy) serve(l net.Listener) error {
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

// wait waits for open connections for at most timeout; false if some remain.
func (p *proxy) wait(timeout time.Duration) bool {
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
func (p *proxy) handle(client net.Conn) {
	defer client.Close()
	if err := peerIsMe(client); err != nil {
		log.Printf("connection refused: %v", err)
		return
	}
	up, err := net.Dial("unix", p.upstream)
	if err != nil {
		log.Printf("real agent unavailable (%s): %v", p.upstream, err)
		refuseAll(client)
		return
	}
	defer up.Close()
	var binds []sessionBind
	for {
		req, err := readFrame(client)
		if err != nil {
			logUnlessEOF("client", err)
			return
		}
		if err := writeFrame(up, req); err != nil {
			log.Printf("real agent: %v", err)
			return
		}
		resp, err := readFrame(up)
		if err != nil {
			logUnlessEOF("real agent", err)
			return
		}
		if err := writeFrame(client, resp); err != nil {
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
		if _, err := readFrame(c); err != nil {
			return
		}
		if err := writeFrame(c, []byte{msgFailure}); err != nil {
			return
		}
	}
}

// observe looks at each request together with the real agent's answer, which
// has already been passed to the client, and only counts what the agent
// accepted. A server holding a forwarded agent therefore cannot invent a
// destination, and a refused signature does not raise a false alert.
func (p *proxy) observe(req, resp []byte, binds []sessionBind) []sessionBind {
	switch {
	case req[0] == msgExtension && resp[0] == msgSuccess:
		b, err := parseSessionBind(req[1:])
		if err != nil {
			log.Printf("invalid session-bind: %v", err)
		}
		if b != nil && len(binds) < maxBinds {
			return append(binds, *b)
		}
	case req[0] == msgSignRequest && resp[0] == msgSignResponse:
		sr, err := parseSignRequest(req[1:])
		if err != nil {
			log.Printf("invalid sign request: %v", err)
			return binds
		}
		fp := fingerprint(plainKey(sr.KeyBlob))
		if label, ok := p.legacy[fp]; ok {
			p.report(p.describe(label, fp, sr, binds))
		}
	}
	return binds
}

// describe builds the event: forwarding binds are the intermediate hops and
// the last non-forwarding bind is the destination server.
func (p *proxy) describe(label, fp string, sr signRequest, binds []sessionBind) event {
	e := event{
		Time:        time.Now(),
		Key:         label + " (" + keyType(sr.KeyBlob) + ")",
		Fingerprint: fp,
		User:        userFromSignData(sr.Data),
	}
	if ns, ok := sshsigNamespace(sr.Data); ok {
		e.Purpose = "signing for " + ns
		return e
	}
	for _, b := range binds {
		name := p.hosts.lookup(b.HostKey)
		if name == "" {
			name = "host key " + fingerprint(b.HostKey)[7:19]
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
