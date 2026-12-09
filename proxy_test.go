package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeAgent struct {
	mu    sync.Mutex
	got   [][]byte
	reply func(req []byte) []byte
}

// agentReply behaves like an agent that accepts everything.
func agentReply(req []byte) []byte {
	if req[0] == msgSignRequest {
		return []byte{msgSignResponse, 0, 0, 0, 0}
	}
	return []byte{msgSuccess}
}

func refuseReply([]byte) []byte { return []byte{msgFailure} }

func (f *fakeAgent) received() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.got...)
}

func startFakeAgent(t *testing.T, path string, reply func([]byte) []byte) *fakeAgent {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	fa := &fakeAgent{reply: reply}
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

func (f *fakeAgent) serveConn(c net.Conn) {
	defer c.Close()
	for {
		req, err := readFrame(c)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.got = append(f.got, req)
		f.mu.Unlock()
		if writeFrame(c, f.reply(req)) != nil {
			return
		}
	}
}

// shortDir keeps paths short: macOS limits socket paths to 104 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "slka")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func startProxy(t *testing.T, upstream string, legacy legacySet, kh *knownHosts) (string, chan event) {
	t.Helper()
	sock := filepath.Join(shortDir(t), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	events := make(chan event, 10)
	p := &proxy{upstream: upstream, legacy: legacy, hosts: kh, report: func(e event) { events <- e }}
	go p.serve(l)
	return sock, events
}

func dial(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func roundTrip(t *testing.T, c net.Conn, msg []byte) []byte {
	t.Helper()
	if err := writeFrame(c, msg); err != nil {
		t.Fatal(err)
	}
	resp, err := readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func waitEvent(t *testing.T, events chan event) event {
	t.Helper()
	select {
	case e := <-events:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
		return event{}
	}
}

func expectNoEvent(t *testing.T, events chan event) {
	t.Helper()
	select {
	case e := <-events:
		t.Errorf("unexpected alert %+v", e)
	case <-time.After(200 * time.Millisecond):
	}
}

type fixture struct {
	agent  *fakeAgent
	old    []byte
	sock   string
	events chan event
}

func newFixture(t *testing.T, reply func([]byte) []byte, knownHostsText string) fixture {
	t.Helper()
	dir := shortDir(t)
	f := fixture{old: fakeKey("ssh-ed25519", 1)}
	up := filepath.Join(dir, "up.sock")
	f.agent = startFakeAgent(t, up, reply)
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(knownHostsText), 0o600); err != nil {
		t.Fatal(err)
	}
	f.sock, f.events = startProxy(t, up, legacySet{fingerprint(f.old): "id_ed25519"}, newKnownHosts(kh))
	return f
}

func TestProxyReportsLegacyUse(t *testing.T) {
	jump, dest := fakeKey("ssh-ed25519", 7), fakeKey("ssh-ed25519", 8)
	f := newFixture(t, agentReply, khLine("bastion", jump)+"\n"+khLine("10.0.0.9,lb0", dest)+"\n")
	c := dial(t, f.sock)

	msgs := [][]byte{bindMsg(jump, true), bindMsg(dest, false), signMsg(f.old, userauthData("root"))}
	for _, m := range msgs {
		if r := roundTrip(t, c, m); !bytes.Equal(r, agentReply(m)) {
			t.Fatalf("reply changed: %v", r)
		}
	}
	e := waitEvent(t, f.events)
	if e.Host != "lb0" || e.User != "root" || len(e.Via) != 1 || e.Via[0] != "bastion" || !strings.HasPrefix(e.Key, "id_ed25519") {
		t.Errorf("event %+v", e)
	}
	got := f.agent.received()
	if len(got) != len(msgs) {
		t.Fatalf("the real agent got %d messages", len(got))
	}
	for i := range msgs {
		if !bytes.Equal(got[i], msgs[i]) {
			t.Errorf("message %d changed", i)
		}
	}
}

func TestProxyIgnoresRefusedSignature(t *testing.T) {
	f := newFixture(t, refuseReply, "")
	if r := roundTrip(t, dial(t, f.sock), signMsg(f.old, userauthData("root"))); r[0] != msgFailure {
		t.Fatalf("reply %v", r)
	}
	expectNoEvent(t, f.events)
}

// A server holding a forwarded agent sends a forged session-bind: the real
// agent rejects it, so it must not show up as the destination.
func TestProxyIgnoresRejectedBind(t *testing.T) {
	forged := fakeKey("ssh-ed25519", 5)
	reply := func(req []byte) []byte {
		if req[0] == msgExtension {
			return []byte{msgFailure}
		}
		return agentReply(req)
	}
	f := newFixture(t, reply, khLine("bank.example.com", forged)+"\n")
	c := dial(t, f.sock)
	roundTrip(t, c, bindMsg(forged, false))
	roundTrip(t, c, signMsg(f.old, userauthData("root")))
	if e := waitEvent(t, f.events); e.Host != "" {
		t.Errorf("used a rejected destination: %+v", e)
	}
}

func TestProxyLimitsBinds(t *testing.T) {
	f := newFixture(t, agentReply, "")
	c := dial(t, f.sock)
	for i := 0; i < maxBinds+5; i++ {
		roundTrip(t, c, bindMsg(fakeKey("ssh-ed25519", byte(i)), true))
	}
	roundTrip(t, c, signMsg(f.old, userauthData("root")))
	if e := waitEvent(t, f.events); len(e.Via) != maxBinds {
		t.Errorf("%d hops, want %d", len(e.Via), maxBinds)
	}
}

func TestProxyIgnoresNewKeys(t *testing.T) {
	f := newFixture(t, agentReply, "")
	roundTrip(t, dial(t, f.sock), signMsg(fakeKey("ecdsa-sha2-nistp384", 3), userauthData("root")))
	expectNoEvent(t, f.events)
}

func TestProxyReportsGitSigning(t *testing.T) {
	f := newFixture(t, agentReply, "")
	data := concat([]byte("SSHSIG"), sshString([]byte("git")), sshString(nil), sshString([]byte("sha512")), sshString([]byte("h")))
	roundTrip(t, dial(t, f.sock), signMsg(f.old, data))
	if e := waitEvent(t, f.events); e.Purpose != "signing for git" || e.Host != "" {
		t.Errorf("%+v", e)
	}
}

func TestProxyUpstreamDown(t *testing.T) {
	dir := shortDir(t)
	sock, _ := startProxy(t, filepath.Join(dir, "nobody.sock"), legacySet{}, newKnownHosts(filepath.Join(dir, "kh")))
	if r := roundTrip(t, dial(t, sock), []byte{11}); !bytes.Equal(r, []byte{msgFailure}) {
		t.Errorf("reply %v", r)
	}
}

// flakyListener fails twice before accepting.
type flakyListener struct {
	net.Listener
	fails atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails.Add(1) <= 2 {
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

func TestServeSurvivesAcceptErrors(t *testing.T) {
	dir := shortDir(t)
	up := filepath.Join(dir, "up.sock")
	startFakeAgent(t, up, agentReply)
	sock := filepath.Join(dir, "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := &proxy{upstream: up, legacy: legacySet{}, hosts: newKnownHosts(filepath.Join(dir, "kh")), report: func(event) {}}
	go p.serve(&flakyListener{Listener: l})
	if r := roundTrip(t, dial(t, sock), []byte{11}); !bytes.Equal(r, []byte{msgSuccess}) {
		t.Errorf("reply %v", r)
	}
}

func TestPeerIsMeRejectsNonUnix(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := peerIsMe(a); err == nil {
		t.Error("accepted a non-Unix connection")
	}
}
