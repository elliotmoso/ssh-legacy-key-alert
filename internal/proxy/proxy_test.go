package proxy_test

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/knownhosts"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/proxy"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

func startProxy(t *testing.T, upstream string, legacy sshkeys.LegacySet, hosts proxy.HostNamer) (string, chan notify.Event) {
	t.Helper()
	sock := filepath.Join(tu.ShortDir(t), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	events := make(chan notify.Event, 10)
	p := &proxy.Proxy{Upstream: upstream, Legacy: legacy, Hosts: hosts, Report: func(e notify.Event) { events <- e }}
	go p.Serve(l)
	return sock, events
}

func waitEvent(t *testing.T, events chan notify.Event) notify.Event {
	t.Helper()
	select {
	case e := <-events:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
		return notify.Event{}
	}
}

func expectNoEvent(t *testing.T, events chan notify.Event) {
	t.Helper()
	select {
	case e := <-events:
		t.Errorf("unexpected alert %+v", e)
	case <-time.After(200 * time.Millisecond):
	}
}

type fixture struct {
	agent  *tu.FakeAgent
	old    []byte
	sock   string
	events chan notify.Event
}

func newFixture(t *testing.T, reply func([]byte) []byte, knownHostsText string) fixture {
	t.Helper()
	dir := tu.ShortDir(t)
	f := fixture{old: tu.FakeKey("ssh-ed25519", 1)}
	up := filepath.Join(dir, "up.sock")
	f.agent = tu.StartFakeAgent(t, up, reply)
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(knownHostsText), 0o600); err != nil {
		t.Fatal(err)
	}
	f.sock, f.events = startProxy(t, up, sshkeys.LegacySet{ap.Fingerprint(f.old): "id_ed25519"}, knownhosts.New(kh))
	return f
}

func TestReportsLegacyUse(t *testing.T) {
	jump, dest := tu.FakeKey("ssh-ed25519", 7), tu.FakeKey("ssh-ed25519", 8)
	f := newFixture(t, tu.AgentReply, tu.KHLine("bastion", jump)+"\n"+tu.KHLine("10.0.0.9,lb0", dest)+"\n")
	c := tu.Dial(t, f.sock)

	msgs := [][]byte{tu.BindMsg(jump, true), tu.BindMsg(dest, false), tu.SignMsg(f.old, tu.UserauthData("root"))}
	for _, m := range msgs {
		if r := tu.RoundTrip(t, c, m); !bytes.Equal(r, tu.AgentReply(m)) {
			t.Fatalf("reply changed: %v", r)
		}
	}
	e := waitEvent(t, f.events)
	if e.Host != "lb0" || e.User != "root" || len(e.Via) != 1 || e.Via[0] != "bastion" || !strings.HasPrefix(e.Key, "id_ed25519") {
		t.Errorf("event %+v", e)
	}
	got := f.agent.Received()
	if len(got) != len(msgs) {
		t.Fatalf("the real agent got %d messages", len(got))
	}
	for i := range msgs {
		if !bytes.Equal(got[i], msgs[i]) {
			t.Errorf("message %d changed", i)
		}
	}
}

func TestIgnoresRefusedSignature(t *testing.T) {
	f := newFixture(t, tu.RefuseReply, "")
	if r := tu.RoundTrip(t, tu.Dial(t, f.sock), tu.SignMsg(f.old, tu.UserauthData("root"))); r[0] != ap.MsgFailure {
		t.Fatalf("reply %v", r)
	}
	expectNoEvent(t, f.events)
}

// A server holding a forwarded agent sends a forged session-bind: the real
// agent rejects it, so it must not show up as the destination.
func TestIgnoresRejectedBind(t *testing.T) {
	forged := tu.FakeKey("ssh-ed25519", 5)
	reply := func(req []byte) []byte {
		if req[0] == ap.MsgExtension {
			return []byte{ap.MsgFailure}
		}
		return tu.AgentReply(req)
	}
	f := newFixture(t, reply, tu.KHLine("bank.example.com", forged)+"\n")
	c := tu.Dial(t, f.sock)
	tu.RoundTrip(t, c, tu.BindMsg(forged, false))
	tu.RoundTrip(t, c, tu.SignMsg(f.old, tu.UserauthData("root")))
	if e := waitEvent(t, f.events); e.Host != "" {
		t.Errorf("used a rejected destination: %+v", e)
	}
}

func TestLimitsBinds(t *testing.T) {
	f := newFixture(t, tu.AgentReply, "")
	c := tu.Dial(t, f.sock)
	for i := 0; i < proxy.MaxBinds+5; i++ {
		tu.RoundTrip(t, c, tu.BindMsg(tu.FakeKey("ssh-ed25519", byte(i)), true))
	}
	tu.RoundTrip(t, c, tu.SignMsg(f.old, tu.UserauthData("root")))
	if e := waitEvent(t, f.events); len(e.Via) != proxy.MaxBinds {
		t.Errorf("%d hops, want %d", len(e.Via), proxy.MaxBinds)
	}
}

func TestIgnoresNewKeys(t *testing.T) {
	f := newFixture(t, tu.AgentReply, "")
	tu.RoundTrip(t, tu.Dial(t, f.sock), tu.SignMsg(tu.FakeKey("ecdsa-sha2-nistp384", 3), tu.UserauthData("root")))
	expectNoEvent(t, f.events)
}

func TestReportsGitSigning(t *testing.T) {
	f := newFixture(t, tu.AgentReply, "")
	data := tu.Concat([]byte("SSHSIG"), tu.Str([]byte("git")), tu.Str(nil), tu.Str([]byte("sha512")), tu.Str([]byte("h")))
	tu.RoundTrip(t, tu.Dial(t, f.sock), tu.SignMsg(f.old, data))
	if e := waitEvent(t, f.events); e.Purpose != "signing for git" || e.Host != "" {
		t.Errorf("%+v", e)
	}
}

func TestUnknownHostWithoutNamer(t *testing.T) {
	dir := tu.ShortDir(t)
	up := filepath.Join(dir, "up.sock")
	tu.StartFakeAgent(t, up, tu.AgentReply)
	old := tu.FakeKey("ssh-ed25519", 1)
	sock, events := startProxy(t, up, sshkeys.LegacySet{ap.Fingerprint(old): "id_ed25519"}, nil)
	c := tu.Dial(t, sock)
	tu.RoundTrip(t, c, tu.BindMsg(tu.FakeKey("ssh-ed25519", 9), false))
	tu.RoundTrip(t, c, tu.SignMsg(old, tu.UserauthData("root")))
	if e := waitEvent(t, events); !strings.HasPrefix(e.Host, "host key ") {
		t.Errorf("%+v", e)
	}
}

func TestUpstreamDown(t *testing.T) {
	dir := tu.ShortDir(t)
	sock, _ := startProxy(t, filepath.Join(dir, "nobody.sock"), sshkeys.LegacySet{}, nil)
	if r := tu.RoundTrip(t, tu.Dial(t, sock), []byte{11}); !bytes.Equal(r, []byte{ap.MsgFailure}) {
		t.Errorf("reply %v", r)
	}
}

func TestWaitForOpenConnections(t *testing.T) {
	dir := tu.ShortDir(t)
	up := filepath.Join(dir, "up.sock")
	tu.StartFakeAgent(t, up, tu.AgentReply)
	sock := filepath.Join(dir, "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy.Proxy{Upstream: up, Legacy: sshkeys.LegacySet{}, Report: func(notify.Event) {}}
	go p.Serve(l)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	tu.RoundTrip(t, c, []byte{11})
	l.Close()
	if p.Wait(50 * time.Millisecond) {
		t.Error("Wait returned while a client was still connected")
	}
	c.Close()
	if !p.Wait(2 * time.Second) {
		t.Error("Wait did not return after the client left")
	}
}

// The real agent closing the connection mid-way must close the client too,
// not leave it hanging.
func TestUpstreamClosesMidway(t *testing.T) {
	dir := tu.ShortDir(t)
	up := filepath.Join(dir, "up.sock")
	ul, err := net.Listen("unix", up)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		c, err := ul.Accept()
		if err == nil {
			ap.ReadFrame(c)
			c.Close()
		}
	}()
	sock, _ := startProxy(t, up, sshkeys.LegacySet{}, nil)
	c := tu.Dial(t, sock)
	if err := ap.WriteFrame(c, []byte{11}); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ap.ReadFrame(c); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("client not closed: %v", err)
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
	dir := tu.ShortDir(t)
	up := filepath.Join(dir, "up.sock")
	tu.StartFakeAgent(t, up, tu.AgentReply)
	sock := filepath.Join(dir, "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := &proxy.Proxy{Upstream: up, Legacy: sshkeys.LegacySet{}, Report: func(notify.Event) {}}
	go p.Serve(&flakyListener{Listener: l})
	if r := tu.RoundTrip(t, tu.Dial(t, sock), []byte{11}); !bytes.Equal(r, []byte{ap.MsgSuccess}) {
		t.Errorf("reply %v", r)
	}
}
