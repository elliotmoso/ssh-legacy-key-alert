package proxy_test

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/knownhosts"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/proxy"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sockserve"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/watch"
)

type fixture struct {
	agent  *tu.FakeAgent
	old    []byte
	sock   string
	events chan notify.Event
}

// newFixture starts a fake real agent and the proxy in front of it.
func newFixture(t *testing.T, reply func([]byte) []byte, knownHostsText string) fixture {
	t.Helper()
	dir := tu.ShortDir(t)
	f := fixture{old: tu.FakeKey("ssh-ed25519", 1), sock: filepath.Join(dir, "p.sock"), events: make(chan notify.Event, 10)}
	up := filepath.Join(dir, "up.sock")
	f.agent = tu.StartFakeAgent(t, up, reply)
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(knownHostsText), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &watch.Watcher{
		Legacy: sshkeys.LegacySet{ap.Fingerprint(f.old): "id_ed25519"},
		Hosts:  knownhosts.New(kh),
		Report: func(e notify.Event) { f.events <- e },
	}
	l, err := net.Listen("unix", f.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &sockserve.Server{Handle: (&proxy.Proxy{Upstream: up, Watch: w}).Handle}
	go s.Serve(l)
	return f
}

func (f fixture) waitEvent(t *testing.T) notify.Event {
	t.Helper()
	select {
	case e := <-f.events:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
		return notify.Event{}
	}
}

func (f fixture) expectNoEvent(t *testing.T) {
	t.Helper()
	select {
	case e := <-f.events:
		t.Errorf("unexpected alert %+v", e)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestForwardsUnchangedAndReports(t *testing.T) {
	jump, dest := tu.FakeKey("ssh-ed25519", 7), tu.FakeKey("ssh-ed25519", 8)
	f := newFixture(t, tu.AgentReply, tu.KHLine("bastion", jump)+"\n"+tu.KHLine("10.0.0.9,lb0", dest)+"\n")
	c := tu.Dial(t, f.sock)

	msgs := [][]byte{tu.BindMsg(jump, true), tu.BindMsg(dest, false), tu.SignMsg(f.old, tu.UserauthData("root"))}
	for _, m := range msgs {
		if r := tu.RoundTrip(t, c, m); !bytes.Equal(r, tu.AgentReply(m)) {
			t.Fatalf("reply changed: %v", r)
		}
	}
	if e := f.waitEvent(t); e.Host != "lb0" || len(e.Via) != 1 || e.Via[0] != "bastion" {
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
	f.expectNoEvent(t)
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
	if e := f.waitEvent(t); e.Host != "" {
		t.Errorf("used a rejected destination: %+v", e)
	}
}

func TestMalformedRequestsPassThrough(t *testing.T) {
	f := newFixture(t, tu.AgentReply, "")
	c := tu.Dial(t, f.sock)
	for _, m := range [][]byte{
		{ap.MsgSignRequest, 0, 0, 0, 9},  // sign request with a truncated key
		{ap.MsgExtension, 0, 0, 0, 9, 1}, // extension with a truncated name
	} {
		if r := tu.RoundTrip(t, c, m); !bytes.Equal(r, tu.AgentReply(m)) {
			t.Errorf("reply changed: %v", r)
		}
	}
	f.expectNoEvent(t)
}

func TestLimitsBinds(t *testing.T) {
	f := newFixture(t, tu.AgentReply, "")
	c := tu.Dial(t, f.sock)
	for i := 0; i < watch.MaxBinds+5; i++ {
		tu.RoundTrip(t, c, tu.BindMsg(tu.FakeKey("ssh-ed25519", byte(i)), true))
	}
	tu.RoundTrip(t, c, tu.SignMsg(f.old, tu.UserauthData("root")))
	if e := f.waitEvent(t); len(e.Via) != watch.MaxBinds {
		t.Errorf("%d hops, want %d", len(e.Via), watch.MaxBinds)
	}
}

func TestUpstreamDown(t *testing.T) {
	sock := filepath.Join(tu.ShortDir(t), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := &proxy.Proxy{Upstream: filepath.Join(tu.ShortDir(t), "nobody.sock"), Watch: &watch.Watcher{}}
	go (&sockserve.Server{Handle: p.Handle}).Serve(l)
	if r := tu.RoundTrip(t, tu.Dial(t, sock), []byte{11}); !bytes.Equal(r, []byte{ap.MsgFailure}) {
		t.Errorf("reply %v", r)
	}
}

// The real agent closing the connection mid-way must close the client too.
func TestUpstreamClosesMidway(t *testing.T) {
	dir := tu.ShortDir(t)
	up := filepath.Join(dir, "up.sock")
	ul, err := net.Listen("unix", up)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		if c, err := ul.Accept(); err == nil {
			ap.ReadFrame(c)
			c.Close()
		}
	}()
	sock := filepath.Join(dir, "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go (&sockserve.Server{Handle: (&proxy.Proxy{Upstream: up, Watch: &watch.Watcher{}}).Handle}).Serve(l)
	c := tu.Dial(t, sock)
	if err := ap.WriteFrame(c, []byte{11}); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ap.ReadFrame(c); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("client not closed: %v", err)
	}
}
