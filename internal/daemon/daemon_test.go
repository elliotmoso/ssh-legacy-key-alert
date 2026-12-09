package daemon

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

func TestRunRequiresUpstream(t *testing.T) {
	if err := Run(Config{Listen: "/tmp/slka-x.sock"}); err == nil {
		t.Error("started without a real agent")
	}
}

func TestRunRejectsLoop(t *testing.T) {
	err := Run(Config{Listen: "/tmp/slka-x.sock", Upstream: "/tmp/./slka-x.sock"})
	if err == nil || !strings.Contains(err.Error(), "loop") {
		t.Errorf("%v", err)
	}
}

func TestSetupEndToEnd(t *testing.T) {
	dir := tu.ShortDir(t)
	up := filepath.Join(dir, "up.sock")
	tu.StartFakeAgent(t, up, tu.AgentReply)
	old := tu.FakeKey("ssh-ed25519", 1)
	cfg := Config{
		Listen:     filepath.Join(dir, "p.sock"),
		Upstream:   up,
		Legacy:     []string{tu.WritePub(t, dir, "id_ed25519.pub", old)},
		KnownHosts: filepath.Join(dir, "known_hosts"),
		LogPath:    filepath.Join(dir, "use.log"),
		Quiet:      time.Minute,
	}
	a, err := Setup(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.LogFile.Close()
	defer a.Listener.Close()
	events := make(chan notify.Event, 1)
	a.Proxy.Report = func(e notify.Event) { events <- e }
	go a.Proxy.Serve(a.Listener)

	tu.RoundTrip(t, tu.Dial(t, cfg.Listen), tu.SignMsg(old, tu.UserauthData("pi")))
	select {
	case e := <-events:
		if e.User != "pi" || !strings.Contains(e.Key, "id_ed25519") {
			t.Errorf("%+v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
	}
	if _, err := Setup(cfg); err == nil {
		t.Error("started twice on the same socket")
	}
}

func TestRunStopsOnSIGTERM(t *testing.T) {
	dir := tu.ShortDir(t)
	cfg := Config{
		Listen:   filepath.Join(dir, "p.sock"),
		Upstream: filepath.Join(dir, "up.sock"),
		Legacy:   []string{tu.WritePub(t, dir, "k.pub", tu.FakeKey("ssh-rsa", 2))},
		LogPath:  filepath.Join(dir, "l.log"),
		Quiet:    time.Minute,
	}
	done := make(chan error, 1)
	go func() { done <- Run(cfg) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if c, err := net.Dial("unix", cfg.Listen); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent never listened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Run registers the signal before listening, so this does not kill the tests.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run ended with an error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop on SIGTERM")
	}
	if _, err := os.Stat(cfg.Listen); err == nil {
		t.Error("socket still on disk after stopping")
	}
}

func TestSetupErrors(t *testing.T) {
	dir := tu.ShortDir(t)
	pub := tu.WritePub(t, dir, "k.pub", tu.FakeKey("ssh-rsa", 2))
	base := Config{Listen: filepath.Join(dir, "p.sock"), Upstream: filepath.Join(dir, "up.sock"), Legacy: []string{pub}, LogPath: filepath.Join(dir, "l.log")}
	noLegacy, badLog := base, base
	noLegacy.Legacy = []string{filepath.Join(dir, "missing.pub")}
	badLog.LogPath = filepath.Join(dir, "no", "such", "l.log")
	for name, cfg := range map[string]Config{"no legacy key": noLegacy, "log not writable": badLog} {
		if _, err := Setup(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSetupRejectsLoopThroughSymlink(t *testing.T) {
	dir := tu.ShortDir(t)
	listen := filepath.Join(dir, "p.sock")
	link := filepath.Join(dir, "up.sock")
	if err := os.Symlink(listen, link); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Listen: listen, Upstream: link, Legacy: []string{tu.WritePub(t, dir, "k.pub", tu.FakeKey("ssh-rsa", 2))}, LogPath: filepath.Join(dir, "l.log")}
	if _, err := Setup(cfg); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Errorf("%v", err)
	}
}
