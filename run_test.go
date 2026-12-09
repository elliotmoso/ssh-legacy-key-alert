package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunRequiresUpstream(t *testing.T) {
	if err := run(config{listen: "/tmp/slka-x.sock"}); err == nil {
		t.Error("started without a real agent")
	}
}

func TestRunRejectsLoop(t *testing.T) {
	err := run(config{listen: "/tmp/slka-x.sock", upstream: "/tmp/./slka-x.sock"})
	if err == nil || !strings.Contains(err.Error(), "loop") {
		t.Errorf("%v", err)
	}
}

func TestSetupEndToEnd(t *testing.T) {
	dir := shortDir(t)
	up := filepath.Join(dir, "up.sock")
	startFakeAgent(t, up, agentReply)
	old := fakeKey("ssh-ed25519", 1)
	cfg := config{
		listen:     filepath.Join(dir, "p.sock"),
		upstream:   up,
		legacy:     []string{writePub(t, dir, "id_ed25519.pub", old)},
		knownHosts: filepath.Join(dir, "known_hosts"),
		logPath:    filepath.Join(dir, "use.log"),
		quiet:      time.Minute,
	}
	a, err := setup(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.logFile.Close()
	defer a.listener.Close()
	events := make(chan event, 1)
	a.proxy.report = func(e event) { events <- e }
	go a.proxy.serve(a.listener)

	roundTrip(t, dial(t, cfg.listen), signMsg(old, userauthData("pi")))
	if e := waitEvent(t, events); e.User != "pi" || !strings.Contains(e.Key, "id_ed25519") {
		t.Errorf("%+v", e)
	}
	if _, err := setup(cfg); err == nil {
		t.Error("started twice on the same socket")
	}
}

func TestRunStopsOnSIGTERM(t *testing.T) {
	dir := shortDir(t)
	cfg := config{
		listen:   filepath.Join(dir, "p.sock"),
		upstream: filepath.Join(dir, "up.sock"),
		legacy:   []string{writePub(t, dir, "k.pub", fakeKey("ssh-rsa", 2))},
		logPath:  filepath.Join(dir, "l.log"),
		quiet:    time.Minute,
	}
	done := make(chan error, 1)
	go func() { done <- run(cfg) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if c, err := net.Dial("unix", cfg.listen); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent never listened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// run registers the signal before listening, so this does not kill the tests.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run ended with an error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run did not stop on SIGTERM")
	}
	if _, err := os.Stat(cfg.listen); err == nil {
		t.Error("socket still on disk after stopping")
	}
}

func TestSetupErrors(t *testing.T) {
	dir := shortDir(t)
	pub := writePub(t, dir, "k.pub", fakeKey("ssh-rsa", 2))
	base := config{listen: filepath.Join(dir, "p.sock"), upstream: filepath.Join(dir, "up.sock"), legacy: []string{pub}, logPath: filepath.Join(dir, "l.log")}
	noLegacy, badLog := base, base
	noLegacy.legacy = []string{filepath.Join(dir, "missing.pub")}
	badLog.logPath = filepath.Join(dir, "no", "such", "l.log")
	for name, cfg := range map[string]config{"no legacy key": noLegacy, "log not writable": badLog} {
		if _, err := setup(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSetupRejectsLoopThroughSymlink(t *testing.T) {
	dir := shortDir(t)
	listen := filepath.Join(dir, "p.sock")
	link := filepath.Join(dir, "up.sock")
	if err := os.Symlink(listen, link); err != nil {
		t.Fatal(err)
	}
	cfg := config{listen: listen, upstream: link, legacy: []string{writePub(t, dir, "k.pub", fakeKey("ssh-rsa", 2))}, logPath: filepath.Join(dir, "l.log")}
	if _, err := setup(cfg); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Errorf("%v", err)
	}
}

func TestListenUnixRefusesLiveSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "a.sock")
	l, err := listenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := listenUnix(path); err == nil {
		t.Error("opened a socket that is in use")
	}
}

func TestListenUnixRefusesRegularFile(t *testing.T) {
	path := filepath.Join(shortDir(t), "known_hosts")
	if err := os.WriteFile(path, []byte("important"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := listenUnix(path); err == nil {
		t.Error("started on top of a regular file")
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "important" {
		t.Errorf("touched the file: %q %v", raw, err)
	}
}

func TestListenUnixReplacesStaleAndIsPrivate(t *testing.T) {
	path := filepath.Join(shortDir(t), "a.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close() // leaves the socket file behind, with nobody listening
	l, err := listenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		t.Errorf("mode %v: other users could use the agent", st.Mode().Perm())
	}
}
