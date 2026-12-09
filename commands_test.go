package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tempHome points $HOME at a short temporary directory, so every path this
// program derives from it (socket, LaunchAgent, log) stays out of the real home.
func tempHome(t *testing.T) paths {
	t.Helper()
	home := shortDir(t)
	t.Setenv("HOME", home)
	for _, d := range []string{".ssh", "Library/Logs"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return paths{home: home}
}

func TestCmdRunErrors(t *testing.T) {
	tempHome(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	if err := cmdRun(nil); err == nil || !strings.Contains(err.Error(), "no real agent") {
		t.Errorf("%v", err)
	}
	if err := cmdRun([]string{"-no-such-flag"}); err == nil {
		t.Error("accepted an unknown flag")
	}
}

func TestCmdInstallStatusUninstall(t *testing.T) {
	p := tempHome(t)
	ssh := filepath.Join(p.home, ".ssh")
	genKey(t, ssh, "id_ed25519", "-t", "ed25519")
	genKey(t, ssh, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	if err := os.WriteFile(filepath.Join(ssh, "config"), []byte("Host *\n  IdentityFile ~/.ssh/id_ed25519\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeLaunchctl(t, 0)
	// Stand in for the service: something answering on the socket.
	l, err := net.Listen("unix", p.socket())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if err := cmdInstall(nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{p.binary(), p.plist()} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("not installed: %v", err)
		}
	}
	if err := os.WriteFile(p.log(), []byte(`{"key":"id_ed25519 (ssh-ed25519)","user":"root","host":"web1"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The stand-in accepts but never answers, like a stuck agent: status must not hang.
	statusTimeout = 300 * time.Millisecond
	t.Cleanup(func() { statusTimeout = 5 * time.Second })
	done := make(chan error, 1)
	go func() { done <- cmdStatus(nil) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("status: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("status hung on a stuck agent")
	}
	if err := cmdUninstall(nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{p.binary(), p.plist()} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s still there after uninstall", f)
		}
	}
	if err := cmdUninstall(nil); err != nil {
		t.Errorf("second uninstall: %v", err)
	}
}

func TestCmdInstallFailsWhenAgentDoesNotStart(t *testing.T) {
	p := tempHome(t)
	genKey(t, filepath.Join(p.home, ".ssh"), "id_ed25519", "-t", "ed25519")
	fakeLaunchctl(t, 0)
	if err := cmdInstall(nil); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Errorf("%v", err)
	}
}

func TestCmdStatusWithoutService(t *testing.T) {
	tempHome(t)
	fakeLaunchctl(t, 0)
	if err := cmdStatus(nil); err != nil {
		t.Error(err)
	}
}

func TestServiceState(t *testing.T) {
	orig := launchctl
	t.Cleanup(func() { launchctl = orig })
	launchctl = func(args ...string) ([]byte, error) { return []byte("{\n\tstate = running\n}"), nil }
	if s := serviceState(); s != "running" {
		t.Errorf("%q", s)
	}
}

func TestUsageAndPaths(t *testing.T) {
	var out bytes.Buffer
	usage(&out)
	if !strings.Contains(out.String(), "install") {
		t.Error("usage without install")
	}
	home := "/Users/someone"
	if got := tildePath(home, home+"/.ssh/id_ecdsa"); got != "~/.ssh/id_ecdsa" {
		t.Errorf("%q", got)
	}
	if got := tildePath(home, "/etc/x"); got != "/etc/x" {
		t.Errorf("%q", got)
	}
	t.Setenv("HOME", home)
	if got := expandHome("~/.ssh/k"); got != home+"/.ssh/k" {
		t.Errorf("%q", got)
	}
}
