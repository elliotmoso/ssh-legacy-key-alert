package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/service"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

// tempHome points $HOME at a short temporary directory, so every path the
// program derives from it (socket, LaunchAgent, log) stays out of the real home.
func tempHome(t *testing.T) service.Paths {
	t.Helper()
	home := tu.ShortDir(t)
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	p := service.Paths{Home: home}
	for _, d := range []string{filepath.Join(home, ".ssh"), filepath.Dir(p.Log())} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestMainDispatch(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Main([]string{"version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), Version) {
		t.Errorf("version: %d %q", code, out.String())
	}
	if code := Main([]string{"help"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "install") {
		t.Errorf("help: %d", code)
	}
	if code := Main(nil, &out, &errOut); code != 2 {
		t.Errorf("no command: %d", code)
	}
	if code := Main([]string{"bogus"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown command") {
		t.Errorf("unknown: %d %q", code, errOut.String())
	}
}

func TestRunErrors(t *testing.T) {
	tempHome(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	var out, errOut bytes.Buffer
	if code := Main([]string{"run"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "no real agent") {
		t.Errorf("%d %q", code, errOut.String())
	}
	if code := Main([]string{"run", "-no-such-flag"}, &out, &errOut); code != 1 {
		t.Errorf("accepted an unknown flag: %d", code)
	}
}

func TestInstallStatusUninstall(t *testing.T) {
	p := tempHome(t)
	ssh := filepath.Join(p.Home, ".ssh")
	tu.GenKey(t, ssh, "id_ed25519", "-t", "ed25519")
	tu.GenKey(t, ssh, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	if err := os.WriteFile(filepath.Join(ssh, "config"), []byte("Host *\n  IdentityFile ~/.ssh/id_ed25519\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeServiceManager(t)
	// Stand in for the service: something accepting on the socket but never answering.
	l, err := net.Listen("unix", p.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	var out bytes.Buffer
	if err := cmdInstall(nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "IdentityFile ~/.ssh/id_ed25519") {
		t.Errorf("install did not point out the legacy IdentityFile line:\n%s", out.String())
	}
	for _, f := range []string{p.Binary(), p.ServiceFile()} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("not installed: %v", err)
		}
	}
	if err := os.WriteFile(p.Log(), []byte(`{"key":"id_ed25519 (ssh-ed25519)","user":"root","host":"web1"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The stand-in is like a stuck agent: status must not hang.
	statusTimeout = 300 * time.Millisecond
	t.Cleanup(func() { statusTimeout = 5 * time.Second })
	out.Reset()
	done := make(chan error, 1)
	go func() { done <- cmdStatus(nil, &out) }()
	select {
	case err := <-done:
		if err != nil || !strings.Contains(out.String(), "root@web1") {
			t.Errorf("status: %v\n%s", err, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("status hung on a stuck agent")
	}

	if err := cmdUninstall(nil, &out); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{p.Binary(), p.ServiceFile()} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s still there after uninstall", f)
		}
	}
	if err := cmdUninstall(nil, &out); err != nil {
		t.Errorf("second uninstall: %v", err)
	}
}

func TestInstallFailsWhenAgentDoesNotStart(t *testing.T) {
	p := tempHome(t)
	tu.GenKey(t, filepath.Join(p.Home, ".ssh"), "id_ed25519", "-t", "ed25519")
	fakeServiceManager(t)
	var out bytes.Buffer
	if err := cmdInstall(nil, &out); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Errorf("%v", err)
	}
}

func TestStatusWithoutService(t *testing.T) {
	tempHome(t)
	fakeServiceManager(t)
	var out bytes.Buffer
	if err := cmdStatus(nil, &out); err != nil || !strings.Contains(out.String(), "not loaded") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

// status asks the agent itself, so it also shows types ssh-add does not know.
func TestPrintAgentKeysListsEveryType(t *testing.T) {
	sock := filepath.Join(tu.ShortDir(t), "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	keyring := agent.NewKeyring()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv, Comment: "laptop"}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keyring, c)
		}
	}()
	var out bytes.Buffer
	printAgentKeys(&out, sock)
	if !strings.Contains(out.String(), "laptop (ssh-ed25519)") {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	printAgentKeys(&out, filepath.Join(tu.ShortDir(t), "none.sock"))
	if !strings.Contains(out.String(), "Could not list") {
		t.Errorf("%s", out.String())
	}
}

func TestPrintUsage(t *testing.T) {
	log := `{"key":"id_rsa (ssh-rsa)","user":"root","host":"web1"}
{"key":"id_rsa (ssh-rsa)","user":"root","host":"web1"}
{"key":"id_ed25519 (ssh-ed25519)","purpose":"signing for git"}
not json
`
	var out bytes.Buffer
	printUsage(&out, strings.NewReader(log))
	if !strings.Contains(out.String(), "2  id_rsa (ssh-rsa)  root@web1") || !strings.Contains(out.String(), "signing for git") {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	printUsage(&out, strings.NewReader(""))
	if !strings.Contains(out.String(), "No legacy key use") {
		t.Errorf("%s", out.String())
	}
}
