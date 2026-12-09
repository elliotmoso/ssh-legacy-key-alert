package daemon

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

// startStandalone runs the daemon in standalone mode, loading keys, and waits
// until the agent holds want keys.
func startStandalone(t *testing.T, dir string, load []string, want int) string {
	t.Helper()
	legacy := tu.GenKey(t, dir, "legacy", "-t", "ed25519")
	cfg := Config{Listen: filepath.Join(dir, "a.sock"), Standalone: true, Load: load,
		Legacy: []string{legacy}, LogPath: filepath.Join(dir, "use.log"), Quiet: time.Minute}
	done := make(chan error, 1)
	go func() { done <- Run(cfg) }()
	t.Cleanup(func() {
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		<-done
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("unix", cfg.Listen); err == nil {
			keys, _ := agent.NewClient(c).List()
			c.Close()
			if len(keys) >= want {
				return cfg.Listen
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the agent did not get %d keys", want)
	return ""
}

func TestLoadsPostQuantumKeyDirectly(t *testing.T) {
	dir := tu.ShortDir(t)
	pq := tu.GenPQKey(t, dir, "id_mldsa44_ed25519")
	sock := startStandalone(t, dir, []string{pq}, 1)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	keys, err := agent.NewClient(c).List()
	if err != nil || len(keys) != 1 || keys[0].Type() != "ssh-mldsa44-ed25519" || keys[0].Comment != "test" {
		t.Errorf("%v %v", keys, err)
	}
}

func TestAddDirectRefusesPassphraseKey(t *testing.T) {
	dir := tu.ShortDir(t)
	pq := tu.GenPQKey(t, dir, "id_mldsa44_ed25519", "-N", "secret")
	if err := addDirect(filepath.Join(dir, "none.sock"), pq); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("%v", err)
	}
	if err := addDirect(filepath.Join(dir, "none.sock"), filepath.Join(dir, "missing")); err == nil {
		t.Error("loaded a missing key")
	}
}

// opensshAtLeast106 finds ssh and sshd of OpenSSH 10.6 or later, which accept
// post-quantum keys.
func opensshAtLeast106(t *testing.T) (sshBin, sshdBin string) {
	t.Helper()
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not available")
	}
	sshdBin = filepath.Join(filepath.Dir(filepath.Dir(sshBin)), "sbin", "sshd")
	out, _ := exec.Command(sshBin, "-Q", "key").Output()
	if !strings.Contains(string(out), "ssh-mldsa44-ed25519") {
		t.Skip("ssh in PATH is older than OpenSSH 10.6")
	}
	if _, err := os.Stat(sshdBin); err != nil {
		t.Skip("no sshd next to ssh")
	}
	return sshBin, sshdBin
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// A real ssh logs in to a real sshd with a post-quantum key held by the
// standalone agent.
func TestPostQuantumLoginEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a real sshd")
	}
	sshBin, sshdBin := opensshAtLeast106(t)
	dir := tu.ShortDir(t)
	pq := tu.GenPQKey(t, dir, "id_mldsa44_ed25519")
	host := tu.GenKey(t, dir, "host", "-t", "ecdsa", "-b", "384")
	pub, err := os.ReadFile(pq + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	ak := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(ak, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	conf := filepath.Join(dir, "sshd_config")
	pidFile := filepath.Join(dir, "sshd.pid")
	if err := os.WriteFile(conf, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\n"+
		"StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n", port, host, ak, pidFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(sshdBin, "-f", conf, "-E", filepath.Join(dir, "sshd.log")).CombinedOutput(); err != nil {
		t.Skipf("cannot start sshd: %v %s", err, out)
	}
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			var pid int
			fmt.Sscan(string(raw), &pid)
			syscall.Kill(pid, syscall.SIGTERM)
		}
	})

	sock := startStandalone(t, dir, []string{pq}, 1)
	user := os.Getenv("USER")
	out, err := exec.Command(sshBin, "-F", "/dev/null", "-o", "IdentityAgent="+sock, "-o", "IdentityFile=none",
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR", "-p", fmt.Sprint(port), user+"@127.0.0.1", "echo logged-in").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "logged-in") {
		log, _ := os.ReadFile(filepath.Join(dir, "sshd.log"))
		t.Fatalf("login failed: %v\n%s\nsshd:\n%s", err, out, log)
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "sshd.log")); !strings.Contains(string(log), "MLDSA44-ED25519") {
		t.Errorf("sshd did not log a post-quantum login:\n%s", log)
	}
}
