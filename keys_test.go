package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// genKey creates a real key pair with ssh-keygen, so the tests check the real
// formats and not the ones this code assumes.
func genKey(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not available")
	}
	path := filepath.Join(dir, name)
	cmd := append([]string{"-q", "-N", "", "-C", "test", "-f", path}, args...)
	if out, err := exec.Command(keygen, cmd...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", cmd, err, out)
	}
	return path
}

func signCert(t *testing.T, ca, key string, args ...string) string {
	t.Helper()
	cmd := append([]string{"-q", "-s", ca, "-I", "test", "-n", "root"}, args...)
	cmd = append(cmd, key+".pub")
	if out, err := exec.Command("ssh-keygen", cmd...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", cmd, err, out)
	}
	return key + "-cert.pub"
}

func TestClassifyRealKeys(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name   string
		args   []string
		legacy bool
		desc   string
	}{
		{"id_ed25519", []string{"-t", "ed25519"}, true, "Ed25519"},
		{"id_p256", []string{"-t", "ecdsa", "-b", "256"}, true, "ECDSA P-256"},
		{"id_p384", []string{"-t", "ecdsa", "-b", "384"}, false, "ECDSA P-384"},
		{"id_rsa2048", []string{"-t", "rsa", "-b", "2048"}, true, "RSA 2048"},
		{"id_rsa3072", []string{"-t", "rsa", "-b", "3072"}, false, "RSA 3072"},
	}
	for _, c := range cases {
		info, err := readKeyInfo(genKey(t, dir, c.name, c.args...))
		if err != nil {
			t.Fatal(err)
		}
		if info.Legacy != c.legacy || info.Desc != c.desc {
			t.Errorf("%s: legacy=%v desc=%q", c.name, info.Legacy, info.Desc)
		}
	}
}

func TestDiscoverKeys(t *testing.T) {
	dir := t.TempDir()
	genKey(t, dir, "id_ed25519", "-t", "ed25519")
	genKey(t, dir, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	signCert(t, genKey(t, dir, "ca", "-t", "ed25519"), filepath.Join(dir, "id_ed25519"))
	genKey(t, dir, "other", "-t", "ed25519") // not id_*: ignored
	if err := os.WriteFile(filepath.Join(dir, "id_lonely.pub"), []byte("ssh-ed25519 AAAA x\n"), 0o600); err != nil {
		t.Fatal(err) // public key without its private half: ignored
	}
	weird := concat(sshString([]byte("ssh-mldsa44-ed25519")), sshString([]byte("k")))
	if err := os.WriteFile(filepath.Join(dir, "id_pq.pub"), []byte("ssh-mldsa44-ed25519 "+b64(weird)+" x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_pq"), []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}

	keys, skipped, err := discoverKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || filepath.Base(keys[0].Path) != "id_ecdsa" || filepath.Base(keys[1].Path) != "id_ed25519" {
		t.Fatalf("keys %+v (new keys first)", keys)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "id_pq") {
		t.Errorf("skipped %v", skipped)
	}
}

func TestReadPubBlobErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pub")
	if err := os.WriteFile(bad, []byte("one-word\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{bad, filepath.Join(dir, "missing.pub")} {
		if _, err := readPubBlob(p); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
}
