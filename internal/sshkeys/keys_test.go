package sshkeys_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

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
		info, err := sshkeys.ReadKeyInfo(tu.GenKey(t, dir, c.name, c.args...))
		if err != nil {
			t.Fatal(err)
		}
		if info.Legacy != c.legacy || info.Desc != c.desc {
			t.Errorf("%s: legacy=%v desc=%q", c.name, info.Legacy, info.Desc)
		}
	}
}

func TestDiscover(t *testing.T) {
	dir := t.TempDir()
	tu.GenKey(t, dir, "id_ed25519", "-t", "ed25519")
	tu.GenKey(t, dir, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	tu.SignCert(t, tu.GenKey(t, dir, "ca", "-t", "ed25519"), filepath.Join(dir, "id_ed25519"))
	tu.GenKey(t, dir, "other", "-t", "ed25519") // not id_*: ignored
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("id_lonely.pub", "ssh-ed25519 AAAA x\n") // public key without its private half: ignored
	pq := tu.Concat(tu.Str([]byte("ssh-mldsa44-ed25519")), tu.Str([]byte("k")))
	write("id_pq.pub", "ssh-mldsa44-ed25519 "+tu.B64(pq)+" x\n")
	write("id_pq", "private")

	keys, skipped, err := sshkeys.Discover(dir, false)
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

func TestPostQuantumKeys(t *testing.T) {
	dir := t.TempDir()
	pq := tu.GenPQKey(t, dir, "id_mldsa44_ed25519")
	tu.GenKey(t, dir, "id_ed25519", "-t", "ed25519")
	tu.GenKey(t, dir, "id_ecdsa", "-t", "ecdsa", "-b", "384") // sorts before id_mldsa…, yet must come after it
	info, err := sshkeys.ReadKeyInfo(pq)
	if err != nil {
		t.Fatal(err)
	}
	if info.Legacy || info.Type != "ssh-mldsa44-ed25519" || !strings.Contains(info.Desc, "post-quantum") {
		t.Errorf("%+v", info)
	}
	keys, skipped, err := sshkeys.Discover(dir, true)
	if err != nil || len(keys) != 3 || keys[0].Path != pq || filepath.Base(keys[1].Path) != "id_ecdsa" || len(skipped) != 0 {
		t.Errorf("standalone: keys %+v skipped %v err %v", keys, skipped, err)
	}
	keys, skipped, err = sshkeys.Discover(dir, false)
	if err != nil || len(keys) != 2 || len(skipped) != 1 || !strings.Contains(skipped[0], "use -standalone") {
		t.Errorf("proxy: keys %+v skipped %v err %v", keys, skipped, err)
	}
	if !sshkeys.CanHold("ssh-mldsa44-ed25519", true) || sshkeys.CanHold("ssh-mldsa44-ed25519", false) || sshkeys.MacOSCanHold("ssh-mldsa44-ed25519") {
		t.Error("wrong support matrix for post-quantum keys")
	}
}

func TestReadPubBlobErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pub")
	if err := os.WriteFile(bad, []byte("one-word\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{bad, filepath.Join(dir, "missing.pub")} {
		if _, err := sshkeys.ReadPubBlob(p); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
}

func TestLoadLegacy(t *testing.T) {
	dir := t.TempDir()
	a, b := tu.FakeKey("ssh-rsa", 4), tu.FakeKey("ssh-ed25519", 5)
	pubA := tu.WritePub(t, dir, "id_rsa.pub", a)
	tu.WritePub(t, dir, "id_ed25519.pub", b)
	// Either the .pub or the private key path is accepted.
	set, err := sshkeys.LoadLegacy([]string{pubA, filepath.Join(dir, "id_ed25519")})
	if err != nil {
		t.Fatal(err)
	}
	if set[ap.Fingerprint(a)] != "id_rsa" || set[ap.Fingerprint(b)] != "id_ed25519" {
		t.Errorf("%v", set)
	}
}

func TestLoadLegacyErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pub")
	if err := os.WriteFile(bad, []byte("one-word\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"empty list": nil,
		"missing":    {filepath.Join(dir, "x.pub")},
		"malformed":  {bad},
	}
	for name, paths := range cases {
		if _, err := sshkeys.LoadLegacy(paths); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
