package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writePub(t *testing.T, dir, name string, key []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(keyType(key)+" "+b64(key)+" comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadLegacy(t *testing.T) {
	dir := t.TempDir()
	a, b := fakeKey("ssh-rsa", 4), fakeKey("ssh-ed25519", 5)
	pubA := writePub(t, dir, "id_rsa.pub", a)
	writePub(t, dir, "id_ed25519.pub", b)
	// Either the .pub or the private key path is accepted.
	set, err := loadLegacy([]string{pubA, filepath.Join(dir, "id_ed25519")})
	if err != nil {
		t.Fatal(err)
	}
	if set[fingerprint(a)] != "id_rsa" || set[fingerprint(b)] != "id_ed25519" {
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
		if _, err := loadLegacy(paths); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
