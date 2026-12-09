package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func khLine(names string, key []byte) string {
	return names + " " + keyType(key) + " " + b64(key)
}

func TestParseKnownHosts(t *testing.T) {
	a, b, c := fakeKey("ssh-ed25519", 1), fakeKey("ssh-ed25519", 2), fakeKey("ssh-ed25519", 3)
	text := strings.Join([]string{
		"# comment",
		khLine("10.0.0.5,web1.example.com", a),
		khLine("[git.example.com]:2222", b),
		khLine("|1|abc=|def=", c),
		"@cert-authority *.example.com " + khLine("", c)[1:],
		"",
	}, "\n")
	idx, err := parseKnownHosts(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if got := bestName(idx[b64(a)]); got != "web1.example.com" {
		t.Errorf("a: %q", got)
	}
	if got := bestName(idx[b64(b)]); got != "git.example.com:2222" {
		t.Errorf("b: %q", got)
	}
	if names, ok := idx[b64(c)]; ok {
		t.Errorf("hashed and CA entries should be ignored: %v", names)
	}
}

func TestBestName(t *testing.T) {
	if got := bestName([]string{"10.0.0.1", "192.0.2.4:2222"}); got != "10.0.0.1" {
		t.Errorf("%q", got)
	}
	if got := bestName(nil); got != "" {
		t.Errorf("%q", got)
	}
}

func TestKnownHostsReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	key := fakeKey("ssh-ed25519", 1)
	write := func(name string, when time.Time) {
		if err := os.WriteFile(path, []byte(khLine(name, key)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	write("before", time.Unix(1000, 0))
	kh := newKnownHosts(path)
	if got := kh.lookup(key); got != "before" {
		t.Errorf("before: %q", got)
	}
	write("after", time.Unix(2000, 0))
	if got := kh.lookup(key); got != "after" {
		t.Errorf("after: %q", got)
	}
	if got := newKnownHosts(filepath.Join(dir, "missing")).lookup(key); got != "" {
		t.Errorf("missing file: %q", got)
	}
}
