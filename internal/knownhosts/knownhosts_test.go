package knownhosts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

func TestParse(t *testing.T) {
	a, b, c := tu.FakeKey("ssh-ed25519", 1), tu.FakeKey("ssh-ed25519", 2), tu.FakeKey("ssh-ed25519", 3)
	text := strings.Join([]string{
		"# comment",
		tu.KHLine("10.0.0.5,web1.example.com", a),
		tu.KHLine("[git.example.com]:2222", b),
		tu.KHLine("|1|abc=|def=", c),
		"@cert-authority *.example.com " + tu.KHLine("", c)[1:],
		"",
	}, "\n")
	idx, err := Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if got := bestName(idx[tu.B64(a)]); got != "web1.example.com" {
		t.Errorf("a: %q", got)
	}
	if got := bestName(idx[tu.B64(b)]); got != "git.example.com:2222" {
		t.Errorf("b: %q", got)
	}
	if names, ok := idx[tu.B64(c)]; ok {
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

func TestLookupReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	key := tu.FakeKey("ssh-ed25519", 1)
	write := func(name string, when time.Time) {
		if err := os.WriteFile(path, []byte(tu.KHLine(name, key)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	write("before", time.Unix(1000, 0))
	h := New(path)
	if got := h.Lookup(key); got != "before" {
		t.Errorf("before: %q", got)
	}
	write("after", time.Unix(2000, 0))
	if got := h.Lookup(key); got != "after" {
		t.Errorf("after: %q", got)
	}
	if got := New(filepath.Join(dir, "missing")).Lookup(key); got != "" {
		t.Errorf("missing file: %q", got)
	}
}
