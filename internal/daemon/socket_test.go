package daemon

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

func TestListenUnixRefusesLiveSocket(t *testing.T) {
	path := filepath.Join(tu.ShortDir(t), "a.sock")
	l, err := ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := ListenUnix(path); err == nil {
		t.Error("opened a socket that is in use")
	}
}

func TestListenUnixRefusesRegularFile(t *testing.T) {
	path := filepath.Join(tu.ShortDir(t), "known_hosts")
	if err := os.WriteFile(path, []byte("important"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(path); err == nil {
		t.Error("started on top of a regular file")
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "important" {
		t.Errorf("touched the file: %q %v", raw, err)
	}
}

func TestListenUnixReplacesStaleAndIsPrivate(t *testing.T) {
	path := filepath.Join(tu.ShortDir(t), "a.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close() // leaves the socket file behind, with nobody listening
	l, err := ListenUnix(path)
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
