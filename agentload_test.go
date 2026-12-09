package main

import (
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type sshAddCalls struct {
	mu    sync.Mutex
	calls []string
}

func fakeSSHAdd(t *testing.T) *sshAddCalls {
	t.Helper()
	rec := &sshAddCalls{}
	orig := runSSHAdd
	runSSHAdd = func(sock string, args ...string) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.calls = append(rec.calls, sock+" "+strings.Join(args, " "))
		return nil
	}
	t.Cleanup(func() { runSSHAdd = orig })
	return rec
}

func TestLoadKeysInOrderAndDropsExpiredCert(t *testing.T) {
	dir := t.TempDir()
	ca := genKey(t, dir, "ca", "-t", "ed25519")
	newKey := genKey(t, dir, "id_ecdsa", "-t", "ecdsa", "-b", "384")
	old := genKey(t, dir, "id_ed25519", "-t", "ed25519")
	cert := signCert(t, ca, old, "-V", "-2d:-1d")
	rec := fakeSSHAdd(t)

	loadKeys("/s.sock", []string{newKey, old})
	want := []string{
		"/s.sock -q --apple-use-keychain " + newKey,
		"/s.sock -q --apple-use-keychain " + old,
		"/s.sock -q -d " + cert,
	}
	if !reflect.DeepEqual(rec.calls, want) {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(rec.calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestDropExpiredCertKeepsValidOne(t *testing.T) {
	dir := t.TempDir()
	key := genKey(t, dir, "id_ed25519", "-t", "ed25519")
	signCert(t, genKey(t, dir, "ca", "-t", "ed25519"), key, "-V", "-1d:+1d")
	rec := fakeSSHAdd(t)
	dropExpiredCert("/s.sock", key, time.Now())
	dropExpiredCert("/s.sock", filepath.Join(dir, "no-cert"), time.Now())
	if len(rec.calls) != 0 {
		t.Errorf("removed a valid certificate: %v", rec.calls)
	}
}

func TestSplitList(t *testing.T) {
	if got := splitList(" a, ,b,"); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("%q", got)
	}
	if got := splitList(""); got != nil {
		t.Errorf("%q", got)
	}
}
