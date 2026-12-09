// Package testutil builds SSH agent messages, real keys and a fake agent for
// the tests of the other packages.
package testutil

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
)

func Concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func B64(key []byte) string { return base64.StdEncoding.EncodeToString(key) }

// Str encodes b as an SSH "string".
func Str(b []byte) []byte { return agentproto.EncodeString(b) }

// FakeKey builds a public key blob of the given type with 32 bytes of fill.
func FakeKey(kind string, fill byte) []byte {
	return Concat(Str([]byte(kind)), Str(bytes.Repeat([]byte{fill}, 32)))
}

// UserauthData is the data ssh asks the agent to sign when logging in as user.
func UserauthData(user string) []byte {
	return Concat(Str([]byte("session")), []byte{agentproto.MsgUserauthRequest}, Str([]byte(user)),
		Str([]byte("ssh-connection")), Str([]byte("publickey")))
}

func SignMsg(key, data []byte) []byte {
	return Concat([]byte{agentproto.MsgSignRequest}, Str(key), Str(data), []byte{0, 0, 0, 0})
}

func BindMsg(hostKey []byte, forwarding bool) []byte {
	flag := byte(0)
	if forwarding {
		flag = 1
	}
	return Concat([]byte{agentproto.MsgExtension}, Str([]byte(agentproto.SessionBindName)), Str(hostKey),
		Str([]byte("id")), Str([]byte("signature")), []byte{flag})
}

// KHLine is a known_hosts line for the given names and key.
func KHLine(names string, key []byte) string {
	return names + " " + agentproto.KeyType(key) + " " + B64(key)
}

// WritePub writes key as an OpenSSH public key file and returns its path.
func WritePub(t testing.TB, dir, name string, key []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(agentproto.KeyType(key)+" "+B64(key)+" comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// GenKey creates a real key pair with ssh-keygen, so tests check the real
// formats and not the ones the code assumes. It returns the private key path.
func GenKey(t testing.TB, dir, name string, args ...string) string {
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

// GenPQKey creates a post-quantum (ML-DSA-44 + Ed25519) key pair. It skips the
// test if the ssh-keygen in PATH is older than OpenSSH 10.6.
func GenPQKey(t testing.TB, dir, name string, extra ...string) string {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not available")
	}
	path := filepath.Join(dir, name)
	args := append([]string{"-q", "-t", "mldsa44-ed25519", "-C", "test", "-f", path}, extra...)
	if len(extra) == 0 {
		args = append(args, "-N", "")
	}
	if out, err := exec.Command(keygen, args...).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen cannot make post-quantum keys (needs OpenSSH 10.6+): %s", out)
	}
	return path
}

// SignCert certifies key with the CA key ca and returns the certificate path.
func SignCert(t testing.TB, ca, key string, args ...string) string {
	t.Helper()
	cmd := append([]string{"-q", "-s", ca, "-I", "test", "-n", "root"}, args...)
	cmd = append(cmd, key+".pub")
	if out, err := exec.Command("ssh-keygen", cmd...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", cmd, err, out)
	}
	return key + "-cert.pub"
}

// ShortDir is a temporary directory with a short path: macOS limits socket
// paths to 104 bytes, and t.TempDir paths can be longer.
func ShortDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "slka")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
