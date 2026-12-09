package agentproto_test

import (
	"bytes"
	"encoding/base64"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

func pubBlob(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := base64.StdEncoding.DecodeString(strings.Fields(string(raw))[1])
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestPlainKeyFromRealCertificates(t *testing.T) {
	dir := t.TempDir()
	ca := tu.GenKey(t, dir, "ca", "-t", "ed25519")
	for _, kind := range []string{"ed25519", "rsa", "ecdsa"} {
		key := tu.GenKey(t, dir, kind, "-t", kind)
		cert := pubBlob(t, tu.SignCert(t, ca, key))
		plain := pubBlob(t, key+".pub")
		if !strings.HasSuffix(ap.KeyType(cert), ap.CertSuffix) {
			t.Fatalf("%s: not a certificate: %s", kind, ap.KeyType(cert))
		}
		if !bytes.Equal(ap.PlainKey(cert), plain) {
			t.Errorf("%s: certified key differs from the .pub", kind)
		}
		if !bytes.Equal(ap.PlainKey(plain), plain) {
			t.Errorf("%s: changed a plain key", kind)
		}
	}
}

func TestCertValidBefore(t *testing.T) {
	dir := t.TempDir()
	ca := tu.GenKey(t, dir, "ca", "-t", "ed25519")
	expired := pubBlob(t, tu.SignCert(t, ca, tu.GenKey(t, dir, "old", "-t", "ed25519"), "-V", "-2d:-1d"))
	if before, err := ap.CertValidBefore(expired); err != nil || before >= uint64(time.Now().Unix()) {
		t.Errorf("expired certificate: %d %v", before, err)
	}
	forever := pubBlob(t, tu.SignCert(t, ca, tu.GenKey(t, dir, "new", "-t", "ed25519")))
	if before, err := ap.CertValidBefore(forever); err != nil || before != math.MaxUint64 {
		t.Errorf("certificate without expiry: %d %v", before, err)
	}
	if _, err := ap.CertValidBefore(tu.FakeKey("ssh-ed25519", 1)); err == nil {
		t.Error("accepted a plain key")
	}
}
