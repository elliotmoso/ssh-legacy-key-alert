package agentproto_test

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := ap.WriteFrame(&buf, []byte{11}); err != nil {
		t.Fatal(err)
	}
	got, err := ap.ReadFrame(&buf)
	if err != nil || !bytes.Equal(got, []byte{11}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestReadFrameRejectsBadSizes(t *testing.T) {
	for _, n := range []uint32{0, ap.MaxFrame + 1} {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint32(hdr, n)
		if _, err := ap.ReadFrame(bytes.NewReader(hdr)); err == nil {
			t.Errorf("size %d accepted", n)
		}
	}
}

func TestParseSignRequest(t *testing.T) {
	key := tu.FakeKey("ssh-ed25519", 1)
	req, err := ap.ParseSignRequest(tu.SignMsg(key, tu.UserauthData("root"))[1:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req.KeyBlob, key) {
		t.Error("key differs")
	}
	if u := ap.UserFromSignData(req.Data); u != "root" {
		t.Errorf("user %q", u)
	}
	if k := ap.KeyType(key); k != "ssh-ed25519" {
		t.Errorf("type %q", k)
	}
}

func TestParseSignRequestTruncated(t *testing.T) {
	msg := tu.SignMsg(tu.FakeKey("ssh-rsa", 2), []byte("x"))
	if _, err := ap.ParseSignRequest(msg[1:10]); err == nil {
		t.Error("accepted a truncated message")
	}
}

func TestUserFromNonUserauthData(t *testing.T) {
	if u := ap.UserFromSignData([]byte("signed commit")); u != "" {
		t.Errorf("user %q", u)
	}
}

func TestParseSessionBind(t *testing.T) {
	host := tu.FakeKey("ssh-ed25519", 9)
	for _, fwd := range []bool{false, true} {
		b, err := ap.ParseSessionBind(tu.BindMsg(host, fwd)[1:])
		if err != nil || b == nil {
			t.Fatalf("%v %v", b, err)
		}
		if !bytes.Equal(b.HostKey, host) || b.Forwarding != fwd {
			t.Errorf("bind %+v", b)
		}
	}
}

func TestParseSessionBindOtherExtension(t *testing.T) {
	b, err := ap.ParseSessionBind(tu.Str([]byte("query")))
	if b != nil || err != nil {
		t.Errorf("%v %v", b, err)
	}
}

func TestSSHSIGNamespace(t *testing.T) {
	if ns, ok := ap.SSHSIGNamespace(tu.Concat([]byte("SSHSIG"), tu.Str([]byte("git")))); !ok || ns != "git" {
		t.Errorf("%q %v", ns, ok)
	}
	if _, ok := ap.SSHSIGNamespace(tu.UserauthData("root")); ok {
		t.Error("mistook a login for a file signature")
	}
}

func TestFingerprintFormat(t *testing.T) {
	fp := ap.Fingerprint(tu.FakeKey("ssh-ed25519", 1))
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) != 50 || strings.HasSuffix(fp, "=") {
		t.Errorf("%q", fp)
	}
}
