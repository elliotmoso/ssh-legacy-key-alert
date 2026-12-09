package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func sshString(b []byte) []byte { return encodeString(b) }

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func b64(key []byte) string { return base64.StdEncoding.EncodeToString(key) }

func fakeKey(kind string, fill byte) []byte {
	return concat(sshString([]byte(kind)), sshString(bytes.Repeat([]byte{fill}, 32)))
}

func userauthData(user string) []byte {
	return concat(sshString([]byte("session")), []byte{msgUserauthRequest}, sshString([]byte(user)),
		sshString([]byte("ssh-connection")), sshString([]byte("publickey")))
}

func signMsg(key, data []byte) []byte {
	return concat([]byte{msgSignRequest}, sshString(key), sshString(data), []byte{0, 0, 0, 0})
}

func bindMsg(hostKey []byte, forwarding bool) []byte {
	flag := byte(0)
	if forwarding {
		flag = 1
	}
	return concat([]byte{msgExtension}, sshString([]byte(sessionBindName)), sshString(hostKey),
		sshString([]byte("id")), sshString([]byte("signature")), []byte{flag})
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, []byte{11}); err != nil {
		t.Fatal(err)
	}
	got, err := readFrame(&buf)
	if err != nil || !bytes.Equal(got, []byte{11}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestReadFrameRejectsBadSizes(t *testing.T) {
	for _, n := range []uint32{0, maxFrame + 1} {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint32(hdr, n)
		if _, err := readFrame(bytes.NewReader(hdr)); err == nil {
			t.Errorf("size %d accepted", n)
		}
	}
}

func TestParseSignRequest(t *testing.T) {
	key := fakeKey("ssh-ed25519", 1)
	req, err := parseSignRequest(signMsg(key, userauthData("root"))[1:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req.KeyBlob, key) {
		t.Error("key differs")
	}
	if u := userFromSignData(req.Data); u != "root" {
		t.Errorf("user %q", u)
	}
	if k := keyType(key); k != "ssh-ed25519" {
		t.Errorf("type %q", k)
	}
}

func TestParseSignRequestTruncated(t *testing.T) {
	msg := signMsg(fakeKey("ssh-rsa", 2), []byte("x"))
	if _, err := parseSignRequest(msg[1:10]); err == nil {
		t.Error("accepted a truncated message")
	}
}

func TestUserFromNonUserauthData(t *testing.T) {
	if u := userFromSignData([]byte("signed commit")); u != "" {
		t.Errorf("user %q", u)
	}
}

func TestParseSessionBind(t *testing.T) {
	host := fakeKey("ssh-ed25519", 9)
	for _, fwd := range []bool{false, true} {
		b, err := parseSessionBind(bindMsg(host, fwd)[1:])
		if err != nil || b == nil {
			t.Fatalf("%v %v", b, err)
		}
		if !bytes.Equal(b.HostKey, host) || b.Forwarding != fwd {
			t.Errorf("bind %+v", b)
		}
	}
}

func TestParseSessionBindOtherExtension(t *testing.T) {
	b, err := parseSessionBind(sshString([]byte("query")))
	if b != nil || err != nil {
		t.Errorf("%v %v", b, err)
	}
}

func TestSSHSIGNamespace(t *testing.T) {
	if ns, ok := sshsigNamespace(concat([]byte("SSHSIG"), sshString([]byte("git")))); !ok || ns != "git" {
		t.Errorf("%q %v", ns, ok)
	}
	if _, ok := sshsigNamespace(userauthData("root")); ok {
		t.Error("mistook a login for a file signature")
	}
}

func TestFingerprintFormat(t *testing.T) {
	fp := fingerprint(fakeKey("ssh-ed25519", 1))
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) != 50 || strings.HasSuffix(fp, "=") {
		t.Errorf("%q", fp)
	}
}
