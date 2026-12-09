package main

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"time"
)

func TestPlainKeyFromRealCertificates(t *testing.T) {
	dir := t.TempDir()
	ca := genKey(t, dir, "ca", "-t", "ed25519")
	for _, kind := range []string{"ed25519", "rsa", "ecdsa"} {
		key := genKey(t, dir, kind, "-t", kind)
		cert, err := readPubBlob(signCert(t, ca, key))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := readPubBlob(key + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(keyType(cert), certSuffix) {
			t.Fatalf("%s: not a certificate: %s", kind, keyType(cert))
		}
		if !bytes.Equal(plainKey(cert), plain) {
			t.Errorf("%s: certified key differs from the .pub", kind)
		}
		if !bytes.Equal(plainKey(plain), plain) {
			t.Errorf("%s: changed a plain key", kind)
		}
	}
}

func TestCertValidBefore(t *testing.T) {
	dir := t.TempDir()
	ca := genKey(t, dir, "ca", "-t", "ed25519")
	expired, err := readPubBlob(signCert(t, ca, genKey(t, dir, "old", "-t", "ed25519"), "-V", "-2d:-1d"))
	if err != nil {
		t.Fatal(err)
	}
	if before, err := certValidBefore(expired); err != nil || before >= uint64(time.Now().Unix()) {
		t.Errorf("expired certificate: %d %v", before, err)
	}
	forever, err := readPubBlob(signCert(t, ca, genKey(t, dir, "new", "-t", "ed25519")))
	if err != nil {
		t.Fatal(err)
	}
	if before, err := certValidBefore(forever); err != nil || before != math.MaxUint64 {
		t.Errorf("certificate without expiry: %d %v", before, err)
	}
	if _, err := certValidBefore(fakeKey("ssh-ed25519", 1)); err == nil {
		t.Error("accepted a plain key")
	}
}
