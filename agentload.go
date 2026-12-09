package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// runSSHAdd runs the macOS ssh-add, which can read passphrases from the
// Keychain. It is a variable so tests can replace it.
var runSSHAdd = func(sock string, args ...string) error {
	cmd := exec.Command("/usr/bin/ssh-add", args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock, "SSH_ASKPASS_REQUIRE=never")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// loadKeys adds the keys to the agent in order. ssh tries the agent keys
// listed in IdentityFile before any other agent key, so the new keys, which
// stay in IdentityFile, are offered before the legacy ones.
func loadKeys(sock string, keys []string) {
	for _, k := range keys {
		if err := runSSHAdd(sock, "-q", "--apple-use-keychain", k); err != nil {
			log.Printf("could not load %s: %v", k, err)
			continue
		}
		dropExpiredCert(sock, k, time.Now())
	}
}

// dropExpiredCert removes an expired certificate that ssh-add loaded next to
// a key: it would only waste one authentication attempt on every server.
func dropExpiredCert(sock, key string, now time.Time) {
	certPath := key + "-cert.pub"
	blob, err := readPubBlob(certPath)
	if err != nil {
		return // no certificate
	}
	before, err := certValidBefore(blob)
	if err != nil || before >= uint64(now.Unix()) {
		return
	}
	if err := runSSHAdd(sock, "-q", "-d", certPath); err != nil {
		log.Printf("could not remove expired certificate %s: %v", certPath, err)
		return
	}
	log.Printf("removed expired certificate %s from the agent", certPath)
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
