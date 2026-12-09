package daemon

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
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

// LoadKeys adds the keys to the agent at sock, in order. ssh tries the agent
// keys listed in IdentityFile before any other agent key, so the new keys,
// which stay in IdentityFile, are offered before the legacy ones.
//
// Types the macOS ssh-add handles go through it (so Keychain passphrases
// work); others, such as post-quantum keys, are read here and added directly.
func LoadKeys(sock string, keys []string) {
	for _, k := range keys {
		info, err := sshkeys.ReadKeyInfo(k)
		if err != nil {
			log.Printf("could not load %s: %v", k, err)
			continue
		}
		if !sshkeys.MacOSCanHold(info.Type) {
			if err := addDirect(sock, k); err != nil {
				log.Printf("could not load %s: %v", k, err)
			}
			continue
		}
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
	blob, err := sshkeys.ReadPubBlob(certPath)
	if err != nil {
		return // no certificate
	}
	before, err := agentproto.CertValidBefore(blob)
	if err != nil || before >= uint64(now.Unix()) {
		return
	}
	if err := runSSHAdd(sock, "-q", "-d", certPath); err != nil {
		log.Printf("could not remove expired certificate %s: %v", certPath, err)
		return
	}
	log.Printf("removed expired certificate %s from the agent", certPath)
}
