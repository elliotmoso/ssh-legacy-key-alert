package daemon

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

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

// addDirect reads an unencrypted private key and adds it to the agent at sock.
func addDirect(sock, key string) error {
	raw, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	priv, err := ssh.ParseRawPrivateKey(raw)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		return fmt.Errorf("it has a passphrase; load it with OpenSSH 10.6 or later: SSH_AUTH_SOCK=%s ssh-add %s", sock, key)
	}
	if err != nil {
		return err
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		return err
	}
	defer c.Close()
	return agent.NewClient(c).Add(agent.AddedKey{PrivateKey: priv, Comment: pubComment(key)})
}

// pubComment is the comment of the key's .pub file, as ssh-add would set it.
func pubComment(key string) string {
	raw, err := os.ReadFile(key + ".pub")
	if err != nil {
		return key
	}
	if fields := strings.Fields(string(raw)); len(fields) > 2 {
		return strings.Join(fields[2:], " ")
	}
	return key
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
