package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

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
