// Package standalone is an SSH agent of its own: it keeps the keys in memory
// and signs with them, so the macOS ssh-agent is not involved at all. It is
// built on the keyring of golang.org/x/crypto/ssh/agent and adds what that
// keyring lacks: session-bind, verified the way OpenSSH's ssh-agent does.
package standalone

import (
	"errors"
	"io"
	"log"
	"net"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/watch"
)

// Agent holds the keys shared by every connection.
type Agent struct {
	keys  agent.ExtendedAgent
	watch *watch.Watcher
}

func New(w *watch.Watcher) *Agent {
	return &Agent{keys: agent.NewKeyring().(agent.ExtendedAgent), watch: w}
}

// Handle serves one client until it disconnects.
func (a *Agent) Handle(c net.Conn) {
	if err := agent.ServeAgent(&session{Agent: a}, c); err != nil && !errors.Is(err, io.EOF) {
		log.Printf("agent connection: %v", err)
	}
}

// session is one client connection: it remembers the hosts that connection
// is bound to and otherwise delegates to the shared keyring.
type session struct {
	*Agent
	binds []ap.SessionBind
}

var (
	errTooManyBinds = errors.New("too many session-binds on this connection")
	errBoundForAuth = errors.New("connection already bound for authentication")
)

func (s *session) List() ([]*agent.Key, error)    { return s.keys.List() }
func (s *session) Add(key agent.AddedKey) error   { return s.keys.Add(key) }
func (s *session) Remove(key ssh.PublicKey) error { return s.keys.Remove(key) }
func (s *session) RemoveAll() error               { return s.keys.RemoveAll() }
func (s *session) Lock(passphrase []byte) error   { return s.keys.Lock(passphrase) }
func (s *session) Unlock(passphrase []byte) error { return s.keys.Unlock(passphrase) }
func (s *session) Signers() ([]ssh.Signer, error) { return s.keys.Signers() }
func (s *session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(key, data, 0)
}

// SignWithFlags signs with the keyring and then tells the watcher.
func (s *session) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	sig, err := s.keys.SignWithFlags(key, data, flags)
	if err == nil {
		s.watch.Signed(key.Marshal(), data, s.binds)
	}
	return sig, err
}

// Extension handles session-bind and refuses every other extension.
func (s *session) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType != ap.SessionBindName {
		return nil, agent.ErrExtensionUnsupported
	}
	b, err := ap.ParseSessionBindContents(contents)
	if err != nil {
		return nil, err
	}
	if err := s.acceptBind(*b); err != nil {
		log.Printf("session-bind refused: %v", err)
		return nil, err
	}
	return nil, nil
}

// acceptBind applies the rules of OpenSSH's ssh-agent: the server's signature
// must verify, a connection holds at most watch.MaxBinds binds, and once it is
// bound for authentication (not forwarding) it cannot be bound again.
func (s *session) acceptBind(b ap.SessionBind) error {
	if err := verifyBind(b); err != nil {
		return err
	}
	if len(s.binds) >= watch.MaxBinds {
		return errTooManyBinds
	}
	if n := len(s.binds); n > 0 && !s.binds[n-1].Forwarding {
		return errBoundForAuth
	}
	s.binds = append(s.binds, b)
	return nil
}

// verifyBind checks that the host key signed the session identifier, so a
// server holding a forwarded agent cannot claim to be another server.
func verifyBind(b ap.SessionBind) error {
	hostKey, err := ssh.ParsePublicKey(b.HostKey)
	if err != nil {
		return err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(b.Signature, &sig); err != nil {
		return err
	}
	return hostKey.Verify(b.SessionID, &sig)
}
