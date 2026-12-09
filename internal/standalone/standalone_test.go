package standalone

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sockserve"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/watch"
)

type names map[string]string

func (n names) Lookup(hostKey []byte) string { return n[string(hostKey)] }

type keys struct {
	legacy    ed25519.PrivateKey
	legacyPub ssh.PublicKey
	freshKey  *ecdsa.PrivateKey
}

func newKeys(t *testing.T) keys {
	t.Helper()
	_, legacy, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(legacy.Public())
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keys{legacy: legacy, legacyPub: pub, freshKey: fresh}
}

type hostKey struct {
	signer ssh.Signer
	name   string
}

func newHost(t *testing.T, name string) hostKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return hostKey{signer: s, name: name}
}

// bind builds session-bind contents the way an ssh client does: the server
// signs the session identifier with its host key. signer lets a test forge it.
func (h hostKey) bind(t *testing.T, signer ssh.Signer, forwarding bool) []byte {
	t.Helper()
	sid := []byte("session-" + h.name)
	sig, err := signer.Sign(rand.Reader, sid)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		HostKey   []byte
		SessionID []byte
		Signature []byte
		Forward   bool
	}{h.signer.PublicKey().Marshal(), sid, ssh.Marshal(sig), forwarding})
}

// start serves a standalone agent and returns a client and the events.
func start(t *testing.T, k keys, hosts names) (agent.ExtendedAgent, chan notify.Event) {
	t.Helper()
	sock := filepath.Join(tu.ShortDir(t), "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	events := make(chan notify.Event, 10)
	w := &watch.Watcher{
		Legacy: sshkeys.LegacySet{ap.Fingerprint(k.legacyPub.Marshal()): "id_ed25519"},
		Hosts:  hosts,
		Report: func(e notify.Event) { events <- e },
	}
	go (&sockserve.Server{Handle: New(w).Handle}).Serve(l)
	c := tu.Dial(t, sock)
	client := agent.NewClient(c)
	for _, key := range []any{k.legacy, k.freshKey} {
		if err := client.Add(agent.AddedKey{PrivateKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	return client, events
}

func waitEvent(t *testing.T, events chan notify.Event) notify.Event {
	t.Helper()
	select {
	case e := <-events:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
		return notify.Event{}
	}
}

func TestSignsAndReportsLegacyUse(t *testing.T) {
	k := newKeys(t)
	jump, dest := newHost(t, "bastion"), newHost(t, "web1")
	client, events := start(t, k, names{
		string(jump.signer.PublicKey().Marshal()): "bastion",
		string(dest.signer.PublicKey().Marshal()): "web1",
	})
	if _, err := client.Extension(ap.SessionBindName, jump.bind(t, jump.signer, true)); err != nil {
		t.Fatalf("valid forwarding bind refused: %v", err)
	}
	if _, err := client.Extension(ap.SessionBindName, dest.bind(t, dest.signer, false)); err != nil {
		t.Fatalf("valid bind refused: %v", err)
	}
	data := tu.UserauthData("deploy")
	sig, err := client.Sign(k.legacyPub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.legacyPub.Verify(data, sig); err != nil {
		t.Errorf("the agent's signature does not verify: %v", err)
	}
	e := waitEvent(t, events)
	if e.Host != "web1" || e.User != "deploy" || len(e.Via) != 1 || e.Via[0] != "bastion" {
		t.Errorf("%+v", e)
	}
}

func TestNewKeyDoesNotAlert(t *testing.T) {
	k := newKeys(t)
	client, events := start(t, k, nil)
	pub, err := ssh.NewPublicKey(&k.freshKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(pub, []byte("data")); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-events:
		t.Errorf("unexpected alert %+v", e)
	case <-time.After(200 * time.Millisecond):
	}
}

// A server holding a forwarded agent cannot claim to be another server: the
// signature must come from the host key it presents.
func TestRejectsForgedBind(t *testing.T) {
	k := newKeys(t)
	bank, evil := newHost(t, "bank"), newHost(t, "evil")
	client, events := start(t, k, names{string(bank.signer.PublicKey().Marshal()): "bank"})
	if _, err := client.Extension(ap.SessionBindName, bank.bind(t, evil.signer, false)); err == nil {
		t.Fatal("accepted a bind signed by the wrong key")
	}
	if _, err := client.Sign(k.legacyPub, tu.UserauthData("root")); err != nil {
		t.Fatal(err)
	}
	if e := waitEvent(t, events); e.Host != "" {
		t.Errorf("used a forged destination: %+v", e)
	}
}

func TestRejectsBindAfterAuthBind(t *testing.T) {
	k := newKeys(t)
	a, b := newHost(t, "a"), newHost(t, "b")
	client, _ := start(t, k, nil)
	if _, err := client.Extension(ap.SessionBindName, a.bind(t, a.signer, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Extension(ap.SessionBindName, b.bind(t, b.signer, false)); err == nil {
		t.Error("accepted a second bind after binding for authentication")
	}
}

func TestLimitsBinds(t *testing.T) {
	s := &session{Agent: &Agent{}}
	h := newHost(t, "hop")
	for i := 0; i < watch.MaxBinds; i++ {
		b, _ := ap.ParseSessionBindContents(h.bind(t, h.signer, true))
		if err := s.acceptBind(*b); err != nil {
			t.Fatalf("bind %d: %v", i, err)
		}
	}
	b, _ := ap.ParseSessionBindContents(h.bind(t, h.signer, true))
	if err := s.acceptBind(*b); err != errTooManyBinds {
		t.Errorf("%v", err)
	}
}

func TestCertificateOfLegacyKeyAlerts(t *testing.T) {
	k := newKeys(t)
	ca := newHost(t, "ca")
	cert := &ssh.Certificate{Key: k.legacyPub, CertType: ssh.UserCert, ValidPrincipals: []string{"root"},
		ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca.signer); err != nil {
		t.Fatal(err)
	}
	client, events := start(t, k, nil)
	if err := client.Add(agent.AddedKey{PrivateKey: k.legacy, Certificate: cert}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(cert, tu.UserauthData("root")); err != nil {
		t.Fatal(err)
	}
	if e := waitEvent(t, events); e.User != "root" {
		t.Errorf("%+v", e)
	}
}

func TestOtherExtensionsUnsupported(t *testing.T) {
	client, _ := start(t, newKeys(t), nil)
	if _, err := client.Extension("query", nil); err == nil {
		t.Error("accepted an unknown extension")
	}
	if _, err := client.Extension(ap.SessionBindName, []byte{1, 2}); err == nil {
		t.Error("accepted a malformed session-bind")
	}
}

func TestKeyringOperations(t *testing.T) {
	k := newKeys(t)
	client, _ := start(t, k, nil)
	list, err := client.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("%d keys, %v", len(list), err)
	}
	if err := client.Lock([]byte("pw")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(k.legacyPub, []byte("x")); err == nil {
		t.Error("signed while locked")
	}
	if err := client.Unlock([]byte("pw")); err != nil {
		t.Fatal(err)
	}
	if err := client.Remove(k.legacyPub); err != nil {
		t.Fatal(err)
	}
	if err := client.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	if list, _ := client.List(); len(list) != 0 {
		t.Errorf("%d keys left", len(list))
	}
	s := &session{Agent: New(&watch.Watcher{})}
	if signers, err := s.Signers(); err != nil || len(signers) != 0 {
		t.Errorf("%v %v", signers, err)
	}
}
