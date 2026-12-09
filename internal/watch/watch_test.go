package watch

import (
	"strings"
	"testing"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

type names map[string]string

func (n names) Lookup(hostKey []byte) string { return n[string(hostKey)] }

func newWatcher(old []byte, hosts HostNamer) (*Watcher, *[]notify.Event) {
	var got []notify.Event
	w := &Watcher{
		Legacy: sshkeys.LegacySet{ap.Fingerprint(old): "id_ed25519"},
		Hosts:  hosts,
		Report: func(e notify.Event) { got = append(got, e) },
	}
	return w, &got
}

func TestSignedDescribesHops(t *testing.T) {
	old, jump, dest := tu.FakeKey("ssh-ed25519", 1), tu.FakeKey("ssh-ed25519", 2), tu.FakeKey("ssh-ed25519", 3)
	w, got := newWatcher(old, names{string(jump): "bastion", string(dest): "lb0"})
	w.Signed(old, tu.UserauthData("root"), []ap.SessionBind{{HostKey: jump, Forwarding: true}, {HostKey: dest}})
	if len(*got) != 1 {
		t.Fatalf("%d events", len(*got))
	}
	e := (*got)[0]
	if e.Host != "lb0" || e.User != "root" || len(e.Via) != 1 || e.Via[0] != "bastion" || e.Key != "id_ed25519 (ssh-ed25519)" {
		t.Errorf("%+v", e)
	}
}

func TestSignedIgnoresNewKeys(t *testing.T) {
	w, got := newWatcher(tu.FakeKey("ssh-ed25519", 1), nil)
	w.Signed(tu.FakeKey("ecdsa-sha2-nistp384", 2), tu.UserauthData("root"), nil)
	if len(*got) != 0 {
		t.Errorf("%+v", *got)
	}
}

func TestSignedUnknownHostAndGitSigning(t *testing.T) {
	old := tu.FakeKey("ssh-ed25519", 1)
	w, got := newWatcher(old, nil)
	w.Signed(old, tu.UserauthData("root"), []ap.SessionBind{{HostKey: tu.FakeKey("ssh-ed25519", 9)}})
	git := tu.Concat([]byte("SSHSIG"), tu.Str([]byte("git")))
	w.Signed(old, git, nil)
	if len(*got) != 2 || !strings.HasPrefix((*got)[0].Host, "host key ") || (*got)[1].Purpose != "signing for git" {
		t.Errorf("%+v", *got)
	}
}
