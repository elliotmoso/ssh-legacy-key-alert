// Package watch decides whether a signature used a legacy key and, if so,
// describes where it was used. Both agent modes (proxy and standalone) use it.
package watch

import (
	"time"

	ap "github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
)

// MaxBinds is the most session-binds kept per connection, the same limit
// ssh-agent applies.
const MaxBinds = 16

// HostNamer turns a host key into a server name ("" if unknown).
type HostNamer interface {
	Lookup(hostKey []byte) string
}

type Watcher struct {
	Legacy sshkeys.LegacySet
	Hosts  HostNamer
	Report func(notify.Event)
}

// Signed is called after the agent has signed data with keyBlob on a
// connection bound to binds. It reports the use if the key is legacy;
// certificates count as the key they certify.
func (w *Watcher) Signed(keyBlob, data []byte, binds []ap.SessionBind) {
	fp := ap.Fingerprint(ap.PlainKey(keyBlob))
	label, ok := w.Legacy[fp]
	if !ok {
		return
	}
	w.Report(w.describe(label, fp, keyBlob, data, binds))
}

// describe builds the event: forwarding binds are the intermediate hops and
// the last non-forwarding bind is the destination server.
func (w *Watcher) describe(label, fp string, keyBlob, data []byte, binds []ap.SessionBind) notify.Event {
	e := notify.Event{
		Time:        time.Now(),
		Key:         label + " (" + ap.KeyType(keyBlob) + ")",
		Fingerprint: fp,
		User:        ap.UserFromSignData(data),
	}
	if ns, ok := ap.SSHSIGNamespace(data); ok {
		e.Purpose = "signing for " + ns
		return e
	}
	for _, b := range binds {
		name := ""
		if w.Hosts != nil {
			name = w.Hosts.Lookup(b.HostKey)
		}
		if name == "" {
			name = "host key " + ap.Fingerprint(b.HostKey)[7:19]
		}
		if b.Forwarding {
			e.Via = append(e.Via, name)
		} else {
			e.Host = name
		}
	}
	return e
}
