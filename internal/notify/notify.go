// Package notify logs each use of a legacy key and shows desktop
// notifications, at most once per use within a quiet window.
package notify

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"
)

// Event is one signature made with a legacy key.
type Event struct {
	Time        time.Time `json:"time"`
	Key         string    `json:"key"`
	Fingerprint string    `json:"fingerprint"`
	User        string    `json:"user,omitempty"`
	Host        string    `json:"host,omitempty"`
	Via         []string  `json:"via,omitempty"`
	Purpose     string    `json:"purpose,omitempty"`
}

const notificationTitle = "Legacy SSH key in use"

// Destination is where the key was used: "user@host", or the purpose of a
// file signature.
func (e Event) Destination() string {
	if e.Purpose != "" {
		return e.Purpose
	}
	dest := e.Host
	if dest == "" {
		dest = "unknown server"
	}
	if e.User != "" {
		dest = e.User + "@" + dest
	}
	return dest
}

// Summary is the title and text of the notification.
func (e Event) Summary() (title, msg string) {
	msg = fmt.Sprintf("%s → %s", e.Key, e.Destination())
	if len(e.Via) > 0 {
		msg += " (forwarded from " + strings.Join(e.Via, " → ") + ")"
	}
	return notificationTitle, msg
}

const (
	maxRemembered    = 256
	maxNotifications = 3
)

// Notifier logs every use and decides whether to show a notification.
type Notifier struct {
	mu      sync.Mutex
	log     io.Writer
	window  time.Duration
	last    map[string]time.Time
	desktop func(title, msg string) error
	slots   chan struct{} // notifications on screen at the same time
}

// New writes one JSON line per use to log and shows the same use at most
// once per window.
func New(log io.Writer, window time.Duration) *Notifier {
	return &Notifier{log: log, window: window, last: map[string]time.Time{}, desktop: desktopNotify,
		slots: make(chan struct{}, maxNotifications)}
}

// forget drops expired entries so memory stays bounded: with agent
// forwarding, a remote server chooses the user name in the request.
func (n *Notifier) forget(now time.Time) {
	if len(n.last) < maxRemembered {
		return
	}
	for k, t := range n.last {
		if now.Sub(t) >= n.window {
			delete(n.last, k)
		}
	}
}

// Record logs the event and says whether a notification is due.
func (n *Notifier) Record(e Event) (title, msg string, show bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if line, err := json.Marshal(e); err != nil {
		log.Printf("log: %v", err)
	} else if _, err := n.log.Write(append(line, '\n')); err != nil {
		log.Printf("log: %v", err)
	}
	n.forget(e.Time)
	key := strings.Join([]string{e.Key, e.Destination(), strings.Join(e.Via, ">")}, "|")
	if t, ok := n.last[key]; ok && e.Time.Sub(t) < n.window {
		return "", "", false
	}
	n.last[key] = e.Time
	title, msg = e.Summary()
	return title, msg, true
}

// Report logs the event and, when due, shows a notification without
// delaying the signature.
func (n *Notifier) Report(e Event) {
	title, msg, show := n.Record(e)
	if !show {
		return
	}
	select {
	case n.slots <- struct{}{}:
	default:
		log.Printf("too many notifications at once; logged only: %s", msg)
		return
	}
	go func() {
		defer func() { <-n.slots }()
		if err := n.desktop(title, msg); err != nil {
			log.Printf("notification: %v", err)
		}
	}()
}
