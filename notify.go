package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"
)

type event struct {
	Time        time.Time `json:"time"`
	Key         string    `json:"key"`
	Fingerprint string    `json:"fingerprint"`
	User        string    `json:"user,omitempty"`
	Host        string    `json:"host,omitempty"`
	Via         []string  `json:"via,omitempty"`
	Purpose     string    `json:"purpose,omitempty"`
}

const notificationTitle = "Legacy SSH key in use"

func (e event) summary() (title, msg string) {
	if e.Purpose != "" {
		return notificationTitle, fmt.Sprintf("%s → %s", e.Key, e.Purpose)
	}
	dest := e.Host
	if dest == "" {
		dest = "unknown server"
	}
	if e.User != "" {
		dest = e.User + "@" + dest
	}
	msg = fmt.Sprintf("%s → %s", e.Key, dest)
	if len(e.Via) > 0 {
		msg += " (forwarded from " + strings.Join(e.Via, " → ") + ")"
	}
	return notificationTitle, msg
}

const (
	maxRemembered    = 256
	maxNotifications = 3
)

// notifier logs every use and decides whether to show a notification: the
// same use is shown at most once per window, so you are not flooded.
type notifier struct {
	mu      sync.Mutex
	log     io.Writer
	window  time.Duration
	last    map[string]time.Time
	desktop func(title, msg string) error
	slots   chan struct{} // notifications on screen at the same time
}

func newNotifier(log io.Writer, window time.Duration) *notifier {
	return &notifier{log: log, window: window, last: map[string]time.Time{}, desktop: macNotify,
		slots: make(chan struct{}, maxNotifications)}
}

// forget drops expired entries so memory stays bounded: with agent
// forwarding, a remote server chooses the user name in the request.
func (n *notifier) forget(now time.Time) {
	if len(n.last) < maxRemembered {
		return
	}
	for k, t := range n.last {
		if now.Sub(t) >= n.window {
			delete(n.last, k)
		}
	}
}

func (n *notifier) record(e event) (title, msg string, show bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if line, err := json.Marshal(e); err != nil {
		log.Printf("log: %v", err)
	} else if _, err := n.log.Write(append(line, '\n')); err != nil {
		log.Printf("log: %v", err)
	}
	n.forget(e.Time)
	key := strings.Join([]string{e.Key, e.User, e.Host, e.Purpose, strings.Join(e.Via, ">")}, "|")
	if t, ok := n.last[key]; ok && e.Time.Sub(t) < n.window {
		return "", "", false
	}
	n.last[key] = e.Time
	title, msg = e.summary()
	return title, msg, true
}

// report logs the event and, when due, shows a notification without
// delaying the signature.
func (n *notifier) report(e event) {
	title, msg, show := n.record(e)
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
