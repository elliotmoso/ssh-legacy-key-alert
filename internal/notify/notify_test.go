package notify

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecordDedupes(t *testing.T) {
	var log bytes.Buffer
	n := New(&log, time.Minute)
	first := Event{Time: time.Unix(0, 0), Key: "id_rsa (ssh-rsa)", User: "root", Host: "web1"}
	if _, _, show := n.Record(first); !show {
		t.Error("first use should alert")
	}
	again := first
	again.Time = first.Time.Add(30 * time.Second)
	if _, _, show := n.Record(again); show {
		t.Error("alerted again inside the window")
	}
	later := first
	later.Time = first.Time.Add(2 * time.Minute)
	if _, _, show := n.Record(later); !show {
		t.Error("no alert after the window")
	}
	if lines := strings.Count(log.String(), "\n"); lines != 3 {
		t.Errorf("log has %d lines, want 3", lines)
	}
}

func TestReportShowsNotification(t *testing.T) {
	var log bytes.Buffer
	n := New(&log, time.Minute)
	shown := make(chan string, 2)
	n.desktop = func(title, msg string) error { shown <- title + ": " + msg; return nil }
	e := Event{Time: time.Now(), Key: "id_rsa (ssh-rsa)", Host: "web1"}
	n.Report(e)
	n.Report(e)
	select {
	case s := <-shown:
		if !strings.Contains(s, "web1") {
			t.Errorf("%q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no notification shown")
	}
	select {
	case s := <-shown:
		t.Errorf("repeated notification: %q", s)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestForgetKeepsMemoryBounded(t *testing.T) {
	var log bytes.Buffer
	n := New(&log, time.Minute)
	start := time.Unix(0, 0)
	for i := 0; i < 3*maxRemembered; i++ {
		n.Record(Event{Time: start.Add(time.Duration(i) * time.Hour), Key: "k", User: strings.Repeat("u", i%50+1) + string(rune('a'+i%26))})
	}
	if len(n.last) > maxRemembered {
		t.Errorf("remembers %d alerts, limit %d", len(n.last), maxRemembered)
	}
}

type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) add() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *counter) get() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func TestReportDropsWhenBusy(t *testing.T) {
	var log bytes.Buffer
	n := New(&log, time.Minute)
	release := make(chan struct{})
	var calls counter
	n.desktop = func(string, string) error { calls.add(); <-release; return nil }
	for i := 0; i < maxNotifications+4; i++ {
		n.Report(Event{Time: time.Now(), Key: "k", Host: string(rune('a' + i))})
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	if c := calls.get(); c != maxNotifications {
		t.Errorf("%d notifications at once, limit %d", c, maxNotifications)
	}
	if lines := strings.Count(log.String(), "\n"); lines != maxNotifications+4 {
		t.Errorf("the log must keep them all: %d", lines)
	}
}

func TestSummary(t *testing.T) {
	_, msg := Event{Key: "id_ed25519 (ssh-ed25519)", User: "ubuntu", Host: "lb0", Via: []string{"bastion"}}.Summary()
	for _, want := range []string{"id_ed25519", "ubuntu@lb0", "bastion"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q missing from %q", want, msg)
		}
	}
	if _, msg := (Event{Key: "k"}).Summary(); !strings.Contains(msg, "unknown") {
		t.Errorf("%q", msg)
	}
	if _, msg := (Event{Key: "k", Purpose: "signing for git"}).Summary(); !strings.Contains(msg, "signing for git") {
		t.Errorf("%q", msg)
	}
}
