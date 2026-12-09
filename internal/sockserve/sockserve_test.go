package sockserve

import (
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	tu "github.com/elliotmoso/ssh-legacy-key-alert/internal/testutil"
)

// flakyListener fails twice before accepting.
type flakyListener struct {
	net.Listener
	fails atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails.Add(1) <= 2 {
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	sock := filepath.Join(tu.ShortDir(t), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, sock
}

func TestServeSurvivesAcceptErrors(t *testing.T) {
	l, sock := listen(t)
	handled := make(chan struct{}, 1)
	s := &Server{Handle: func(net.Conn) { handled <- struct{}{} }}
	go s.Serve(&flakyListener{Listener: l})
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-handled:
	case <-time.After(2 * time.Second):
		t.Fatal("connection not handled after accept errors")
	}
}

func TestServeReturnsWhenClosed(t *testing.T) {
	l, _ := listen(t)
	s := &Server{Handle: func(net.Conn) {}}
	done := make(chan error, 1)
	go func() { done <- s.Serve(l) }()
	l.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestWaitForOpenConnections(t *testing.T) {
	l, sock := listen(t)
	release := make(chan struct{})
	started := make(chan struct{})
	s := &Server{Handle: func(net.Conn) { close(started); <-release }}
	served := make(chan error, 1)
	go func() { served <- s.Serve(l) }()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-started
	l.Close() // as daemon.Run does: stop accepting, then wait
	<-served
	if s.Wait(50 * time.Millisecond) {
		t.Error("Wait returned while a handler was running")
	}
	close(release)
	if !s.Wait(2 * time.Second) {
		t.Error("Wait did not return after the handler finished")
	}
}
