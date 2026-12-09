// Package sockserve accepts connections on the agent socket, checks that each
// client runs as this user, and hands it to a handler in its own goroutine.
package sockserve

import (
	"errors"
	"log"
	"net"
	"sync"
	"time"
)

type Server struct {
	Handle func(net.Conn) // must not close the connection; Serve does

	wg sync.WaitGroup
}

// Serve accepts connections until the listener is closed. An accept error
// (for example, too many open files) does not bring the agent down: it retries.
func (s *Server) Serve(l net.Listener) error {
	backoff := 5 * time.Millisecond
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("accept: %v (retrying in %v)", err, backoff)
			time.Sleep(backoff)
			backoff = min(backoff*2, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer c.Close()
			if err := peerIsMe(c); err != nil {
				log.Printf("connection refused: %v", err)
				return
			}
			s.Handle(c)
		}()
	}
}

// Wait waits for open connections for at most timeout; false if some remain.
// Call it only after Serve has returned: it must not run while Serve can
// still accept new connections.
func (s *Server) Wait(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}
