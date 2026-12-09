// Package daemon runs the alert socket: it opens it safely, loads the keys,
// wires the agent (proxy or standalone) to the log and the notifications,
// and serves until it is told to stop.
package daemon

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/knownhosts"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/proxy"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sockserve"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/standalone"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/watch"
)

const shutdownGrace = 5 * time.Second

type Config struct {
	Listen     string // the alert socket
	Standalone bool   // be the agent instead of fronting another one
	Upstream   string // the real agent, in proxy mode
	Load       []string
	Legacy     []string
	KnownHosts string
	LogPath    string
	Quiet      time.Duration
}

// Agent is everything Setup prepares, ready to serve.
type Agent struct {
	Server   *sockserve.Server
	Watcher  *watch.Watcher
	Listener net.Listener
	LogFile  *os.File
}

// Run serves until SIGINT or SIGTERM.
func Run(cfg Config) error {
	// The signal is registered before the socket opens, so a stop request that
	// arrives right at start-up shuts the agent down cleanly.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)
	a, err := Setup(cfg)
	if err != nil {
		return err
	}
	defer a.LogFile.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			a.Listener.Close()
		case <-done:
		}
	}()
	mode := "forwarding to " + cfg.Upstream
	if cfg.Standalone {
		mode = "standalone"
	}
	log.Printf("listening on %s, %s, watching %d legacy keys", cfg.Listen, mode, len(a.Watcher.Legacy))
	served := make(chan error, 1)
	go func() { served <- a.Server.Serve(a.Listener) }()
	// In standalone mode the keys go into this agent, so load them once it serves.
	LoadKeys(loadTarget(cfg), cfg.Load)
	err = <-served
	// Signatures in progress (a confirmation, a security-key touch) may finish.
	if !a.Server.Wait(shutdownGrace) {
		log.Printf("connections still open after %v; closing them", shutdownGrace)
	}
	return err
}

func loadTarget(cfg Config) string {
	if cfg.Standalone {
		return cfg.Listen
	}
	return cfg.Upstream
}

// Setup validates the configuration and gets everything ready, without serving.
func Setup(cfg Config) (*Agent, error) {
	if !cfg.Standalone {
		if cfg.Upstream == "" {
			return nil, errors.New("no real agent: set -upstream or SSH_AUTH_SOCK, or use -standalone")
		}
		if filepath.Clean(cfg.Upstream) == filepath.Clean(cfg.Listen) {
			return nil, errors.New("-upstream is this same socket: that would be a loop")
		}
	}
	legacy, err := sshkeys.LoadLegacy(cfg.Legacy)
	if err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(cfg.LogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("log: %w", err)
	}
	l, err := ListenUnix(cfg.Listen)
	if err != nil {
		logFile.Close()
		return nil, err
	}
	if !cfg.Standalone && SameFile(cfg.Upstream, cfg.Listen) {
		l.Close()
		logFile.Close()
		return nil, errors.New("-upstream leads to this same socket: that would be a loop")
	}
	w := &watch.Watcher{Legacy: legacy, Hosts: knownhosts.New(cfg.KnownHosts), Report: notify.New(logFile, cfg.Quiet).Report}
	handle := (&proxy.Proxy{Upstream: cfg.Upstream, Watch: w}).Handle
	if cfg.Standalone {
		handle = standalone.New(w).Handle
	}
	return &Agent{Server: &sockserve.Server{Handle: handle}, Watcher: w, Listener: l, LogFile: logFile}, nil
}
