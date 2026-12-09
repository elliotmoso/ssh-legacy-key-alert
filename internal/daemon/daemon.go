// Package daemon runs the alert socket: it opens it safely, wires the proxy
// to the log and the notifications, and serves until it is told to stop.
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
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
)

const shutdownGrace = 5 * time.Second

type Config struct {
	Listen     string // the alert socket
	Upstream   string // the real agent
	Legacy     []string
	KnownHosts string
	LogPath    string
	Quiet      time.Duration
}

// Agent is everything Setup prepares, ready to serve.
type Agent struct {
	Proxy    *proxy.Proxy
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
	log.Printf("listening on %s, forwarding to %s, watching %d legacy keys", cfg.Listen, cfg.Upstream, len(a.Proxy.Legacy))
	err = a.Proxy.Serve(a.Listener)
	// Signatures in progress (a confirmation, a security-key touch) may finish.
	if !a.Proxy.Wait(shutdownGrace) {
		log.Printf("connections still open after %v; closing them", shutdownGrace)
	}
	return err
}

// Setup validates the configuration and gets everything ready, without serving.
func Setup(cfg Config) (*Agent, error) {
	if cfg.Upstream == "" {
		return nil, errors.New("no real agent: set -upstream or SSH_AUTH_SOCK")
	}
	if filepath.Clean(cfg.Upstream) == filepath.Clean(cfg.Listen) {
		return nil, errors.New("-upstream is this same socket: that would be a loop")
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
	if SameFile(cfg.Upstream, cfg.Listen) {
		l.Close()
		logFile.Close()
		return nil, errors.New("-upstream leads to this same socket: that would be a loop")
	}
	n := notify.New(logFile, cfg.Quiet)
	p := &proxy.Proxy{Upstream: cfg.Upstream, Legacy: legacy, Hosts: knownhosts.New(cfg.KnownHosts), Report: n.Report}
	return &Agent{Proxy: p, Listener: l, LogFile: logFile}, nil
}
