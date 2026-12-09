package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const shutdownGrace = 5 * time.Second

type config struct {
	listen     string
	upstream   string
	legacy     []string
	knownHosts string
	logPath    string
	quiet      time.Duration
}

// cmdRun is what the LaunchAgent starts: it loads the keys into the real
// agent (new ones first) and then serves the alert socket.
func cmdRun(args []string) error {
	p, err := defaultPaths()
	if err != nil {
		return err
	}
	fl := flag.NewFlagSet("run", flag.ContinueOnError)
	listen := fl.String("listen", p.socket(), "socket to listen on")
	upstream := fl.String("upstream", os.Getenv("SSH_AUTH_SOCK"), "socket of the real ssh-agent")
	newKeys := fl.String("new", "", "comma-separated private keys to load into the agent first")
	legacy := fl.String("legacy", "", "comma-separated legacy private keys: loaded, and alerted on")
	known := fl.String("known-hosts", filepath.Join(p.home, ".ssh", "known_hosts"), "known_hosts file used to name servers")
	logPath := fl.String("log", p.log(), "usage log (JSON, one line per use)")
	quiet := fl.Duration("quiet", time.Minute, "do not repeat the same alert within this time")
	noLoad := fl.Bool("no-load", false, "do not load keys into the agent")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *upstream == "" {
		return errors.New("no real agent: set -upstream or SSH_AUTH_SOCK")
	}
	legacyKeys := splitList(*legacy)
	if !*noLoad {
		loadKeys(*upstream, append(splitList(*newKeys), legacyKeys...))
	}
	return run(config{listen: *listen, upstream: *upstream, legacy: legacyKeys,
		knownHosts: *known, logPath: *logPath, quiet: *quiet})
}

func run(cfg config) error {
	// The signal is registered before the socket opens, so a stop request that
	// arrives right at start-up shuts the agent down cleanly.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)
	a, err := setup(cfg)
	if err != nil {
		return err
	}
	defer a.logFile.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			a.listener.Close()
		case <-done:
		}
	}()
	log.Printf("listening on %s, forwarding to %s, watching %d legacy keys", cfg.listen, cfg.upstream, len(a.proxy.legacy))
	err = a.proxy.serve(a.listener)
	// Signatures in progress (a confirmation, a security-key touch) may finish.
	if !a.proxy.wait(shutdownGrace) {
		log.Printf("connections still open after %v; closing them", shutdownGrace)
	}
	return err
}

type agent struct {
	proxy    *proxy
	listener net.Listener
	logFile  *os.File
}

// setup validates the configuration and gets everything ready, without serving.
func setup(cfg config) (*agent, error) {
	if cfg.upstream == "" {
		return nil, errors.New("no real agent: set -upstream or SSH_AUTH_SOCK")
	}
	if filepath.Clean(cfg.upstream) == filepath.Clean(cfg.listen) {
		return nil, errors.New("-upstream is this same socket: that would be a loop")
	}
	legacy, err := loadLegacy(cfg.legacy)
	if err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(cfg.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("log: %w", err)
	}
	l, err := listenUnix(cfg.listen)
	if err != nil {
		logFile.Close()
		return nil, err
	}
	if sameFile(cfg.upstream, cfg.listen) {
		l.Close()
		logFile.Close()
		return nil, errors.New("-upstream leads to this same socket: that would be a loop")
	}
	n := newNotifier(logFile, cfg.quiet)
	p := &proxy{upstream: cfg.upstream, legacy: legacy, hosts: newKnownHosts(cfg.knownHosts), report: n.report}
	return &agent{proxy: p, listener: l, logFile: logFile}, nil
}

// listenUnix opens the socket for this user only.
func listenUnix(path string) (net.Listener, error) {
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	old := syscall.Umask(0o077)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	return l, err
}

// removeStaleSocket deletes a socket left by a previous run that no longer
// answers. It never deletes anything else, nor a socket that is still alive.
func removeStaleSocket(path string) error {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket: leaving it alone", path)
	}
	c, err := net.Dial("unix", path)
	if err == nil {
		c.Close()
		return fmt.Errorf("an agent is already listening on %s", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%s: %w", path, err)
	}
	return os.Remove(path)
}

// sameFile catches the loop even when the paths differ (symlinks, /var and /private/var).
func sameFile(a, b string) bool {
	sa, errA := os.Stat(a)
	sb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(sa, sb)
}
