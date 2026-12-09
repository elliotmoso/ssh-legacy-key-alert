package cli

import (
	"flag"
	"os"
	"path/filepath"
	"time"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/daemon"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/service"
)

// cmdRun is what the LaunchAgent starts: it serves the alert socket and loads
// the keys (new ones first) into the agent that holds them.
func cmdRun(args []string) error {
	p, err := service.DefaultPaths()
	if err != nil {
		return err
	}
	fl := flag.NewFlagSet("run", flag.ContinueOnError)
	listen := fl.String("listen", p.Socket(), "socket to listen on")
	standalone := fl.Bool("standalone", false, "be the ssh-agent instead of fronting the macOS one")
	upstream := fl.String("upstream", os.Getenv("SSH_AUTH_SOCK"), "socket of the real ssh-agent (proxy mode)")
	newKeys := fl.String("new", "", "comma-separated private keys to load into the agent first")
	legacy := fl.String("legacy", "", "comma-separated legacy private keys: loaded, and alerted on")
	known := fl.String("known-hosts", filepath.Join(p.Home, ".ssh", "known_hosts"), "known_hosts file used to name servers")
	logPath := fl.String("log", p.Log(), "usage log (JSON, one line per use)")
	quiet := fl.Duration("quiet", time.Minute, "do not repeat the same alert within this time")
	noLoad := fl.Bool("no-load", false, "do not load keys into the agent")
	if err := fl.Parse(args); err != nil {
		return err
	}
	legacyKeys := keyList(*legacy)
	var load []string
	if !*noLoad {
		load = append(keyList(*newKeys), legacyKeys...)
	}
	return daemon.Run(daemon.Config{Listen: *listen, Standalone: *standalone, Upstream: *upstream,
		Load: load, Legacy: legacyKeys, KnownHosts: *known, LogPath: *logPath, Quiet: *quiet})
}
