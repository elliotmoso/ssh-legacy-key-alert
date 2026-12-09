package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	appName = "ssh-legacy-key-alert"
	label   = "io.github.elliotmoso." + appName
)

// paths are the files this program installs, all under the user's home.
type paths struct{ home string }

func defaultPaths() (paths, error) {
	home, err := os.UserHomeDir()
	return paths{home: home}, err
}

func (p paths) binary() string { return filepath.Join(p.home, ".local", "bin", appName) }
func (p paths) plist() string {
	return filepath.Join(p.home, "Library", "LaunchAgents", label+".plist")
}
func (p paths) socket() string { return filepath.Join(p.home, ".ssh", "legacy-key-alert.sock") }
func (p paths) log() string    { return filepath.Join(p.home, "Library", "Logs", appName+".log") }
func (p paths) errLog() string { return filepath.Join(p.home, "Library", "Logs", appName+".err.log") }

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// renderPlist builds the LaunchAgent. KeepAlive restarts the agent if it
// stops; ThrottleInterval avoids a tight restart loop if it cannot start.
func renderPlist(args []string, errLog string) string {
	var items strings.Builder
	for _, a := range args {
		fmt.Fprintf(&items, "\n    <string>%s</string>", xmlEscape(a))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array>%s
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, label, items.String(), xmlEscape(errLog))
}

// launchctl and sleep are variables so tests can replace them.
var (
	launchctl = func(args ...string) ([]byte, error) {
		return exec.Command("/bin/launchctl", args...).CombinedOutput()
	}
	sleep = time.Sleep
)

func serviceTarget() (domain, target string) {
	domain = fmt.Sprintf("gui/%d", os.Getuid())
	return domain, domain + "/" + label
}

// startService (re)loads the LaunchAgent. bootout returns before the old
// service has stopped, and bootstrap fails with "5: Input/output error" if it
// is still there, so wait and retry.
func startService(plistPath string) error {
	domain, target := serviceTarget()
	_, _ = launchctl("bootout", target)
	for i := 0; i < 50; i++ {
		if _, err := launchctl("print", target); err != nil {
			break
		}
		sleep(200 * time.Millisecond)
	}
	var last error
	for i := 0; i < 5; i++ {
		out, err := launchctl("bootstrap", domain, plistPath)
		if err == nil {
			return nil
		}
		last = fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
		sleep(time.Second)
	}
	return last
}

func stopService() {
	_, target := serviceTarget()
	_, _ = launchctl("bootout", target)
}

func serviceState() string {
	_, target := serviceTarget()
	out, err := launchctl("print", target)
	if err != nil {
		return "not loaded"
	}
	for _, line := range strings.Split(string(out), "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(line), "state = "); ok {
			return s
		}
	}
	return "loaded"
}
