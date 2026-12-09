package service

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ProxySupported: on macOS the proxy mode fronts the system ssh-agent, whose
// socket launchd gives to every login service.
const ProxySupported = true

const launchctl = "/bin/launchctl"

func (p Paths) Log() string    { return filepath.Join(p.Home, "Library", "Logs", AppName+".log") }
func (p Paths) ErrLog() string { return filepath.Join(p.Home, "Library", "Logs", AppName+".err.log") }

// ServiceFile is the LaunchAgent.
func (p Paths) ServiceFile() string {
	return filepath.Join(p.Home, "Library", "LaunchAgents", Label+".plist")
}

// LogHint says where to look when the service does not start.
func LogHint(p Paths) string { return "see " + p.ErrLog() }

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Render builds the LaunchAgent. KeepAlive restarts the agent if it stops;
// ThrottleInterval avoids a tight restart loop if it cannot start.
func Render(p Paths, args []string) string {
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
`, Label, items.String(), xmlEscape(p.ErrLog()))
}

func target() (domain, service string) {
	domain = fmt.Sprintf("gui/%d", os.Getuid())
	return domain, domain + "/" + Label
}

// Start (re)loads the LaunchAgent. bootout returns before the old service has
// stopped, and bootstrap fails with "5: Input/output error" if it is still
// there, so wait and retry.
func Start(p Paths) error {
	domain, svc := target()
	_, _ = Exec(launchctl, "bootout", svc)
	for i := 0; i < 50; i++ {
		if _, err := Exec(launchctl, "print", svc); err != nil {
			break
		}
		Sleep(200 * time.Millisecond)
	}
	var last error
	for i := 0; i < 5; i++ {
		out, err := Exec(launchctl, "bootstrap", domain, p.ServiceFile())
		if err == nil {
			return nil
		}
		last = fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
		Sleep(time.Second)
	}
	return last
}

// Stop unloads the LaunchAgent; it is not an error if it was not loaded.
func Stop(Paths) {
	_, svc := target()
	_, _ = Exec(launchctl, "bootout", svc)
}

// State is launchd's view of the service, such as "running" or "not loaded".
func State() string {
	_, svc := target()
	out, err := Exec(launchctl, "print", svc)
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
