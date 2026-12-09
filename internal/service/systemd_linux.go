package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ProxySupported: on Linux the system agent socket (ssh-agent, GNOME Keyring,
// KDE…) changes between sessions and setups, so only standalone mode is
// installed as a service. "run -upstream" still works by hand.
const ProxySupported = false

const unitName = AppName + ".service"

// Log follows the XDG base directory spec: $XDG_STATE_HOME, or ~/.local/state.
func (p Paths) Log() string {
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" {
		state = filepath.Join(p.Home, ".local", "state")
	}
	return filepath.Join(state, AppName, AppName+".log")
}

// ServiceFile is the systemd user unit.
func (p Paths) ServiceFile() string {
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" {
		config = filepath.Join(p.Home, ".config")
	}
	return filepath.Join(config, "systemd", "user", unitName)
}

// LogHint says where to look when the service does not start.
func LogHint(Paths) string { return "see journalctl --user -u " + unitName }

// quoteArg quotes one ExecStart argument for systemd: double quotes with
// backslash escapes, and "%" and "$" doubled so systemd does not expand them.
func quoteArg(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(s)
	return `"` + s + `"`
}

// Render builds the systemd user unit. Restart=always brings the agent back if
// it stops; RestartSec avoids a tight loop if it cannot start.
func Render(_ Paths, args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = quoteArg(a)
	}
	return fmt.Sprintf(`[Unit]
Description=ssh-legacy-key-alert: alert whenever a legacy SSH key is used

[Service]
ExecStart=%s
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
`, strings.Join(quoted, " "))
}

func systemctl(args ...string) ([]byte, error) {
	return Exec("systemctl", append([]string{"--user"}, args...)...)
}

// Start reloads systemd, enables the unit at login and (re)starts it now.
func Start(Paths) error {
	for _, args := range [][]string{{"daemon-reload"}, {"enable", unitName}, {"restart", unitName}} {
		if out, err := systemctl(args...); err != nil {
			return fmt.Errorf("systemctl --user %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Stop disables and stops the unit; it is not an error if it was not there.
func Stop(Paths) {
	_, _ = systemctl("disable", "--now", unitName)
}

// unitStates are the answers of "systemctl is-active" (which exits non-zero
// for every state but "active", so the exit code alone says little).
var unitStates = map[string]bool{
	"active": true, "inactive": true, "failed": true, "activating": true,
	"deactivating": true, "reloading": true, "maintenance": true, "refreshing": true,
}

// State is systemd's view of the unit, such as "active", or "not loaded"
// (including when systemctl itself fails, for example without a user bus).
func State() string {
	out, _ := systemctl("is-active", unitName)
	if state := strings.TrimSpace(string(out)); unitStates[state] {
		return state
	}
	return "not loaded"
}
