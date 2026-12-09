// Package service knows where ssh-legacy-key-alert lives on disk and manages
// its login service: a LaunchAgent on macOS, a systemd user service on Linux.
package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	AppName = "ssh-legacy-key-alert"
	Label   = "io.github.elliotmoso." + AppName
)

// Exec and Sleep are variables so tests can replace them.
var (
	Exec = func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).CombinedOutput()
	}
	Sleep = time.Sleep
)

// Paths are the files this program installs, all under the user's home.
type Paths struct{ Home string }

func DefaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	return Paths{Home: home}, err
}

func (p Paths) Binary() string { return filepath.Join(p.Home, ".local", "bin", AppName) }
func (p Paths) Socket() string { return filepath.Join(p.Home, ".ssh", "legacy-key-alert.sock") }
