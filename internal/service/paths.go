// Package service knows where ssh-legacy-key-alert lives on disk and manages
// its login service (a LaunchAgent on macOS).
package service

import (
	"os"
	"path/filepath"
)

const (
	AppName = "ssh-legacy-key-alert"
	Label   = "io.github.elliotmoso." + AppName
)

// Paths are the files this program installs, all under the user's home.
type Paths struct{ Home string }

func DefaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	return Paths{Home: home}, err
}

func (p Paths) Binary() string { return filepath.Join(p.Home, ".local", "bin", AppName) }
func (p Paths) Socket() string { return filepath.Join(p.Home, ".ssh", "legacy-key-alert.sock") }
func (p Paths) Log() string    { return filepath.Join(p.Home, "Library", "Logs", AppName+".log") }
func (p Paths) ErrLog() string { return filepath.Join(p.Home, "Library", "Logs", AppName+".err.log") }
