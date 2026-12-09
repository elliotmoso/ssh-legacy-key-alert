// Package cli implements the ssh-legacy-key-alert commands.
package cli

import (
	"fmt"
	"io"
	"strings"
)

// Version is set at build time with -ldflags "-X .../internal/cli.Version=vX.Y.Z".
var Version = "dev"

const usageText = `ssh-legacy-key-alert: a macOS notification whenever a legacy SSH key is used.

Usage:
  ssh-legacy-key-alert install [-new keys] [-legacy keys]   set up the login service
  ssh-legacy-key-alert status                              service state and where legacy keys are used
  ssh-legacy-key-alert uninstall                           remove the login service
  ssh-legacy-key-alert run [flags]                         run in the foreground (what the service does)
  ssh-legacy-key-alert version

Keys are comma-separated private key paths. By default install uses the id_*
keys in ~/.ssh: Ed25519, ECDSA P-256 and RSA under 3072 bits count as legacy.
`

// Main runs the command in args (without the program name) and returns the
// exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "run":
		err = cmdRun(rest)
	case "install":
		err = cmdInstall(rest, stdout)
	case "uninstall":
		err = cmdUninstall(rest, stdout)
	case "status":
		err = cmdStatus(rest, stdout)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "ssh-legacy-key-alert", Version)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usageText)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usageText)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
