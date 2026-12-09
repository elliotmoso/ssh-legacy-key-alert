// ssh-legacy-key-alert shows a macOS notification whenever a legacy SSH key
// (Ed25519, ECDSA P-256 or RSA under 3072 bits) is used.
//
// It sits in front of the real ssh-agent: ssh talks to this program, which
// forwards every message unchanged and, when the agent signs with a legacy
// key, logs the use and names the destination server.
package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "run":
		err = cmdRun(args)
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "status":
		err = cmdStatus(args)
	case "version", "-version", "--version":
		fmt.Println(appName, version)
	case "help", "-h", "-help", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
