// Command ssh-legacy-key-alert shows a macOS notification whenever a legacy
// SSH key (Ed25519, ECDSA P-256 or RSA under 3072 bits) is used, naming the
// server it was used on.
package main

import (
	"os"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
