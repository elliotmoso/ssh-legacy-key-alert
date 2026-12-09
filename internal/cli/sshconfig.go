package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/service"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
)

// printNextSteps tells the user how to change ~/.ssh/config. The program never
// edits that file itself.
func printNextSteps(w io.Writer, p service.Paths, plan installPlan) {
	fmt.Fprintf(w, "\nInstalled and running. Last step: edit ~/.ssh/config.\n\n")
	fmt.Fprintln(w, "1. Point ssh at the alert socket and keep only your new keys as files, near the top:")
	fmt.Fprintln(w, "\n   Host *")
	for _, k := range plan.newKeys {
		fmt.Fprintf(w, "     IdentityFile %s\n", tildePath(p.Home, k.Path))
	}
	fmt.Fprintf(w, "     IdentityAgent %s\n\n", tildePath(p.Home, p.Socket()))
	for _, k := range plan.newKeys {
		if sshkeys.IsPostQuantum(k.Type) {
			fmt.Fprintln(w, "   The post-quantum key needs an OpenSSH 10.6+ client (for example, Homebrew's);")
			fmt.Fprintln(w, "   the ssh that ships with macOS prints a warning about it and uses the next key.")
			fmt.Fprintln(w)
			break
		}
	}
	fmt.Fprintln(w, "2. Remove the IdentityFile lines for the legacy keys. If ssh reads a legacy key")
	fmt.Fprintln(w, "   from its file, it signs by itself and no alert can be shown.")
	if lines := legacyIdentityLines(filepath.Join(p.Home, ".ssh", "config"), plan.legacyKeys, p.Home); len(lines) > 0 {
		fmt.Fprintln(w, "   Found in your ~/.ssh/config:")
		for _, l := range lines {
			fmt.Fprintf(w, "     %s\n", l)
		}
	}
	fmt.Fprintf(w, "\nCheck it with: %s status\n", service.AppName)
}

// legacyIdentityLines finds IdentityFile lines in ssh_config that point at a legacy key.
func legacyIdentityLines(configPath string, legacy []sshkeys.KeyInfo, home string) []string {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "IdentityFile") {
			continue
		}
		target := expandHomeIn(strings.Trim(fields[1], `"`), home)
		for _, k := range legacy {
			if target == k.Path {
				out = append(out, strings.TrimSpace(line))
			}
		}
	}
	return out
}

func tildePath(home, path string) string {
	if rest, ok := strings.CutPrefix(path, home+"/"); ok {
		return "~/" + rest
	}
	return path
}

func expandHome(path string) string {
	if home, err := os.UserHomeDir(); err == nil {
		return expandHomeIn(path, home)
	}
	return path
}

func expandHomeIn(path, home string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return filepath.Join(home, rest)
	}
	return path
}
