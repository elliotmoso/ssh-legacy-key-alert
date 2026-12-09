package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/daemon"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/service"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/sshkeys"
)

type installPlan struct {
	newKeys    []sshkeys.KeyInfo
	legacyKeys []sshkeys.KeyInfo
	skipped    []string
	standalone bool
}

func cmdInstall(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("install", flag.ContinueOnError)
	newKeys := fl.String("new", "", "comma-separated private keys to load first (default: non-legacy id_* keys in ~/.ssh)")
	legacyKeys := fl.String("legacy", "", "comma-separated legacy private keys to watch (default: legacy id_* keys in ~/.ssh)")
	standalone := fl.Bool("standalone", false, "be the ssh-agent instead of fronting the macOS one")
	if err := fl.Parse(args); err != nil {
		return err
	}
	p, err := service.DefaultPaths()
	if err != nil {
		return err
	}
	if !service.ProxySupported && !*standalone {
		fmt.Fprintln(out, "Only standalone mode can be installed on this system: using it.")
		*standalone = true
	}
	plan, err := planInstall(filepath.Join(p.Home, ".ssh"), splitList(*newKeys), splitList(*legacyKeys), *standalone)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	printPlan(out, plan)
	if err := install(p, plan, self, waitForSocket); err != nil {
		return err
	}
	printNextSteps(out, p, plan)
	return nil
}

// planInstall picks the keys: those given on the command line, or else the
// ones found in ~/.ssh, split into new and legacy.
func planInstall(sshDir string, newFlag, legacyFlag []string, standalone bool) (installPlan, error) {
	found, skipped, err := sshkeys.Discover(sshDir, standalone)
	if err != nil {
		return installPlan{}, err
	}
	plan := installPlan{skipped: skipped, standalone: standalone}
	if plan.newKeys, err = pickKeys(found, newFlag, false); err != nil {
		return installPlan{}, err
	}
	if plan.legacyKeys, err = pickKeys(found, legacyFlag, true); err != nil {
		return installPlan{}, err
	}
	if len(plan.legacyKeys) == 0 {
		return installPlan{}, errors.New("no legacy keys found in " + sshDir + ": nothing to watch (use -legacy)")
	}
	return plan, nil
}

// pickKeys returns the keys given by the user or, if none, the discovered ones
// of the wanted kind.
func pickKeys(found []sshkeys.KeyInfo, given []string, wantLegacy bool) ([]sshkeys.KeyInfo, error) {
	var out []sshkeys.KeyInfo
	if len(given) == 0 {
		for _, k := range found {
			if k.Legacy == wantLegacy {
				out = append(out, k)
			}
		}
		return out, nil
	}
	for _, path := range given {
		k, err := sshkeys.ReadKeyInfo(expandHome(strings.TrimSuffix(path, ".pub")))
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(k.Path); err != nil {
			return nil, fmt.Errorf("private key %s: %w", k.Path, err)
		}
		out = append(out, k)
	}
	return out, nil
}

func printPlan(w io.Writer, plan installPlan) {
	mode := "proxy in front of the system ssh-agent"
	if plan.standalone {
		mode = "standalone agent (the system ssh-agent is not used)"
	}
	fmt.Fprintf(w, "Mode: %s\n", mode)
	fmt.Fprintln(w, "Keys loaded into the agent at login:")
	for _, k := range plan.newKeys {
		fmt.Fprintf(w, "  new     %-40s %s\n", k.Path, k.Desc)
	}
	for _, k := range plan.legacyKeys {
		fmt.Fprintf(w, "  legacy  %-40s %s  (alerts when used)\n", k.Path, k.Desc)
	}
	for _, s := range plan.skipped {
		fmt.Fprintf(w, "  skipped %s\n", s)
	}
}

// install copies the binary, writes the LaunchAgent and starts it.
func install(p service.Paths, plan installPlan, self string, ready func(string) error) error {
	for _, dir := range []string{filepath.Dir(p.Binary()), filepath.Dir(p.ServiceFile()), filepath.Dir(p.Log())} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := copyFile(self, p.Binary(), 0o755); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	args := []string{p.Binary(), "run"}
	if plan.standalone {
		args = append(args, "-standalone")
	}
	if len(plan.newKeys) > 0 {
		args = append(args, "-new", strings.Join(keyPaths(plan.newKeys), ","))
	}
	args = append(args, "-legacy", strings.Join(keyPaths(plan.legacyKeys), ","))
	if err := os.WriteFile(p.ServiceFile(), []byte(service.Render(p, args)), 0o644); err != nil {
		return err
	}
	if err := service.Start(p); err != nil {
		return err
	}
	if err := ready(p.Socket()); err != nil {
		return fmt.Errorf("%w; %s", err, service.LogHint(p))
	}
	return nil
}

func keyPaths(keys []sshkeys.KeyInfo) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.Path
	}
	return out
}

func copyFile(src, dst string, mode os.FileMode) error {
	if daemon.SameFile(src, dst) {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst) // atomic: a running copy keeps its old file
}

func waitForSocket(path string) error {
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil
		}
		service.Sleep(200 * time.Millisecond)
	}
	return errors.New("the agent did not start")
}
