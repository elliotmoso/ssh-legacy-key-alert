package main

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
)

type installPlan struct {
	newKeys    []keyInfo
	legacyKeys []keyInfo
	skipped    []string
}

// planInstall picks the keys: those given on the command line, or else the
// ones found in ~/.ssh, split into new and legacy.
func planInstall(sshDir string, newFlag, legacyFlag []string) (installPlan, error) {
	found, skipped, err := discoverKeys(sshDir)
	if err != nil {
		return installPlan{}, err
	}
	plan := installPlan{skipped: skipped}
	pick := func(given []string, wantLegacy bool) ([]keyInfo, error) {
		if len(given) == 0 {
			var out []keyInfo
			for _, k := range found {
				if k.Legacy == wantLegacy {
					out = append(out, k)
				}
			}
			return out, nil
		}
		var out []keyInfo
		for _, path := range given {
			k, err := readKeyInfo(expandHome(strings.TrimSuffix(path, ".pub")))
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
	if plan.newKeys, err = pick(newFlag, false); err != nil {
		return installPlan{}, err
	}
	if plan.legacyKeys, err = pick(legacyFlag, true); err != nil {
		return installPlan{}, err
	}
	if len(plan.legacyKeys) == 0 {
		return installPlan{}, errors.New("no legacy keys found in " + sshDir + ": nothing to watch (use -legacy)")
	}
	return plan, nil
}

func expandHome(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return path
}

func keyPaths(keys []keyInfo) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.Path
	}
	return out
}

func cmdInstall(args []string) error {
	fl := flag.NewFlagSet("install", flag.ContinueOnError)
	newKeys := fl.String("new", "", "comma-separated private keys to load first (default: non-legacy id_* keys in ~/.ssh)")
	legacyKeys := fl.String("legacy", "", "comma-separated legacy private keys to watch (default: legacy id_* keys in ~/.ssh)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	p, err := defaultPaths()
	if err != nil {
		return err
	}
	plan, err := planInstall(filepath.Join(p.home, ".ssh"), splitList(*newKeys), splitList(*legacyKeys))
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	printPlan(os.Stdout, plan)
	if err := install(p, plan, self, waitForSocket); err != nil {
		return err
	}
	printNextSteps(os.Stdout, p, plan)
	return nil
}

func printPlan(w io.Writer, plan installPlan) {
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
func install(p paths, plan installPlan, self string, ready func(string) error) error {
	for _, dir := range []string{filepath.Dir(p.binary()), filepath.Dir(p.plist()), filepath.Dir(p.log())} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := copyFile(self, p.binary(), 0o755); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	args := []string{p.binary(), "run"}
	if len(plan.newKeys) > 0 {
		args = append(args, "-new", strings.Join(keyPaths(plan.newKeys), ","))
	}
	args = append(args, "-legacy", strings.Join(keyPaths(plan.legacyKeys), ","))
	if err := os.WriteFile(p.plist(), []byte(renderPlist(args, p.errLog())), 0o644); err != nil {
		return err
	}
	if err := startService(p.plist()); err != nil {
		return err
	}
	if err := ready(p.socket()); err != nil {
		return fmt.Errorf("%w; see %s", err, p.errLog())
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	if sameFile(src, dst) {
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
		sleep(200 * time.Millisecond)
	}
	return errors.New("the agent did not start")
}

func printNextSteps(w io.Writer, p paths, plan installPlan) {
	fmt.Fprintf(w, "\nInstalled and running. Last step: edit ~/.ssh/config.\n\n")
	fmt.Fprintln(w, "1. Point ssh at the alert socket and keep only your new keys as files, near the top:")
	fmt.Fprintln(w, "\n   Host *")
	for _, k := range plan.newKeys {
		fmt.Fprintf(w, "     IdentityFile %s\n", tildePath(p.home, k.Path))
	}
	fmt.Fprintf(w, "     IdentityAgent %s\n\n", tildePath(p.home, p.socket()))
	fmt.Fprintln(w, "2. Remove the IdentityFile lines for the legacy keys. If ssh reads a legacy key")
	fmt.Fprintln(w, "   from its file, it signs by itself and no alert can be shown.")
	if lines := legacyIdentityLines(filepath.Join(p.home, ".ssh", "config"), plan.legacyKeys, p.home); len(lines) > 0 {
		fmt.Fprintln(w, "   Found in your ~/.ssh/config:")
		for _, l := range lines {
			fmt.Fprintf(w, "     %s\n", l)
		}
	}
	fmt.Fprintf(w, "\nCheck it with: %s status\n", appName)
}

func tildePath(home, path string) string {
	if rest, ok := strings.CutPrefix(path, home+"/"); ok {
		return "~/" + rest
	}
	return path
}

// legacyIdentityLines finds IdentityFile lines in ssh_config that point at a legacy key.
func legacyIdentityLines(configPath string, legacy []keyInfo, home string) []string {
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

func expandHomeIn(path, home string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return filepath.Join(home, rest)
	}
	return path
}
