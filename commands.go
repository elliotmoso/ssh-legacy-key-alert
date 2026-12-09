package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// statusTimeout is a variable so tests can shorten it.
var statusTimeout = 5 * time.Second

func cmdUninstall(_ []string) error {
	p, err := defaultPaths()
	if err != nil {
		return err
	}
	stopService()
	for _, f := range []string{p.plist(), p.binary()} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	fmt.Printf("Removed the service and %s.\n", p.binary())
	fmt.Printf("Now remove the IdentityAgent %s line from ~/.ssh/config and put back\n", tildePath(p.home, p.socket()))
	fmt.Println("the IdentityFile lines for any key you still need. The usage log stays in", p.log())
	return nil
}

func cmdStatus(_ []string) error {
	p, err := defaultPaths()
	if err != nil {
		return err
	}
	fmt.Printf("Service: %s\n", serviceState())
	if c, err := net.Dial("unix", p.socket()); err == nil {
		c.Close()
		fmt.Printf("Socket:  %s (answering)\n", p.socket())
		// A stuck agent must not hang status: give ssh-add a few seconds.
		ctx, cancel := context.WithTimeout(context.Background(), statusTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/ssh-add", "-l")
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+p.socket())
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Printf("Could not list the agent keys: %v\n", err)
		} else {
			fmt.Println("Keys in the agent:")
			for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				fmt.Println("  " + l)
			}
		}
	} else {
		fmt.Printf("Socket:  %s (not answering)\n", p.socket())
	}
	f, err := os.Open(p.log())
	if err != nil {
		fmt.Println("No legacy key use recorded yet.")
		return nil
	}
	defer f.Close()
	printUsage(os.Stdout, f)
	return nil
}

// printUsage summarises the log: where each legacy key is still used, most used first.
func printUsage(w io.Writer, r io.Reader) {
	counts := map[string]int{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		var e event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		dest := e.Purpose
		if dest == "" {
			dest = e.Host
			if dest == "" {
				dest = "unknown server"
			}
			if e.User != "" {
				dest = e.User + "@" + dest
			}
		}
		counts[e.Key+"  "+dest]++
	}
	if len(counts) == 0 {
		fmt.Fprintln(w, "No legacy key use recorded yet.")
		return
	}
	rows := make([]string, 0, len(counts))
	for k := range counts {
		rows = append(rows, k)
	}
	sort.Slice(rows, func(i, j int) bool {
		if counts[rows[i]] != counts[rows[j]] {
			return counts[rows[i]] > counts[rows[j]]
		}
		return rows[i] < rows[j]
	})
	fmt.Fprintln(w, "Legacy keys still in use (add your new key on these servers):")
	for _, row := range rows {
		fmt.Fprintf(w, "  %5d  %s\n", counts[row], row)
	}
}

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

func usage(w io.Writer) {
	fmt.Fprint(w, usageText)
}
