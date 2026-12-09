package cli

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

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/notify"
	"github.com/elliotmoso/ssh-legacy-key-alert/internal/service"
)

// statusTimeout is a variable so tests can shorten it.
var statusTimeout = 5 * time.Second

func cmdStatus(_ []string, out io.Writer) error {
	p, err := service.DefaultPaths()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Service: %s\n", service.State())
	if c, err := net.Dial("unix", p.Socket()); err == nil {
		c.Close()
		fmt.Fprintf(out, "Socket:  %s (answering)\n", p.Socket())
		printAgentKeys(out, p.Socket())
	} else {
		fmt.Fprintf(out, "Socket:  %s (not answering)\n", p.Socket())
	}
	f, err := os.Open(p.Log())
	if err != nil {
		fmt.Fprintln(out, "No legacy key use recorded yet.")
		return nil
	}
	defer f.Close()
	printUsage(out, f)
	return nil
}

// printAgentKeys lists the agent keys. A stuck agent must not hang status,
// so ssh-add gets a few seconds.
func printAgentKeys(out io.Writer, sock string) {
	ctx, cancel := context.WithTimeout(context.Background(), statusTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh-add", "-l")
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	keys, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(out, "Could not list the agent keys: %v\n", err)
		return
	}
	fmt.Fprintln(out, "Keys in the agent:")
	for _, l := range strings.Split(strings.TrimSpace(string(keys)), "\n") {
		fmt.Fprintln(out, "  "+l)
	}
}

// printUsage summarises the log: where each legacy key is still used, most used first.
func printUsage(w io.Writer, r io.Reader) {
	counts := map[string]int{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		var e notify.Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		counts[e.Key+"  "+e.Destination()]++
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

func cmdUninstall(_ []string, out io.Writer) error {
	p, err := service.DefaultPaths()
	if err != nil {
		return err
	}
	service.Stop()
	for _, f := range []string{p.Plist(), p.Binary()} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	fmt.Fprintf(out, "Removed the service and %s.\n", p.Binary())
	fmt.Fprintf(out, "Now remove the IdentityAgent %s line from ~/.ssh/config and put back\n", tildePath(p.Home, p.Socket()))
	fmt.Fprintln(out, "the IdentityFile lines for any key you still need. The usage log stays in", p.Log())
	return nil
}
