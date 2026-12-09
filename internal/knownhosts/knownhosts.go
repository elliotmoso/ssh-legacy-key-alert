// Package knownhosts turns host keys into readable server names using
// ~/.ssh/known_hosts. Hashed entries (|1|...) cannot be turned back into names.
package knownhosts

import (
	"bufio"
	"encoding/base64"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Hosts looks up names in a known_hosts file, re-reading it when it changes.
type Hosts struct {
	path  string
	mu    sync.Mutex
	mtime time.Time
	index map[string][]string // base64 host key -> names
}

func New(path string) *Hosts {
	return &Hosts{path: path}
}

// Lookup returns the best known name for the host key, or "" if none.
func (h *Hosts) Lookup(hostKey []byte) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.refresh(); err != nil {
		log.Printf("known_hosts: %v", err)
		return ""
	}
	return bestName(h.index[base64.StdEncoding.EncodeToString(hostKey)])
}

// refresh re-reads the file only when it has changed.
func (h *Hosts) refresh() error {
	st, err := os.Stat(h.path)
	if err != nil {
		return err
	}
	if h.index != nil && st.ModTime().Equal(h.mtime) {
		return nil
	}
	f, err := os.Open(h.path)
	if err != nil {
		return err
	}
	defer f.Close()
	idx, err := Parse(f)
	if err != nil {
		return err
	}
	h.index, h.mtime = idx, st.ModTime()
	return nil
}

// Parse indexes a known_hosts file by base64 host key. Comments, markers
// (@cert-authority, @revoked) and hashed names are skipped.
func Parse(r io.Reader) (map[string][]string, error) {
	idx := map[string][]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], "@") {
			continue
		}
		for _, name := range strings.Split(fields[0], ",") {
			if name == "" || strings.HasPrefix(name, "|") {
				continue
			}
			idx[fields[2]] = appendUnique(idx[fields[2]], tidyName(name))
		}
	}
	return idx, sc.Err()
}

func appendUnique(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

// tidyName turns "[host]:port" into "host:port" (except for IPv6 addresses).
func tidyName(name string) string {
	if strings.HasPrefix(name, "[") {
		if i := strings.Index(name, "]:"); i > 0 && !strings.Contains(name[1:i], ":") {
			return name[1:i] + ":" + name[i+2:]
		}
	}
	return name
}

// bestName prefers a host name over an IP address.
func bestName(names []string) string {
	for _, n := range names {
		if !isIP(n) {
			return n
		}
	}
	if len(names) > 0 {
		return names[0]
	}
	return ""
}

func isIP(name string) bool {
	host := name
	if h, _, err := net.SplitHostPort(name); err == nil {
		host = h
	}
	return net.ParseIP(strings.Trim(host, "[]")) != nil
}
