package sshkeys

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
)

// LegacySet maps the fingerprint of each legacy key to its file name.
type LegacySet map[string]string

// LoadLegacy reads the public half of each key. Paths may name either the
// private key or its .pub file.
func LoadLegacy(paths []string) (LegacySet, error) {
	if len(paths) == 0 {
		return nil, errors.New("no legacy keys given")
	}
	set := LegacySet{}
	for _, path := range paths {
		pub := path
		if !strings.HasSuffix(pub, ".pub") {
			pub += ".pub"
		}
		blob, err := ReadPubBlob(pub)
		if err != nil {
			return nil, fmt.Errorf("legacy key %s: %w", pub, err)
		}
		set[agentproto.Fingerprint(blob)] = strings.TrimSuffix(filepath.Base(pub), ".pub")
	}
	return set, nil
}
