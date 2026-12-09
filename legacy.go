package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// legacySet maps the fingerprint of each legacy key to its file name.
type legacySet map[string]string

// loadLegacy reads the public half of each key. Paths may name either the
// private key or its .pub file.
func loadLegacy(paths []string) (legacySet, error) {
	if len(paths) == 0 {
		return nil, errors.New("no legacy keys given")
	}
	set := legacySet{}
	for _, path := range paths {
		pub := path
		if !strings.HasSuffix(pub, ".pub") {
			pub += ".pub"
		}
		blob, err := readPubBlob(pub)
		if err != nil {
			return nil, fmt.Errorf("legacy key %s: %w", pub, err)
		}
		set[fingerprint(blob)] = strings.TrimSuffix(filepath.Base(pub), ".pub")
	}
	return set, nil
}
