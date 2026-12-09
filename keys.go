package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// keyInfo describes one key pair found on disk.
type keyInfo struct {
	Path   string // private key; the public key is Path + ".pub"
	Type   string
	Desc   string
	Legacy bool
}

// agentTypes are the key types that the macOS ssh-agent can hold.
var agentTypes = map[string]bool{
	"ssh-rsa": true, "ssh-ed25519": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
}

// classify decides whether a key counts as legacy: Ed25519 and ECDSA P-256
// (the 256-bit curves named in the December 2026 NSA advisory) and RSA below
// 3072 bits.
func classify(blob []byte) (legacy bool, desc string) {
	switch kind := keyType(blob); kind {
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return true, "Ed25519"
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return true, "ECDSA P-256"
	case "ecdsa-sha2-nistp384":
		return false, "ECDSA P-384"
	case "ecdsa-sha2-nistp521":
		return false, "ECDSA P-521"
	case "ssh-rsa":
		n := rsaBits(blob)
		return n < 3072, fmt.Sprintf("RSA %d", n)
	default:
		return false, kind
	}
}

func rsaBits(blob []byte) int {
	_, rest, err := readString(blob) // type
	if err != nil {
		return 0
	}
	if _, rest, err = readString(rest); err != nil { // exponent
		return 0
	}
	modulus, _, err := readString(rest)
	if err != nil {
		return 0
	}
	modulus = bytes.TrimLeft(modulus, "\x00")
	if len(modulus) == 0 {
		return 0
	}
	return (len(modulus)-1)*8 + bits.Len8(modulus[0])
}

func readPubBlob(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return nil, errors.New("not an OpenSSH public key")
	}
	return base64.StdEncoding.DecodeString(fields[1])
}

func readKeyInfo(priv string) (keyInfo, error) {
	blob, err := readPubBlob(priv + ".pub")
	if err != nil {
		return keyInfo{}, fmt.Errorf("%s.pub: %w", priv, err)
	}
	legacy, desc := classify(blob)
	return keyInfo{Path: priv, Type: keyType(blob), Desc: desc, Legacy: legacy}, nil
}

// discoverKeys finds the key pairs named id_* in dir that the macOS agent can
// hold. Security keys (sk-*) and other types are reported in skipped.
// New keys come first, then legacy ones.
func discoverKeys(dir string) (keys []keyInfo, skipped []string, err error) {
	pubs, err := filepath.Glob(filepath.Join(dir, "id_*.pub"))
	if err != nil {
		return nil, nil, err
	}
	for _, pub := range pubs {
		priv := strings.TrimSuffix(pub, ".pub")
		if strings.HasSuffix(priv, "-cert") {
			continue
		}
		if _, err := os.Stat(priv); err != nil {
			continue
		}
		info, err := readKeyInfo(priv)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s (%v)", priv, err))
			continue
		}
		if !agentTypes[info.Type] {
			skipped = append(skipped, fmt.Sprintf("%s (%s: the macOS ssh-agent cannot hold it)", priv, info.Type))
			continue
		}
		keys = append(keys, info)
	}
	sort.SliceStable(keys, func(i, j int) bool {
		if keys[i].Legacy != keys[j].Legacy {
			return !keys[i].Legacy
		}
		return keys[i].Path < keys[j].Path
	})
	return keys, skipped, nil
}
