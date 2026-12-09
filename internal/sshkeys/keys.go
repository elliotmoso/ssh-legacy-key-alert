// Package sshkeys classifies SSH keys as legacy or new and finds them on disk.
package sshkeys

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

	"github.com/elliotmoso/ssh-legacy-key-alert/internal/agentproto"
)

// KeyInfo describes one key pair found on disk.
type KeyInfo struct {
	Path   string // private key; the public key is Path + ".pub"
	Type   string
	Desc   string
	Legacy bool
}

// macOSTypes are the key types that the macOS ssh-agent and ssh-add handle.
var macOSTypes = map[string]bool{
	"ssh-rsa": true, "ssh-ed25519": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
}

// postQuantumTypes are the post-quantum key types the standalone agent holds
// (golang.org/x/crypto/ssh built with Go 1.27 or later).
var postQuantumTypes = map[string]bool{"ssh-mldsa44-ed25519": true}

// MacOSCanHold reports whether the macOS ssh-agent and ssh-add handle the type.
func MacOSCanHold(keyType string) bool { return macOSTypes[keyType] }

// CanHold reports whether the agent of the given mode can hold the type.
func CanHold(keyType string, standalone bool) bool {
	return macOSTypes[keyType] || (standalone && postQuantumTypes[keyType])
}

// Classify decides whether a key counts as legacy: Ed25519 and ECDSA P-256
// (the 256-bit curves named in the December 2026 NSA advisory) and RSA below
// 3072 bits.
func Classify(blob []byte) (legacy bool, desc string) {
	switch kind := agentproto.KeyType(blob); kind {
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return true, "Ed25519"
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return true, "ECDSA P-256"
	case "ecdsa-sha2-nistp384":
		return false, "ECDSA P-384"
	case "ecdsa-sha2-nistp521":
		return false, "ECDSA P-521"
	case "ssh-mldsa44-ed25519":
		return false, "ML-DSA-44 + Ed25519 (post-quantum)"
	case "ssh-rsa":
		n := rsaBits(blob)
		return n < 3072, fmt.Sprintf("RSA %d", n)
	default:
		return false, kind
	}
}

func rsaBits(blob []byte) int {
	_, rest, err := agentproto.ReadString(blob) // type
	if err != nil {
		return 0
	}
	if _, rest, err = agentproto.ReadString(rest); err != nil { // exponent
		return 0
	}
	modulus, _, err := agentproto.ReadString(rest)
	if err != nil {
		return 0
	}
	modulus = bytes.TrimLeft(modulus, "\x00")
	if len(modulus) == 0 {
		return 0
	}
	return (len(modulus)-1)*8 + bits.Len8(modulus[0])
}

// ReadPubBlob reads the key blob from an OpenSSH public key file.
func ReadPubBlob(path string) ([]byte, error) {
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

// ReadKeyInfo describes the key pair whose private key is priv.
func ReadKeyInfo(priv string) (KeyInfo, error) {
	blob, err := ReadPubBlob(priv + ".pub")
	if err != nil {
		return KeyInfo{}, fmt.Errorf("%s.pub: %w", priv, err)
	}
	legacy, desc := Classify(blob)
	return KeyInfo{Path: priv, Type: agentproto.KeyType(blob), Desc: desc, Legacy: legacy}, nil
}

// Discover finds the key pairs named id_* in dir that the agent of the given
// mode can hold. Security keys (sk-*) and other types are reported in skipped.
// New keys come first, then legacy ones.
func Discover(dir string, standalone bool) (keys []KeyInfo, skipped []string, err error) {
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
		info, err := ReadKeyInfo(priv)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s (%v)", priv, err))
			continue
		}
		if !CanHold(info.Type, standalone) {
			skipped = append(skipped, fmt.Sprintf("%s (%s)", priv, unsupportedReason(info.Type)))
			continue
		}
		keys = append(keys, info)
	}
	// ssh offers keys in IdentityFile order: post-quantum first, then the
	// other new keys, then legacy ones.
	rank := func(k KeyInfo) int {
		switch {
		case postQuantumTypes[k.Type]:
			return 0
		case !k.Legacy:
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(keys, func(i, j int) bool {
		if rank(keys[i]) != rank(keys[j]) {
			return rank(keys[i]) < rank(keys[j])
		}
		return keys[i].Path < keys[j].Path
	})
	return keys, skipped, nil
}

func unsupportedReason(keyType string) string {
	if postQuantumTypes[keyType] {
		return keyType + ": the macOS ssh-agent cannot hold it; use -standalone"
	}
	return keyType + ": not supported"
}

// IsPostQuantum reports whether the key type is post-quantum.
func IsPostQuantum(keyType string) bool { return postQuantumTypes[keyType] }
