package main

// Minimal reader for the SSH agent protocol (draft-miller-ssh-agent).
// Only sign requests and the session-bind extension are interpreted;
// everything else is forwarded untouched.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	msgFailure         = 5
	msgSuccess         = 6
	msgSignRequest     = 13
	msgSignResponse    = 14
	msgExtension       = 27
	msgUserauthRequest = 50
	maxFrame           = 256 * 1024
	sessionBindName    = "session-bind@openssh.com"
)

var errTruncated = errors.New("truncated message")

// readString reads an SSH "string": a uint32 length followed by the bytes.
func readString(b []byte) (val, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errTruncated
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errTruncated
	}
	return b[4 : 4+n], b[4+n:], nil
}

func encodeString(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

// readFrame returns one message (type byte and body) without its length prefix.
func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrame {
		return nil, fmt.Errorf("invalid message size: %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeFrame(w io.Writer, payload []byte) error {
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	_, err := w.Write(buf)
	return err
}

type signRequest struct {
	KeyBlob []byte
	Data    []byte
}

func parseSignRequest(body []byte) (signRequest, error) {
	key, rest, err := readString(body)
	if err != nil {
		return signRequest{}, err
	}
	data, _, err := readString(rest)
	if err != nil {
		return signRequest{}, err
	}
	return signRequest{KeyBlob: key, Data: data}, nil
}

// sessionBind is the host key that the ssh client binds to the agent
// connection (OpenSSH 8.9 and later). Forwarding marks an agent-forwarding hop.
type sessionBind struct {
	HostKey    []byte
	Forwarding bool
}

// parseSessionBind returns nil, nil for extensions other than session-bind.
func parseSessionBind(body []byte) (*sessionBind, error) {
	name, rest, err := readString(body)
	if err != nil || string(name) != sessionBindName {
		return nil, err
	}
	hostKey, rest, err := readString(rest)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 2; i++ { // session identifier and server signature
		if _, rest, err = readString(rest); err != nil {
			return nil, err
		}
	}
	if len(rest) < 1 {
		return nil, errTruncated
	}
	return &sessionBind{HostKey: hostKey, Forwarding: rest[0] != 0}, nil
}

// userFromSignData extracts the user name from SSH user-authentication data;
// "" if the data is not a publickey request (for example, a signed commit).
func userFromSignData(data []byte) string {
	_, rest, err := readString(data)
	if err != nil || len(rest) < 1 || rest[0] != msgUserauthRequest {
		return ""
	}
	user, _, err := readString(rest[1:])
	if err != nil {
		return ""
	}
	return string(user)
}

// sshsigNamespace recognises file signatures (ssh-keygen -Y, git commit
// signing) and returns their namespace, for example "git".
func sshsigNamespace(data []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(data, []byte("SSHSIG"))
	if !ok {
		return "", false
	}
	ns, _, err := readString(rest)
	if err != nil {
		return "unknown", true
	}
	return string(ns), true
}

func keyType(blob []byte) string {
	kind, _, err := readString(blob)
	if err != nil {
		return "unknown"
	}
	return string(kind)
}

func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
