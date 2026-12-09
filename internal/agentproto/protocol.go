// Package agentproto reads the parts of the SSH agent protocol
// (draft-miller-ssh-agent) that ssh-legacy-key-alert needs: message framing,
// sign requests and the session-bind extension. Everything else is opaque.
package agentproto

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
	MsgFailure         = 5
	MsgSuccess         = 6
	MsgSignRequest     = 13
	MsgSignResponse    = 14
	MsgExtension       = 27
	MsgUserauthRequest = 50

	// MaxFrame matches the limit OpenSSH applies to agent messages.
	MaxFrame        = 256 * 1024
	SessionBindName = "session-bind@openssh.com"
)

var ErrTruncated = errors.New("truncated message")

// ReadString reads an SSH "string": a uint32 length followed by the bytes.
func ReadString(b []byte) (val, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, ErrTruncated
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, ErrTruncated
	}
	return b[4 : 4+n], b[4+n:], nil
}

// EncodeString encodes b as an SSH "string".
func EncodeString(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

// ReadFrame returns one message (type byte and body) without its length prefix.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return nil, fmt.Errorf("invalid message size: %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// WriteFrame writes one message with its length prefix.
func WriteFrame(w io.Writer, payload []byte) error {
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	_, err := w.Write(buf)
	return err
}

type SignRequest struct {
	KeyBlob []byte
	Data    []byte
}

// ParseSignRequest parses the body of a sign request (without the type byte).
func ParseSignRequest(body []byte) (SignRequest, error) {
	key, rest, err := ReadString(body)
	if err != nil {
		return SignRequest{}, err
	}
	data, _, err := ReadString(rest)
	if err != nil {
		return SignRequest{}, err
	}
	return SignRequest{KeyBlob: key, Data: data}, nil
}

// SessionBind is the host key that the ssh client binds to an agent
// connection (OpenSSH 8.9 and later). Forwarding marks an agent-forwarding hop.
// Signature is the server's signature of SessionID with HostKey: an agent
// must verify it before trusting the bind.
type SessionBind struct {
	HostKey    []byte
	SessionID  []byte
	Signature  []byte
	Forwarding bool
}

// ParseSessionBind parses the body of an extension request (without the type
// byte). It returns nil, nil for extensions other than session-bind.
func ParseSessionBind(body []byte) (*SessionBind, error) {
	name, rest, err := ReadString(body)
	if err != nil || string(name) != SessionBindName {
		return nil, err
	}
	return ParseSessionBindContents(rest)
}

// ParseSessionBindContents parses what follows the extension name:
// host key, session identifier, server signature and the forwarding flag.
func ParseSessionBindContents(contents []byte) (*SessionBind, error) {
	var fields [3][]byte
	rest := contents
	for i := range fields {
		var err error
		if fields[i], rest, err = ReadString(rest); err != nil {
			return nil, err
		}
	}
	if len(rest) < 1 {
		return nil, ErrTruncated
	}
	return &SessionBind{HostKey: fields[0], SessionID: fields[1], Signature: fields[2], Forwarding: rest[0] != 0}, nil
}

// UserFromSignData extracts the user name from SSH user-authentication data;
// "" if the data is not a publickey request (for example, a signed commit).
func UserFromSignData(data []byte) string {
	_, rest, err := ReadString(data)
	if err != nil || len(rest) < 1 || rest[0] != MsgUserauthRequest {
		return ""
	}
	user, _, err := ReadString(rest[1:])
	if err != nil {
		return ""
	}
	return string(user)
}

// SSHSIGNamespace recognises file signatures (ssh-keygen -Y, git commit
// signing) and returns their namespace, for example "git".
func SSHSIGNamespace(data []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(data, []byte("SSHSIG"))
	if !ok {
		return "", false
	}
	ns, _, err := ReadString(rest)
	if err != nil {
		return "unknown", true
	}
	return string(ns), true
}

// KeyType returns the algorithm name at the start of a public key blob.
func KeyType(blob []byte) string {
	kind, _, err := ReadString(blob)
	if err != nil {
		return "unknown"
	}
	return string(kind)
}

// Fingerprint returns the OpenSSH SHA256 fingerprint of a public key blob.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
