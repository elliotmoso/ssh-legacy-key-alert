package main

import (
	"bytes"
	"encoding/binary"
	"errors"
)

const certSuffix = "-cert-v01@openssh.com"

// certKeyFields is how many public-key fields a certificate carries after its nonce.
var certKeyFields = map[string]int{
	"ssh-rsa": 2, "ssh-ed25519": 1,
	"ecdsa-sha2-nistp256": 2, "ecdsa-sha2-nistp384": 2, "ecdsa-sha2-nistp521": 2,
}

// splitCert splits an OpenSSH certificate (PROTOCOL.certkeys) into the plain
// public key it certifies and the remaining certificate fields.
// ok is false for plain keys and unsupported certificate types.
func splitCert(blob []byte) (plain, rest []byte, ok bool) {
	kind, rest, err := readString(blob)
	if err != nil || !bytes.HasSuffix(kind, []byte(certSuffix)) {
		return nil, nil, false
	}
	base := string(bytes.TrimSuffix(kind, []byte(certSuffix)))
	fields := certKeyFields[base]
	if fields == 0 {
		return nil, nil, false
	}
	if _, rest, err = readString(rest); err != nil { // nonce
		return nil, nil, false
	}
	plain = encodeString([]byte(base))
	for i := 0; i < fields; i++ {
		val, next, err := readString(rest)
		if err != nil {
			return nil, nil, false
		}
		plain = append(plain, rest[:4+len(val)]...)
		rest = next
	}
	return plain, rest, true
}

// plainKey returns the key inside a certificate, so that its fingerprint
// matches the .pub file. Plain keys are returned unchanged.
func plainKey(blob []byte) []byte {
	if plain, _, ok := splitCert(blob); ok {
		return plain
	}
	return blob
}

// certValidBefore returns when a certificate expires, in Unix seconds
// (math.MaxUint64 means "forever").
func certValidBefore(blob []byte) (uint64, error) {
	_, rest, ok := splitCert(blob)
	if !ok {
		return 0, errors.New("not a supported certificate")
	}
	if len(rest) < 12 {
		return 0, errTruncated
	}
	rest = rest[12:]         // serial (uint64) and certificate type (uint32)
	for i := 0; i < 2; i++ { // key id and valid principals
		var err error
		if _, rest, err = readString(rest); err != nil {
			return 0, err
		}
	}
	if len(rest) < 16 {
		return 0, errTruncated
	}
	return binary.BigEndian.Uint64(rest[8:16]), nil // after valid_after
}
