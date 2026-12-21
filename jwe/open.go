// Package jwe exposes the bounded compact JWE opener for hosts that
// already own the recipient key and authorization boundary.
package jwe

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"strings"

	internal "github.com/idfoundry/oid4vcgo/internal/jwe"
)

// OpenUncompressed authenticates a compact ECDH-ES/AES-GCM envelope using
// the caller's P-256 key. The caller supplies positive byte ceilings and
// a protected-header policy (for example, the negotiated algorithms and
// recipient key ID). The policy sees strictly decoded, untrusted JSON;
// it must not select the recipient key from that input.
//
// This API never decompresses payloads and never bypasses the library's
// authenticated opener. It returns the original authenticated bytes.
func OpenUncompressed(priv *ecdsa.PrivateKey, compact string, maxCompact, maxHeader, maxPlaintext int, policy func(map[string]any) error) ([]byte, error) {
	if priv == nil || policy == nil || maxCompact <= 0 || maxHeader <= 0 || maxPlaintext <= 0 {
		return nil, errors.New("jwe: invalid recipient, limits or header policy")
	}
	separator := strings.IndexByte(compact, '.')
	if len(compact) > maxCompact || separator <= 0 || base64.RawURLEncoding.DecodedLen(separator) > maxHeader {
		return nil, errors.New("jwe: compact or protected header exceeds limit")
	}
	header, err := internal.DecodeHeaderMax(compact, maxCompact)
	if err != nil {
		return nil, err
	}
	if _, present := header["zip"]; present {
		return nil, errors.New("jwe: compression is not accepted")
	}
	if err := policy(header); err != nil {
		return nil, err
	}
	return internal.DecryptWith(compact, maxCompact, 0, func(m internal.SealedMessage) ([]byte, error) {
		if len(m.Ciphertext) == 0 || len(m.Ciphertext) > maxPlaintext {
			return nil, errors.New("jwe: plaintext outside permitted size")
		}
		return internal.OpenMessage(priv, m)
	})
}
