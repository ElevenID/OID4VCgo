package openbao

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"strings"
)

// NewES256Signer binds a Transit ecdsa-p256 key version to trusted DER
// SubjectPublicKeyInfo (for example, a certificate's RawSubjectPublicKeyInfo).
// Supply a positive version. Rotation requires a new signer with its own
// public key. The client needs only update access to the named sign endpoint.
// crypto.Signer has no request context, so configure a timeout on the client.
func NewES256Signer(write WriteFunc, mount, key string, version int, spki []byte) (crypto.Signer, error) {
	if err := validateTarget(write, mount, key); err != nil {
		return nil, err
	}
	if version <= 0 {
		return nil, errors.New("openbao: explicit signing key version required")
	}
	parsed, err := x509.ParsePKIXPublicKey(spki)
	pub, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("openbao: expected a P-256 public key")
	}
	return &es256Signer{write: write, path: mount + "/sign/" + key, version: version, spki: bytes.Clone(spki), pub: pub}, nil
}

type es256Signer struct {
	write   WriteFunc
	path    string
	version int
	spki    []byte
	pub     *ecdsa.PublicKey
}

func (s *es256Signer) Public() crypto.PublicKey {
	// Give the caller its own copy while retaining a fixed verification key.
	pub, _ := x509.ParsePKIXPublicKey(s.spki)
	return pub
}

func (s *es256Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, errors.New("openbao: ES256 requires a SHA-256 digest")
	}
	data, err := s.write(context.Background(), s.path, map[string]any{
		"input":                base64.StdEncoding.EncodeToString(digest),
		"prehashed":            true,
		"hash_algorithm":       "sha2-256",
		"marshaling_algorithm": "asn1",
		"key_version":          s.version,
	})
	if err != nil {
		return nil, errors.New("openbao: transit signing failed")
	}
	value, _ := data["signature"].(string)
	encoded, ok := strings.CutPrefix(value, "vault:v"+strconv.Itoa(s.version)+":")
	if !ok || len(encoded) > base64.StdEncoding.EncodedLen(72) || strings.ContainsAny(encoded, "\r\n") {
		return nil, errors.New("openbao: invalid Transit signature envelope")
	}
	// JOSE and COSE each convert DER to their own wire encoding.
	der, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || !ecdsa.VerifyASN1(s.pub, digest, der) {
		return nil, errors.New("openbao: signature does not verify under the configured key")
	}
	return der, nil
}
