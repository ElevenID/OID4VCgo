// Package openbao adapts OpenBao Transit keys to sealing.Sealer and crypto.Signer.
// The caller supplies its authenticated client; this package neither
// manages credentials nor exports key material.
package openbao

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"github.com/idfoundry/oid4vcgo/sealing"
)

// WriteFunc calls an authenticated Transit endpoint and returns its data
// object. Implementations must return an error for an unsuccessful request.
// Paths are relative to the API root, without a leading slash or /v1 prefix.
// The caller is responsible for TLS, authentication and request timeouts.
// The function must be safe for concurrent calls if an adapter is shared.
type WriteFunc func(ctx context.Context, path string, data map[string]any) (map[string]any, error)

type sealer struct {
	write       WriteFunc
	encryptPath string
	decryptPath string
}

var _ sealing.SealerContext = (*sealer)(nil)

// NewSealer uses a pre-provisioned, non-derived Transit AEAD key, for
// example aes256-gcm96 with export disabled. mount is the mount path,
// without leading/trailing slashes; key is a single path segment.
// Grant the client update (not create) on the two endpoints only.
// OpenBao authenticates additional data and manages ciphertext versions.
// Provisioning and verifying key configuration are the operator's responsibility.
func NewSealer(write WriteFunc, mount, key string) (sealing.SealerContext, error) {
	if err := validateTarget(write, mount, key); err != nil {
		return nil, err
	}
	return &sealer{
		write:       write,
		encryptPath: mount + "/encrypt/" + key,
		decryptPath: mount + "/decrypt/" + key,
	}, nil
}

func validateTarget(write WriteFunc, mount, key string) error {
	if write == nil || !validSegment(key) {
		return errors.New("openbao: invalid writer or key")
	}
	for segment := range strings.SplitSeq(mount, "/") {
		if !validSegment(segment) {
			return errors.New("openbao: invalid transit mount")
		}
	}
	return nil
}

func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		allowed := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !allowed {
			return false
		}
	}
	return true
}

func (s *sealer) Seal(plaintext, additionalData []byte) ([]byte, error) {
	return s.SealContext(context.Background(), plaintext, additionalData)
}

func (s *sealer) Open(sealed, additionalData []byte) ([]byte, error) {
	return s.OpenContext(context.Background(), sealed, additionalData)
}

func (s *sealer) SealContext(ctx context.Context, plaintext, additionalData []byte) ([]byte, error) {
	// A fixed prefix supports empty records even on Transit deployments
	// that reject an empty plaintext parameter. It is authenticated by AEAD.
	record := make([]byte, len(plaintext)+1)
	record[0] = 1
	copy(record[1:], plaintext)
	defer clear(record)
	value, err := s.call(ctx, s.encryptPath, "plaintext", base64.StdEncoding.EncodeToString(record), additionalData, "ciphertext")
	if err != nil {
		return nil, err
	}
	if !validCiphertext(value) {
		return nil, errors.New("openbao: invalid ciphertext response")
	}
	return []byte(value), nil
}

func (s *sealer) OpenContext(ctx context.Context, sealed, additionalData []byte) ([]byte, error) {
	if !validCiphertext(string(sealed)) {
		return nil, errors.New("openbao: invalid ciphertext")
	}
	value, err := s.call(ctx, s.decryptPath, "ciphertext", string(sealed), additionalData, "plaintext")
	if err != nil {
		return nil, err
	}
	record, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(record) == 0 || record[0] != 1 {
		clear(record)
		return nil, errors.New("openbao: invalid sealed record")
	}
	return record[1:], nil
}

// Transit returns a versioned base64 ciphertext. Reject alternative textual
// representations before handing them to a potentially permissive decoder.
func validCiphertext(value string) bool {
	versioned, ok := strings.CutPrefix(value, "vault:v")
	if !ok {
		return false
	}
	version, encoded, ok := strings.Cut(versioned, ":")
	if !ok {
		return false
	}
	n, err := strconv.ParseUint(version, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != version {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) != 0 && base64.StdEncoding.EncodeToString(decoded) == encoded
}

func (s *sealer) call(ctx context.Context, path, field, value string, additionalData []byte, output string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	data, err := s.write(ctx, path, map[string]any{
		field:             value,
		"associated_data": base64.StdEncoding.EncodeToString(additionalData),
	})
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	if err != nil {
		// Do not expose a remote error that could contain record contents.
		return "", errors.New("openbao: transit request failed")
	}
	result, ok := data[output].(string)
	if !ok {
		return "", errors.New("openbao: malformed transit response")
	}
	return result, nil
}
