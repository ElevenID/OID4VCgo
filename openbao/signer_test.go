package openbao_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/idfoundry/oid4vcgo/openbao"
)

func signingKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

func TestSignerRequest(t *testing.T) {
	key, der := signingKey(t, elliptic.P256())
	digest := sha256.Sum256([]byte("signing input"))
	write := func(_ context.Context, path string, data map[string]any) (map[string]any, error) {
		if path != "org/transit/sign/issuer" || data["key_version"] != 7 ||
			data["hash_algorithm"] != "sha2-256" || data["prehashed"] != true ||
			data["marshaling_algorithm"] != "asn1" || data["input"] != base64.StdEncoding.EncodeToString(digest[:]) {
			t.Fatal("unexpected signing request")
		}
		raw, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		return map[string]any{"signature": "vault:v7:" + base64.StdEncoding.EncodeToString(raw)}, err
	}
	s, err := openbao.NewES256Signer(write, "org/transit", "issuer", 7, der)
	if err != nil {
		t.Fatal(err)
	}
	clear(der)
	pub := s.Public().(*ecdsa.PublicKey)
	if !pub.Equal(key.Public()) || pub == s.Public() {
		t.Fatal("expected independent public key copies")
	}
	sig, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatalf("invalid DER signature: %v", err)
	}
}

func TestSignerRejectsInvalidInputsLocally(t *testing.T) {
	_, der := signingKey(t, elliptic.P256())
	_, wrongCurve := signingKey(t, elliptic.P384())
	write := func(context.Context, string, map[string]any) (map[string]any, error) {
		t.Fatal("invalid input reached Transit")
		return nil, nil
	}
	for _, tc := range []struct {
		key     string
		version int
		public  []byte
	}{
		{"key", 0, der}, {"key", -1, der}, {"key", 1, nil}, {"key", 1, wrongCurve}, {"../key", 1, der},
	} {
		if _, err := openbao.NewES256Signer(write, "transit", tc.key, tc.version, tc.public); err == nil {
			t.Error("accepted invalid signing configuration")
		}
	}
	s, err := openbao.NewES256Signer(write, "transit", "key", 1, der)
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), crypto.SHA384} {
		if _, err := s.Sign(rand.Reader, make([]byte, sha256.Size), opts); err == nil {
			t.Error("accepted invalid signer options")
		}
	}
	if _, err := s.Sign(rand.Reader, []byte("message"), crypto.SHA256); err == nil {
		t.Error("accepted incorrect digest size")
	}
}

func TestSignerRefusesInvalidResponses(t *testing.T) {
	key, der := signingKey(t, elliptic.P256())
	digest := sha256.Sum256([]byte("test"))
	raw, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	valid := base64.StdEncoding.EncodeToString(raw)
	for _, value := range []any{nil, 1, "vault:v2:" + valid, "vault:v1:" + valid + "\n", "vault:v1:!", "vault:v1:AA==", "vault:v1:" + strings.Repeat("A", 100)} {
		write := func(context.Context, string, map[string]any) (map[string]any, error) {
			if value == nil {
				return nil, errors.New("sensitive diagnostic")
			}
			return map[string]any{"signature": value}, nil
		}
		s, err := openbao.NewES256Signer(write, "transit", "key", 1, der)
		if err != nil {
			t.Fatal(err)
		}
		if sig, err := s.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil || sig != nil || strings.Contains(err.Error(), "sensitive") {
			t.Error("expected a redacted error without a signature")
		}
	}
}
