package testsigner

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/idfoundry/oid4vcgo/internal/cose"
	"github.com/idfoundry/oid4vcgo/internal/jose"
)

// The remote owner accepts complete signing inputs, not caller-supplied
// digests. The test signer models that contract without a remote service.
type messageOnly struct {
	key     *ecdsa.PrivateKey
	message []byte
}

var _ crypto.MessageSigner = (*messageOnly)(nil)

func (s *messageOnly) Public() crypto.PublicKey { return &s.key.PublicKey }

func (*messageOnly) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("prehashed signing is not authorized")
}

func (s *messageOnly) SignMessage(r io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(s.message) != 0 {
		return nil, errors.New("wrong signing operation")
	}
	s.message = bytes.Clone(message)
	digest := sha256.Sum256(message)
	return ecdsa.SignASN1(r, s.key, digest[:])
}

func TestOriginalSigningInput(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"claim":"synthetic"}`)
	t.Run("JOSE", func(t *testing.T) {
		signer := &messageOnly{key: key}
		compact, err := jose.Sign(jose.ES256, signer, nil, payload)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(compact, ".")
		if string(signer.message) != strings.Join(parts[:2], ".") {
			t.Fatal("wrong original JWT signing input")
		}
		_, verified, err := jose.Verify(jose.ES256, signer.Public(), compact)
		if err != nil || !bytes.Equal(verified, payload) {
			t.Fatalf("verify JOSE: %v", err)
		}
	})
	t.Run("COSE", func(t *testing.T) {
		signer := &messageOnly{key: key}
		signed, err := cose.Sign(cose.ES256, signer, cose.Headers{}, cose.Headers{}, payload, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(signer.message, payload) {
			t.Fatal("wrong original COSE Sig_structure")
		}
		_, _, verified, err := cose.Verify(cose.ES256, signer.Public(), signed, nil)
		if err != nil || !bytes.Equal(verified, payload) {
			t.Fatalf("verify COSE: %v", err)
		}
	})
}
