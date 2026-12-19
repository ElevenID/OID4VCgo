package verifier_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestRequestObjectExternalRecipient(t *testing.T) {
	cfg, deps, v := newTestVerifierWithConfig(t)
	recipientKey := testP256Key(t)
	public, err := recipientKey.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	recipient := &verifier.ResponseEncryptionRecipient{KeyID: "provider-version-1", PublicKey: public}
	redirect, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{
		Query: testQuery(t), ResponseRecipient: recipient, WalletNonce: "wallet-nonce",
	})
	if err != nil || redirect.ResponseDecryptionKey != nil || redirect.ResponseEncryptionKeyID != recipient.KeyID {
		t.Fatalf("external redirect response key: %v", err)
	}
	second, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dcRecipient := &verifier.ResponseEncryptionRecipient{KeyID: "provider-version-2", PublicKey: second.PublicKey()}
	dc, err := v.BuildDCAPIAuthorizationRequest(verifier.BuildDCAPIAuthorizationRequestRequest{
		Query: testQuery(t), ResponseRecipient: dcRecipient, ExpectedOrigins: []string{"https://verifier.example"},
	})
	if err != nil || dc.ResponseDecryptionKey != nil {
		t.Fatalf("external DC API response key: %v", err)
	}
	for _, tc := range []struct {
		object string
		key    *verifier.ResponseEncryptionRecipient
	}{
		{redirect.RequestObject, recipient},
		{dc.RequestObject, dcRecipient},
	} {
		claims := verifyAndParseRequestObject(t, cfg, deps, tc.object)
		checkRequestObjectClientMetadataJWKS(t, claims)
		got := claims.ClientMetadata.JWKS.Keys[0]
		point := tc.key.PublicKey.Bytes()
		if got.Kid != tc.key.KeyID || got.X != base64.RawURLEncoding.EncodeToString(point[1:33]) || got.Y != base64.RawURLEncoding.EncodeToString(point[33:]) {
			t.Error("request advertises a different recipient")
		}
	}
}

func TestInvalidResponseRecipientDoesNotGenerateALocalKey(t *testing.T) {
	_, _, v := newTestVerifierWithConfig(t)
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*verifier.ResponseEncryptionRecipient{
		{KeyID: "missing-key"}, {PublicKey: p256.PublicKey()},
		{KeyID: "\xff", PublicKey: p256.PublicKey()}, {KeyID: "other-curve", PublicKey: p384.PublicKey()},
	} {
		if _, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{
			Query: testQuery(t), ResponseRecipient: bad,
		}); err == nil {
			t.Error("redirect accepted invalid recipient")
		}
		if _, err := v.BuildDCAPIAuthorizationRequest(verifier.BuildDCAPIAuthorizationRequestRequest{
			Query: testQuery(t), ExpectedOrigins: []string{"https://verifier.example"}, ResponseRecipient: bad,
		}); err == nil {
			t.Error("DC API accepted invalid recipient")
		}
	}
}
