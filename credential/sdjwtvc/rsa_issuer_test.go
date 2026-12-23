package sdjwtvc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"testing"
	"time"

	oid4vci "github.com/idfoundry/oid4vcgo"
)

func TestRSAIssuerWithECDSAHolder(t *testing.T) {
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cnf := map[string]any{"jwk": map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(holder.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(holder.Y.FillBytes(make([]byte, 32))),
	}}
	for _, algorithm := range []oid4vci.JOSEAlg{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		t.Run(string(algorithm), func(t *testing.T) {
			credential, _, err := Issue(issuer, algorithm, Claims{
				VCT: "urn:example:employee", Iss: "https://issuer.example", CNF: cnf,
				Additional: map[string]any{"name": SD("Synthetic")},
			}, IssueOptions{})
			if err != nil {
				t.Fatal(err)
			}
			presentation, err := Parse(credential)
			if err != nil {
				t.Fatal(err)
			}
			kb, err := NewKeyBindingJWT(holder, oid4vci.ES256, presentation, DefaultHashAlg, KeyBindingClaims{Audience: "verifier", Nonce: "nonce"})
			if err != nil {
				t.Fatal(err)
			}
			bare, err := presentation.SDJWT()
			if err != nil {
				t.Fatal(err)
			}
			opts := VerifyOptions{
				RequireKeyBinding: KeyBindingRequired,
				HolderPublicKey:   &holder.PublicKey,
				KeyBindingAlg:     oid4vci.ES256,
				ExpectedAudience:  "verifier",
				ExpectedNonce:     "nonce",
				MaxKeyBindingAge:  5 * time.Minute,
			}
			verified, err := VerifyPresentation(bare+kb, &issuer.PublicKey, algorithm, opts)
			if err != nil || verified.Payload["name"] != "Synthetic" {
				t.Fatalf("signed disclosure rejected: %v", err)
			}
			opts.ExpectedNonce = "wrong"
			if _, err := VerifyPresentation(bare+kb, &issuer.PublicKey, algorithm, opts); err == nil {
				t.Fatal("incorrect nonce accepted")
			}
		})
	}
}
