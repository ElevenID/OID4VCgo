package jose

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
)

func TestRSAIssuerOnly(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []Alg{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		t.Run(string(alg), func(t *testing.T) {
			compact, err := SignSDJWTIssuer(alg, key, nil, []byte(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			header, payload, err := VerifySDJWTIssuer(alg, &key.PublicKey, compact)
			if err != nil || header["alg"] != string(alg) || string(payload) != "{}" {
				t.Fatalf("issuer proof rejected: %v", err)
			}
			if IsSupported(alg) || IsVerifiable(alg) {
				t.Fatal("issuer-only algorithm advertised outside issuer role")
			}
			if _, err := Sign(alg, key, nil, []byte(`{}`)); err == nil {
				t.Fatal("generic signing unexpectedly accepted issuer-only algorithm")
			}
			if _, _, err := Verify(alg, &key.PublicKey, compact); err == nil {
				t.Fatal("generic verification unexpectedly accepted issuer-only algorithm")
			}
			parts := strings.Split(compact, ".")
			for _, tc := range []struct {
				alg   Alg
				pub   *rsa.PublicKey
				token string
			}{
				{alg, &other.PublicKey, compact},
				{alg, &key.PublicKey, parts[0] + "." + b64.EncodeToString([]byte(`{"tampered":true}`)) + "." + parts[2]},
				{alg, &key.PublicKey, parts[0] + "." + parts[1] + "." + b64.EncodeToString([]byte{1})},
				{ES256, &key.PublicKey, compact},
				{alg, &rsa.PublicKey{N: key.N, E: 2}, compact},
			} {
				if _, _, err := VerifySDJWTIssuer(tc.alg, tc.pub, tc.token); err == nil {
					t.Fatal("invalid issuer proof accepted")
				}
			}
		})
	}
	// JOSE requires the PSS salt length to equal the hash length, not merely
	// to be recoverable from a valid PSS signature.
	input, err := signingInput("PS256", nil, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	h := crypto.SHA256.New()
	h.Write([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h.Sum(nil), &rsa.PSSOptions{SaltLength: 8, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySDJWTIssuer("PS256", &key.PublicKey, input+"."+b64.EncodeToString(sig)); err == nil {
		t.Fatal("non-JOSE PSS salt length accepted")
	}
}
