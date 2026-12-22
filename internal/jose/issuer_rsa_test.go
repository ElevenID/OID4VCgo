package jose

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestRSAIssuerOnly(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []Alg{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		t.Run(string(alg), func(t *testing.T) {
			if _, err := SignSDJWTIssuer(alg, key, nil, []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
			if IsSupported(alg) || IsVerifiable(alg) {
				t.Fatal("issuer-only algorithm advertised outside issuance")
			}
			if _, err := Sign(alg, key, nil, []byte(`{}`)); err == nil {
				t.Fatal("generic signing unexpectedly accepted issuer-only algorithm")
			}
		})
	}
}
