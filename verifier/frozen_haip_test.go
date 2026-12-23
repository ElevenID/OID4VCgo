package verifier_test

import (
	"context"
	"testing"
	"time"

	fapi "github.com/idfoundry/fapigo"

	"github.com/idfoundry/oid4vcgo/internal/jose"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestVerifyFrozenHAIPResponse(t *testing.T) {
	cfg, deps := validConfig(t)
	caIssuedClientCert(t, &cfg, &deps)
	cfg.Assurance = verifier.AssuranceProduction
	v, err := verifier.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"", "https://verifier.example.com"} {
		t.Run(origin, func(t *testing.T) {
			nonce, state, aud := "frozen-nonce", "frozen-state", v.ClientID()
			var origins []string
			if origin != "" {
				state, aud, origins = "", "origin:"+origin, []string{origin}
			}
			fixture := newSDJWTVCPresentation(t, aud, nonce)
			binding := verifier.FrozenHAIPRequest{
				ClientCertificate: cfg.ClientCertificate,
				ClientID: v.ClientID(), ResponseURI: cfg.ResponseURI, State: state,
			}
			if origin != "" {
				binding.ResponseURI = fapi.URL{}
			}
			req := verifier.VerifyResponseRequest{
				Query: testIdentityQuery(t),
				Response: verifier.ParsedResponse{State: state, VPToken: map[string][]string{"identity_credential": {fixture.compact}}},
				ExpectedNonce: nonce, Origin: origin, ExpectedOrigins: origins,
				IssuerKeys: declaringSDJWTVCIssuerKeyResolver{
					fixedSDJWTVCIssuerKeyResolver: fixedSDJWTVCIssuerKeyResolver{pub: &fixture.issuerKey.PublicKey, alg: jose.ES256},
					hardened: true,
				},
				MaxKeyBindingAge: time.Minute,
				AllowUnanchoredSDJWTVCIssuers: true,
				AnyIssuerForAnyType: true,
				NoStatusCheck: true,
			}
			result, err := verifier.VerifyFrozenHAIPResponse(context.Background(), binding, req)
			if err != nil || len(result.Credentials) != 1 || result.Credentials[0].Claims["given_name"] != "Alice" {
				t.Fatalf("verify frozen request: %v", err)
			}
			for name, mutate := range map[string]func(*verifier.FrozenHAIPRequest, *verifier.VerifyResponseRequest){
				"response URI": func(b *verifier.FrozenHAIPRequest, _ *verifier.VerifyResponseRequest) {
					if origin == "" {
						b.ResponseURI = fapi.URL{}
					} else {
						b.ResponseURI = cfg.ResponseURI
					}
				},
				"client id": func(b *verifier.FrozenHAIPRequest, _ *verifier.VerifyResponseRequest) { b.ClientID = "x509_hash:wrong" },
				"state": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.Response.State = "wrong" },
				"nonce": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.ExpectedNonce = "wrong" },
				"origin": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.Origin = "https://other.example" },
				"issuer policy": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.AnyIssuerForAnyType = false },
				"status policy": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.NoStatusCheck = false },
				"key custody": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.ResponseEncryptionKey = fixture.holderKey },
			} {
				b, r := binding, req
				mutate(&b, &r)
				if _, err := verifier.VerifyFrozenHAIPResponse(context.Background(), b, r); err == nil {
					t.Errorf("accepted changed %s", name)
				}
			}
		})
	}
}
