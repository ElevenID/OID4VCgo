package verifier_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/internal/jwe"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestRemoteResponse(t *testing.T) {
	cfg, deps := validConfig(t)
	v, err := verifier.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	key := testP256Key(t)
	query := testQuery(t)
	const body = `{"vp_token":{"identity_credential":["presentation"]},"state":"request-1"}`
	encrypt := func(payload string, enc jwe.Enc, zip jwe.Zip) string {
		t.Helper()
		result, err := jwe.Encrypt(&key.PublicKey, enc, []byte(payload), jwe.EncryptOptions{KeyID: "kid", Zip: zip})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	ctx := t.Context()
	for _, enc := range []jwe.Enc{jwe.A128GCM, jwe.A256GCM} {
		token := encrypt(body, enc, "")
		want, err := v.ParseDirectPostJWTResponse(token, key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.ParseDirectPostJWTResponseWith(ctx, token, "kid", query, func(c context.Context, m verifier.EncryptedResponse) ([]byte, error) {
			if c != ctx || m.Compact() != token {
				t.Fatal("provider did not receive the context and original compact message")
			}
			return jwe.OpenMessage(key, m)
		})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: remote parse differs from local: %v", enc, err)
		}
	}
	token := encrypt(body, jwe.A128GCM, "")
	unexpected := func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
		t.Fatal("invalid input reached the provider")
		return nil, nil
	}
	for _, invalid := range []string{"invalid", encrypt(body, jwe.A192GCM, ""), encrypt(body, jwe.A128GCM, jwe.DEF), strings.Repeat("x", jwe.MaxCompactBytes+1)} {
		if _, err := v.ParseDirectPostJWTResponseWith(ctx, invalid, "kid", query, unexpected); err == nil {
			t.Error("accepted an invalid or unoffered envelope")
		}
	}
	for _, id := range []string{"", "wrong"} {
		if _, err := v.ParseDirectPostJWTResponseWith(ctx, token, id, query, unexpected); err == nil {
			t.Error("accepted an unbound key")
		}
	}
	if _, err := v.ParseDirectPostJWTResponseWith(ctx, token, "kid", dcql.Query{}, unexpected); err == nil {
		t.Error("accepted empty query")
	}
	if _, err := v.ParseDirectPostJWTResponseWith(ctx, token, "kid", query, nil); err == nil {
		t.Error("accepted missing provider")
	}
	failed := errors.New("private provider diagnostics")
	_, err = v.ParseDirectPostJWTResponseWith(ctx, token, "kid", query, func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
		return []byte(body), failed
	})
	if err == nil || strings.Contains(err.Error(), failed.Error()) || errors.Is(err, failed) {
		t.Error("provider failure must reject the response and discard diagnostics")
	}
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	_, err = v.ParseDirectPostJWTResponseWith(cancelled, token, "kid", query, func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
		cancel()
		return []byte(body), nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled during decryption: %v", err)
	}
	if _, err := v.ParseDirectPostJWTResponseWith(cancelled, token, "kid", query, unexpected); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled before decryption: %v", err)
	}
	open := func(_ context.Context, m verifier.EncryptedResponse) ([]byte, error) { return jwe.OpenMessage(key, m) }
	unrequested := encrypt(`{"vp_token":{"another":["presentation"]}}`, jwe.A128GCM, "")
	_, err = v.ParseDirectPostJWTResponseWith(ctx, unrequested, "kid", query, open)
	var verr *verifier.Error
	if !errors.As(err, &verr) || verr.Reason() != verifier.ReasonNotAnswered {
		t.Errorf("unrequested credential: %v", err)
	}
}
