package verifier_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/idfoundry/oid4vcgo/internal/jwe"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestRemoteResponseSize(t *testing.T) {
	cfg, deps := validConfig(t)
	key := testP256Key(t)
	query := testQuery(t)
	encrypt := func(n int) string {
		t.Helper()
		const prefix = `{"vp_token":{"identity_credential":["`
		const suffix = `"]}}`
		body := prefix + strings.Repeat("x", n-len(prefix)-len(suffix)) + suffix
		result, err := jwe.Encrypt(&key.PublicKey, jwe.A128GCM, []byte(body), jwe.EncryptOptions{KeyID: "kid"})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	const mib = 1 << 20
	large := encrypt(mib)
	if len(large) <= mib || len(large) > 2*mib {
		t.Fatal("unexpected compact size")
	}
	calls := 0
	open := func(_ context.Context, m verifier.EncryptedResponse) ([]byte, error) {
		calls++
		return jwe.OpenMessage(key, m)
	}
	tooLarge := encrypt(mib + 1)
	for _, limit := range []int{-1, 2*mib + 1} {
		cfg.MaxRemoteResponseBytes = limit
		if _, err := verifier.New(cfg, deps); err == nil {
			t.Errorf("accepted invalid limit %d", limit)
		}
	}
	for _, tc := range []struct {
		name   string
		limit  int
		token  string
		accept bool
	}{
		{"default", 0, large, false},
		{"one byte short", len(large) - 1, large, false},
		{"exact", len(large), large, true},
		{"room for encoding", 2 * mib, large, true},
		{"plaintext over limit", 2 * mib, tooLarge, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.MaxRemoteResponseBytes = tc.limit
			v, err := verifier.New(cfg, deps)
			if err != nil {
				t.Fatal(err)
			}
			calls = 0
			parsed, err := v.ParseDirectPostJWTResponseWith(t.Context(), tc.token, "kid", query, open)
			if tc.accept {
				if err != nil || calls != 1 || len(parsed.VPToken["identity_credential"]) != 1 {
					t.Fatalf("accepted response: calls=%d err=%v", calls, err)
				}
			} else {
				var malformed *verifier.Error
				if !errors.As(err, &malformed) || malformed.Reason() != verifier.ReasonMalformed || calls != 0 {
					t.Fatalf("oversized response: calls=%d err=%v", calls, err)
				}
			}
			if _, err := v.ParseDirectPostJWTResponse(tc.token, key); err == nil {
				t.Fatal("remote setting changed local parsing")
			}
		})
	}
}
