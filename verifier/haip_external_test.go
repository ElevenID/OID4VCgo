package verifier_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/idfoundry/oid4vcgo/internal/jwe"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestOpenHAIPResponseWith(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, enc := range []jwe.Enc{jwe.A128GCM, jwe.A256GCM} {
		for _, kid := range []string{"", "request-key", "other-key"} {
			for _, body := range []string{`{"vp_token":"legacy","state":"s"}`, `{"vp_token":{"id":["token"]}}`, `{"error":"access_denied","state":"s"}`, `{"vp_token":"a","vp_token":"b"}`, `{"vp_token":{"id":["a"],"id":["b"]}}`, `null`, `[]`} {
				compact, err := jwe.Encrypt(&key.PublicKey, enc, []byte(body), jwe.EncryptOptions{KeyID: kid})
				if err != nil {
					t.Fatal(err)
				}
				calls := 0
				open := func(_ context.Context, m verifier.EncryptedResponse) ([]byte, error) {
					calls++
					if m.Compact() != compact {
						t.Fatal("provider did not receive original compact bytes")
					}
					return jwe.OpenMessage(key, m)
				}
				got, err := verifier.OpenHAIPResponseWith(context.Background(), compact, "request-key", open)
				valid := kid != "other-key" && (strings.Contains(body, "legacy") || strings.Contains(body, "token\"]") || strings.Contains(body, "access_denied"))
				if valid {
					if err != nil || string(got) != body || calls != 1 {
						t.Fatalf("valid response rejected: enc=%v kid=%q err=%v", enc, kid, err)
					}
				} else if err == nil || (kid == "other-key" && calls != 0) {
					t.Fatalf("invalid response accepted: enc=%v kid=%q calls=%d body=%s", enc, kid, calls, body)
				}
			}
		}
	}
	compact, err := jwe.Encrypt(&key.PublicKey, jwe.A128GCM, []byte(`{"vp_token":"token"}`), jwe.EncryptOptions{KeyID: "request-key"})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"zip", "jwk", "crit", "unexpected"} {
		parts := strings.Split(compact, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
		var header map[string]any
		if err := json.Unmarshal(raw, &header); err != nil {
			t.Fatal(err)
		}
		header[field] = "DEF"
		raw, _ = json.Marshal(header)
		parts[0] = base64.RawURLEncoding.EncodeToString(raw)
		_, err := verifier.OpenHAIPResponseWith(context.Background(), strings.Join(parts, "."), "request-key", func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
			t.Fatal("invalid envelope reached custodian")
			return nil, nil
		})
		if err == nil {
			t.Fatalf("accepted unsupported %s header", field)
		}
	}
	_, err = verifier.OpenHAIPResponseWith(context.Background(), compact, "request-key", func(context.Context, verifier.EncryptedResponse) ([]byte, error) {
		return []byte("{}"), nil
	})
	if err == nil {
		t.Fatal("accepted differently sized plaintext")
	}
}
