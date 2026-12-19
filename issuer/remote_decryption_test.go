package issuer_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/internal/jwe"
	"github.com/idfoundry/oid4vcgo/issuer"
)

func remoteKey(t *testing.T, pub *ecdsa.PublicKey, open func(context.Context, issuer.EncryptedRequest) ([]byte, error)) issuer.RequestDecryptionKey {
	t.Helper()
	p, err := pub.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	key, err := issuer.NewRemoteRequestDecryptionKey("remote", p, open)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func compactRequest(t *testing.T, pub *ecdsa.PublicKey, kid string, body []byte, enc jwe.Enc, zip jwe.Zip) string {
	t.Helper()
	compact, err := jwe.Encrypt(pub, enc, body, jwe.EncryptOptions{KeyID: kid, Zip: zip})
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func TestRemoteRequestKeyConfiguration(t *testing.T) {
	priv := testP256Key(t)
	pub, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	open := func(_ context.Context, m issuer.EncryptedRequest) ([]byte, error) {
		return jwe.OpenMessage(priv, m)
	}
	for _, p := range []*ecdh.PublicKey{nil, other.PublicKey()} {
		if _, err := issuer.NewRemoteRequestDecryptionKey("remote", p, open); err == nil {
			t.Error("accepted invalid public key")
		}
	}
	if _, err := issuer.NewRemoteRequestDecryptionKey("", pub, open); err == nil {
		t.Error("accepted empty kid")
	}
	if _, err := issuer.NewRemoteRequestDecryptionKey("remote", pub, nil); err == nil {
		t.Error("accepted nil opener")
	}
	key := remoteKey(t, &priv.PublicKey, open)
	both := key
	both.PrivateKey = priv
	for _, keys := range [][]issuer.RequestDecryptionKey{{both}, {key, testRequestDecryptionKey(t, "remote")}} {
		cfg := validConfig(t)
		cfg.RequestEncryption = &issuer.RequestEncryptionSupport{Keys: keys, EncValuesSupported: []jwe.Enc{jwe.A128GCM}}
		if _, err := issuer.New(cfg, validDependencies(t)); err == nil {
			t.Error("accepted ambiguous key")
		}
	}
}

// Exercise both HTTP handlers, including proof validation and deferred
// retrieval. Only the stand-in provider sees the test private key.
func TestRemoteRequestHandlers(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(t.Context(), marker{}, true)
	priv := testP256Key(t)
	calls := 0
	key := remoteKey(t, &priv.PublicKey, func(ctx context.Context, m issuer.EncryptedRequest) ([]byte, error) {
		calls++
		if ctx.Value(marker{}) != true {
			t.Fatal("lost HTTP request context")
		}
		return jwe.OpenMessage(priv, m)
	})
	configure := func(cfg *issuer.Config) {
		cfg.RequestEncryption = &issuer.RequestEncryptionSupport{
			Keys:               []issuer.RequestDecryptionKey{testRequestDecryptionKey(t, "local"), key},
			EncValuesSupported: []jwe.Enc{jwe.A128GCM, jwe.A256GCM}, ZipValuesSupported: []jwe.Zip{jwe.DEF}, Required: true,
		}
	}
	f := newCredentialEndpointFixture(t, func(cfg *issuer.Config, _ *issuer.Dependencies) { configure(cfg) })
	published := f.iss.Metadata().CredentialRequestEncryption.JWKS.Keys[1]
	pub, err := published.PublicKey()
	if err != nil || !priv.PublicKey.Equal(pub) || published.Kid != "remote" || published.Use != "enc" || published.Alg != jwe.ECDHES {
		t.Fatalf("incorrect recipient metadata: %+v (%v)", published, err)
	}
	issue, _ := newCredentialHandler(t, f, nil)
	poll, store := deferredHandler(t, configure)
	store.put("txn-1", issuer.DeferredTransactionRecord{
		ClientID: "client-a", Status: issuer.DeferredTransactionIssued,
		Credentials: []oid4vci.IssuedCredential{{Credential: "signed-credential"}},
	})
	for _, tc := range []struct {
		handler http.Handler
		body    string
		enc     jwe.Enc
		zip     jwe.Zip
	}{
		{issue, sdjwtCredentialRequestBody(t, f), jwe.A256GCM, jwe.DEF},
		{poll, `{"transaction_id":"txn-1"}`, jwe.A128GCM, ""},
	} {
		compact := compactRequest(t, &priv.PublicKey, published.Kid, []byte(tc.body), tc.enc, tc.zip)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(compact))
		req.Header.Set("Content-Type", "application/jwt")
		w := httptest.NewRecorder()
		tc.handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"credentials"`) {
			t.Errorf("response = %d %s", w.Code, w.Body)
		}
	}
	if calls != 2 {
		t.Errorf("provider calls = %d, want 2", calls)
	}
}

func TestRemoteRequestChecks(t *testing.T) {
	priv := testP256Key(t)
	calls := 0
	key := remoteKey(t, &priv.PublicKey, func(_ context.Context, m issuer.EncryptedRequest) ([]byte, error) {
		calls++
		return jwe.OpenMessage(priv, m)
	})
	iss, local := newEncryptionIssuer(t, func(cfg *issuer.Config) {
		cfg.RequestEncryption.Keys = append(cfg.RequestEncryption.Keys, key)
	})
	body := []byte(`{"transaction_id":"txn"}`)
	localJWE := compactRequest(t, &local.PrivateKey.PublicKey, local.KeyID, body, jwe.A128GCM, "")
	if got, ok, err := iss.DecryptRequestBody([]byte(localJWE), "application/jwt"); err != nil || !ok || !bytes.Equal(got, body) {
		t.Fatalf("local key: %q, %v", got, err)
	}
	valid := compactRequest(t, &priv.PublicKey, key.KeyID, body, jwe.A128GCM, "")
	parts := strings.Split(valid, ".")
	parts[4] = "AA"
	for _, bad := range []string{
		strings.Join(parts, "."),
		compactRequest(t, &priv.PublicKey, "missing", body, jwe.A128GCM, ""),
		compactRequest(t, &priv.PublicKey, key.KeyID, body, jwe.A192GCM, ""),
	} {
		requireRequestRefusal(t, t.Context(), iss, bad)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := requireRequestRefusal(t, ctx, iss, valid); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
	if calls != 0 {
		t.Fatalf("unexpected provider calls: %d", calls)
	}
	requireRequestRefusal(t, t.Context(), iss, compactRequest(t, &local.PrivateKey.PublicKey, key.KeyID, body, jwe.A128GCM, ""))
	oversized := bytes.Repeat([]byte("x"), issuer.MaxCredentialRequestBytes+1)
	requireRequestRefusal(t, t.Context(), iss, compactRequest(t, &priv.PublicKey, key.KeyID, oversized, jwe.A128GCM, jwe.DEF))
	if calls != 2 {
		t.Errorf("provider calls = %d, want 2", calls)
	}
}

func requireRequestRefusal(t *testing.T, ctx context.Context, iss *issuer.Issuer, compact string) error {
	t.Helper()
	got, ok, err := iss.DecryptRequestBodyContext(ctx, []byte(compact), "application/jwt")
	var problem *issuer.Error
	if got != nil || ok || !errors.As(err, &problem) || problem.Code() != issuer.ErrorInvalidEncryptionParameters {
		t.Fatalf("expected rejection, got %q, %v, %v", got, ok, err)
	}
	return err
}

func TestRemoteRequestProviderFailure(t *testing.T) {
	priv := testP256Key(t)
	body := []byte(`{"transaction_id":"txn"}`)
	compact := compactRequest(t, &priv.PublicKey, "remote", body, jwe.A128GCM, "")
	privateErr := errors.New("private diagnostic")
	for _, mode := range []string{"error", "wrong length", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			key := remoteKey(t, &priv.PublicKey, func(context.Context, issuer.EncryptedRequest) ([]byte, error) {
				switch mode {
				case "cancel":
					cancel()
					return body, nil
				case "wrong length":
					return body[:1], nil
				default:
					return body, privateErr
				}
			})
			iss, _ := newEncryptionIssuer(t, func(cfg *issuer.Config) {
				cfg.RequestEncryption.Keys = []issuer.RequestDecryptionKey{key}
			})
			err := requireRequestRefusal(t, ctx, iss, compact)
			if errors.Is(err, privateErr) || strings.Contains(err.Error(), privateErr.Error()) {
				t.Error("exposed provider details")
			}
			if mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Errorf("cancel: %v", err)
			}
		})
	}
}

// jwcrypto 1.6.4, ECDH-ES + A192GCM + DEF, P-256 test scalar 1.
// Authenticating this independent fixture requires both party values
// and the original, non-canonicalized protected header.
func TestRemoteRequestInterop(t *testing.T) {
	const compact = "eyJhbGciOiJFQ0RILUVTIiwiYXB1IjoiZDJGc2JHVjAiLCJhcHYiOiJhWE56ZFdWeSIsImVuYyI6IkExOTJHQ00iLCJlcGsiOnsiY3J2IjoiUC0yNTYiLCJrdHkiOiJFQyIsIngiOiJxTlFqMDc0RFdCTjlBMTA1cmhsTWFPakVWNU5XSm9zc19od0xHQ0RDR1ZjIiwieSI6IkxMUGFELWpJZkQtSTkxNjd2QjQyYndfdDkwSGdXQlNnYllHNWM1SEFVQlEifSwia2lkIjoicmVtb3RlIiwiemlwIjoiREVGIn0..9JqW8eqgPzKtNfhZ.JezSQgxW-1mGMCh1OkaWTgq5czL5Fo2e9j0.b3KisvsNOCv9lyAGvfOE7A"
	raw := make([]byte, 32)
	raw[31] = 1
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatal(err)
	}
	key := remoteKey(t, &priv.PublicKey, func(_ context.Context, m issuer.EncryptedRequest) ([]byte, error) {
		if m.Compact() != compact {
			t.Fatal("provider did not receive the original compact JWE")
		}
		if string(m.PartyUInfo) != "wallet" || string(m.PartyVInfo) != "issuer" {
			t.Error("party information lost")
		}
		return jwe.OpenMessage(priv, m)
	})
	iss, _ := newEncryptionIssuer(t, func(cfg *issuer.Config) {
		cfg.RequestEncryption.Keys = []issuer.RequestDecryptionKey{key}
		cfg.RequestEncryption.EncValuesSupported = []jwe.Enc{jwe.A128GCM, jwe.A192GCM, jwe.A256GCM}
	})
	req, err := iss.ParseDeferredCredentialRequest([]byte(compact), "application/jwt")
	if err != nil || req.TransactionID != "txn" || !req.RequestWasEncrypted {
		t.Fatalf("deferred request = %+v, %v", req, err)
	}
}
