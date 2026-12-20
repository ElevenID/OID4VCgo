package openbao_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/idfoundry/oid4vcgo/openbao"
	"github.com/idfoundry/oid4vcgo/sealing"
	"github.com/idfoundry/oid4vcgo/sealing/sealingtest"
)

// fakeTransit uses a real local AEAD to model Transit authentication of
// associated_data. It does not establish compatibility with a live server.
func fakeTransit(t *testing.T) openbao.WriteFunc {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	local, err := sealing.AESGCMSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	return func(_ context.Context, path string, data map[string]any) (map[string]any, error) {
		ad, err := base64.StdEncoding.DecodeString(data["associated_data"].(string))
		if err != nil {
			return nil, err
		}
		switch path {
		case "secret/transit/encrypt/records":
			record, err := base64.StdEncoding.DecodeString(data["plaintext"].(string))
			if err != nil {
				return nil, err
			}
			sealed, err := local.Seal(record, ad)
			if err != nil {
				return nil, err
			}
			return map[string]any{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(sealed)}, nil
		case "secret/transit/decrypt/records":
			ciphertext := data["ciphertext"].(string)
			if !strings.HasPrefix(ciphertext, "vault:v1:") {
				return nil, errors.New("invalid ciphertext")
			}
			sealed, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(ciphertext, "vault:v1:"))
			if err != nil {
				return nil, err
			}
			record, err := local.Open(sealed, ad)
			if err != nil {
				return nil, err
			}
			return map[string]any{"plaintext": base64.StdEncoding.EncodeToString(record)}, nil
		default:
			return nil, errors.New("unexpected transit path")
		}
	}
}

func TestContract(t *testing.T) {
	s, err := openbao.NewSealer(fakeTransit(t), "secret/transit", "records")
	if err != nil {
		t.Fatal(err)
	}
	sealingtest.TestSealerContract(t, s)
	for _, plaintext := range [][]byte{nil, {}, {0, 255, 1, 0}} {
		ad := []byte{0, 255, 2}
		encrypted, err := s.Seal(plaintext, ad)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := s.Open(encrypted, ad)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatalf("binary round trip failed: %v", err)
		}
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	write := fakeTransit(t)
	for _, pair := range [][2]string{{"", "key"}, {"a/../b", "key"}, {"a//b", "key"}, {"transit", "key/x"}, {"transit", "%2f"}, {"transit", ".."}} {
		if _, err := openbao.NewSealer(write, pair[0], pair[1]); err == nil {
			t.Errorf("accepted invalid mount or key: %q", pair)
		}
	}
	if _, err := openbao.NewSealer(nil, "transit", "key"); err == nil {
		t.Error("accepted nil writer")
	}
}

func TestCanceledContext(t *testing.T) {
	called := false
	s, err := openbao.NewSealer(func(context.Context, string, map[string]any) (map[string]any, error) {
		called = true
		return nil, nil
	}, "transit", "key")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.SealContext(ctx, []byte("secret"), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("seal: %v", err)
	}
	if _, err := s.OpenContext(ctx, []byte("vault:v1:AA=="), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("open: %v", err)
	}
	if called {
		t.Error("canceled request reached Transit")
	}
}

func TestMalformedResponseAndRedactedError(t *testing.T) {
	for _, tc := range []struct {
		data map[string]any
		err  error
	}{
		{nil, nil},
		{map[string]any{"ciphertext": "", "plaintext": ""}, nil},
		{map[string]any{"ciphertext": 42, "plaintext": "not base64"}, nil},
		{nil, errors.New("private-record")},
	} {
		s, err := openbao.NewSealer(func(context.Context, string, map[string]any) (map[string]any, error) {
			return tc.data, tc.err
		}, "transit", "key")
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []func() ([]byte, error){
			func() ([]byte, error) { return s.Seal([]byte("private-record"), nil) },
			func() ([]byte, error) { return s.Open([]byte("vault:v1:AA=="), nil) },
		} {
			got, err := op()
			if err == nil || got != nil || strings.Contains(err.Error(), "private-record") {
				t.Fatal("operation did not fail closed with redacted error")
			}
		}
	}
}

func TestRejectNoncanonicalCiphertext(t *testing.T) {
	s, err := openbao.NewSealer(fakeTransit(t), "secret/transit", "records")
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := s.Seal([]byte("record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, altered := range []string{
		"vault:v1",
		string(encrypted) + "\n",
		strings.Replace(string(encrypted), "vault:v1:", "vault:v01:", 1),
	} {
		if _, err := s.Open([]byte(altered), nil); err == nil {
			t.Error("accepted an alternative ciphertext encoding")
		}
	}
}

func TestCancelDuringCall(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := openbao.NewSealer(func(got context.Context, _ string, _ map[string]any) (map[string]any, error) {
		if got != ctx {
			t.Error("request context was lost")
		}
		cancel()
		return map[string]any{"plaintext": "AW9r"}, nil
	}, "transit", "records")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.OpenContext(ctx, []byte("vault:v1:AA=="), nil); out != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("accepted plaintext after cancellation")
	}
}
