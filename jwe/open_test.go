package jwe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	internal "github.com/idfoundry/oid4vcgo/internal/jwe"
)

func TestOpenUncompressed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("opaque payload")
	for _, enc := range []internal.Enc{internal.A128GCM, internal.A256GCM} {
		compact, err := internal.Encrypt(&key.PublicKey, enc, plain, internal.EncryptOptions{KeyID: "recipient"})
		if err != nil {
			t.Fatal(err)
		}
		policy := func(header map[string]any) error {
			if header["kid"] != "recipient" || header["enc"] != string(enc) {
				return errors.New("unapproved header")
			}
			return nil
		}
		opened, err := OpenUncompressed(key, compact, 4096, 1024, len(plain), policy)
		if err != nil || string(opened) != string(plain) {
			t.Fatalf("open %s: %v", enc, err)
		}
		for _, limit := range []int{1, len(plain) - 1} {
			if _, err := OpenUncompressed(key, compact, 4096, 1024, limit, policy); err == nil {
				t.Fatal("oversized plaintext accepted")
			}
		}
		if _, err := OpenUncompressed(key, compact, 4096, 1, len(plain), policy); err == nil {
			t.Fatal("oversized header accepted")
		}
		if _, err := OpenUncompressed(key, compact, 4096, 1024, len(plain), func(map[string]any) error { return errors.New("denied") }); err == nil {
			t.Fatal("policy rejection ignored")
		}
		compressed, err := internal.Encrypt(&key.PublicKey, enc, plain, internal.EncryptOptions{Zip: internal.DEF, KeyID: "recipient"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenUncompressed(key, compressed, 4096, 1024, len(plain), policy); err == nil {
			t.Fatal("compressed input accepted")
		}
	}
}
