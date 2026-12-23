package verifier

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/idfoundry/oid4vcgo/internal/jwe"
	"github.com/idfoundry/oid4vcgo/internal/strictjson"
)

// OpenHAIPResponseWith validates and opens an encrypted HAIP response without
// requiring a request-object signer. It is for orchestrators that already own
// immutable request state, including the response key ID, and use a remote key
// custodian. Both direct_post.jwt and dc_api.jwt use this envelope.
//
// The provider must authenticate the complete original compact JWE. The key
// ID supplied here is trusted request state, never a key selector taken from
// the incoming envelope. A missing or empty kid is accepted for compatibility
// with wallets that omit it; a nonempty kid must match exactly.
//
// The returned raw JSON object has unique members and is not re-encoded. This
// permits callers supporting legacy response forms to apply their own response
// schema without weakening the envelope. This function does not authenticate
// a presentation, verify a query, or decide whether to accept wallet errors.
// Use VerifyResponse for credential verification.
func OpenHAIPResponseWith(ctx context.Context, compact, keyID string, open func(context.Context, EncryptedResponse) ([]byte, error)) ([]byte, error) {
	reject := errors.New("verifier: invalid HAIP response")
	if ctx.Err() != nil || keyID == "" || open == nil || len(compact) > 2<<20 {
		return nil, reject
	}
	encodedHeader, _, ok := strings.Cut(compact, ".")
	// Match the bounded HAIP custodian's protected header envelope.
	if !ok || len(encodedHeader) > base64.RawURLEncoding.EncodedLen(4096) {
		return nil, reject
	}
	header, err := jwe.DecodeHeaderMax(compact, 2<<20)
	if err != nil {
		return nil, reject
	}
	for field := range header {
		switch field {
		case "alg", "enc", "epk", "apu", "apv", "kid", "typ", "cty":
		default:
			return nil, reject
		}
	}
	if header["alg"] != "ECDH-ES" || (header["enc"] != "A128GCM" && header["enc"] != "A256GCM") {
		return nil, reject
	}
	for _, field := range []string{"kid", "typ", "cty"} {
		if raw, exists := header[field]; exists {
			value, ok := raw.(string)
			if !ok || (field == "kid" && value != "" && value != keyID) {
				return nil, reject
			}
		}
	}
	epk, ok := header["epk"].(map[string]any)
	if !ok || len(epk) != 4 {
		return nil, reject
	}
	for _, field := range []string{"kty", "crv", "x", "y"} {
		if _, ok := epk[field].(string); !ok {
			return nil, reject
		}
	}
	plain, err := jwe.DecryptWith(compact, 2<<20, 0, func(m EncryptedResponse) ([]byte, error) {
		if ctx.Err() != nil || len(m.Ciphertext) > 1<<20 || len(m.PartyUInfo) > 1024 || len(m.PartyVInfo) > 1024 {
			return nil, reject
		}
		value, err := open(ctx, m)
		if err != nil || ctx.Err() != nil {
			clear(value)
			return nil, reject
		}
		if len(value) != len(m.Ciphertext) {
			clear(value)
			return nil, reject
		}
		return value, nil
	})
	if err != nil {
		return nil, reject
	}
	var object map[string]json.RawMessage
	if strictjson.Unmarshal(plain, &object) != nil || object == nil {
		clear(plain)
		return nil, reject
	}
	return plain, nil
}
