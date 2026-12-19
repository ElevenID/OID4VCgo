# OpenBao Transit record sealing

This optional adapter implements both sealing interfaces using an existing
authenticated OpenBao client. No additional dependency is added to the
OID4VCgo module. The same adapter has the context-aware method set expected
by FAPIgo's SQL store.

Use a dedicated, pre-provisioned, non-derived AEAD key (for example,
aes256-gcm96 with export and plaintext backup disabled). Give the application
only update permission for the corresponding encrypt and decrypt endpoints;
key creation, deletion, export, rotation and policy management belong to an
operator. Do not configure convergent encryption or nonce overrides. Configure
TLS, credentials, credential renewal and finite request timeouts on the SDK.

For example, with the official OpenBao Go SDK's authenticated client:

```go
// bao is a configured *api.Client from github.com/openbao/openbao/api/v2.
write := func(ctx context.Context, path string, data map[string]any) (map[string]any, error) {
    secret, err := bao.Logical().WriteWithContext(ctx, path, data)
    if err != nil {
        return nil, err
    }
    if secret == nil {
        return nil, errors.New("missing Transit response")
    }
    return secret.Data, nil
}
sealer, err := openbao.NewSealer(write, "transit", "oid4vc-records")
// Check err, then pass sealer to sqlstore.Options.Sealer or
// verifier.TransactionCodec.Sealer.
```

Transit receives base64-encoded additional data in both operations, so
ciphertexts are bound to the caller's record association. Ciphertext is
stored as canonical versioned Transit text. The encrypted record starts
with a format marker byte (1) to support empty plaintext; raw Transit
ciphertexts from other applications are not the intended input format.
No local key or plaintext fallback is provided. The adapter redacts remote
errors rather than exposing response bodies that might contain record data.

Rotate the named key in OpenBao, retaining decryption access to historical
versions until records expire or are migrated. Test old and new records
before advancing the minimum decryption version. A migration from a local
AESGCMSealer requires a deliberate dual-reader rollout and record migration;
the existing ciphertext formats are not interchangeable.

Before production, run sealingtest.TestSealerContract using a live,
non-production OpenBao key and the actual SDK configuration. Include tests
for rotation, policy refusal, cancellation, authentication failure and
service outage. The in-process unit tests use a local AEAD fake and do
not qualify this adapter against a live Transit deployment.

API reference: https://openbao.org/docs/api/secret/transit/
