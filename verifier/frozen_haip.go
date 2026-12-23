package verifier

import (
	"context"
	"crypto/x509"
	"errors"

	fapi "github.com/idfoundry/fapigo"
	"github.com/idfoundry/oid4vcgo/internal/certchain"
)

// FrozenHAIPRequest identifies a signed request already created and retained
// by an external orchestrator. It contains only public data. The caller must
// load every field from authenticated, immutable request state; nothing here
// may be selected by a wallet response.
//
// The certificate is the exact certificate used to sign the request. This
// API derives the x509_hash client ID from that certificate and verifies the
// retained client ID matches. It does not build or sign a request object.
type FrozenHAIPRequest struct {
	ClientCertificate *x509.Certificate
	ClientID          string
	// ResponseURI is the emitted HTTPS redirect response URI. DC API
	// requests omit it entirely.
	ResponseURI       fapi.URL
	State             string
}

// VerifyFrozenHAIPResponse verifies a direct-post or DC API response against
// a previously emitted HAIP request without access to its signing key. It
// applies the same production verifier, certificate/issuer-source checks,
// holder binding, DCQL and status requirements as VerifyResponse on a
// configured Verifier. Request state, expected nonce, query, origins and the
// response encryption public key must all come from the original request.
//
// The caller still owns authentication of the frozen request, replay
// prevention, transactional lifecycle and any additional business policy.
// In particular, a successful result must not be accepted if an external
// status or issuer authorization decision is still outstanding.
func VerifyFrozenHAIPResponse(ctx context.Context, binding FrozenHAIPRequest, req VerifyResponseRequest) (VerifyResponseResult, error) {
	if err := ctx.Err(); err != nil {
		return VerifyResponseResult{}, err
	}
	if binding.ClientCertificate == nil || len(binding.ClientCertificate.Raw) == 0 ||
		certchain.IsSelfSigned(binding.ClientCertificate) ||
		binding.ClientID == "" || binding.ClientID != ClientIDForCertificate(binding.ClientCertificate) {
		return VerifyResponseResult{}, errors.New("verifier: invalid frozen HAIP client certificate binding")
	}
	if req.Origin == "" {
		if binding.ResponseURI.IsZero() || binding.ResponseURI.URL().Scheme != "https" {
			return VerifyResponseResult{}, errors.New("verifier: frozen HAIP redirect response URI must be HTTPS")
		}
		if binding.State == "" || req.Response.State != binding.State || len(req.ExpectedOrigins) != 0 {
			return VerifyResponseResult{}, errors.New("verifier: frozen HAIP redirect state does not match")
		}
	} else if !binding.ResponseURI.IsZero() || binding.State != "" || req.Response.State != "" {
		return VerifyResponseResult{}, errors.New("verifier: frozen HAIP DC API response must not contain redirect URI or state")
	}
	if req.ResponseEncryptionKey != nil {
		return VerifyResponseResult{}, errors.New("verifier: frozen HAIP verification accepts only the public response encryption key")
	}
	// Do not create a fake signer or construct an invalid public Verifier.
	// This operation uses only fields consumed by VerifyResponse, under
	// production assurance with the standard clock-offset guard.
	v := &Verifier{
		cfg: Config{
			Assurance: AssuranceProduction,
			ResponseURI: binding.ResponseURI,
		},
		clientID: binding.ClientID,
	}
	return v.VerifyResponse(ctx, req)
}
