package verifier

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"time"

	fapi "github.com/idfoundry/fapigo"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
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

	// MdocIssuerPinDER optionally authorizes one exact document signer
	// certificate selected by the external trust owner, not by the wallet.
	// This is not a CA or a verified chain. It is restricted to a frozen
	// singleton mdoc proof with an explicit IssuerAuthorized callback and
	// external status handling. The result identifies the pin separately.
	MdocIssuerPinDER []byte

	// MdocIssuerPinsByQuery authorizes exact signer certificates for the
	// named mdoc queries. Unlike the legacy singleton field, this may
	// coexist with CA-rooted MdocIssuerKeys and multiple presentations.
	// Only the configured query and exact DER can select the pin; its
	// evidence is never a CA path. Do not set both pin fields.
	MdocIssuerPinsByQuery map[string][][]byte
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
	pins := binding.MdocIssuerPinsByQuery
	if len(binding.MdocIssuerPinDER) != 0 {
		if len(pins) != 0 || req.MdocIssuerKeys != nil ||
			len(req.Query.Credentials) != 1 || req.Query.Credentials[0].Multiple {
			return VerifyResponseResult{}, errors.New("verifier: singleton frozen mdoc pin cannot use another issuer source or query")
		}
		pins = map[string][][]byte{req.Query.Credentials[0].ID: {binding.MdocIssuerPinDER}}
	}
	if len(pins) != 0 {
		if err := configureFrozenMdocPins(pins, &req); err != nil {
			return VerifyResponseResult{}, err
		}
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

// configureFrozenMdocPins is private to the explicit frozen proof facade.
// Pins cannot satisfy CA restrictions or authorize a status list signer.
// Ordinary issuer resolvers, when also present, still pass all of their
// normal production assurance checks.
func configureFrozenMdocPins(pins map[string][][]byte, req *VerifyResponseRequest) error {
	if len(pins) > 64 || req.IssuerAuthorized == nil || req.AnyIssuerForAnyType ||
		!req.NoStatusCheck || req.Status != nil || req.Accept != nil {
		return errors.New("verifier: frozen mdoc pins require external status and explicit issuer authorization")
	}
	eligible := make(map[string]bool)
	for _, query := range req.Query.Credentials {
		eligible[query.ID] = query.Format == mdoc.CredentialFormat && len(query.TrustedAuthorities) == 0
	}
	resolved := make(map[string]map[string]*x509.Certificate, len(pins))
	count := 0
	for id, ders := range pins {
		if !eligible[id] || len(ders) == 0 || len(ders) > 64-count {
			return errors.New("verifier: invalid frozen mdoc pin query or count")
		}
		count += len(ders)
		resolved[id] = make(map[string]*x509.Certificate, len(ders))
		for _, der := range ders {
			if len(der) == 0 || len(der) > 64*1024 {
				return errors.New("verifier: invalid frozen mdoc document signer pin")
			}
			cert, err := x509.ParseCertificate(bytes.Clone(der))
			if err != nil || cert.IsCA || len(cert.UnhandledCriticalExtensions) != 0 {
				return errors.New("verifier: invalid frozen mdoc document signer pin")
			}
			key, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok || key.Curve != elliptic.P256() {
				return errors.New("verifier: frozen mdoc document signer pin must be P-256")
			}
			if resolved[id][string(cert.Raw)] != nil {
				return errors.New("verifier: duplicate frozen mdoc document signer pin")
			}
			resolved[id][string(cert.Raw)] = cert
		}
	}
	req.frozenMdocPins = resolved
	return nil
}

// This resolver is intentionally private and can only be installed by the
// frozen request facade. It never resolves a certificate supplied by the
// holder except by comparing its exact DER with the configured leaf.
type frozenMdocPinResolver struct {
	cert *x509.Certificate
}

func (r frozenMdocPinResolver) Capabilities() KeySourceCapabilities {
	return KeySourceCapabilities{LiveFetchHardened: true}
}

func (r frozenMdocPinResolver) ResolveMdocIssuerKey(ctx context.Context, chain [][]byte, _ string) (crypto.PublicKey, oid4vci.COSEAlg, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	now := verificationTime(ctx)
	if now.IsZero() {
		now = time.Now()
	}
	if r.cert == nil || len(chain) == 0 || !bytes.Equal(chain[0], r.cert.Raw) ||
		now.Before(r.cert.NotBefore) || now.After(r.cert.NotAfter) {
		return nil, 0, errors.New("verifier: mdoc signer does not match the current frozen pin")
	}
	return r.cert.PublicKey, oid4vci.COSEES256, nil
}
