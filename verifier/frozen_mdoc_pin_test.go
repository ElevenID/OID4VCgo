package verifier_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	fapi "github.com/idfoundry/fapigo"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/certrevocation"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/oid4vpmdoc"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestFrozenHAIPMdocIssuerPin(t *testing.T) {
	cfg, deps := validConfig(t)
	caIssuedClientCert(t, &cfg, &deps)
	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	ca, issuer, holder, responseKey := newKey(), newKey(), newKey(), newKey()
	now := time.Now().UTC().Truncate(time.Second)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic IACA", Country: []string{"US"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	create := func(template, parent *x509.Certificate, key, signing *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signing)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	root := create(rootTemplate, rootTemplate, ca, ca)
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Synthetic issuer", Country: []string{"US"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU},
	}
	leaf := create(issuerTemplate, root, issuer, ca)
	issuerTemplate.SerialNumber = big.NewInt(3)
	otherLeafWithSameKey := create(issuerTemplate, root, issuer, ca)
	const docType, namespace, queryID, nonce = "org.iso.18013.5.1.mDL", "org.iso.18013.5.1", "mdl", "frozen-nonce"
	signed, err := mdoc.Issue(issuer, oid4vci.COSEES256, mdoc.Claims{
		DocType: docType,
		NameSpaces: map[string]map[string]any{namespace: {"family_name": "Synthetic"}},
		DeviceKey: &holder.PublicKey, Signed: now, ValidFrom: now, ValidUntil: now.Add(10 * time.Minute),
	}, mdoc.IssueOptions{X5Chain: [][]byte{leaf.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	secondSigned, err := mdoc.Issue(issuer, oid4vci.COSEES256, mdoc.Claims{
		DocType: docType,
		NameSpaces: map[string]map[string]any{namespace: {"given_name": "Second"}},
		DeviceKey: &holder.PublicKey, Signed: now, ValidFrom: now, ValidUntil: now.Add(10 * time.Minute),
	}, mdoc.IssueOptions{X5Chain: [][]byte{otherLeafWithSameKey.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: docType})
	if err != nil {
		t.Fatal(err)
	}
	query := dcql.Query{Credentials: []dcql.CredentialQuery{{
		ID: queryID, Format: "mso_mdoc", Meta: meta,
		Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey(namespace), dcql.PathKey("family_name")}}},
	}}}
	canonical, err := json.Marshal(map[string]string{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(responseKey.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(responseKey.Y.FillBytes(make([]byte, 32))),
	})
	if err != nil {
		t.Fatal(err)
	}
	thumbprint := sha256.Sum256(canonical)
	publicKey, err := responseKey.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"", "https://verifier.example.com"} {
		t.Run(origin, func(t *testing.T) {
			binding := verifier.FrozenHAIPRequest{
				ClientCertificate: cfg.ClientCertificate, ClientID: verifier.ClientIDForCertificate(cfg.ClientCertificate),
				ResponseURI: cfg.ResponseURI, State: "frozen-state", MdocIssuerPinDER: leaf.Raw,
			}
			var transcript []byte
			var origins []string
			if origin != "" {
				binding.ResponseURI, binding.State = fapi.URL{}, ""
				origins = []string{origin}
				transcript, err = oid4vpmdoc.BuildDCAPISessionTranscriptBytes(oid4vpmdoc.DCAPIHandoverParams{
					Origin: origin, Nonce: nonce, ResponseEncryptionJWKThumbprint: thumbprint[:],
				})
			} else {
				transcript, err = oid4vpmdoc.BuildSessionTranscriptBytes(oid4vpmdoc.HandoverParams{
					ClientID: binding.ClientID, Nonce: nonce, ResponseURI: binding.ResponseURI.String(), ResponseEncryptionJWKThumbprint: thumbprint[:],
				})
			}
			if err != nil {
				t.Fatal(err)
			}
			device, err := mdoc.SignDeviceSignature(holder, oid4vci.COSEES256, transcript, docType, map[string]map[string]any{})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{DocType: docType, IssuerSigned: signed, DeviceSigned: device})
			if err != nil {
				t.Fatal(err)
			}
			req := verifier.VerifyResponseRequest{
				Query: query,
				Response: verifier.ParsedResponse{State: binding.State, VPToken: map[string][]string{queryID: {base64.RawURLEncoding.EncodeToString(raw)}}},
				ExpectedNonce: nonce, Origin: origin, ExpectedOrigins: origins, ResponseEncryptionPublicKey: publicKey,
				NoStatusCheck: true,
				IssuerAuthorized: func(_ context.Context, a verifier.IssuerAuthorization) error {
					if a.Type != docType || a.CredentialQueryID != queryID || !bytes.Equal(a.IssuerPin, leaf.Raw) ||
						len(a.IssuerChain) != 0 || len(a.IssuerAnchor) != 0 {
						return errors.New("incorrect direct issuer pin evidence")
					}
					return nil
				},
			}
			result, err := verifier.VerifyFrozenHAIPResponse(context.Background(), binding, req)
			if err != nil || len(result.Credentials) != 1 || len(result.Discarded) != 0 {
				t.Fatalf("frozen pin proof rejected: %v", err)
			}
			c := result.Credentials[0]
			if !bytes.Equal(c.IssuerPin, leaf.Raw) || len(c.IssuerChain) != 0 || len(c.IssuerAnchor) != 0 {
				t.Fatal("direct pin was not separately authenticated")
			}
			const secondID = "mdl_second"
			secondRaw, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{
				DocType: docType, IssuerSigned: secondSigned, DeviceSigned: device,
			})
			if err != nil {
				t.Fatal(err)
			}
			setQuery := dcql.Query{Credentials: append([]dcql.CredentialQuery{}, query.Credentials...)}
			setQuery.Credentials = append(setQuery.Credentials, dcql.CredentialQuery{
				ID: secondID, Format: "mso_mdoc", Meta: meta,
				Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey(namespace), dcql.PathKey("given_name")}}},
			})
			for _, mixedCA := range []bool{false, true} {
				name := "two pins"
				if mixedCA {
					name = "pin and CA"
				}
				t.Run(name, func(t *testing.T) {
					b, r := binding, req
					b.MdocIssuerPinDER = nil
					b.MdocIssuerPinsByQuery = map[string][][]byte{queryID: {leaf.Raw}}
					r.Query = setQuery
					r.Response = verifier.ParsedResponse{State: b.State, VPToken: map[string][]string{
						queryID: {base64.RawURLEncoding.EncodeToString(raw)},
						secondID: {base64.RawURLEncoding.EncodeToString(secondRaw)},
					}}
					if mixedCA {
						roots := x509.NewCertPool()
						roots.AddCert(root)
						r.MdocIssuerKeys = verifier.X5ChainIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}
					} else {
						b.MdocIssuerPinsByQuery[secondID] = [][]byte{otherLeafWithSameKey.Raw}
					}
					r.IssuerAuthorized = func(_ context.Context, a verifier.IssuerAuthorization) error {
						if a.Type != docType {
							return errors.New("wrong type")
						}
						switch a.CredentialQueryID {
						case queryID:
							if bytes.Equal(a.IssuerPin, leaf.Raw) && len(a.IssuerChain) == 0 && len(a.IssuerAnchor) == 0 {
								return nil
							}
						case secondID:
							if mixedCA && len(a.IssuerPin) == 0 && len(a.IssuerChain) > 0 &&
								bytes.Equal(a.IssuerChain[0], otherLeafWithSameKey.Raw) && bytes.Equal(a.IssuerAnchor, root.Raw) {
								return nil
							}
							if !mixedCA && bytes.Equal(a.IssuerPin, otherLeafWithSameKey.Raw) && len(a.IssuerChain) == 0 && len(a.IssuerAnchor) == 0 {
								return nil
							}
						}
						return errors.New("wrong query-specific issuer evidence")
					}
					got, err := verifier.VerifyFrozenHAIPResponse(context.Background(), b, r)
					if err != nil || len(got.Credentials) != 2 || len(got.Discarded) != 0 {
						t.Fatalf("aggregate issuer proof rejected: %v", err)
					}
					if !bytes.Equal(got.Credentials[0].IssuerPin, leaf.Raw) ||
						(mixedCA && !bytes.Equal(got.Credentials[1].IssuerAnchor, root.Raw)) ||
						(!mixedCA && !bytes.Equal(got.Credentials[1].IssuerPin, otherLeafWithSameKey.Raw)) {
						t.Fatal("aggregate did not authenticate per-credential issuer roles")
					}
					// The second certificate has the same public key as the
					// first. A pin must still match the query and exact DER.
					b.MdocIssuerPinsByQuery = map[string][][]byte{
						queryID: {otherLeafWithSameKey.Raw},
						secondID: {leaf.Raw},
					}
					if _, err := verifier.VerifyFrozenHAIPResponse(context.Background(), b, r); err == nil {
						t.Fatal("accepted pins swapped between queries")
					}
					b.MdocIssuerPinsByQuery = map[string][][]byte{"unrequested": {leaf.Raw}}
					if _, err := verifier.VerifyFrozenHAIPResponse(context.Background(), b, r); err == nil {
						t.Fatal("accepted pin for unknown query")
					}
				})
			}
			for name, mutate := range map[string]func(*verifier.FrozenHAIPRequest, *verifier.VerifyResponseRequest){
				"different DER same key": func(b *verifier.FrozenHAIPRequest, _ *verifier.VerifyResponseRequest) { b.MdocIssuerPinDER = otherLeafWithSameKey.Raw },
				"CA as pin": func(b *verifier.FrozenHAIPRequest, _ *verifier.VerifyResponseRequest) { b.MdocIssuerPinDER = root.Raw },
				"malformed pin": func(b *verifier.FrozenHAIPRequest, _ *verifier.VerifyResponseRequest) { b.MdocIssuerPinDER = []byte("invalid") },
				"no pin": func(b *verifier.FrozenHAIPRequest, _ *verifier.VerifyResponseRequest) { b.MdocIssuerPinDER = nil },
				"missing authorization": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.IssuerAuthorized = nil },
				"any issuer any type": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.AnyIssuerForAnyType = true },
				"missing external status declaration": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.NoStatusCheck = false },
				"conflicting resolver": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.MdocIssuerKeys = verifier.X5ChainIssuerKeyResolver{} },
				"wrong nonce": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) { r.ExpectedNonce = "other" },
				"authorization denied": func(_ *verifier.FrozenHAIPRequest, r *verifier.VerifyResponseRequest) {
					r.IssuerAuthorized = func(context.Context, verifier.IssuerAuthorization) error { return errors.New("denied") }
				},
			} {
				t.Run(name, func(t *testing.T) {
					b, r := binding, req
					mutate(&b, &r)
					if _, err := verifier.VerifyFrozenHAIPResponse(context.Background(), b, r); err == nil {
						t.Fatal("invalid pin proof was accepted")
					}
				})
			}
		})
	}
}
