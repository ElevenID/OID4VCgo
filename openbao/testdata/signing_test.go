package transit_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strconv"
	"testing"
	"time"

	fapi "github.com/idfoundry/fapigo"
	"github.com/idfoundry/fapigo/keys"
	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/credential/mdoc"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/internal/jose"
	"github.com/idfoundry/oid4vcgo/internal/jwk"
	"github.com/idfoundry/oid4vcgo/internal/testcert"
	"github.com/idfoundry/oid4vcgo/openbao"
	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestTransitSigning(t *testing.T) {
	admin, shutdown := startBao(t)
	const keyPath = "transit/keys/issuer"
	_, err := admin.Logical().Write(keyPath, map[string]any{"type": "ecdsa-p256"})
	check(t, err)
	const policy = `path "transit/sign/issuer" { capabilities = ["update"] }`
	client := restricted(t, admin, "application", policy)
	// Only the provisioning client reads the public key. The application
	// receives its trusted public key and a sign-only client.
	newSigner := func(write openbao.WriteFunc, name string, version int) crypto.Signer {
		t.Helper()
		secret, err := admin.Logical().Read("transit/keys/" + name)
		check(t, err)
		if secret.Data["exportable"] != false || secret.Data["allow_plaintext_backup"] != false {
			t.Fatal("expected non-exportable key with plaintext backup disabled")
		}
		versions := secret.Data["keys"].(map[string]any)
		info := versions[strconv.Itoa(version)].(map[string]any)
		block, _ := pem.Decode([]byte(info["public_key"].(string)))
		if block == nil {
			t.Fatal("missing public key")
		}
		s, err := openbao.NewES256Signer(write, "transit", name, version, block.Bytes)
		check(t, err)
		return s
	}
	old := newSigner(writer(client), "issuer", 1)
	// Share the disposable key only for this integration test.
	t.Run("Credentials", func(t *testing.T) { credentials(t, old) })
	t.Run("StatusAndRequest", func(t *testing.T) { statusAndRequest(t, old) })
	_, err = admin.Logical().Write("transit/keys/holder", map[string]any{"type": "ecdsa-p256"})
	check(t, err)
	holderClient := restricted(t, admin, "wallet", `path "transit/sign/holder" { capabilities = ["update"] }`)
	holder := newSigner(writer(holderClient), "holder", 1)
	t.Run("HolderBinding", func(t *testing.T) { holderBinding(t, old, holder) })
	_, err = admin.Logical().Write(keyPath+"/rotate", nil)
	check(t, err)
	current := newSigner(writer(client), "issuer", 2)
	digest := sha256.Sum256([]byte("issuer rotation"))
	sign := func(s crypto.Signer) ([]byte, error) { return s.Sign(rand.Reader, digest[:], crypto.SHA256) }
	oldSig, err := sign(old)
	check(t, err)
	newSig, err := sign(current)
	check(t, err)
	oldPub, newPub := old.Public().(*ecdsa.PublicKey), current.Public().(*ecdsa.PublicKey)
	if oldPub.Equal(newPub) || !ecdsa.VerifyASN1(oldPub, digest[:], oldSig) || !ecdsa.VerifyASN1(newPub, digest[:], newSig) {
		t.Fatal("rotation did not preserve explicit key versions")
	}
	wrongKey, err := x509.MarshalPKIXPublicKey(newPub)
	check(t, err)
	mismatch, err := openbao.NewES256Signer(writer(client), "transit", "issuer", 1, wrongKey)
	check(t, err)
	if sig, err := sign(mismatch); err == nil || sig != nil {
		t.Fatal("accepted an unexpected public key")
	}
	_, err = admin.Logical().Write(keyPath+"/config", map[string]any{"min_encryption_version": 2})
	check(t, err)
	if sig, err := sign(old); err == nil || sig != nil {
		t.Fatal("retired signer should not fall forward to the latest key")
	}
	_, err = sign(current)
	check(t, err)
	token := client.Token()
	client.ClearToken()
	if sig, err := sign(current); err == nil || sig != nil {
		t.Fatal("expected signing to fail without authentication")
	}
	client.SetToken(token)
	check(t, admin.Sys().PutPolicy("application", `path "transit/*" { capabilities = ["deny"] }`))
	if sig, err := sign(current); err == nil || sig != nil {
		t.Fatal("expected signing to fail under a denial policy")
	}
	check(t, admin.Sys().PutPolicy("application", policy))
	_, err = sign(current)
	check(t, err)
	shutdown()
	if sig, err := sign(current); err == nil || sig != nil {
		t.Fatal("expected signing to fail offline")
	}
}

func credentials(t *testing.T, signer crypto.Signer) {
	t.Helper()
	pub := signer.Public().(*ecdsa.PublicKey)
	ca, caKey := testcert.CA(t, "Transit test CA")
	cert := testcert.LeafFor(t, "Transit issuer", pub, ca, caKey)
	account := sdjwtvc.Claims{VCT: "https://example.org/account", Additional: map[string]any{"level": sdjwtvc.SD("test")}}
	other, _ := testcert.Leaf(t, "unrelated issuer", ca, caKey)
	if _, _, err := sdjwtvc.Issue(signer, oid4vci.ES256, account, sdjwtvc.IssueOptions{IssuerCertificate: other}); err == nil {
		t.Fatal("accepted an unrelated issuer certificate")
	}
	vc, _, err := sdjwtvc.Issue(signer, oid4vci.ES256, account, sdjwtvc.IssueOptions{IssuerCertificate: cert})
	check(t, err)
	payload, _, err := sdjwtvc.Verify(vc, pub, oid4vci.ES256, sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired})
	check(t, err)
	if payload["level"] != "test" {
		t.Fatal("missing disclosure")
	}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	claims := mdoc.Claims{
		DocType: "org.example.account", DeviceKey: device.Public(),
		NameSpaces: map[string]map[string]any{"org.example": {"level": "test"}},
		Signed:     now, ValidFrom: now, ValidUntil: now.Add(time.Hour),
	}
	doc, err := mdoc.Issue(signer, oid4vci.COSEES256, claims, mdoc.IssueOptions{X5Chain: [][]byte{cert.Raw}})
	check(t, err)
	verified, err := mdoc.Verify(doc, claims.DocType, pub, oid4vci.COSEES256, mdoc.VerifyOptions{})
	check(t, err)
	if verified.NameSpaces["org.example"]["level"] != "test" || len(verified.X5Chain) != 1 || !bytes.Equal(verified.X5Chain[0], cert.Raw) {
		t.Fatal("wrong mdoc data or certificate")
	}
	// Reuse the disposable test key here only to exercise FAPIgo's boundary.
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
		Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(signer),
	}})
	check(t, err)
	digest := sha256.Sum256([]byte("FAPI signing input"))
	sig, err := manager.Sign(t.Context(), keys.SigningRequest{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Digest: digest[:]})
	check(t, err)
	if !ecdsa.VerifyASN1(pub, digest[:], sig.Value) {
		t.Fatal("FAPIgo signature did not verify")
	}
}

func statusAndRequest(t *testing.T, signer crypto.Signer) {
	t.Helper()
	ca, key := testcert.CA(t, "test CA")
	cert := testcert.LeafFor(t, "test role", signer.Public(), ca, key)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	list, err := statuslist.New(statuslist.Bits1, []uint8{0, 1}, "")
	check(t, err)
	claims := statuslist.TokenClaims{Sub: "https://example.org/status", Iat: time.Now().Unix(), StatusList: list}
	jwt, err := statuslist.IssueTokenX5C(signer, oid4vci.ES256, claims, []*x509.Certificate{cert})
	check(t, err)
	status, _, err := statuslist.CheckX5C(jwt, roots, statuslist.StatusListRef{URI: claims.Sub, Idx: 1}, statuslist.VerifyOptions{IssuerKey: signer.Public()})
	check(t, err)
	if status != 1 {
		t.Fatal("unexpected signed status")
	}
	uri, err := fapi.ParseEndpointURL("https://verifier.example.org/response")
	check(t, err)
	v, err := verifier.New(verifier.Config{
		Assurance: verifier.AssuranceProduction, ClientCertificate: cert, ResponseURI: uri,
		SigningAlg: oid4vci.ES256, EncValuesSupported: []oid4vci.JWEEnc{oid4vci.A128GCM, oid4vci.A256GCM},
		VPFormatsSupported: map[string]any{"dc+sd-jwt": map[string]any{"sd-jwt_alg_values": []string{"ES256"}}},
	}, verifier.Dependencies{Signer: signer, Random: rand.Reader})
	check(t, err)
	meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{"https://example.org/account"}})
	check(t, err)
	request, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{
		Query: dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "account", Format: "dc+sd-jwt", Meta: meta}}},
	})
	check(t, err)
	header, _, err := jose.Verify(oid4vci.ES256, cert.PublicKey, request.RequestObject)
	check(t, err)
	if header["typ"] != "oauth-authz-req+jwt" {
		t.Fatal("unexpected request object type")
	}
}

// Each side holds a sign-only client for a different non-exportable key.
// The verifier takes the holder key from the verified issuer claim.
func holderBinding(t *testing.T, issuer, holder crypto.Signer) {
	t.Helper()
	pub, err := jwk.Marshal(holder.Public())
	check(t, err)
	vc, _, err := sdjwtvc.Issue(issuer, oid4vci.ES256, sdjwtvc.Claims{
		VCT:        "https://example.org/account",
		CNF:        map[string]any{"jwk": pub},
		Additional: map[string]any{"level": sdjwtvc.SD("member"), "email": sdjwtvc.SD("member@example.org")},
	}, sdjwtvc.IssueOptions{})
	check(t, err)
	pres, err := sdjwtvc.Parse(vc)
	check(t, err)
	for _, d := range pres.Disclosures {
		if d.Name == "level" {
			pres.Disclosures = []sdjwtvc.Disclosure{d}
			break
		}
	}
	challenge := sdjwtvc.KeyBindingClaims{Audience: "https://verifier.example", Nonce: rand.Text()}
	pres.KeyBindingJWT, err = sdjwtvc.NewKeyBindingJWT(holder, oid4vci.ES256, pres, sdjwtvc.SHA256, challenge)
	check(t, err)
	compact, err := pres.Compact()
	check(t, err)

	// The first pass authenticates only the issuer. Never accept its
	// result as a presentation until the holder proof below verifies.
	claims, _, err := sdjwtvc.Verify(compact, issuer.Public(), oid4vci.ES256, sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired})
	check(t, err)
	cnf, ok := claims["cnf"].(map[string]any)
	if !ok {
		t.Fatal("missing signed confirmation key")
	}
	raw, err := json.Marshal(cnf["jwk"])
	check(t, err)
	key, err := jwk.ParsePublicKey(raw)
	check(t, err)
	opts := sdjwtvc.VerifyOptions{
		RequireKeyBinding: sdjwtvc.KeyBindingRequired, HolderPublicKey: key, KeyBindingAlg: oid4vci.ES256,
		ExpectedAudience: challenge.Audience, ExpectedNonce: challenge.Nonce, MaxKeyBindingAge: time.Minute,
	}
	bound, _, err := sdjwtvc.Verify(compact, issuer.Public(), oid4vci.ES256, opts)
	check(t, err)
	if _, present := bound["email"]; present || bound["level"] != "member" {
		t.Fatal("unexpected disclosure set")
	}
	for _, tc := range []struct {
		name   string
		change func(*sdjwtvc.VerifyOptions)
	}{
		{"holder key", func(o *sdjwtvc.VerifyOptions) { o.HolderPublicKey = issuer.Public() }},
		{"nonce", func(o *sdjwtvc.VerifyOptions) { o.ExpectedNonce = rand.Text() }},
		{"audience", func(o *sdjwtvc.VerifyOptions) { o.ExpectedAudience = "https://other.example" }},
		{"age", func(o *sdjwtvc.VerifyOptions) { o.Now = func() time.Time { return time.Now().Add(2 * time.Minute) } }},
	} {
		invalid := opts
		tc.change(&invalid)
		if _, _, err := sdjwtvc.Verify(compact, issuer.Public(), oid4vci.ES256, invalid); err == nil {
			t.Errorf("accepted incorrect %s", tc.name)
		}
	}
}
