package jose

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
)

func rsaIssuerHash(alg Alg) crypto.Hash {
	switch alg {
	case "RS256", "PS256":
		return crypto.SHA256
	case "RS384", "PS384":
		return crypto.SHA384
	case "RS512", "PS512":
		return crypto.SHA512
	default:
		return 0
	}
}

func rsaIssuerKey(key crypto.PublicKey) (*rsa.PublicKey, error) {
	pub, ok := key.(*rsa.PublicKey)
	if !ok || pub == nil || pub.N == nil || pub.N.Sign() <= 0 || pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
		return nil, errors.New("jose: expected RSA issuer key of at least 2048 bits")
	}
	return pub, nil
}

// SignSDJWTIssuer keeps RSA issuance separate from wallet proofs, verifier
// requests and the algorithms advertised for incoming credentials.
func SignSDJWTIssuer(alg Alg, signer crypto.Signer, header map[string]any, payload []byte) (string, error) {
	hash := rsaIssuerHash(alg)
	if hash == 0 {
		return Sign(alg, signer, header, payload)
	}
	pub, err := rsaIssuerKey(signer.Public())
	if err != nil {
		return "", err
	}
	input, err := signingInput(alg, header, payload)
	if err != nil {
		return "", err
	}
	var opts crypto.SignerOpts = hash
	if alg[0] == 'P' {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}
	}
	sig, err := crypto.SignMessage(signer, rand.Reader, []byte(input), opts)
	if err != nil {
		return "", err
	}
	// Remote message signers return untrusted bytes. Verify the padding,
	// digest and exact JOSE salt length before releasing the credential.
	if err := verifyRSAIssuerSignature(alg, pub, []byte(input), sig); err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// VerifySDJWTIssuer admits RSA only for an SD-JWT issuer JWT, using the
// explicitly selected trusted public key and algorithm. Generic JWS and
// holder proof verification, and advertised algorithms, are unchanged.
func VerifySDJWTIssuer(alg Alg, pub crypto.PublicKey, compact string) (map[string]any, []byte, error) {
	if rsaIssuerHash(alg) == 0 {
		return Verify(alg, pub, compact)
	}
	header, payload, _, err := verifyMaxWith(alg, pub, compact, MaxCompactBytes, func(alg Alg, key crypto.PublicKey, input, sig []byte) error {
		checks.Add(1)
		return verifyRSAIssuerSignature(alg, key, input, sig)
	})
	return header, payload, err
}

func verifyRSAIssuerSignature(alg Alg, key crypto.PublicKey, input, sig []byte) error {
	pub, err := rsaIssuerKey(key)
	if err != nil {
		return err
	}
	hash := rsaIssuerHash(alg)
	if hash == 0 || !hash.Available() || len(sig) != pub.Size() {
		return errors.New("jose: invalid RSA issuer signature algorithm or length")
	}
	h := hash.New()
	h.Write(input)
	if alg[0] == 'P' {
		return rsa.VerifyPSS(pub, hash, h.Sum(nil), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return rsa.VerifyPKCS1v15(pub, hash, h.Sum(nil), sig)
}
