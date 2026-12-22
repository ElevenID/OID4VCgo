package jose

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
)

// SignSDJWTIssuer keeps RSA issuance separate from wallet proofs, verifier
// requests and the algorithms advertised for incoming credentials.
func SignSDJWTIssuer(alg Alg, signer crypto.Signer, header map[string]any, payload []byte) (string, error) {
	var hash crypto.Hash
	switch alg {
	case "RS256", "PS256":
		hash = crypto.SHA256
	case "RS384", "PS384":
		hash = crypto.SHA384
	case "RS512", "PS512":
		hash = crypto.SHA512
	default:
		return Sign(alg, signer, header, payload)
	}
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok || pub == nil || pub.N == nil || pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
		return "", errors.New("jose: expected RSA issuer key of at least 2048 bits")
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
	h := hash.New()
	h.Write([]byte(input))
	if alg[0] == 'P' {
		err = rsa.VerifyPSS(pub, hash, h.Sum(nil), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	} else {
		err = rsa.VerifyPKCS1v15(pub, hash, h.Sum(nil), sig)
	}
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}
