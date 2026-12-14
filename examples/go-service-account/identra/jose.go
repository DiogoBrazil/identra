// Package identra holds what a confidential application needs to talk to Identra without any
// shared secret: P-256 keys, ES256 JWS, private_key_jwt assertions (RFC 7523), DPoP proofs
// (RFC 9449) and HTTP Message Signatures (RFC 9421). It uses only the Go standard library.
package identra

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
)

var b64 = base64.RawURLEncoding

// #region jwk
// PublicJWK is the public part of a P-256 key in the exact form Identra accepts: kty, crv, x, y
// and, for registered keys, kid, use and alg. Other members (ext, key_ops, d...) are refused.
type PublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
}

// JWKOf returns the public JWK of key. kid may be empty (DPoP proofs embed the key without kid).
func JWKOf(key *ecdsa.PublicKey, kid string) PublicJWK {
	j := PublicJWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(pad32(key.X)), Y: b64.EncodeToString(pad32(key.Y))}
	if kid != "" {
		j.Kid, j.Use, j.Alg = kid, "sig", "ES256"
	}
	return j
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint, base64url without padding. It is the value of
// dpop_jkt and of the cnf.jkt claim of DPoP-bound tokens.
func Thumbprint(key *ecdsa.PublicKey) string {
	j := JWKOf(key, "")
	// Required members only, in lexicographic order, without whitespace.
	canonical := fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, j.Crv, j.Kty, j.X, j.Y)
	sum := sha256.Sum256([]byte(canonical))
	return b64.EncodeToString(sum[:])
}

// #endregion jwk

func pad32(n *big.Int) []byte {
	out := make([]byte, 32)
	n.FillBytes(out)
	return out
}

// GenerateKey creates a new P-256 private key.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// EncodePrivateKeyPEM serializes key as a PKCS#8 PEM block.
func EncodePrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// LoadPrivateKey reads a PKCS#8 PEM P-256 key from path.
func LoadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: expected a PKCS#8 PEM block (PRIVATE KEY)", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s: the key must be ECDSA P-256", path)
	}
	return key, nil
}

// #region jws
// SignES256 builds a compact JWS: base64url(header).base64url(payload).base64url(r||s).
// ES256 signatures are the raw 32-byte r and s, not the ASN.1 form crypto/ecdsa returns by default.
func SignES256(key *ecdsa.PrivateKey, header, payload any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sig, err := signRaw(key, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64.EncodeToString(sig), nil
}

// #endregion jws

func signRaw(key *ecdsa.PrivateKey, data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// VerifyES256 checks a raw r||s signature (used by the tests).
func VerifyES256(pub *ecdsa.PublicKey, data, sig []byte) error {
	if len(sig) != 64 {
		return errors.New("ES256 signature must have 64 bytes")
	}
	digest := sha256.Sum256(data)
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("invalid signature")
	}
	return nil
}

// RandomID returns 16 random bytes in base64url: a jti, nonce or idempotency key.
func RandomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64.EncodeToString(b)
}
