package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

func TestClientPublicKeyValidator(t *testing.T) {
	v := NewClientPublicKeyValidator()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	x := base64.RawURLEncoding.EncodeToString(xb)
	y := base64.RawURLEncoding.EncodeToString(yb)

	validJWK, _ := json.Marshal(map[string]any{
		"kty":     "EC",
		"crv":     "P-256",
		"x":       x,
		"y":       y,
		"use":     "sig",
		"alg":     "ES256",
		"key_ops": []string{"verify"},
		"kid":     "k1",
	})

	res, err := v.ValidatePublicJWK(cliententity.KeyPurposeClientAuth, "k1", validJWK)
	if err != nil {
		t.Fatalf("unexpected error for valid JWK: %v", err)
	}
	if len(res.Thumbprint) != 32 || len(res.ThumbprintJKT) != 43 {
		t.Fatalf("unexpected thumbprint sizes: %d / %s", len(res.Thumbprint), res.ThumbprintJKT)
	}

	// Reject private key material
	privJWK := `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","d":"` + x + `"}`
	if _, err := v.ValidatePublicJWK(cliententity.KeyPurposeClientAuth, "k1", []byte(privJWK)); !errors.Is(err, cliententity.ErrInvalidClientKey) {
		t.Fatalf("expected ErrInvalidClientKey for private key material, got %v", err)
	}

	// Reject duplicate JSON keys
	dupJWK := `{"kty":"EC","kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `"}`
	if _, err := v.ValidatePublicJWK(cliententity.KeyPurposeClientAuth, "k1", []byte(dupJWK)); !errors.Is(err, cliententity.ErrInvalidClientKey) {
		t.Fatalf("expected ErrInvalidClientKey for duplicate JSON keys, got %v", err)
	}

	// Reject symmetric key
	symJWK := `{"kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
	if _, err := v.ValidatePublicJWK(cliententity.KeyPurposeClientAuth, "k1", []byte(symJWK)); !errors.Is(err, cliententity.ErrInvalidClientKey) {
		t.Fatalf("expected ErrInvalidClientKey for symmetric key, got %v", err)
	}

	// Reject wrong curve
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	x384 := base64.RawURLEncoding.EncodeToString(p384.X.Bytes())
	y384 := base64.RawURLEncoding.EncodeToString(p384.Y.Bytes())
	wrongCurve := `{"kty":"EC","crv":"P-384","x":"` + x384 + `","y":"` + y384 + `"}`
	if _, err := v.ValidatePublicJWK(cliententity.KeyPurposeClientAuth, "k1", []byte(wrongCurve)); !errors.Is(err, cliententity.ErrInvalidClientKey) {
		t.Fatalf("expected ErrInvalidClientKey for P-384 curve, got %v", err)
	}

	// Reject off-curve point
	badY := make([]byte, 32)
	copy(badY, yb)
	badY[31] ^= 0x01
	offCurve := `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + base64.RawURLEncoding.EncodeToString(badY) + `"}`
	if _, err := v.ValidatePublicJWK(cliententity.KeyPurposeClientAuth, "k1", []byte(offCurve)); !errors.Is(err, cliententity.ErrInvalidClientKey) {
		t.Fatalf("expected ErrInvalidClientKey for off-curve point, got %v", err)
	}

	// Reject incompatible use / key_ops / alg / jku / mismatched kid
	for _, bad := range []string{
		`{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","use":"enc"}`,
		`{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","key_ops":["sign"]}`,
		`{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","alg":"RS256"}`,
		`{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","jku":"https://evil.test/jwks.json"}`,
		`{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","kid":"other"}`,
	} {
		if _, err := v.ValidatePublicJWK(cliententity.KeyPurposeClientAuth, "k1", []byte(bad)); !errors.Is(err, cliententity.ErrInvalidClientKey) {
			t.Fatalf("expected ErrInvalidClientKey for %s, got %v", bad, err)
		}
	}
}
