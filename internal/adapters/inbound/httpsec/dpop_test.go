package httpsec_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

func buildCustomDPoPProof(t *testing.T, priv *ecdsa.PrivateKey, hdrOverrides, claimOverrides map[string]any) string {
	t.Helper()
	var jwk map[string]any
	if v, ok := hdrOverrides["jwk"]; ok {
		jwk, _ = v.(map[string]any)
	} else {
		raw := fakes.PublicJWKBytes(&priv.PublicKey, "")
		_ = json.Unmarshal(raw, &jwk)
		delete(jwk, "kid")
	}
	hdr := map[string]any{
		"alg": "ES256",
		"typ": "dpop+jwt",
		"jwk": jwk,
	}
	for k, v := range hdrOverrides {
		if v == nil {
			delete(hdr, k)
		} else if k != "jwk" {
			hdr[k] = v
		}
	}
	now := time.Now().UTC()
	claims := map[string]any{
		"jti": uuid.NewV7().String(),
		"htm": "POST",
		"htu": "https://sso.example.com/realms/acme/token",
		"iat": now.Unix(),
	}
	for k, v := range claimOverrides {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	hdrJSON, _ := json.Marshal(hdr)
	clmJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	return rawSignES256(t, priv, input)
}

func TestDPoPVerifierLifecycleAndRejections(t *testing.T) {
	realmID := uuid.NewV7()
	store := fakes.NewMemorySecurityStore()
	verifier := httpsec.NewDPoPVerifier(store, store, store)

	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	authPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	store.RegisterKey(realmID, "c1", uuid.NewV7(), cliententity.KeyPurposeClientAuth, "k1", &authPriv.PublicKey)

	makeReq := func(method, urlStr, proof string) (*http.Request, oidcentity.RequestTarget) {
		req := httptest.NewRequest(method, urlStr, nil)
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		target, err := httpsec.ExtractPublicTarget(req, "https://sso.example.com", nil)
		if err != nil {
			t.Fatalf("ExtractPublicTarget: %v", err)
		}
		return req, target
	}

	t.Run("AS nonce challenge issued only after valid proof format", func(t *testing.T) {
		proofNoNonce := buildCustomDPoPProof(t, dpopPriv, nil, nil)
		req, target := makeReq(http.MethodPost, "https://sso.example.com/realms/acme/token", proofNoNonce)
		_, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
			RealmID:              realmID,
			Request:              req,
			Target:               target,
			Purpose:              oidcentity.ReplayPurposeDPoPAS,
			RequireNonce:         true,
			RejectRegisteredKeys: true,
		})
		var nonceErr *httpsec.ErrUseDPoPNonce
		if !errors.As(err, &nonceErr) || nonceErr.Nonce == "" {
			t.Fatalf("expected ErrUseDPoPNonce, got %v", err)
		}

		// Re-sending proof with fresh nonce succeeds, and concurrent calls with same nonce + different jti also succeed.
		for i := range 2 {
			proof := buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{"nonce": nonceErr.Nonce})
			req2, target2 := makeReq(http.MethodPost, "https://sso.example.com/realms/acme/token", proof)
			res, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
				RealmID:              realmID,
				Request:              req2,
				Target:               target2,
				Purpose:              oidcentity.ReplayPurposeDPoPAS,
				RequireNonce:         true,
				RejectRegisteredKeys: true,
			})
			if err != nil || res.JKT == "" {
				t.Fatalf("attempt %d with valid nonce failed: %v", i, err)
			}
		}

		// Reusing exact jti must fail replay.
		replayed := buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{"nonce": nonceErr.Nonce, "jti": "fixed-jti-1"})
		reqR1, tR1 := makeReq(http.MethodPost, "https://sso.example.com/realms/acme/token", replayed)
		if _, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
			RealmID: realmID, Request: reqR1, Target: tR1, Purpose: oidcentity.ReplayPurposeDPoPAS, RequireNonce: true,
		}); err != nil {
			t.Fatalf("first fixed-jti failed: %v", err)
		}
		reqR2, tR2 := makeReq(http.MethodPost, "https://sso.example.com/realms/acme/token", replayed)
		if _, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
			RealmID: realmID, Request: reqR2, Target: tR2, Purpose: oidcentity.ReplayPurposeDPoPAS, RequireNonce: true,
		}); !errors.Is(err, httpsec.ErrInvalidDPoPProof) {
			t.Fatalf("expected replay rejection, got %v", err)
		}
	})

	t.Run("RS ath, expected jkt, and registered key separation", func(t *testing.T) {
		const accessTok = "eyJhbGciOiJFUzI1NiJ9.payload.sig"
		ath := httpsec.ComputeATH(accessTok)
		proof := buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{
			"htm": "GET",
			"htu": "https://sso.example.com/realms/acme/userinfo",
			"ath": ath,
		})
		req, target := makeReq(http.MethodGet, "https://sso.example.com/realms/acme/userinfo?ignored=2", proof)
		res, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
			RealmID:     realmID,
			Request:     req,
			Target:      target,
			Purpose:     oidcentity.ReplayPurposeDPoPUserInfo,
			AccessToken: accessTok,
			ExpectedJKT: fakes.DPoPJKT(&dpopPriv.PublicKey),
			RequireATH:  true,
		})
		if err != nil || res.JKT != fakes.DPoPJKT(&dpopPriv.PublicKey) {
			t.Fatalf("RS valid proof failed: res=%+v err=%v", res, err)
		}

		// Reusing registered client_auth key as DPoP key must be rejected when RejectRegisteredKeys=true.
		badProof := buildCustomDPoPProof(t, authPriv, nil, nil)
		reqBad, tBad := makeReq(http.MethodPost, "https://sso.example.com/realms/acme/token", badProof)
		if _, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
			RealmID:              realmID,
			Request:              reqBad,
			Target:               tBad,
			Purpose:              oidcentity.ReplayPurposeDPoPAS,
			RejectRegisteredKeys: true,
		}); !errors.Is(err, httpsec.ErrInvalidDPoPProof) {
			t.Fatalf("expected registered key reuse rejection, got %v", err)
		}
	})

	t.Run("negative malformed proofs never leak nonce challenge", func(t *testing.T) {
		otherPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		wrongSigProof := buildCustomDPoPProof(t, dpopPriv, map[string]any{"typ": "JWT"}, nil)
		p384Bytes := (otherPriv.Params().BitSize + 7) / 8
		x384, y384 := make([]byte, p384Bytes), make([]byte, p384Bytes)
		otherPriv.X.FillBytes(x384)
		otherPriv.Y.FillBytes(y384)
		p384Proof := buildCustomDPoPProof(t, dpopPriv, map[string]any{
			"jwk": map[string]any{
				"kty": "EC",
				"crv": "P-384",
				"x":   base64.RawURLEncoding.EncodeToString(x384),
				"y":   base64.RawURLEncoding.EncodeToString(y384),
			},
		}, nil)

		cases := map[string]string{
			"wrong typ":                wrongSigProof,
			"p384 curve":               p384Proof,
			"query in htu":             buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{"htu": "https://sso.example.com/realms/acme/token?a=1"}),
			"noncanonical method name": buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{"htm": nil, "HTM": "POST"}),
			"ambiguous jti":            buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{"JTI": "other"}),
			"wrong htm":                buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{"htm": "GET"}),
			"expired iat":              buildCustomDPoPProof(t, dpopPriv, nil, map[string]any{"iat": time.Now().Add(-70 * time.Second).Unix()}),
			"private d jwk":            buildCustomDPoPProof(t, dpopPriv, map[string]any{"jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": "aa", "y": "bb", "d": "cc"}}, nil),
		}
		for name, p := range cases {
			req, target := makeReq(http.MethodPost, "https://sso.example.com/realms/acme/token", p)
			_, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
				RealmID: realmID, Request: req, Target: target, Purpose: oidcentity.ReplayPurposeDPoPAS, RequireNonce: true,
			})
			var nonceErr *httpsec.ErrUseDPoPNonce
			if errors.As(err, &nonceErr) || !errors.Is(err, httpsec.ErrInvalidDPoPProof) {
				t.Errorf("%s: expected ErrInvalidDPoPProof (and no nonce challenge), got %v", name, err)
			}
		}
	})
}
