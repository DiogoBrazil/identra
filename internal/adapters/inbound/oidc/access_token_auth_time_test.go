package oidc

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"

	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

// authTimeRequest is a user grant: an authorization code or a refresh token request.
type authTimeRequest struct {
	op.TokenRequest
	authTime time.Time
}

func (r authTimeRequest) GetSubject() string     { return "0190d1a6-0000-7000-8000-000000000001" }
func (r authTimeRequest) GetAudience() []string  { return []string{"portal-nfse-api"} }
func (r authTimeRequest) GetScopes() []string    { return []string{"openid"} }
func (r authTimeRequest) GetAuthTime() time.Time { return r.authTime }

// grantWithoutSession is a request type that carries no sign-in time.
type grantWithoutSession struct{ op.TokenRequest }

func (grantWithoutSession) GetSubject() string    { return "0190d1a6-0000-7000-8000-000000000001" }
func (grantWithoutSession) GetAudience() []string { return []string{"portal-nfse-api"} }
func (grantWithoutSession) GetScopes() []string   { return []string{"openid"} }

type authTimeClient struct{ op.Client }

func (authTimeClient) GetID() string            { return "portal-nfse-web" }
func (authTimeClient) ClockSkew() time.Duration { return 0 }
func (authTimeClient) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}

type authTimeStorage struct {
	op.Storage
	key *fakes.ECDSASigningKey
}

func (s authTimeStorage) SigningKey(context.Context) (op.SigningKey, error) { return s.key, nil }
func (authTimeStorage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

func TestAccessTokenCarriesTheSessionAuthTime(t *testing.T) {
	priv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	storage := authTimeStorage{key: &fakes.ECDSASigningKey{KeyID: "k1", Alg: jose.ES256, PrivKey: priv}}
	ctx := oidcentity.WithDPoPJKT(context.Background(), fakes.DPoPJKT(&priv.PublicKey))
	signedIn := time.Now().Add(-3 * time.Minute).Truncate(time.Second)

	claimsOf := func(request op.TokenRequest) map[string]any {
		t.Helper()
		raw, err := signAccessTokenJWT(ctx, "https://sso.example.com/realms/portal-nfse", request, time.Now().Add(5*time.Minute), "tok-1", authTimeClient{}, storage)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]any
		if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims); err != nil {
			t.Fatal(err)
		}
		return claims
	}

	claims := claimsOf(authTimeRequest{authTime: signedIn})
	if at, _ := claims["auth_time"].(float64); int64(at) != signedIn.Unix() {
		t.Fatalf("auth_time = %v, want %d", claims["auth_time"], signedIn.Unix())
	}
	if claims["cnf"] == nil || claims["sub"] == nil {
		t.Fatalf("other claims lost: %v", claims)
	}
	for name, request := range map[string]op.TokenRequest{
		"unknown sign-in time": authTimeRequest{},
		"no session":           grantWithoutSession{},
	} {
		if _, ok := claimsOf(request)["auth_time"]; ok {
			t.Errorf("%s: auth_time must be omitted", name)
		}
	}
}
