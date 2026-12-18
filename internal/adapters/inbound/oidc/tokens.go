package oidc

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"
	"uuid"

	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// accessTokenJWTType is the JWS "typ" of JWT access tokens (RFC 9068 §2.1). It lets a resource
// server tell an access token from an ID token signed with the same key.
const accessTokenJWTType = "at+jwt"

// createTokenResponse replaces op.CreateTokenResponse for the code and refresh grants. It keeps
// zitadel's response and storage calls, but issues tokens following the RFC 9068 profile:
//   - the JWT access token is typed at+jwt and carries the granted "scope";
//   - the ID token is addressed to the client alone (aud = client_id), so an API that checks its
//     own audience cannot be handed an ID token in place of an access token.
func createTokenResponse(ctx context.Context, request op.IDTokenRequest, client op.Client, provider *op.Provider, code, refreshToken string) (*zoidc.AccessTokenResponse, error) {
	tokenRequest, ok := request.(op.TokenRequest)
	if !ok {
		return nil, zoidc.ErrServerError().WithDescription("token request does not expose its subject and audience")
	}
	storage := provider.Storage()
	accessToken, newRefreshToken, validity, err := createAccessToken(ctx, tokenRequest, client, provider, refreshToken)
	if err != nil {
		return nil, err
	}
	idToken, err := op.CreateIDToken(ctx, op.IssuerFromContext(ctx), clientOnlyAudience(request), client.IDTokenLifetime(), accessToken, code, storage, client)
	if err != nil {
		return nil, err
	}
	if authRequest, ok := request.(op.AuthRequest); ok {
		if err := storage.DeleteAuthRequest(ctx, authRequest.GetID()); err != nil {
			return nil, err
		}
	}
	return &zoidc.AccessTokenResponse{
		AccessToken:  accessToken,
		IDToken:      idToken,
		RefreshToken: newRefreshToken,
		TokenType:    "DPoP",
		ExpiresIn:    uint64(validity.Seconds()),
		Scope:        request.GetScopes(),
	}, nil
}

// createAccessToken mirrors op.CreateAccessToken (zitadel op/token.go) with the JWT built by
// signAccessTokenJWT instead of op.CreateJWT.
func createAccessToken(ctx context.Context, request op.TokenRequest, client op.Client, provider *op.Provider, refreshToken string) (string, string, time.Duration, error) {
	storage := provider.Storage()
	var (
		id, newRefreshToken string
		exp                 time.Time
		err                 error
	)
	if needsRefreshToken(request, client) {
		id, newRefreshToken, exp, err = storage.CreateAccessAndRefreshTokens(ctx, request, refreshToken)
	} else {
		id, exp, err = storage.CreateAccessToken(ctx, request)
	}
	if err != nil {
		return "", "", 0, err
	}
	validity := exp.Add(client.ClockSkew()).Sub(time.Now().UTC())
	if client.AccessTokenType() != op.AccessTokenTypeJWT {
		token, err := op.CreateBearerToken(id, request.GetSubject(), provider.Crypto())
		return token, newRefreshToken, validity, err
	}
	token, err := signAccessTokenJWT(ctx, op.IssuerFromContext(ctx), request, exp, id, client, storage)
	return token, newRefreshToken, validity, err
}

// needsRefreshToken is zitadel's rule for the two grants this provider serves.
func needsRefreshToken(request op.TokenRequest, client op.Client) bool {
	switch req := request.(type) {
	case op.AuthRequest:
		return slices.Contains(req.GetScopes(), zoidc.ScopeOfflineAccess) && req.GetResponseType() == zoidc.ResponseTypeCode && op.ValidateGrantType(client, zoidc.GrantTypeRefreshToken)
	case op.RefreshTokenRequest:
		return true
	default:
		return false
	}
}

func signAccessTokenJWT(ctx context.Context, issuer string, request op.TokenRequest, exp time.Time, id string, client op.Client, storage op.Storage) (string, error) {
	jkt, bound := oidcentity.DPoPJKTFromContext(ctx)
	if !bound || httpsec.ValidateDPoPJKT(jkt) != nil {
		return "", errors.New("access token requires a DPoP binding")
	}
	claims := zoidc.NewAccessTokenClaims(issuer, request.GetSubject(), request.GetAudience(), exp, id, client.GetID(), client.ClockSkew())
	// auth_time (RFC 9068 §2.2.1) is when the user signed in to the session behind the grant. A
	// refresh keeps the original value, so a resource server can demand a recent sign-in.
	if authenticated, ok := request.(interface{ GetAuthTime() time.Time }); ok {
		if at := authenticated.GetAuthTime(); !at.IsZero() {
			claims.AuthTime = zoidc.FromTime(at)
		}
	}
	scopes := client.RestrictAdditionalAccessTokenScopes()(request.GetScopes())
	claims.Scopes = scopes
	var (
		private map[string]any
		err     error
	)
	if fromRequest, ok := storage.(op.CanGetPrivateClaimsFromRequest); ok {
		private, err = fromRequest.GetPrivateClaimsFromRequest(ctx, request, scopes)
	} else {
		private, err = storage.GetPrivateClaimsFromScopes(ctx, request.GetSubject(), client.GetID(), scopes)
	}
	if err != nil {
		return "", err
	}
	if len(private) > 0 {
		claims.Claims = maps.Clone(private)
	}
	if claims.Claims == nil {
		claims.Claims = make(map[string]any, 1)
	}
	claims.Claims["cnf"] = map[string]string{"jkt": jkt}
	return signTypedJWT(ctx, storage, claims)
}

// clientOnlyAudience presents request to op.CreateIDToken with aud reduced to the client_id. The
// view keeps the interfaces CreateIDToken and Storage inspect: op.AuthRequest for nonce and acr,
// and SessionBoundRequest for sid.
func clientOnlyAudience(request op.IDTokenRequest) op.IDTokenRequest {
	if authRequest, ok := request.(op.AuthRequest); ok {
		return authRequestIDTokenView{AuthRequest: authRequest, session: sessionOf(request)}
	}
	return idTokenView{IDTokenRequest: request, session: sessionOf(request)}
}

func sessionOf(request op.IDTokenRequest) *uuid.UUID {
	if bound, ok := request.(SessionBoundRequest); ok {
		return bound.SessionID()
	}
	return nil
}

type authRequestIDTokenView struct {
	op.AuthRequest
	session *uuid.UUID
}

func (v authRequestIDTokenView) GetAudience() []string { return []string{v.GetClientID()} }
func (v authRequestIDTokenView) SessionID() *uuid.UUID { return v.session }

type idTokenView struct {
	op.IDTokenRequest
	session *uuid.UUID
}

func (v idTokenView) GetAudience() []string { return []string{v.GetClientID()} }
func (v idTokenView) SessionID() *uuid.UUID { return v.session }
