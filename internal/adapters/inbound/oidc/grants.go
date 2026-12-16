package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"

	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/shared/reqmemo"
)

type parsedTokenFormKey struct{}

func withParsedTokenForm(ctx context.Context, form url.Values) context.Context {
	return context.WithValue(ctx, parsedTokenFormKey{}, form)
}

func parsedTokenFormFromContext(ctx context.Context) (url.Values, bool) {
	v, ok := ctx.Value(parsedTokenFormKey{}).(url.Values)
	return v, ok
}

type grantValidationStorage struct {
	op.Storage
	store TransactionalGrantStore
}

func (s grantValidationStorage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	realm, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.store.LockPendingCode(ctx, realm.ID, code)
}

func (s grantValidationStorage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	realm, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.store.LockRefreshGrant(ctx, realm.ID, token)
}

func codeExchangeHandler(provider *op.Provider, store TransactionalGrantStore, tx outbound.TxManager, assertions *httpsec.ClientAssertionVerifier, dpop *httpsec.DPoPVerifier, limiter outbound.RateLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if httpsec.TargetErrorFromContext(req.Context()) != nil {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("invalid request target"), nil)
			return
		}
		form, ok := parsedTokenFormFromContext(req.Context())
		if !ok {
			var err error
			form, err = httpsec.ParseStrictOAuthForm(req,
				"grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type",
				"code", "redirect_uri", "code_verifier",
			)
			if err != nil {
				op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("%s", err.Error()), nil)
				return
			}
		}
		code := httpsec.FormValue(form, "code")
		redirectURI := httpsec.FormValue(form, "redirect_uri")
		codeVerifier := httpsec.FormValue(form, "code_verifier")
		if code == "" || redirectURI == "" || codeVerifier == "" {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("code, redirect_uri and code_verifier are required"), nil)
			return
		}
		realm, err := requireRealm(req.Context())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		client, err := authenticateBackchannelClient(req, form, provider.Storage(), assertions, false)
		if err != nil {
			writeBackchannelError(w, req, err)
			return
		}
		if !allowOIDCLimit(w, req, limiter, outbound.PolicyOIDCToken,
			outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: client.GetID()},
		) {
			return
		}
		if !op.ValidateGrantType(client, zoidc.GrantTypeCode) {
			op.RequestError(w, req, zoidc.ErrUnauthorizedClient().WithDescription("client missing grant type authorization_code"), nil)
			return
		}
		target, _ := oidcentity.RequestTargetFromContext(req.Context())
		dpopRes, err := dpop.Verify(req.Context(), httpsec.DPoPVerifyInput{
			RealmID:              realm.ID,
			Request:              req,
			Target:               target,
			Purpose:              oidcentity.ReplayPurposeDPoPAS,
			RequireNonce:         true,
			RejectRegisteredKeys: client.AuthMethod() != zoidc.AuthMethodNone,
		})
		if err != nil {
			writeDPoPTokenError(w, req, err)
			return
		}

		var response *zoidc.AccessTokenResponse
		// The client, subject and signing key are read several times while one response is built.
		err = tx.WithinRealm(oidcentity.WithDPoPJKT(reqmemo.With(req.Context()), dpopRes.JKT), realm.ID, func(ctx context.Context) error {
			authReq, err := store.LockPendingCode(ctx, realm.ID, code)
			if err != nil {
				return zoidc.ErrInvalidGrant().WithDescription("invalid code").WithParent(err)
			}
			if client.GetID() != authReq.GetClientID() {
				return zoidc.ErrInvalidGrant()
			}
			if redirectURI != authReq.GetRedirectURI() {
				return zoidc.ErrInvalidGrant().WithDescription("redirect_uri does not correspond")
			}
			if err := op.AuthorizeCodeChallenge(codeVerifier, authReq.GetCodeChallenge()); err != nil {
				return err
			}
			if !authReq.Done() {
				return zoidc.ErrInvalidGrant()
			}
			boundReq, ok := authReq.(dpopBoundRequest)
			if !ok || boundReq.DPoPJKT() == "" || subtle.ConstantTimeCompare([]byte(boundReq.DPoPJKT()), []byte(dpopRes.JKT)) != 1 {
				return zoidc.ErrInvalidGrant().WithDescription("DPoP key mismatch")
			}
			if err := store.MarkCodeConsumed(ctx, realm.ID, code); err != nil {
				return err
			}
			response, err = createTokenResponse(ctx, authReq, client, provider, code, "")
			return err
		})
		if err != nil {
			writeBackchannelError(w, req, err)
			return
		}
		httphelper.MarshalJSON(w, response)
	})
}

func refreshExchangeHandler(provider *op.Provider, store TransactionalGrantStore, tx outbound.TxManager, assertions *httpsec.ClientAssertionVerifier, dpop *httpsec.DPoPVerifier, limiter outbound.RateLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if httpsec.TargetErrorFromContext(req.Context()) != nil {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("invalid request target"), nil)
			return
		}
		form, ok := parsedTokenFormFromContext(req.Context())
		if !ok {
			var err error
			form, err = httpsec.ParseStrictOAuthForm(req,
				"grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type",
				"refresh_token", "scope",
			)
			if err != nil {
				op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("%s", err.Error()), nil)
				return
			}
		}
		refreshToken := httpsec.FormValue(form, "refresh_token")
		if refreshToken == "" {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("refresh_token is required"), nil)
			return
		}
		var requestedScopes []string
		if rawScope := strings.TrimSpace(httpsec.FormValue(form, "scope")); rawScope != "" {
			requestedScopes = strings.Fields(rawScope)
		}

		realm, err := requireRealm(req.Context())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		client, err := authenticateBackchannelClient(req, form, provider.Storage(), assertions, false)
		if err != nil {
			writeBackchannelError(w, req, err)
			return
		}
		if !allowOIDCLimit(w, req, limiter, outbound.PolicyOIDCToken,
			outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: client.GetID()},
		) {
			return
		}
		if !op.ValidateGrantType(client, zoidc.GrantTypeRefreshToken) {
			op.RequestError(w, req, zoidc.ErrUnauthorizedClient(), nil)
			return
		}
		target, _ := oidcentity.RequestTargetFromContext(req.Context())
		dpopRes, err := dpop.Verify(req.Context(), httpsec.DPoPVerifyInput{
			RealmID:              realm.ID,
			Request:              req,
			Target:               target,
			Purpose:              oidcentity.ReplayPurposeDPoPAS,
			RequireNonce:         true,
			RejectRegisteredKeys: client.AuthMethod() != zoidc.AuthMethodNone,
		})
		if err != nil {
			writeDPoPTokenError(w, req, err)
			return
		}

		var response *zoidc.AccessTokenResponse
		// The client, subject and signing key are read several times while one response is built.
		err = tx.WithinRealm(oidcentity.WithDPoPJKT(reqmemo.With(req.Context()), dpopRes.JKT), realm.ID, func(ctx context.Context) error {
			grant, err := store.LockRefreshGrant(ctx, realm.ID, refreshToken)
			if err != nil {
				if errors.Is(err, op.ErrInvalidRefreshToken) {
					return zoidc.ErrInvalidGrant().WithParent(err)
				}
				return zoidc.ErrInvalidGrant().WithParent(err)
			}
			if client.GetID() != grant.GetClientID() {
				return zoidc.ErrInvalidGrant()
			}
			// Every family must originate from a DPoP-bound code exchange. Public clients
			// keep that key forever; confidential clients may rotate the presentation key
			// after authenticating again, but a legacy unbound family is never refreshed.
			boundReq, bound := grant.(dpopBoundRequest)
			if !bound || httpsec.ValidateDPoPJKT(boundReq.DPoPJKT()) != nil {
				return zoidc.ErrInvalidGrant().WithDescription("refresh grant is not DPoP-bound")
			}
			// Check the public binding BEFORE reuse revocation so a third party without
			// the bound private key cannot trigger family revocation on a rotated token.
			if client.AuthMethod() == zoidc.AuthMethodNone && subtle.ConstantTimeCompare([]byte(boundReq.DPoPJKT()), []byte(dpopRes.JKT)) != 1 {
				return zoidc.ErrInvalidGrant().WithDescription("DPoP key binding mismatch")
			}
			if locked, ok := grant.(reusableRefreshGrant); ok && locked.IsRotated() {
				return locked.RevokeReusedFamily(ctx)
			}
			if err := op.ValidateRefreshTokenScopes(requestedScopes, grant); err != nil {
				return err
			}
			response, err = createTokenResponse(ctx, grant, client, provider, "", refreshToken)
			return err
		})
		if err != nil {
			writeBackchannelError(w, req, err)
			return
		}
		if response == nil {
			op.RequestError(w, req, zoidc.ErrInvalidGrant(), nil)
			return
		}
		httphelper.MarshalJSON(w, response)
	})
}
