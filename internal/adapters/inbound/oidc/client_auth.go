package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// authenticateBackchannelClient enforces the mandatory client authentication policy on
// /token, /introspect, and /revoke:
//   - HTTP Basic and client_secret are always rejected.
//   - Confidential clients must authenticate with private_key_jwt (ES256, typ=client-authentication+jwt).
//   - Public clients may authenticate with auth method "none" (client_id) only when !requireConfidential.
func authenticateBackchannelClient(
	r *http.Request,
	form url.Values,
	storage op.Storage,
	assertions *httpsec.ClientAssertionVerifier,
	requireConfidential bool,
) (op.Client, error) {
	if len(r.Header.Values("Authorization")) != 0 || httpsec.HasFormParam(form, "client_secret") {
		return nil, zoidc.ErrInvalidClient().WithDescription("Authorization headers and client_secret are not permitted; use only the required private_key_jwt assertion")
	}
	rc, err := requireRealm(r.Context())
	if err != nil {
		return nil, err
	}

	hasAssertion := httpsec.HasFormParam(form, "client_assertion") || httpsec.HasFormParam(form, "client_assertion_type")
	if hasAssertion {
		if assertions == nil {
			return nil, zoidc.ErrServerError().WithDescription("client assertion verifier not configured")
		}
		authed, err := assertions.Verify(r.Context(), httpsec.VerifyAssertionInput{
			RealmID:         rc.ID,
			Issuer:          rc.Issuer,
			FormClientID:    httpsec.FormValue(form, "client_id"),
			AssertionType:   httpsec.FormValue(form, "client_assertion_type"),
			Assertion:       httpsec.FormValue(form, "client_assertion"),
			HasBasicAuth:    httpsec.HasBasicAuthHeader(r),
			HasClientSecret: httpsec.HasFormParam(form, "client_secret"),
		})
		if err != nil {
			if errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
				return nil, oidcentity.ErrPersistenceUnavailable
			}
			return nil, zoidc.ErrInvalidClient().WithDescription("invalid client assertion")
		}
		client, err := storage.GetClientByClientID(r.Context(), authed.ClientID)
		if err != nil {
			return nil, zoidc.ErrInvalidClient().WithDescription("invalid client")
		}
		if client.AuthMethod() != zoidc.AuthMethodPrivateKeyJWT {
			return nil, zoidc.ErrInvalidClient().WithDescription("client authentication method mismatch")
		}
		return client, nil
	}

	if requireConfidential {
		return nil, zoidc.ErrInvalidClient().WithDescription("private_key_jwt client_assertion is required")
	}

	clientID := httpsec.FormValue(form, "client_id")
	if clientID == "" {
		return nil, zoidc.ErrInvalidClient().WithDescription("client_id is required")
	}
	client, err := storage.GetClientByClientID(r.Context(), clientID)
	if err != nil {
		return nil, zoidc.ErrInvalidClient().WithDescription("invalid client")
	}
	if client.AuthMethod() != zoidc.AuthMethodNone {
		return nil, zoidc.ErrInvalidClient().WithDescription("confidential clients must authenticate with private_key_jwt")
	}
	return client, nil
}

func writeBackchannelError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
		writePersistenceUnavailable(w)
		return
	}
	op.RequestError(w, r, err, nil)
}

func writePersistenceUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "security persistence unavailable",
	})
}

func writeDPoPTokenError(w http.ResponseWriter, r *http.Request, err error) {
	var nonceErr *httpsec.ErrUseDPoPNonce
	if errors.As(err, &nonceErr) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("DPoP-Nonce", nonceErr.Nonce)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "use_dpop_nonce",
			"error_description": "fresh DPoP nonce is required",
		})
		return
	}
	if errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
		writePersistenceUnavailable(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "invalid_dpop_proof",
		"error_description": "invalid DPoP proof",
	})
}

func writeUserInfoUnauthorized(w http.ResponseWriter, oauthError, desc string) {
	challenge := `DPoP algs="ES256"`
	if oauthError != "" {
		challenge = `DPoP error="` + oauthError + `", algs="ES256"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	errCode := oauthError
	if errCode == "" {
		errCode = "invalid_token"
	}
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}

func userinfoHandler(provider *op.Provider, repo RealmRepository, dpop *httpsec.DPoPVerifier, limiter outbound.RateLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if req.Method != http.MethodGet && req.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if httpsec.TargetErrorFromContext(req.Context()) != nil {
			writeUserInfoUnauthorized(w, "invalid_request", "invalid request target")
			return
		}
		if req.URL.Query().Has("access_token") {
			writeUserInfoUnauthorized(w, "invalid_request", "access_token query parameter is not permitted")
			return
		}
		accessToken, err := httpsec.ParseDPoPAuthorizationHeader(req)
		if err != nil {
			writeUserInfoUnauthorized(w, "invalid_token", "Authorization: DPoP access token required")
			return
		}
		rc, err := requireRealm(req.Context())
		if err != nil {
			writeUserInfoUnauthorized(w, "invalid_request", "realm missing")
			return
		}
		tokenID, subject, _, ok := resolveUserAccessToken(req.Context(), provider, accessToken)
		if !ok {
			writeUserInfoUnauthorized(w, "invalid_token", "invalid or expired access token")
			return
		}
		if !allowOIDCLimit(w, req, limiter, outbound.PolicyOIDCUserInfo,
			outbound.RateLimitSubject{Dimension: outbound.DimSub, Key: subject},
		) {
			return
		}
		bindingReader, hasBinding := repo.(accessTokenBindingReader)
		if !hasBinding {
			writePersistenceUnavailable(w)
			return
		}
		boundJKT, err := bindingReader.GetAccessTokenDPoPJKT(req.Context(), rc.ID, tokenID, subject)
		if err != nil {
			if errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
				writePersistenceUnavailable(w)
				return
			}
			writeUserInfoUnauthorized(w, "invalid_token", "access token inactive or missing")
			return
		}
		if httpsec.ValidateDPoPJKT(boundJKT) != nil {
			writeUserInfoUnauthorized(w, "invalid_token", "access token missing DPoP binding")
			return
		}
		target, _ := oidcentity.RequestTargetFromContext(req.Context())
		if _, err := dpop.Verify(req.Context(), httpsec.DPoPVerifyInput{
			RealmID:     rc.ID,
			Request:     req,
			Target:      target,
			Purpose:     oidcentity.ReplayPurposeDPoPUserInfo,
			AccessToken: accessToken,
			ExpectedJKT: boundJKT,
			RequireATH:  true,
		}); err != nil {
			if errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
				writePersistenceUnavailable(w)
				return
			}
			writeUserInfoUnauthorized(w, "invalid_dpop_proof", "invalid DPoP proof")
			return
		}
		userInfo := new(zoidc.UserInfo)
		if err := provider.Storage().SetUserinfoFromToken(req.Context(), userInfo, tokenID, subject, ""); err != nil {
			writeUserInfoUnauthorized(w, "invalid_token", "access token inactive")
			return
		}
		httphelper.MarshalJSON(w, userInfo)
	})
}

func introspectHandler(provider *op.Provider, assertions *httpsec.ClientAssertionVerifier, limiter outbound.RateLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		form, err := httpsec.ParseStrictOAuthForm(req, "token", "token_type_hint", "client_id", "client_secret", "client_assertion", "client_assertion_type")
		if err != nil {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("%s", err.Error()), nil)
			return
		}
		client, err := authenticateBackchannelClient(req, form, provider.Storage(), assertions, true)
		if err != nil {
			writeBackchannelError(w, req, err)
			return
		}
		if !allowOIDCLimit(w, req, limiter, outbound.PolicyOIDCIntrospect,
			outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: client.GetID()},
		) {
			return
		}
		rawToken := httpsec.FormValue(form, "token")
		if rawToken == "" {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("token is required"), nil)
			return
		}

		resp := new(zoidc.IntrospectionResponse)
		tokenID, subject, _, ok := resolveUserAccessToken(req.Context(), provider, rawToken)
		if !ok {
			httphelper.MarshalJSON(w, resp)
			return
		}
		if err := provider.Storage().SetIntrospectionFromToken(req.Context(), resp, tokenID, subject, client.GetID()); err != nil {
			httphelper.MarshalJSON(w, resp)
			return
		}
		resp.Active = true
		httphelper.MarshalJSON(w, resp)
	})
}

func revokeHandler(provider *op.Provider, assertions *httpsec.ClientAssertionVerifier, limiter outbound.RateLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		form, err := httpsec.ParseStrictOAuthForm(req, "token", "token_type_hint", "client_id", "client_secret", "client_assertion", "client_assertion_type")
		if err != nil {
			op.RevocationRequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("%s", err.Error()))
			return
		}
		client, err := authenticateBackchannelClient(req, form, provider.Storage(), assertions, false)
		if err != nil {
			if errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
				writePersistenceUnavailable(w)
				return
			}
			op.RevocationRequestError(w, req, err)
			return
		}
		if !allowOIDCLimit(w, req, limiter, outbound.PolicyOIDCRevoke,
			outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: client.GetID()},
		) {
			return
		}
		rawToken := httpsec.FormValue(form, "token")
		if rawToken == "" {
			op.RevocationRequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("token is required"))
			return
		}
		tokenTypeHint := httpsec.FormValue(form, "token_type_hint")
		clientID := client.GetID()

		var subject string
		doLookup := true
		if tokenTypeHint != "access_token" {
			userID, tokenID, err := provider.Storage().GetRefreshTokenInfo(req.Context(), clientID, rawToken)
			if err != nil {
				if !errors.Is(err, op.ErrInvalidRefreshToken) {
					op.RevocationRequestError(w, req, zoidc.ErrServerError().WithParent(err))
					return
				}
			} else {
				rawToken = tokenID
				subject = userID
				doLookup = false
			}
		}
		if doLookup {
			if tokenID, userID, _, ok := resolveUserAccessToken(req.Context(), provider, rawToken); ok {
				rawToken = tokenID
				subject = userID
			}
		}
		if err := provider.Storage().RevokeToken(req.Context(), rawToken, subject, clientID); err != nil {
			op.RevocationRequestError(w, req, err)
			return
		}
		httphelper.MarshalJSON(w, nil)
	})
}

// resolveUserAccessToken resolves either an encrypted opaque user access token or an
// ES256 at+jwt user access token into its (tokenID, subject).
func resolveUserAccessToken(ctx context.Context, provider *op.Provider, rawToken string) (tokenID, subject string, opaque, ok bool) {
	if decrypted, err := provider.Crypto().Decrypt(rawToken); err == nil {
		parts := strings.Split(decrypted, ":")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", "", false, false
		}
		return parts[0], parts[1], true, true
	}
	jws, err := jose.ParseSignedCompact(rawToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return "", "", false, false
	}
	typ, _ := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string)
	if !strings.EqualFold(typ, accessTokenJWTType) {
		return "", "", false, false
	}
	claims, err := op.VerifyAccessToken[*zoidc.AccessTokenClaims](ctx, rawToken, provider.AccessTokenVerifier(ctx))
	if err != nil {
		return "", "", false, false
	}
	return claims.JWTID, claims.Subject, false, true
}
