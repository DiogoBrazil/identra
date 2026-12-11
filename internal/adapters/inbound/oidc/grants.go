package oidc

import (
	"context"
	"net/http"

	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/shared/reqmemo"
)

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

type grantValidationExchanger struct {
	*op.Provider
	storage grantValidationStorage
}

func (e grantValidationExchanger) Storage() op.Storage { return e.storage }

func codeExchangeHandler(provider *op.Provider, store TransactionalGrantStore, tx outbound.TxManager) http.Handler {
	validation := grantValidationExchanger{Provider: provider, storage: grantValidationStorage{Storage: provider.Storage(), store: store}}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		tokenReq, err := op.ParseAccessTokenRequest(req, provider.Decoder())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		if tokenReq.Code == "" || tokenReq.RedirectURI == "" || tokenReq.CodeVerifier == "" {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("code, redirect_uri and code_verifier are required"), nil)
			return
		}
		realm, err := requireRealm(req.Context())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		var response *zoidc.AccessTokenResponse
		// The client, subject and signing key are read several times while one response is built.
		err = tx.WithinRealm(reqmemo.With(req.Context()), realm.ID, func(ctx context.Context) error {
			authReq, client, err := op.ValidateAccessTokenRequest(ctx, tokenReq, validation)
			if err != nil {
				return err
			}
			_, _, basic := req.BasicAuth()
			if (client.AuthMethod() == zoidc.AuthMethodBasic) != basic || (client.AuthMethod() == zoidc.AuthMethodNone && tokenReq.ClientSecret != "") {
				return zoidc.ErrInvalidClient().WithDescription("client authentication method does not match registration")
			}
			if !authReq.Done() {
				return zoidc.ErrInvalidGrant()
			}
			if err := store.MarkCodeConsumed(ctx, realm.ID, tokenReq.Code); err != nil {
				return err
			}
			response, err = createTokenResponse(ctx, authReq, client, provider, tokenReq.Code, "")
			return err
		})
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		httphelper.MarshalJSON(w, response)
	})
}

func refreshExchangeHandler(provider *op.Provider, store TransactionalGrantStore, tx outbound.TxManager) http.Handler {
	validation := grantValidationExchanger{Provider: provider, storage: grantValidationStorage{Storage: provider.Storage(), store: store}}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		tokenReq, err := op.ParseRefreshTokenRequest(req, provider.Decoder())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		realm, err := requireRealm(req.Context())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		var response *zoidc.AccessTokenResponse
		// The client, subject and signing key are read several times while one response is built.
		err = tx.WithinRealm(reqmemo.With(req.Context()), realm.ID, func(ctx context.Context) error {
			if tokenReq.RefreshToken == "" {
				return zoidc.ErrInvalidRequest().WithDescription("refresh_token is required")
			}
			grant, client, err := op.AuthorizeRefreshClient(ctx, tokenReq, validation)
			if err != nil {
				return err
			}
			_, _, basic := req.BasicAuth()
			if (client.AuthMethod() == zoidc.AuthMethodBasic) != basic || (client.AuthMethod() == zoidc.AuthMethodNone && tokenReq.ClientSecret != "") {
				return zoidc.ErrInvalidClient().WithDescription("client authentication method does not match registration")
			}
			if client.GetID() != grant.GetClientID() {
				return zoidc.ErrInvalidGrant()
			}
			if locked, ok := grant.(reusableRefreshGrant); ok && locked.IsRotated() {
				return locked.RevokeReusedFamily(ctx)
			}
			if err := op.ValidateRefreshTokenScopes(tokenReq.Scopes, grant); err != nil {
				return err
			}
			response, err = createTokenResponse(ctx, grant, client, provider, "", tokenReq.RefreshToken)
			return err
		})
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		if response == nil {
			op.RequestError(w, req, zoidc.ErrInvalidGrant(), nil)
			return
		}
		httphelper.MarshalJSON(w, response)
	})
}
