package oidc

import (
	"context"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

type grantValidationStorage struct {
	op.Storage
	repo *PostgresRepository
}

func (s grantValidationStorage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	realm, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.lockPendingCode(ctx, realm.ID, code)
}

func (s grantValidationStorage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	realm, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.lockRefreshGrant(ctx, realm.ID, token)
}

type grantValidationExchanger struct {
	*op.Provider
	storage grantValidationStorage
}

func (e grantValidationExchanger) Storage() op.Storage { return e.storage }

func codeExchangeHandler(provider *op.Provider, repo *PostgresRepository) http.Handler {
	validation := grantValidationExchanger{Provider: provider, storage: grantValidationStorage{Storage: provider.Storage(), repo: repo}}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		tokenReq, err := op.ParseAccessTokenRequest(req, provider.Decoder())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		if tokenReq.Code == "" || tokenReq.RedirectURI == "" || tokenReq.CodeVerifier == "" {
			op.RequestError(w, req, oidc.ErrInvalidRequest().WithDescription("code, redirect_uri and code_verifier are required"), nil)
			return
		}
		realm, err := requireRealm(req.Context())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		var response *oidc.AccessTokenResponse
		err = database.WithRealmTxContext(req.Context(), repo.pool, realm.ID, func(ctx context.Context) error {
			authReq, client, err := op.ValidateAccessTokenRequest(ctx, tokenReq, validation)
			if err != nil {
				return err
			}
			_, _, basic := req.BasicAuth()
			if (client.AuthMethod() == oidc.AuthMethodBasic) != basic || (client.AuthMethod() == oidc.AuthMethodNone && tokenReq.ClientSecret != "") {
				return oidc.ErrInvalidClient().WithDescription("client authentication method does not match registration")
			}
			if !authReq.Done() {
				return oidc.ErrInvalidGrant()
			}
			if err := repo.markCodeConsumed(ctx, realm.ID, tokenReq.Code); err != nil {
				return err
			}
			// Use the production storage for signing so its optional UserInfo callbacks
			// and the token writes share the same bound PostgreSQL transaction.
			response, err = op.CreateTokenResponse(ctx, authReq, client, provider, true, tokenReq.Code, "")
			return err
		})
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		httphelper.MarshalJSON(w, response)
	})
}

func refreshExchangeHandler(provider *op.Provider, repo *PostgresRepository) http.Handler {
	validation := grantValidationExchanger{Provider: provider, storage: grantValidationStorage{Storage: provider.Storage(), repo: repo}}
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
		var response *oidc.AccessTokenResponse
		err = database.WithRealmTxContext(req.Context(), repo.pool, realm.ID, func(ctx context.Context) error {
			if tokenReq.RefreshToken == "" {
				return oidc.ErrInvalidRequest().WithDescription("refresh_token is required")
			}
			grant, client, err := op.AuthorizeRefreshClient(ctx, tokenReq, validation)
			if err != nil {
				return err
			}
			_, _, basic := req.BasicAuth()
			if (client.AuthMethod() == oidc.AuthMethodBasic) != basic || (client.AuthMethod() == oidc.AuthMethodNone && tokenReq.ClientSecret != "") {
				return oidc.ErrInvalidClient().WithDescription("client authentication method does not match registration")
			}
			if client.GetID() != grant.GetClientID() {
				return oidc.ErrInvalidGrant()
			}
			locked, ok := grant.(*pgRefreshTokenRequest)
			if !ok {
				return oidc.ErrServerError()
			}
			if locked.rotated {
				// A successful callback commits the security decision. The protocol
				// rejection is sent outside the transaction.
				return database.WithinRealmTx(ctx, repo.pool, realm.ID, func(tx pgx.Tx) error {
					return repo.revokeFamilyTx(ctx, tx, realm.ID, locked.familyID, &locked.userID, "oidc.refresh_token.reuse_detected", audit.OutcomeDenied)
				})
			}
			if err := op.ValidateRefreshTokenScopes(tokenReq.Scopes, grant); err != nil {
				return err
			}
			response, err = op.CreateTokenResponse(ctx, grant, client, provider, true, "", tokenReq.RefreshToken)
			return err
		})
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		if response == nil {
			op.RequestError(w, req, oidc.ErrInvalidGrant(), nil)
			return
		}
		httphelper.MarshalJSON(w, response)
	})
}

func (r *PostgresRepository) markCodeConsumed(ctx context.Context, realmID uuid.UUID, code string) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `
			UPDATE authorization_codes SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND code_hash = $2 AND consumed_at IS NULL AND expires_at > clock_timestamp()`, realmID, sha256Bytes(code))
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return oidc.ErrInvalidGrant()
		}
		return nil
	})
}
