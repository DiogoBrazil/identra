package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/auth"
	"github.com/DiogoBrazil/identra/internal/client"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

// PostgresRepository implements RealmRepository and auth.AuthFlowStore over PostgreSQL 19 (under RLS).
type PostgresRepository struct {
	pool       *pgxpool.Pool
	cipher     *crypto.EnvelopeCipher
	clientSvc  *client.Service
	auditSvc   *audit.Service
	dispatcher *BackChannelLogoutDispatcher
	// publicBaseURL builds issuers for logout tokens sent outside OIDC requests (account page, admin).
	publicBaseURL string
}

// NewPostgresRepository constructs a full PostgreSQL-backed OIDC repository.
func NewPostgresRepository(pool *pgxpool.Pool, cipher *crypto.EnvelopeCipher, clientSvc *client.Service, auditSvc *audit.Service, dispatcher *BackChannelLogoutDispatcher) *PostgresRepository {
	return &PostgresRepository{
		pool:       pool,
		cipher:     cipher,
		clientSvc:  clientSvc,
		auditSvc:   auditSvc,
		dispatcher: dispatcher,
	}
}

func (r *PostgresRepository) Health(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

// GetClient loads an active client in realmID and adapts it to op.Client.
func (r *PostgresRepository) GetClient(ctx context.Context, realmID uuid.UUID, clientID string) (op.Client, error) {
	c, err := r.clientSvc.GetByClientID(ctx, realmID, clientID)
	if err != nil {
		return nil, err
	}
	if c.Status != client.StatusActive {
		return nil, errors.New("client is disabled")
	}
	rc, _ := RealmFromContext(ctx)
	return NewClientAdapter(c, rc.Slug), nil
}

// VerifyClientSecret verifies confidential client credentials in constant time.
func (r *PostgresRepository) VerifyClientSecret(ctx context.Context, realmID uuid.UUID, clientID, clientSecret string) error {
	return r.clientSvc.VerifySecret(ctx, realmID, clientID, clientSecret)
}

// ActiveSigningKey loads and decrypts the realm's active signing key inside WithinRealmTx.
func (r *PostgresRepository) ActiveSigningKey(ctx context.Context, realmID uuid.UUID) (op.SigningKey, error) {
	var out *ECDSASigningKey
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var kid, alg string
		var privEnc []byte
		err := tx.QueryRow(ctx, `
			SELECT kid, algorithm, private_key_enc
			FROM signing_keys
			WHERE realm_id = $1 AND status = 'active'
			ORDER BY created_at DESC
			LIMIT 1
		`, realmID).Scan(&kid, &alg, &privEnc)
		if err != nil {
			return fmt.Errorf("load active signing key: %w", err)
		}
		priv, err := crypto.DecryptES256PrivateKey(r.cipher, realmID.String(), privEnc)
		if err != nil {
			return err
		}
		out = &ECDSASigningKey{
			KeyID:   kid,
			Alg:     jose.SignatureAlgorithm(alg),
			PrivKey: priv,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RealmKeySet loads public JWKs (active + verify_only) inside WithinRealmTx.
func (r *PostgresRepository) RealmKeySet(ctx context.Context, realmID uuid.UUID) ([]op.Key, error) {
	var keys []op.Key
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT kid, algorithm, public_jwk
			FROM signing_keys
			WHERE realm_id = $1 AND (status = 'active' OR (status = 'verify_only' AND expires_at > clock_timestamp()))
			ORDER BY created_at DESC
		`, realmID)
		if err != nil {
			return fmt.Errorf("list signing keys: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var kid, alg string
			var rawJWK []byte
			if err := rows.Scan(&kid, &alg, &rawJWK); err != nil {
				return err
			}
			var jwk jose.JSONWebKey
			if err := json.Unmarshal(rawJWK, &jwk); err != nil {
				return fmt.Errorf("unmarshal public jwk: %w", err)
			}
			keys = append(keys, &publicJWKAdapter{kid: kid, alg: jose.SignatureAlgorithm(alg), pub: jwk.Key})
		}
		return rows.Err()
	})
	return keys, err
}

// SignatureAlgorithms lists algorithms supported by realmID.
func (r *PostgresRepository) SignatureAlgorithms(ctx context.Context, realmID uuid.UUID) ([]jose.SignatureAlgorithm, error) {
	keys, err := r.RealmKeySet(ctx, realmID)
	if err != nil || len(keys) == 0 {
		return []jose.SignatureAlgorithm{jose.ES256}, nil
	}
	algs := make([]jose.SignatureAlgorithm, 0, len(keys))
	seen := make(map[jose.SignatureAlgorithm]struct{})
	for _, k := range keys {
		if _, ok := seen[k.Algorithm()]; !ok {
			seen[k.Algorithm()] = struct{}{}
			algs = append(algs, k.Algorithm())
		}
	}
	return algs, nil
}

// CreateAuthRequest persists an authorization request bound to PKCE S256 inside WithinRealmTx.
func (r *PostgresRepository) CreateAuthRequest(ctx context.Context, realmID uuid.UUID, req *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	c, err := r.clientSvc.GetByClientID(ctx, realmID, req.ClientID)
	if err != nil || c.Status != client.StatusActive {
		return nil, errors.New("client not found or disabled")
	}

	reqID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	var maxAge *int
	if req.MaxAge != nil {
		v := int(*req.MaxAge)
		maxAge = &v
	}
	expiresAt := time.Now().UTC().Add(10 * time.Minute)

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO auth_requests (
				id, realm_id, client_ref_id, client_id, redirect_uri, state, nonce,
				code_challenge, code_challenge_method, scopes, response_type, response_mode,
				prompt, max_age, expires_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		`, reqID, realmID, c.ID, c.ClientID, req.RedirectURI, req.State, req.Nonce,
			req.CodeChallenge, string(req.CodeChallengeMethod), nonNilTextSlice(req.Scopes),
			string(req.ResponseType), string(req.ResponseMode), nonNilTextSlice(req.Prompt),
			maxAge, expiresAt)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create auth request: %w", err)
	}

	return &pgAuthRequest{
		id:           reqID.String(),
		clientRefID:  c.ID,
		clientID:     c.ClientID,
		audiences:    append([]string{c.ClientID}, c.Audiences...),
		redirectURI:  req.RedirectURI,
		state:        req.State,
		nonce:        req.Nonce,
		scopes:       slices.Clone(req.Scopes),
		responseType: req.ResponseType,
		responseMode: req.ResponseMode,
		challenge: &oidc.CodeChallenge{
			Challenge: req.CodeChallenge,
			Method:    req.CodeChallengeMethod,
		},
	}, nil
}

// AuthRequestByID loads an auth_request within realmID.
func (r *PostgresRepository) AuthRequestByID(ctx context.Context, realmID uuid.UUID, id string) (op.AuthRequest, error) {
	reqUUID, err := uuid.Parse(id)
	if err != nil {
		return nil, errors.New("invalid auth_request id")
	}
	var out *pgAuthRequest
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		ar, err := r.scanAuthRequest(ctx, tx, `
			SELECT ar.id, ar.client_ref_id, ar.client_id, c.audiences, ar.redirect_uri, ar.state, ar.nonce,
			       ar.code_challenge, ar.code_challenge_method, ar.scopes, ar.response_type, ar.response_mode,
			       ar.user_id, ar.user_session_id, ar.auth_time, ar.amr, ar.acr, ar.authenticated, ar.consented
			FROM auth_requests ar
			JOIN clients c ON c.realm_id = ar.realm_id AND c.id = ar.client_ref_id
			WHERE ar.realm_id = $1 AND ar.id = $2 AND ar.expires_at > NOW()
		`, realmID, reqUUID)
		out = ar
		return err
	})
	return out, err
}

// SaveAuthCode persists a single-use authorization code hash (60s TTL).
func (r *PostgresRepository) SaveAuthCode(ctx context.Context, realmID uuid.UUID, requestID, code string) error {
	reqUUID, err := uuid.Parse(requestID)
	if err != nil {
		return err
	}
	codeHash := sha256Bytes(code)
	expiresAt := time.Now().UTC().Add(60 * time.Second)
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO authorization_codes (code_hash, realm_id, auth_request_id, expires_at)
			VALUES ($1, $2, $3, $4)
		`, codeHash, realmID, reqUUID, expiresAt)
		return err
	})
}

// The legacy callback cannot consume codes before validating the grant.
func (*PostgresRepository) ConsumeAuthRequestByCode(context.Context, uuid.UUID, string) (op.AuthRequest, error) {
	return nil, errors.New("authorization codes require transactional exchange")
}

func (r *PostgresRepository) lockPendingCode(ctx context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error) {
	var out *pgAuthRequest
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		ar, err := r.scanAuthRequest(ctx, tx, `
			SELECT ar.id, ar.client_ref_id, ar.client_id, c.audiences, ar.redirect_uri, ar.state, ar.nonce,
			       ar.code_challenge, ar.code_challenge_method, ar.scopes, ar.response_type, ar.response_mode,
			       ar.user_id, ar.user_session_id, ar.auth_time, ar.amr, ar.acr, ar.authenticated, ar.consented
			FROM authorization_codes ac
			JOIN auth_requests ar ON ar.realm_id = ac.realm_id AND ar.id = ac.auth_request_id
			JOIN clients c ON c.realm_id = ar.realm_id AND c.id = ar.client_ref_id
			JOIN user_sessions us ON us.realm_id = ar.realm_id AND us.id = ar.user_session_id AND us.user_id = ar.user_id
			JOIN users u ON u.realm_id = ar.realm_id AND u.id = ar.user_id
			JOIN realms rl ON rl.id = ar.realm_id
			WHERE ar.realm_id = $1 AND ac.code_hash = $2 AND ac.consumed_at IS NULL
			  AND ac.expires_at > clock_timestamp() AND ar.expires_at > clock_timestamp()
			  AND c.status = 'active' AND c.client_id = ar.client_id AND rl.status = 'active'
			  AND u.enabled AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
			  AND us.revoked_at IS NULL AND us.expires_at > clock_timestamp() AND us.idle_expires_at > clock_timestamp()
			  AND (rl.settings->>'mfa_policy' IS DISTINCT FROM 'required' OR 'otp' = ANY(us.amr))
			FOR UPDATE OF ar, ac
			FOR SHARE OF c, us, u, rl
		`, realmID, sha256Bytes(code))
		out = ar
		return err
	})
	return out, err
}

// DeleteAuthRequest removes an auth request after code exchange.
func (r *PostgresRepository) DeleteAuthRequest(ctx context.Context, realmID uuid.UUID, id string) error {
	reqUUID, err := uuid.Parse(id)
	if err != nil {
		return nil
	}
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM auth_requests WHERE realm_id = $1 AND id = $2`, realmID, reqUUID)
		return err
	})
}

// CreateAccessToken records an issued access token ID and expiration in issued_access_tokens.
func (r *PostgresRepository) CreateAccessToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest) (string, time.Time, error) {
	userID, err := uuid.Parse(req.GetSubject())
	if err != nil {
		return "", time.Time{}, errors.New("invalid subject UUID")
	}
	var clientRefID uuid.UUID
	var userSessionID *uuid.UUID
	ttl := 5 * time.Minute

	if pgReq, ok := req.(*pgAuthRequest); ok {
		clientRefID = pgReq.clientRefID
		userSessionID = pgReq.userSessionID
		if c, err := r.clientSvc.GetByID(ctx, realmID, clientRefID); err == nil && c.Settings.AccessTokenTTLSeconds > 0 {
			ttl = time.Duration(c.Settings.AccessTokenTTLSeconds) * time.Second
		}
	}

	tokenID, err := uuid.NewV7()
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().UTC().Add(ttl)

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO issued_access_tokens (id, realm_id, user_id, client_ref_id, user_session_id, scopes, audiences, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, tokenID, realmID, userID, clientRefID, userSessionID, nonNilTextSlice(req.GetScopes()), nonNilTextSlice(req.GetAudience()), exp)
		return err
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("persist issued access token: %w", err)
	}
	return tokenID.String(), exp, nil
}

type pgRefreshTokenRequest struct {
	id            uuid.UUID
	familyID      uuid.UUID
	realmID       uuid.UUID
	userID        uuid.UUID
	clientRefID   uuid.UUID
	clientID      string
	userSessionID *uuid.UUID
	audiences     []string
	scopes        []string
	amr           []string
	authTime      time.Time
	rotated       bool
}

func (r *pgRefreshTokenRequest) GetAMR() []string            { return r.amr }
func (r *pgRefreshTokenRequest) GetAudience() []string       { return r.audiences }
func (r *pgRefreshTokenRequest) GetAuthTime() time.Time      { return r.authTime }
func (r *pgRefreshTokenRequest) GetClientID() string         { return r.clientID }
func (r *pgRefreshTokenRequest) GetScopes() []string         { return r.scopes }
func (r *pgRefreshTokenRequest) GetSubject() string          { return r.userID.String() }
func (r *pgRefreshTokenRequest) SetCurrentScopes(s []string) { r.scopes = s }
func (r *pgRefreshTokenRequest) sessionID() *uuid.UUID       { return r.userSessionID }

// RotateRefreshToken atomically issues or rotates an opaque refresh token and an access token.
func (r *PostgresRepository) RotateRefreshToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	userID, err := uuid.Parse(req.GetSubject())
	if err != nil {
		return "", "", time.Time{}, errors.New("invalid subject UUID")
	}

	var clientRefID uuid.UUID
	var userSessionID *uuid.UUID
	var familyID uuid.UUID
	var amr []string
	var authTime time.Time
	var previous *pgRefreshTokenRequest

	switch typed := req.(type) {
	case *pgAuthRequest:
		clientRefID = typed.clientRefID
		userSessionID = typed.userSessionID
		amr = typed.amr
		authTime = typed.authTime
	case *pgRefreshTokenRequest:
		previous = typed
		clientRefID = typed.clientRefID
		userSessionID = typed.userSessionID
		familyID = typed.familyID
		amr = typed.amr
		authTime = typed.authTime
	default:
		return "", "", time.Time{}, errors.New("unsupported token request type")
	}
	if userSessionID == nil || (previous == nil) != (currentRefreshToken == "") {
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}
	if previous != nil && previous.realmID != realmID {
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}

	c, err := r.clientSvc.GetByID(ctx, realmID, clientRefID)
	if err != nil || c.Status != client.StatusActive {
		return "", "", time.Time{}, oidc.ErrInvalidClient()
	}

	accessTTL := 5 * time.Minute
	if c.Settings.AccessTokenTTLSeconds > 0 {
		accessTTL = time.Duration(c.Settings.AccessTokenTTLSeconds) * time.Second
	}
	refreshTTL := 7 * 24 * time.Hour
	if c.Settings.RefreshTokenTTLSeconds > 0 {
		refreshTTL = time.Duration(c.Settings.RefreshTokenTTLSeconds) * time.Second
	}

	rawNewRefresh, err := GenerateRandomOpaque(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	rawNewRefresh = "identra_rt_" + rawNewRefresh
	newRefreshHash := sha256Bytes(rawNewRefresh)

	accessTokenID, err := uuid.NewV7()
	if err != nil {
		return "", "", time.Time{}, err
	}
	now := time.Now().UTC()
	accessExp := now.Add(accessTTL)
	refreshExp := now.Add(refreshTTL)

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if previous == nil {
			familyID, err = uuid.NewV7()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO refresh_token_families (realm_id, id, user_id, user_session_id, client_ref_id, audiences)
				VALUES ($1,$2,$3,$4,$5,$6)`, realmID, familyID, userID, userSessionID, clientRefID, nonNilTextSlice(req.GetAudience())); err != nil {
				return fmt.Errorf("insert refresh token family: %w", err)
			}
		} else {
			result, err := tx.Exec(ctx, `
				UPDATE refresh_tokens SET rotated_at = clock_timestamp()
				WHERE realm_id = $1 AND id = $2 AND family_id = $3 AND token_hash = $4
				  AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > clock_timestamp()`,
				realmID, previous.id, familyID, sha256Bytes(currentRefreshToken))
			if err != nil {
				return err
			}
			if result.RowsAffected() != 1 {
				return oidc.ErrInvalidGrant()
			}
		}

		// Using a refresh token is session activity: extend the SSO idle window (never past the
		// absolute session lifetime) and never let the refresh token outlive the session.
		var sessionExpires time.Time
		err := tx.QueryRow(ctx, `
			UPDATE user_sessions us
			SET idle_expires_at = LEAST(us.expires_at, clock_timestamp() +
				make_interval(secs => COALESCE(NULLIF((rl.settings->>'session_idle_seconds')::int, 0), $3)))
			FROM realms rl
			WHERE us.realm_id = $1 AND us.id = $2 AND us.user_id = $4 AND rl.id = us.realm_id
			  AND us.revoked_at IS NULL AND us.expires_at > clock_timestamp() AND us.idle_expires_at > clock_timestamp()
			RETURNING us.expires_at`, realmID, *userSessionID, realm.DefaultSettings().SessionIdleSeconds, userID).Scan(&sessionExpires)
		if errors.Is(err, pgx.ErrNoRows) {
			return oidc.ErrInvalidGrant()
		}
		if err != nil {
			return err
		}
		if refreshExp.After(sessionExpires) {
			refreshExp = sessionExpires
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO refresh_tokens (
				realm_id, family_id, user_id, client_ref_id, user_session_id,
				token_hash, scopes, amr, auth_time, expires_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		`, realmID, familyID, userID, clientRefID, userSessionID,
			newRefreshHash, nonNilTextSlice(req.GetScopes()), nonNilTextSlice(amr), authTime, refreshExp); err != nil {
			return fmt.Errorf("insert refresh token: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO issued_access_tokens (id, realm_id, user_id, client_ref_id, user_session_id, scopes, audiences, expires_at, refresh_family_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		`, accessTokenID, realmID, userID, clientRefID, userSessionID, nonNilTextSlice(req.GetScopes()), nonNilTextSlice(req.GetAudience()), accessExp, familyID); err != nil {
			return fmt.Errorf("insert access token: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", "", time.Time{}, err
	}
	return accessTokenID.String(), rawNewRefresh, accessExp, nil
}

// Refresh grants must use the transaction-aware handler, which separates a
// committed reuse decision from the HTTP error returned to the client.
func (*PostgresRepository) TokenRequestByRefreshToken(context.Context, uuid.UUID, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}

func (r *PostgresRepository) lockRefreshGrant(ctx context.Context, realmID uuid.UUID, refreshToken string) (op.RefreshTokenRequest, error) {
	var out pgRefreshTokenRequest
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var currentlyAllowed, originalAudiences []string
		var familyRevokedAt *time.Time
		tokenHash := sha256Bytes(refreshToken)
		err := tx.QueryRow(ctx, `
			SELECT f.id, f.user_id, f.client_ref_id, f.user_session_id, f.revoked_at, c.client_id, c.audiences, f.audiences
			FROM refresh_tokens rt
			JOIN refresh_token_families f ON f.realm_id = rt.realm_id AND f.id = rt.family_id
			JOIN clients c ON c.realm_id = f.realm_id AND c.id = f.client_ref_id
			JOIN users u ON u.realm_id = f.realm_id AND u.id = f.user_id
			JOIN user_sessions us ON us.realm_id = f.realm_id AND us.id = f.user_session_id AND us.user_id = f.user_id
			JOIN realms rl ON rl.id = f.realm_id
			WHERE rt.realm_id = $1 AND rt.token_hash = $2
			  AND c.status = 'active' AND rl.status = 'active' AND u.enabled
			  AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
			  AND us.revoked_at IS NULL AND us.expires_at > clock_timestamp() AND us.idle_expires_at > clock_timestamp()
			  AND (rl.settings->>'mfa_policy' IS DISTINCT FROM 'required' OR 'otp' = ANY(us.amr))
			FOR UPDATE OF f
			FOR SHARE OF c, u, us, rl
		`, realmID, tokenHash).Scan(
			&out.familyID, &out.userID, &out.clientRefID, &out.userSessionID, &familyRevokedAt, &out.clientID, &currentlyAllowed, &originalAudiences)
		if errors.Is(err, pgx.ErrNoRows) || familyRevokedAt != nil {
			return op.ErrInvalidRefreshToken
		}
		if err != nil {
			return err
		}
		// Read the token again once the family lock is held. A statement that
		// waited for that lock can have seen an older snapshot of the token row.
		err = tx.QueryRow(ctx, `
			SELECT id, scopes, amr, auth_time, rotated_at IS NOT NULL
			FROM refresh_tokens
			WHERE realm_id = $1 AND token_hash = $2 AND family_id = $3 AND revoked_at IS NULL
			`, realmID, tokenHash, out.familyID).Scan(&out.id, &out.scopes, &out.amr, &out.authTime, &out.rotated)
		if errors.Is(err, pgx.ErrNoRows) {
			return op.ErrInvalidRefreshToken
		}
		if err != nil {
			return err
		}
		out.realmID = realmID
		for _, resource := range originalAudiences {
			if resource == out.clientID || slices.Contains(currentlyAllowed, resource) {
				out.audiences = append(out.audiences, resource)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetRefreshTokenInfo inspects an opaque refresh token for RFC 7009 revocation.
func (r *PostgresRepository) GetRefreshTokenInfo(ctx context.Context, realmID uuid.UUID, clientID, token string) (string, string, error) {
	if token == "" {
		return "", "", op.ErrInvalidRefreshToken
	}
	tokenHash := sha256Bytes(token)
	var userID uuid.UUID
	var ownerClientID string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT rt.user_id, c.client_id
			FROM refresh_tokens rt
			JOIN clients c ON c.realm_id = rt.realm_id AND c.id = rt.client_ref_id
			WHERE rt.realm_id = $1 AND rt.token_hash = $2 AND rt.revoked_at IS NULL
		`, realmID, tokenHash).Scan(&userID, &ownerClientID)
	})
	if err != nil || ownerClientID != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return userID.String(), token, nil
}

// RevokeToken implements RFC 7009 revocation for both refresh tokens and access tokens.
func (r *PostgresRepository) RevokeToken(ctx context.Context, realmID uuid.UUID, tokenOrID, userID, clientID string) *oidc.Error {
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if tokenID, err := uuid.Parse(tokenOrID); err != nil {
			var familyID, subjectID uuid.UUID
			err := tx.QueryRow(ctx, `
				SELECT f.id, f.user_id
				FROM refresh_tokens rt
				JOIN refresh_token_families f ON f.realm_id = rt.realm_id AND f.id = rt.family_id
				JOIN clients c ON c.realm_id = f.realm_id AND c.id = f.client_ref_id
				WHERE rt.realm_id = $1 AND rt.token_hash = $2 AND c.client_id = $3
			`, realmID, sha256Bytes(tokenOrID), clientID).Scan(&familyID, &subjectID)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			return r.revokeFamilyTx(ctx, tx, realmID, familyID, &subjectID, "oidc.token.revoked", audit.OutcomeSuccess)
		} else {
			subjectID, err := uuid.Parse(userID)
			if err != nil {
				return nil
			}
			changed, err := tx.Exec(ctx, `
				UPDATE issued_access_tokens t SET revoked_at = NOW()
				FROM clients c
				WHERE t.realm_id = $1 AND t.id = $2 AND t.user_id = $3 AND t.revoked_at IS NULL
				  AND c.realm_id = t.realm_id AND c.id = t.client_ref_id AND c.client_id = $4
			`, realmID, tokenID, subjectID, clientID)
			if err != nil || changed.RowsAffected() == 0 {
				return err
			}
		}
		if r.auditSvc != nil {
			var actorPtr *uuid.UUID
			if uid, err := uuid.Parse(userID); err == nil {
				actorPtr = &uid
			}
			return r.auditSvc.RecordTx(ctx, tx, audit.Event{
				RealmID:      &realmID,
				EventType:    "oidc.token.revoked",
				ActorType:    "client",
				ActorID:      actorPtr,
				ResourceType: "token",
				ResourceID:   clientID,
				Outcome:      audit.OutcomeSuccess,
			})
		}
		return nil
	})
	if err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	return nil
}

// SetIntrospectionFromToken validates token, session, user, and client status in real time.
func (r *PostgresRepository) SetIntrospectionFromToken(ctx context.Context, realmID uuid.UUID, resp *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	tokUUID, err := uuid.Parse(tokenID)
	if err != nil {
		return errors.New("invalid token id")
	}
	subUUID, err := uuid.Parse(subject)
	if err != nil {
		return errors.New("invalid subject id")
	}

	var scopes, audiences []string
	var expiresAt, createdAt time.Time
	var ownerClientID string

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT t.scopes, t.audiences, t.expires_at, t.created_at, c.client_id
			FROM issued_access_tokens t
			JOIN users u ON u.realm_id = t.realm_id AND u.id = t.user_id
			JOIN clients c ON c.realm_id = t.realm_id AND c.id = t.client_ref_id
			JOIN user_sessions us ON us.realm_id = t.realm_id AND us.id = t.user_session_id AND us.user_id = t.user_id
			JOIN realms rl ON rl.id = t.realm_id
			WHERE t.realm_id = $1 AND t.id = $2 AND t.user_id = $3
			  AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()
			  AND c.status = 'active' AND rl.status = 'active' AND u.enabled
			  AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
			  AND us.revoked_at IS NULL AND us.expires_at > clock_timestamp() AND us.idle_expires_at > clock_timestamp()
			  AND (rl.settings->>'mfa_policy' IS DISTINCT FROM 'required' OR 'otp' = ANY(us.amr))
		`, realmID, tokUUID, subUUID).Scan(&scopes, &audiences, &expiresAt, &createdAt, &ownerClientID)
	})
	if err != nil {
		return errors.New("token inactive")
	}

	resp.Subject = subject
	resp.ClientID = ownerClientID
	resp.Scope = scopes
	resp.Audience = audiences
	resp.Expiration = oidc.Time(expiresAt.Unix())
	resp.IssuedAt = oidc.Time(createdAt.Unix())
	resp.JWTID = tokenID
	return nil
}

// TerminateSession is the legacy op.Storage hook. Identra implements CanTerminateSessionFromRequest,
// so this path only runs without an HTTP request and ends nothing it cannot identify precisely.
func (r *PostgresRepository) TerminateSession(ctx context.Context, realmID uuid.UUID, userID, clientID string) error {
	_, err := r.TerminateSessionFromRequest(ctx, realmID, &op.EndSessionRequest{UserID: userID, ClientID: clientID})
	return err
}

// TerminateSessionFromRequest implements RP-Initiated Logout for exactly one SSO session: the one
// named by the id_token_hint "sid" claim and/or the one bound to the browser's session cookie.
// The session and every grant bound to it (refresh families, refresh and access tokens, across all
// clients) are revoked in one transaction, then participating clients are notified through
// Back-Channel Logout. Other sessions of the same user (other devices) stay active.
func (r *PostgresRepository) TerminateSessionFromRequest(ctx context.Context, realmID uuid.UUID, req *op.EndSessionRequest) (string, error) {
	rc, _ := RealmFromContext(ctx)
	redirectURI := req.RedirectURI
	if redirectURI == "" && rc.Slug != "" {
		redirectURI = "/realms/" + rc.Slug + "/login"
	}
	state, _ := ctx.Value(logoutStateKey{}).(*logoutRequestState)

	hintUser := uuid.Nil
	hintSID := uuid.Nil
	if req.UserID != "" {
		parsed, err := uuid.Parse(req.UserID)
		if err != nil {
			return redirectURI, nil
		}
		hintUser = parsed
	}
	if req.IDTokenHintClaims != nil && req.IDTokenHintClaims.SessionID != "" {
		if sid, err := uuid.Parse(req.IDTokenHintClaims.SessionID); err == nil {
			hintSID = sid
		}
	}

	var targets []auth.LogoutTarget
	cookieOwner := uuid.Nil
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		sessionsByUser := make(map[uuid.UUID][]uuid.UUID)
		if hintSID != uuid.Nil && hintUser != uuid.Nil {
			var owner uuid.UUID
			err := tx.QueryRow(ctx, `SELECT user_id FROM user_sessions WHERE realm_id = $1 AND id = $2`, realmID, hintSID).Scan(&owner)
			if err == nil && owner == hintUser {
				sessionsByUser[owner] = append(sessionsByUser[owner], hintSID)
			} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if state != nil && state.rawSessionCookie != "" {
			var sid uuid.UUID
			err := tx.QueryRow(ctx, `
				SELECT id, user_id FROM user_sessions
				WHERE realm_id = $1 AND session_token_hash = $2 AND revoked_at IS NULL`,
				realmID, auth.HashSessionToken(state.rawSessionCookie)).Scan(&sid, &cookieOwner)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				cookieOwner = uuid.Nil
			case err != nil:
				return err
			case hintUser == uuid.Nil || cookieOwner == hintUser:
				// Without a hint the browser session is the one being logged out. With a hint, the
				// browser session is ended only when it belongs to the same user.
				if !slices.Contains(sessionsByUser[cookieOwner], sid) {
					sessionsByUser[cookieOwner] = append(sessionsByUser[cookieOwner], sid)
				}
			}
		}

		for userID, sessionIDs := range sessionsByUser {
			revoked, t, err := auth.RevokeSessionsTx(ctx, tx, realmID, auth.SessionScope{UserID: userID, SessionIDs: sessionIDs})
			if err != nil {
				return err
			}
			if len(revoked) == 0 {
				continue
			}
			targets = append(targets, t...)
			if r.auditSvc != nil {
				actor := userID
				if err := r.auditSvc.RecordTx(ctx, tx, audit.Event{
					RealmID:      &realmID,
					EventType:    "oidc.session.terminated",
					ActorType:    "user",
					ActorID:      &actor,
					ResourceType: "user_session",
					ResourceID:   revoked[0].String(),
					Outcome:      audit.OutcomeSuccess,
					Metadata:     map[string]any{"client_id": req.ClientID, "sessions": len(revoked)},
				}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if state != nil && state.rawSessionCookie != "" {
		// Clear the browser cookie unless it belongs to another, still active, user.
		state.clearCookie = cookieOwner == uuid.Nil || hintUser == uuid.Nil || cookieOwner == hintUser
	}
	r.NotifyLogout(ctx, realmID, rc.Slug, targets)
	return redirectURI, nil
}

// SetPublicBaseURL sets the trusted base URL used to build realm issuers outside OIDC requests.
func (r *PostgresRepository) SetPublicBaseURL(base string) {
	r.publicBaseURL = strings.TrimRight(base, "/")
}

// NotifyLogout implements auth.LogoutNotifier: it signs one Back-Channel Logout token per client and
// session (OIDC Back-Channel Logout 1.0 §2.4) and delivers them through the SSRF-guarded dispatcher.
// Delivery is best effort: the sessions are already revoked when this runs.
func (r *PostgresRepository) NotifyLogout(ctx context.Context, realmID uuid.UUID, realmSlug string, targets []auth.LogoutTarget) {
	if r.dispatcher == nil || len(targets) == 0 {
		return
	}
	issuer := ""
	if rc, ok := RealmFromContext(ctx); ok && rc.ID == realmID && rc.Issuer != "" {
		issuer = rc.Issuer
	} else if r.publicBaseURL != "" && realmSlug != "" {
		issuer = r.publicBaseURL + "/realms/" + realmSlug
	}
	if issuer == "" {
		return
	}
	signingKey, err := r.ActiveSigningKey(context.WithoutCancel(ctx), realmID)
	if err != nil {
		return
	}
	for _, t := range targets {
		tok, err := SignLogoutToken(signingKey, issuer, t.UserID.String(), t.ClientID, t.SessionID.String())
		if err != nil {
			continue
		}
		go func(uri, jwt string) {
			dCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = r.dispatcher.Dispatch(dCtx, uri, jwt)
		}(t.URI, tok)
	}
}

func (r *PostgresRepository) revokeFamilyTx(ctx context.Context, tx pgx.Tx, realmID, familyID uuid.UUID, actorID *uuid.UUID, eventType string, outcome audit.Outcome) error {
	changed, err := tx.Exec(ctx, `
		UPDATE refresh_token_families SET revoked_at = NOW()
		WHERE realm_id = $1 AND id = $2 AND revoked_at IS NULL
	`, realmID, familyID)
	if err != nil || changed.RowsAffected() == 0 {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = NOW()
		WHERE realm_id = $1 AND family_id = $2 AND revoked_at IS NULL
	`, realmID, familyID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE issued_access_tokens SET revoked_at = NOW()
		WHERE realm_id = $1 AND refresh_family_id = $2 AND revoked_at IS NULL
	`, realmID, familyID); err != nil {
		return err
	}
	if r.auditSvc != nil {
		return r.auditSvc.RecordTx(ctx, tx, audit.Event{
			RealmID:      &realmID,
			EventType:    eventType,
			ActorType:    "client",
			ActorID:      actorID,
			ResourceType: "refresh_token_family",
			ResourceID:   familyID.String(),
			Outcome:      outcome,
		})
	}
	return nil
}

// SetUserinfoFromToken resolves the token's granted scopes and claim configuration and populates UserInfo.
func (r *PostgresRepository) SetUserinfoFromToken(ctx context.Context, realmID uuid.UUID, userinfo *oidc.UserInfo, tokenID, subject string) error {
	tokUUID, err := uuid.Parse(tokenID)
	if err != nil {
		return errors.New("invalid token id")
	}
	subUUID, err := uuid.Parse(subject)
	if err != nil {
		return errors.New("invalid subject id")
	}

	var clientRefID uuid.UUID
	var grantedScopes []string
	var rawAttrs, rawSchema, rawRealm []byte

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT t.client_ref_id, t.scopes, u.attributes, s.definition, rl.settings
			FROM issued_access_tokens t
			JOIN users u ON u.realm_id = t.realm_id AND u.id = t.user_id
			JOIN clients c ON c.realm_id = t.realm_id AND c.id = t.client_ref_id
			JOIN user_sessions us ON us.realm_id = t.realm_id AND us.id = t.user_session_id AND us.user_id = t.user_id
			JOIN realms rl ON rl.id = t.realm_id
			LEFT JOIN user_schema_versions s ON s.realm_id = u.realm_id AND s.status = 'published'
			WHERE t.realm_id = $1 AND t.id = $2 AND t.user_id = $3
			  AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()
			  AND c.status = 'active' AND rl.status = 'active' AND u.enabled
			  AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
			  AND us.revoked_at IS NULL AND us.expires_at > clock_timestamp() AND us.idle_expires_at > clock_timestamp()
			  AND (rl.settings->>'mfa_policy' IS DISTINCT FROM 'required' OR 'otp' = ANY(us.amr))
		`, realmID, tokUUID, subUUID).Scan(&clientRefID, &grantedScopes, &rawAttrs, &rawSchema, &rawRealm)
	})
	if err != nil {
		return errors.New("access token inactive or user disabled")
	}

	c, err := r.clientSvc.GetByID(ctx, realmID, clientRefID)
	if err != nil || c.Status != client.StatusActive {
		return errors.New("client unavailable")
	}
	sub, err := decodeClaimSubject(subUUID, rawAttrs, rawSchema, rawRealm)
	if err != nil {
		return err
	}
	PopulateUserInfo(userinfo, sub, c, grantedScopes, client.DestinationUserInfo)
	return nil
}

// SetUserinfoFromRequest populates the attribute claims released in ID tokens.
func (r *PostgresRepository) SetUserinfoFromRequest(ctx context.Context, realmID uuid.UUID, userinfo *oidc.UserInfo, subject, clientID string, scopes []string) error {
	sub, c, err := r.loadClaimSubject(ctx, realmID, subject, clientID)
	if err != nil {
		return err
	}
	PopulateUserInfo(userinfo, sub, c, scopes, client.DestinationIDToken)
	return nil
}

// PrivateClaims returns the attribute claims released in JWT access tokens.
func (r *PostgresRepository) PrivateClaims(ctx context.Context, realmID uuid.UUID, subject, clientID string, scopes []string) (map[string]any, error) {
	sub, c, err := r.loadClaimSubject(ctx, realmID, subject, clientID)
	if err != nil {
		return nil, err
	}
	claims := BuildClaims(sub, c, scopes, client.DestinationAccessToken)
	if len(claims) == 0 {
		return nil, nil
	}
	return claims, nil
}

func (r *PostgresRepository) loadClaimSubject(ctx context.Context, realmID uuid.UUID, subject, clientID string) (ClaimSubject, client.Client, error) {
	subUUID, err := uuid.Parse(subject)
	if err != nil {
		return ClaimSubject{}, client.Client{}, errors.New("invalid subject")
	}
	c, err := r.clientSvc.GetByClientID(ctx, realmID, clientID)
	if err != nil {
		return ClaimSubject{}, client.Client{}, err
	}
	var rawAttrs, rawSchema, rawRealm []byte
	var emailVerified bool
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT u.attributes, s.definition, rl.settings, u.email_verified_at IS NOT NULL FROM users u
			JOIN realms rl ON rl.id = u.realm_id
			LEFT JOIN user_schema_versions s ON s.realm_id = u.realm_id AND s.status = 'published'
			WHERE u.realm_id = $1 AND u.id = $2`, realmID, subUUID).Scan(&rawAttrs, &rawSchema, &rawRealm, &emailVerified)
	})
	if err != nil {
		return ClaimSubject{}, client.Client{}, err
	}
	sub, err := decodeClaimSubject(subUUID, rawAttrs, rawSchema, rawRealm)
	sub.EmailVerified = emailVerified
	return sub, c, err
}

// --- auth.AuthFlowStore implementation ---

func (r *PostgresRepository) GetPendingAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) (auth.PendingAuthRequest, error) {
	reqUUID, err := uuid.Parse(requestID)
	if err != nil {
		return auth.PendingAuthRequest{}, errors.New("invalid auth_request id")
	}
	var out auth.PendingAuthRequest
	var rawSettings []byte
	var userID, sessID *uuid.UUID
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT ar.id, ar.client_ref_id, ar.client_id, c.name, ar.redirect_uri, ar.state,
			       ar.scopes, ar.prompt, ar.max_age, c.settings, ar.user_id, ar.user_session_id,
			       ar.authenticated, ar.consented, ar.created_at
			FROM auth_requests ar
			JOIN clients c ON c.realm_id = ar.realm_id AND c.id = ar.client_ref_id
			WHERE ar.realm_id = $1 AND ar.id = $2 AND ar.expires_at > NOW() AND c.status = 'active'
		`, realmID, reqUUID).Scan(
			&reqUUID, &out.ClientRefID, &out.ClientID, &out.ClientName, &out.RedirectURI, &out.State,
			&out.Scopes, &out.Prompt, &out.MaxAge, &rawSettings, &userID, &sessID,
			&out.Authenticated, &out.Consented, &out.CreatedAt,
		)
	})
	if err != nil {
		return auth.PendingAuthRequest{}, err
	}
	out.ID = reqUUID.String()
	var settings client.Settings
	_ = json.Unmarshal(rawSettings, &settings)
	out.RequireConsent = settings.RequireConsent
	if userID != nil {
		out.UserID = *userID
	}
	if sessID != nil {
		out.UserSessionID = *sessID
	}
	return out, nil
}

func (r *PostgresRepository) HasConsentedScopes(ctx context.Context, realmID, userID, clientRefID uuid.UUID, requiredScopes []string) (bool, error) {
	var granted []string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT granted_scopes FROM user_consents
			WHERE realm_id = $1 AND user_id = $2 AND client_ref_id = $3
		`, realmID, userID, clientRefID).Scan(&granted)
		if errors.Is(err, pgx.ErrNoRows) {
			granted = nil
			return nil
		}
		return err
	})
	if err != nil {
		return false, err
	}
	for _, s := range requiredScopes {
		if !slices.Contains(granted, s) {
			return false, nil
		}
	}
	return true, nil
}

func (r *PostgresRepository) CompleteAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string, session auth.Session, saveConsent bool) error {
	reqUUID, err := uuid.Parse(requestID)
	if err != nil {
		return err
	}
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var clientRefID uuid.UUID
		var grantedScopes []string
		err := tx.QueryRow(ctx, `
			UPDATE auth_requests ar
			SET user_id = s.user_id, user_session_id = s.id, auth_time = s.auth_time, amr = s.amr, acr = s.acr,
			    authenticated = TRUE, consented = TRUE
			FROM user_sessions s, users u, clients c, realms rl
			WHERE ar.realm_id = $1 AND ar.id = $2 AND ar.expires_at > clock_timestamp()
			  AND NOT ar.authenticated AND NOT ar.consented
			  AND s.realm_id = ar.realm_id AND s.id = $3 AND s.user_id = $4
			  AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp() AND s.idle_expires_at > clock_timestamp()
			  AND u.realm_id = s.realm_id AND u.id = s.user_id AND u.enabled
			  AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
			  AND c.realm_id = ar.realm_id AND c.id = ar.client_ref_id AND c.status = 'active'
			  AND rl.id = ar.realm_id AND rl.status = 'active'
			  AND (rl.settings->>'mfa_policy' IS DISTINCT FROM 'required' OR 'otp' = ANY(s.amr))
			RETURNING ar.client_ref_id, ar.scopes
		`, realmID, reqUUID, session.ID, session.UserID).Scan(&clientRefID, &grantedScopes)
		if err != nil {
			return err
		}
		if saveConsent {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_consents (realm_id, user_id, client_ref_id, granted_scopes)
				VALUES ($1, $2, $3, $4)
				ON CONFLICT (realm_id, user_id, client_ref_id)
				DO UPDATE SET granted_scopes = EXCLUDED.granted_scopes, updated_at = NOW()
			`, realmID, session.UserID, clientRefID, grantedScopes); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO client_sessions (realm_id, user_session_id, client_ref_id)
			VALUES ($1, $2, $3)
		`, realmID, session.ID, clientRefID)
		return err
	})
}

func (r *PostgresRepository) CancelAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) error {
	return r.DeleteAuthRequest(ctx, realmID, requestID)
}

func (r *PostgresRepository) scanAuthRequest(ctx context.Context, tx pgx.Tx, query string, args ...any) (*pgAuthRequest, error) {
	var reqID uuid.UUID
	var out pgAuthRequest
	var authTime *time.Time
	var userID *uuid.UUID
	var respType, respMode, challenge, method string
	var extraAud []string

	err := tx.QueryRow(ctx, query, args...).Scan(
		&reqID, &out.clientRefID, &out.clientID, &extraAud, &out.redirectURI, &out.state, &out.nonce,
		&challenge, &method, &out.scopes, &respType, &respMode,
		&userID, &out.userSessionID, &authTime, &out.amr, &out.acr, &out.authenticated, &out.consented,
	)
	if err != nil {
		return nil, err
	}
	out.id = reqID.String()
	out.audiences = append([]string{out.clientID}, extraAud...)
	out.responseType = oidc.ResponseType(respType)
	out.responseMode = oidc.ResponseMode(respMode)
	out.challenge = &oidc.CodeChallenge{Challenge: challenge, Method: oidc.CodeChallengeMethod(method)}
	if userID != nil {
		out.subject = userID.String()
	}
	if authTime != nil {
		out.authTime = *authTime
	}
	return &out, nil
}

// ClientAdapter adapts domain client.Client to zitadel/oidc/v3 op.Client.
type ClientAdapter struct {
	c         client.Client
	realmSlug string
}

// NewClientAdapter wraps client.Client for zitadel/oidc/v3.
func NewClientAdapter(c client.Client, realmSlug string) *ClientAdapter {
	return &ClientAdapter{c: c, realmSlug: realmSlug}
}

func (a *ClientAdapter) GetID() string                    { return a.c.ClientID }
func (a *ClientAdapter) RedirectURIs() []string           { return a.c.RedirectURIs }
func (a *ClientAdapter) PostLogoutRedirectURIs() []string { return a.c.PostLogoutRedirectURIs }
func (a *ClientAdapter) ApplicationType() op.ApplicationType {
	if a.c.ClientType == client.TypePublic {
		return op.ApplicationTypeUserAgent
	}
	return op.ApplicationTypeWeb
}
func (a *ClientAdapter) AuthMethod() oidc.AuthMethod {
	if a.c.ClientType == client.TypePublic {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic
}
func (a *ClientAdapter) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (a *ClientAdapter) GrantTypes() []oidc.GrantType {
	if !a.c.Settings.RefreshTokensAllowed() {
		return []oidc.GrantType{oidc.GrantTypeCode}
	}
	return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
}
func (a *ClientAdapter) LoginURL(id string) string {
	return "/realms/" + a.realmSlug + "/oidc/login?authRequestID=" + id
}
func (a *ClientAdapter) AccessTokenType() op.AccessTokenType {
	if a.c.Settings.OpaqueAccessTokens() {
		return op.AccessTokenTypeBearer
	}
	return op.AccessTokenTypeJWT
}
func (a *ClientAdapter) IDTokenLifetime() time.Duration {
	if a.c.Settings.IDTokenTTLSeconds > 0 {
		return time.Duration(a.c.Settings.IDTokenTTLSeconds) * time.Second
	}
	return 5 * time.Minute
}
func (a *ClientAdapter) DevMode() bool { return false }
func (a *ClientAdapter) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (a *ClientAdapter) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (a *ClientAdapter) IsScopeAllowed(scope string) bool {
	if scope == oidc.ScopeOfflineAccess && !a.c.Settings.RefreshTokensAllowed() {
		return false
	}
	return slices.Contains(a.c.AllowedScopes, scope)
}

// IDTokenUserinfoClaimsAssertion passes every granted scope to SetUserinfoFromRequest;
// BuildClaims then decides which claims the ID token carries.
func (a *ClientAdapter) IDTokenUserinfoClaimsAssertion() bool { return true }
func (a *ClientAdapter) ClockSkew() time.Duration             { return 0 }

type pgAuthRequest struct {
	id            string
	clientRefID   uuid.UUID
	clientID      string
	audiences     []string
	redirectURI   string
	state         string
	nonce         string
	scopes        []string
	responseType  oidc.ResponseType
	responseMode  oidc.ResponseMode
	challenge     *oidc.CodeChallenge
	subject       string
	userSessionID *uuid.UUID
	authTime      time.Time
	amr           []string
	acr           string
	authenticated bool
	consented     bool
}

func (a *pgAuthRequest) GetID() string                         { return a.id }
func (a *pgAuthRequest) GetACR() string                        { return a.acr }
func (a *pgAuthRequest) GetAMR() []string                      { return a.amr }
func (a *pgAuthRequest) GetAudience() []string                 { return a.audiences }
func (a *pgAuthRequest) GetAuthTime() time.Time                { return a.authTime }
func (a *pgAuthRequest) GetClientID() string                   { return a.clientID }
func (a *pgAuthRequest) GetCodeChallenge() *oidc.CodeChallenge { return a.challenge }
func (a *pgAuthRequest) GetNonce() string                      { return a.nonce }
func (a *pgAuthRequest) GetRedirectURI() string                { return a.redirectURI }
func (a *pgAuthRequest) GetResponseType() oidc.ResponseType    { return a.responseType }
func (a *pgAuthRequest) GetResponseMode() oidc.ResponseMode    { return a.responseMode }
func (a *pgAuthRequest) GetScopes() []string                   { return a.scopes }
func (a *pgAuthRequest) GetState() string                      { return a.state }
func (a *pgAuthRequest) GetSubject() string                    { return a.subject }
func (a *pgAuthRequest) Done() bool                            { return a.authenticated && a.consented }
func (a *pgAuthRequest) sessionID() *uuid.UUID                 { return a.userSessionID }

type publicJWKAdapter struct {
	kid string
	alg jose.SignatureAlgorithm
	pub any
}

func (k *publicJWKAdapter) ID() string                         { return k.kid }
func (k *publicJWKAdapter) Algorithm() jose.SignatureAlgorithm { return k.alg }
func (k *publicJWKAdapter) Use() string                        { return "sig" }
func (k *publicJWKAdapter) Key() any                           { return k.pub }

var ErrRealmDisabled = errors.New("realm is disabled")

func sha256Bytes(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

func GenerateRandomOpaque(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func nonNilTextSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
