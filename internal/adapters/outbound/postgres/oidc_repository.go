package postgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/shared/reqmemo"
)

var (
	_ outbound.AuthFlowStore  = (*OIDCRepository)(nil)
	_ outbound.LogoutNotifier = (*OIDCRepository)(nil)
)

// OIDCRepositoryDeps groups the dependencies required by OIDCRepository.
type OIDCRepositoryDeps struct {
	Pool          *pgxpool.Pool
	KeyGen        outbound.SigningKeyGenerator
	Clients       inbound.ClientUseCase
	Audit         inbound.AuditUseCase
	Dispatcher    outbound.BackChannelLogoutDispatcher
	PublicBaseURL string
}

// OIDCRepository implements OIDC persistence, outbound.AuthFlowStore, and outbound.LogoutNotifier
// over PostgreSQL 19 (under RLS).
type OIDCRepository struct {
	pool          *pgxpool.Pool
	keyGen        outbound.SigningKeyGenerator
	clients       inbound.ClientUseCase
	audit         inbound.AuditUseCase
	dispatcher    outbound.BackChannelLogoutDispatcher
	publicBaseURL string
	// warnedClaims remembers which client and attribute pairs were already reported by warnBlockedClaims.
	warnedClaims sync.Map
}

// NewOIDCRepository constructs a full PostgreSQL-backed OIDC repository.
func NewOIDCRepository(deps OIDCRepositoryDeps) *OIDCRepository {
	return &OIDCRepository{
		pool:          deps.Pool,
		keyGen:        deps.KeyGen,
		clients:       deps.Clients,
		audit:         deps.Audit,
		dispatcher:    deps.Dispatcher,
		publicBaseURL: strings.TrimRight(deps.PublicBaseURL, "/"),
	}
}

func (r *OIDCRepository) Health(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

// RealmAllowsOrigin reports whether an active client of realmID lists origin in allowed_origins.
// It backs the CORS policy of the protocol endpoints.
func (r *OIDCRepository) RealmAllowsOrigin(ctx context.Context, realmID uuid.UUID, origin string) (bool, error) {
	var allowed bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM clients
			WHERE realm_id = $1 AND status = 'active' AND $2 = ANY(allowed_origins))`, realmID, origin).Scan(&allowed)
	})
	return allowed, err
}

// GetClient loads an active client in realmID and adapts it to op.Client.
func (r *OIDCRepository) GetClient(ctx context.Context, realmID uuid.UUID, clientID string) (op.Client, error) {
	c, err := r.clientByClientID(ctx, realmID, clientID)
	if err != nil {
		return nil, err
	}
	if c.Status != cliententity.StatusActive {
		return nil, errors.New("client is disabled")
	}
	rc, _ := oidcentity.RealmFromContext(ctx)
	return NewClientAdapter(c, rc.Slug), nil
}

// ActiveSigningKey loads and decrypts the realm's active signing key inside WithinRealmTx.
func (r *OIDCRepository) ActiveSigningKey(ctx context.Context, realmID uuid.UUID) (op.SigningKey, error) {
	return reqmemo.Do(ctx, activeSigningKey{realmID}, func() (op.SigningKey, error) {
		return r.loadActiveSigningKey(ctx, realmID)
	})
}

func (r *OIDCRepository) loadActiveSigningKey(ctx context.Context, realmID uuid.UUID) (op.SigningKey, error) {
	var out *ecdsaSigningKey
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
		priv, err := r.keyGen.DecryptES256PrivateKey(realmID.String(), privEnc)
		if err != nil {
			return err
		}
		out = &ecdsaSigningKey{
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
func (r *OIDCRepository) RealmKeySet(ctx context.Context, realmID uuid.UUID) ([]op.Key, error) {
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
func (r *OIDCRepository) SignatureAlgorithms(ctx context.Context, realmID uuid.UUID) ([]jose.SignatureAlgorithm, error) {
	var algs []jose.SignatureAlgorithm
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		// Only the algorithm column is needed: the public JWKs are not parsed here.
		rows, err := tx.Query(ctx, `
			SELECT algorithm
			FROM signing_keys
			WHERE realm_id = $1 AND (status = 'active' OR (status = 'verify_only' AND expires_at > clock_timestamp()))
			GROUP BY algorithm
			ORDER BY max(created_at) DESC
		`, realmID)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, n := range names {
			algs = append(algs, jose.SignatureAlgorithm(n))
		}
		return err
	})
	if err != nil || len(algs) == 0 {
		return []jose.SignatureAlgorithm{jose.ES256}, nil
	}
	return algs, nil
}

// CreateAuthRequest persists an authorization request bound to PKCE S256 inside WithinRealmTx.
func (r *OIDCRepository) CreateAuthRequest(ctx context.Context, realmID uuid.UUID, req *zoidc.AuthRequest, _ string) (op.AuthRequest, error) {
	c, err := r.clients.GetByClientID(ctx, realmID, req.ClientID)
	if err != nil || c.Status != cliententity.StatusActive {
		return nil, errors.New("client not found or disabled")
	}

	reqID := uuid.NewV7()
	var maxAge *int
	if req.MaxAge != nil {
		v := int(*req.MaxAge)
		maxAge = &v
	}
	expiresAt := time.Now().UTC().Add(10 * time.Minute)
	dpopJKT, _ := oidcentity.DPoPJKTFromContext(ctx)
	loginBinding, _ := oidcentity.LoginBindingFromContext(ctx)
	// Standard OpenID scopes reach here unchecked (op.ValidateAuthReqScopes keeps them), so the
	// client's allowed scopes are enforced before the request is stored.
	scopes := c.FilterRequestedScopes(req.Scopes)

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO auth_requests (
				id, realm_id, client_ref_id, client_id, redirect_uri, state, nonce,
				code_challenge, code_challenge_method, scopes, response_type, response_mode,
				prompt, max_age, expires_at, dpop_jkt, login_binding_hash
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NULLIF($16, ''),$17)
		`, reqID, realmID, c.ID, c.ClientID, req.RedirectURI, req.State, req.Nonce,
			req.CodeChallenge, string(req.CodeChallengeMethod), scopes,
			string(req.ResponseType), string(req.ResponseMode), nonNilSlice(req.Prompt),
			maxAge, expiresAt, dpopJKT, loginBinding)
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
		scopes:       scopes,
		responseType: req.ResponseType,
		responseMode: req.ResponseMode,
		dpopJKT:      dpopJKT,
		challenge: &zoidc.CodeChallenge{
			Challenge: req.CodeChallenge,
			Method:    req.CodeChallengeMethod,
		},
	}, nil
}

// AuthRequestByID loads an auth_request within realmID.
func (r *OIDCRepository) AuthRequestByID(ctx context.Context, realmID uuid.UUID, id string) (op.AuthRequest, error) {
	reqUUID, err := uuid.Parse(id)
	if err != nil {
		return nil, oidcentity.ErrInvalidAuthorization
	}
	var out *pgAuthRequest
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		ar, err := r.scanAuthRequest(ctx, tx, `
			SELECT ar.id, ar.client_ref_id, ar.client_id, c.audiences, ar.redirect_uri, ar.state, ar.nonce,
			       ar.code_challenge, ar.code_challenge_method, ar.scopes, ar.response_type, ar.response_mode,
			       ar.user_id, ar.user_session_id, ar.auth_time, ar.amr, ar.acr, ar.authenticated, ar.consented,
			       COALESCE(ar.dpop_jkt, '')
			FROM auth_requests ar
			JOIN clients c ON c.realm_id = ar.realm_id AND c.id = ar.client_ref_id
			WHERE ar.realm_id = $1 AND ar.id = $2 AND ar.expires_at > NOW() AND NOT EXISTS(SELECT 1 FROM authorization_codes ac WHERE ac.realm_id=ar.realm_id AND ac.auth_request_id=ar.id)
		`, realmID, reqUUID)
		if errors.Is(err, pgx.ErrNoRows) {
			return oidcentity.ErrInvalidAuthorization
		}
		out = ar
		return err
	})
	return out, err
}

// SaveAuthCode persists a single-use authorization code hash (60s TTL).
func (r *OIDCRepository) SaveAuthCode(ctx context.Context, realmID uuid.UUID, requestID, code string) error {
	reqUUID, err := uuid.Parse(requestID)
	if err != nil {
		return err
	}
	codeHash := sha256Bytes(code)
	expiresAt := time.Now().UTC().Add(60 * time.Second)
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		// Serialize competing callbacks, then read the winner in a fresh READ COMMITTED snapshot.
		var id uuid.UUID
		err := tx.QueryRow(ctx, "SELECT id FROM auth_requests WHERE realm_id=$1 AND id=$2 AND authenticated AND consented AND expires_at>clock_timestamp() FOR UPDATE", realmID, reqUUID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return oidcentity.ErrInvalidAuthorization
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO authorization_codes (code_hash, realm_id, auth_request_id, expires_at)
			SELECT $1, $2, $3, $4 WHERE NOT EXISTS(SELECT 1 FROM authorization_codes WHERE realm_id=$2 AND auth_request_id=$3)
		`, codeHash, realmID, reqUUID, expiresAt)
		if err == nil && tag.RowsAffected() == 0 {
			return oidcentity.ErrAuthorizationComplete
		}
		return err
	})
}

// ConsumeAuthRequestByCode rejects non-transactional code consumption; authorization codes
// require atomic LockPendingCode + MarkCodeConsumed inside a realm transaction.
func (*OIDCRepository) ConsumeAuthRequestByCode(context.Context, uuid.UUID, string) (op.AuthRequest, error) {
	return nil, errors.New("authorization codes require transactional exchange")
}

// LockPendingCode locks a pending authorization code and its associated auth request FOR UPDATE.
func (r *OIDCRepository) LockPendingCode(ctx context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error) {
	var out *pgAuthRequest
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		ar, err := r.scanAuthRequest(ctx, tx, `
			SELECT ar.id, ar.client_ref_id, ar.client_id, c.audiences, ar.redirect_uri, ar.state, ar.nonce,
			       ar.code_challenge, ar.code_challenge_method, ar.scopes, ar.response_type, ar.response_mode,
			       ar.user_id, ar.user_session_id, ar.auth_time, ar.amr, ar.acr, ar.authenticated, ar.consented,
			       COALESCE(ar.dpop_jkt, '')
			FROM authorization_codes ac
			JOIN auth_requests ar ON ar.realm_id = ac.realm_id AND ar.id = ac.auth_request_id
			JOIN clients c ON c.realm_id = ar.realm_id AND c.id = ar.client_ref_id
			JOIN user_sessions us ON us.realm_id = ar.realm_id AND us.id = ar.user_session_id AND us.user_id = ar.user_id
			JOIN users u ON u.realm_id = ar.realm_id AND u.id = ar.user_id
			JOIN realms rl ON rl.id = ar.realm_id
			WHERE ar.realm_id = $1 AND ac.code_hash = $2 AND ac.consumed_at IS NULL
			  AND ac.expires_at > clock_timestamp() AND ar.expires_at > clock_timestamp()
			  AND c.status = 'active' AND c.client_id = ar.client_id AND rl.status = 'active'
			  AND `+activeSessionSQL+`
			FOR UPDATE OF ar, ac
			FOR SHARE OF c, us, u, rl
		`, realmID, sha256Bytes(code))
		out = ar
		return err
	})
	return out, err
}

// MarkCodeConsumed marks a locked authorization code as consumed inside the active realm transaction.
func (r *OIDCRepository) MarkCodeConsumed(ctx context.Context, realmID uuid.UUID, code string) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `
			UPDATE authorization_codes SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND code_hash = $2 AND consumed_at IS NULL AND expires_at > clock_timestamp()`, realmID, sha256Bytes(code))
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return zoidc.ErrInvalidGrant()
		}
		return nil
	})
}

// DeleteAuthRequest removes an auth request after code exchange.
func (r *OIDCRepository) DeleteAuthRequest(ctx context.Context, realmID uuid.UUID, id string) error {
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
func (r *OIDCRepository) CreateAccessToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest) (string, time.Time, error) {
	userID, err := uuid.Parse(req.GetSubject())
	if err != nil {
		return "", time.Time{}, errors.New("invalid subject UUID")
	}
	var clientRefID uuid.UUID
	var userSessionID *uuid.UUID
	ttl := cliententity.DefaultSettings().AccessTokenTTL()

	if pgReq, ok := req.(*pgAuthRequest); ok {
		clientRefID = pgReq.clientRefID
		userSessionID = pgReq.userSessionID
		if c, err := r.clientByID(ctx, realmID, clientRefID); err == nil {
			ttl = c.Settings.AccessTokenTTL()
		}
	}

	tokenID := uuid.NewV7()
	exp := time.Now().UTC().Add(ttl)
	dpopJKT, _ := oidcentity.DPoPJKTFromContext(ctx)
	if !cliententity.ValidateDPoPJKT(dpopJKT) {
		return "", time.Time{}, errors.New("access token requires a DPoP binding")
	}

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO issued_access_tokens (id, realm_id, user_id, client_ref_id, user_session_id, scopes, audiences, expires_at, dpop_jkt)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''))
		`, tokenID, realmID, userID, clientRefID, userSessionID, nonNilSlice(req.GetScopes()), nonNilSlice(req.GetAudience()), exp, dpopJKT)
		return err
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("persist issued access token: %w", err)
	}
	return tokenID.String(), exp, nil
}

type pgRefreshTokenRequest struct {
	repo          *OIDCRepository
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
	dpopJKT       string
}

func (r *pgRefreshTokenRequest) GetAMR() []string            { return r.amr }
func (r *pgRefreshTokenRequest) GetAudience() []string       { return r.audiences }
func (r *pgRefreshTokenRequest) GetAuthTime() time.Time      { return r.authTime }
func (r *pgRefreshTokenRequest) GetClientID() string         { return r.clientID }
func (r *pgRefreshTokenRequest) GetScopes() []string         { return r.scopes }
func (r *pgRefreshTokenRequest) GetSubject() string          { return r.userID.String() }
func (r *pgRefreshTokenRequest) SetCurrentScopes(s []string) { r.scopes = s }
func (r *pgRefreshTokenRequest) SessionID() *uuid.UUID       { return r.userSessionID }
func (r *pgRefreshTokenRequest) IsRotated() bool             { return r.rotated }
func (r *pgRefreshTokenRequest) DPoPJKT() string             { return r.dpopJKT }

func (r *pgRefreshTokenRequest) RevokeReusedFamily(ctx context.Context) error {
	return database.WithinRealmTx(ctx, r.repo.pool, r.realmID, func(tx pgx.Tx) error {
		return r.repo.revokeFamilyTx(ctx, tx, r.realmID, r.familyID, &r.userID, "oidc.refresh_token.reuse_detected", auditentity.OutcomeDenied)
	})
}

// RotateRefreshToken atomically issues or rotates an opaque refresh token and an access token.
func (r *OIDCRepository) RotateRefreshToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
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
		return "", "", time.Time{}, zoidc.ErrInvalidGrant()
	}
	if previous != nil && previous.realmID != realmID {
		return "", "", time.Time{}, zoidc.ErrInvalidGrant()
	}

	c, err := r.clientByID(ctx, realmID, clientRefID)
	if err != nil || c.Status != cliententity.StatusActive {
		return "", "", time.Time{}, zoidc.ErrInvalidClient()
	}

	accessTTL := c.Settings.AccessTokenTTL()
	refreshTTL := c.Settings.RefreshTokenTTL()

	rawNewRefresh := "identra_rt_" + generateRandomOpaque(32)
	newRefreshHash := sha256Bytes(rawNewRefresh)

	accessTokenID := uuid.NewV7()
	now := time.Now().UTC()
	accessExp := now.Add(accessTTL)
	refreshExp := now.Add(refreshTTL)

	dpopJKT, _ := oidcentity.DPoPJKTFromContext(ctx)
	if !cliententity.ValidateDPoPJKT(dpopJKT) {
		return "", "", time.Time{}, errors.New("access token requires a DPoP binding")
	}

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if previous == nil {
			familyID = uuid.NewV7()
			if _, err := tx.Exec(ctx, `
				INSERT INTO refresh_token_families (realm_id, id, user_id, user_session_id, client_ref_id, audiences, dpop_jkt)
				VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7, ''))`, realmID, familyID, userID, userSessionID, clientRefID, nonNilSlice(req.GetAudience()), dpopJKT); err != nil {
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
				return zoidc.ErrInvalidGrant()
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
			RETURNING us.expires_at`, realmID, *userSessionID, realmentity.DefaultSettings().SessionIdleSeconds, userID).Scan(&sessionExpires)
		if errors.Is(err, pgx.ErrNoRows) {
			return zoidc.ErrInvalidGrant()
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
			newRefreshHash, nonNilSlice(req.GetScopes()), nonNilSlice(amr), authTime, refreshExp); err != nil {
			return fmt.Errorf("insert refresh token: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO issued_access_tokens (id, realm_id, user_id, client_ref_id, user_session_id, scopes, audiences, expires_at, refresh_family_id, dpop_jkt)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10, ''))
		`, accessTokenID, realmID, userID, clientRefID, userSessionID, nonNilSlice(req.GetScopes()), nonNilSlice(req.GetAudience()), accessExp, familyID, dpopJKT); err != nil {
			return fmt.Errorf("insert access token: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", "", time.Time{}, err
	}
	return accessTokenID.String(), rawNewRefresh, accessExp, nil
}

// TokenRequestByRefreshToken rejects non-transactional refresh token exchange;
// refresh grants must use LockRefreshGrant inside a realm transaction.
func (*OIDCRepository) TokenRequestByRefreshToken(context.Context, uuid.UUID, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}

// LockRefreshGrant locks the refresh token family FOR UPDATE and loads the refresh grant.
func (r *OIDCRepository) LockRefreshGrant(ctx context.Context, realmID uuid.UUID, refreshToken string) (op.RefreshTokenRequest, error) {
	out := pgRefreshTokenRequest{repo: r}
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var currentlyAllowed, originalAudiences, allowedScopes []string
		var familyRevokedAt *time.Time
		tokenHash := sha256Bytes(refreshToken)
		err := tx.QueryRow(ctx, `
			SELECT f.id, f.user_id, f.client_ref_id, f.user_session_id, f.revoked_at, COALESCE(f.dpop_jkt, ''), c.client_id, c.audiences, f.audiences, c.allowed_scopes
			FROM refresh_tokens rt
			JOIN refresh_token_families f ON f.realm_id = rt.realm_id AND f.id = rt.family_id
			JOIN clients c ON c.realm_id = f.realm_id AND c.id = f.client_ref_id
			JOIN users u ON u.realm_id = f.realm_id AND u.id = f.user_id
			JOIN user_sessions us ON us.realm_id = f.realm_id AND us.id = f.user_session_id AND us.user_id = f.user_id
			JOIN realms rl ON rl.id = f.realm_id
			WHERE rt.realm_id = $1 AND rt.token_hash = $2
			  AND c.status = 'active' AND rl.status = 'active' AND `+activeSessionSQL+`
			FOR UPDATE OF f
			FOR SHARE OF c, u, us, rl
		`, realmID, tokenHash).Scan(
			&out.familyID, &out.userID, &out.clientRefID, &out.userSessionID, &familyRevokedAt, &out.dpopJKT, &out.clientID, &currentlyAllowed, &originalAudiences, &allowedScopes)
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
		// A scope the administrator has since withdrawn from the client is not granted again.
		out.scopes = slices.DeleteFunc(out.scopes, func(scope string) bool {
			return !slices.Contains(allowedScopes, scope)
		})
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
func (r *OIDCRepository) GetRefreshTokenInfo(ctx context.Context, realmID uuid.UUID, clientID, token string) (string, string, error) {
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
func (r *OIDCRepository) RevokeToken(ctx context.Context, realmID uuid.UUID, tokenOrID, userID, clientID string) *zoidc.Error {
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
			return r.revokeFamilyTx(ctx, tx, realmID, familyID, &subjectID, "oidc.token.revoked", auditentity.OutcomeSuccess)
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
		var actorPtr *uuid.UUID
		if uid, err := uuid.Parse(userID); err == nil {
			actorPtr = &uid
		}
		return r.recordAuditTx(ctx, tx, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "oidc.token.revoked",
			ActorType:    auditentity.ActorClient,
			ActorID:      actorPtr,
			ResourceType: "token",
			ResourceID:   clientID,
			Outcome:      auditentity.OutcomeSuccess,
		})
	})
	if err != nil {
		return zoidc.ErrServerError().WithParent(err)
	}
	return nil
}

// SetIntrospectionFromToken validates token, session, user, and client status in real time.
func (r *OIDCRepository) SetIntrospectionFromToken(ctx context.Context, realmID uuid.UUID, resp *zoidc.IntrospectionResponse, tokenID, subject, callerClientID string) error {
	tokUUID, err := uuid.Parse(tokenID)
	if err != nil {
		return errors.New("invalid token id")
	}
	subUUID, err := uuid.Parse(subject)
	if err != nil {
		return errors.New("invalid subject id")
	}

	var scopes, audiences []string
	var expiresAt, createdAt, authTime time.Time
	var ownerClientID, dpopJKT string

	// The session's auth_time never changes, and every token issued from the session (including
	// through refresh) carries it, so it is the token's auth_time.
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT t.scopes, t.audiences, t.expires_at, t.created_at, c.client_id, COALESCE(t.dpop_jkt, ''), us.auth_time`+activeAccessTokenSQL, realmID, tokUUID, subUUID).Scan(&scopes, &audiences, &expiresAt, &createdAt, &ownerClientID, &dpopJKT, &authTime)
	})
	if err != nil {
		return errors.New("token inactive")
	}
	// Only the issuing client or a client the token is addressed to may learn about it. Anyone else
	// gets the same answer as for an unknown token, so introspection does not reveal other clients'
	// tokens. Nothing is written to resp before this check: zitadel serializes resp on error too.
	if callerClientID != ownerClientID && !slices.Contains(audiences, callerClientID) {
		return errors.New("token inactive")
	}
	if !cliententity.ValidateDPoPJKT(dpopJKT) {
		return errors.New("token inactive")
	}

	resp.Subject = subject
	resp.ClientID = ownerClientID
	resp.TokenType = "DPoP"
	resp.Scope = scopes
	resp.Audience = audiences
	resp.Expiration = zoidc.Time(expiresAt.Unix())
	resp.IssuedAt = zoidc.Time(createdAt.Unix())
	resp.AuthTime = zoidc.Time(authTime.Unix())
	resp.JWTID = tokenID
	resp.Claims = map[string]any{"cnf": map[string]string{"jkt": dpopJKT}}
	return nil
}

// GetAccessTokenDPoPJKT resolves the bound DPoP thumbprint for an active user access token under RLS.
func (r *OIDCRepository) GetAccessTokenDPoPJKT(ctx context.Context, realmID uuid.UUID, tokenID, subject string) (string, error) {
	tokUUID, err := uuid.Parse(tokenID)
	if err != nil {
		return "", errors.New("invalid token id")
	}
	subUUID, err := uuid.Parse(subject)
	if err != nil {
		return "", errors.New("invalid subject id")
	}
	var dpopJKT string
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(t.dpop_jkt, '')`+activeAccessTokenSQL, realmID, tokUUID, subUUID).Scan(&dpopJKT)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", errors.New("access token inactive or missing")
		}
		return "", fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
	return dpopJKT, nil
}

// TerminateSession is the legacy op.Storage hook. Identra implements CanTerminateSessionFromRequest,
// so this path only runs without an HTTP request and ends nothing it cannot identify precisely.
func (r *OIDCRepository) TerminateSession(ctx context.Context, realmID uuid.UUID, userID, clientID string) error {
	_, err := r.TerminateSessionFromRequest(ctx, realmID, &op.EndSessionRequest{UserID: userID, ClientID: clientID})
	return err
}

// TerminateSessionFromRequest implements RP-Initiated Logout for exactly one SSO session: the one
// named by the id_token_hint "sid" claim and/or the one bound to the browser's session cookie.
// The session and every grant bound to it (refresh families, refresh and access tokens, across all
// clients) are revoked in one transaction, then participating clients are notified through
// Back-Channel Logout. Other sessions of the same user (other devices) stay active.
func (r *OIDCRepository) TerminateSessionFromRequest(ctx context.Context, realmID uuid.UUID, req *op.EndSessionRequest) (string, error) {
	rc, _ := oidcentity.RealmFromContext(ctx)
	redirectURI := req.RedirectURI
	if redirectURI == "" && rc.Slug != "" {
		redirectURI = "/realms/" + rc.Slug + "/login"
	}
	state, _ := oidcentity.LogoutCookieStateFromContext(ctx)

	hintUser := uuid.Nil()
	hintSID := uuid.Nil()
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

	var targets []authentity.LogoutTarget
	cookieOwner := uuid.Nil()
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		// At most one user is logged out: the hinted user, or the cookie owner when there is no hint.
		var userID uuid.UUID
		var sessionIDs []uuid.UUID
		if hintSID != uuid.Nil() && hintUser != uuid.Nil() {
			var owner uuid.UUID
			err := tx.QueryRow(ctx, `SELECT user_id FROM user_sessions WHERE realm_id = $1 AND id = $2`, realmID, hintSID).Scan(&owner)
			if err == nil && owner == hintUser {
				userID, sessionIDs = owner, []uuid.UUID{hintSID}
			} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if state != nil && state.RawSessionCookie != "" {
			var sid uuid.UUID
			err := tx.QueryRow(ctx, `
				SELECT id, user_id FROM user_sessions
				WHERE realm_id = $1 AND session_token_hash = $2 AND revoked_at IS NULL`,
				realmID, authentity.HashSessionToken(state.RawSessionCookie)).Scan(&sid, &cookieOwner)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				cookieOwner = uuid.Nil()
			case err != nil:
				return err
			case hintUser == uuid.Nil() || cookieOwner == hintUser:
				// Without a hint the browser session is the one being logged out. With a hint, the
				// browser session is ended only when it belongs to the same user.
				userID = cookieOwner
				if !slices.Contains(sessionIDs, sid) {
					sessionIDs = append(sessionIDs, sid)
				}
			}
		}
		if len(sessionIDs) == 0 {
			return nil
		}

		revoked, t, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{UserID: userID, SessionIDs: sessionIDs})
		if err != nil || len(revoked) == 0 {
			return err
		}
		targets = t
		return r.recordAuditTx(ctx, tx, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "oidc.session.terminated",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user_session",
			ResourceID:   revoked[0].String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"client_id": req.ClientID, "sessions": len(revoked)},
		})
	})
	if err != nil {
		return "", err
	}
	if state != nil && state.RawSessionCookie != "" {
		// Clear the browser cookie unless it belongs to another, still active, user.
		state.ClearCookie = cookieOwner == uuid.Nil() || hintUser == uuid.Nil() || cookieOwner == hintUser
	}
	r.NotifyLogout(ctx, realmID, rc.Slug, targets)
	return redirectURI, nil
}

// activeSessionSQL is the SQL form of a usable sign-in: the user enabled and not locked, verified
// when the realm signs in with the e-mail, the session neither revoked, expired nor idle, and
// a second factor in its AMR when the realm requires MFA. It expects the aliases u (users),
// us (user_sessions) and rl (realms).
const activeSessionSQL = `u.enabled AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp())
			  AND (COALESCE(rl.settings->>'recovery_email_attribute', '') = '' OR rl.login_without_email OR u.email_verified_at IS NOT NULL)
			  AND us.revoked_at IS NULL AND us.expires_at > clock_timestamp() AND us.idle_expires_at > clock_timestamp()
			  AND (rl.settings->>'mfa_policy' IS DISTINCT FROM 'required' OR 'otp' = ANY(us.amr))`

// activeAccessTokenSQL is the FROM and WHERE of a query for the live access token $2 of user $3 in
// realm $1, joined with its active client (c), user (u), session (us) and realm (rl).
const activeAccessTokenSQL = `
			FROM issued_access_tokens t
			JOIN users u ON u.realm_id = t.realm_id AND u.id = t.user_id
			JOIN clients c ON c.realm_id = t.realm_id AND c.id = t.client_ref_id
			JOIN user_sessions us ON us.realm_id = t.realm_id AND us.id = t.user_session_id AND us.user_id = t.user_id
			JOIN realms rl ON rl.id = t.realm_id
			WHERE t.realm_id = $1 AND t.id = $2 AND t.user_id = $3
			  AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()
			  AND c.status = 'active' AND rl.status = 'active'
			  AND ` + activeSessionSQL

// NotifyLogout implements outbound.LogoutNotifier: it signs one Back-Channel Logout token per client and
// session (OIDC Back-Channel Logout 1.0 §2.4) and delivers them through the SSRF-guarded dispatcher.
// Delivery is best effort: the sessions are already revoked when this runs.
func (r *OIDCRepository) NotifyLogout(ctx context.Context, realmID uuid.UUID, realmSlug string, targets []authentity.LogoutTarget) {
	if r.dispatcher == nil || len(targets) == 0 {
		return
	}
	issuer := ""
	if rc, ok := oidcentity.RealmFromContext(ctx); ok && rc.ID == realmID && rc.Issuer != "" {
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
	key, ok := signingKey.(*ecdsaSigningKey)
	if !ok || key == nil {
		return
	}
	for _, target := range targets {
		tok, err := r.dispatcher.SignLogoutToken(issuer, target.ClientID, target.UserID.String(), target.SessionID.String(), key.ID(), key.PrivKey)
		if err != nil {
			continue
		}
		go func(uri, jwt string) {
			dCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = r.dispatcher.Dispatch(dCtx, uri, jwt)
		}(target.URI, tok)
	}
}

func (r *OIDCRepository) revokeFamilyTx(ctx context.Context, tx pgx.Tx, realmID, familyID uuid.UUID, actorID *uuid.UUID, eventType string, outcome auditentity.Outcome) error {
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
	return r.recordAuditTx(ctx, tx, auditentity.Event{
		RealmID:      &realmID,
		EventType:    eventType,
		ActorType:    auditentity.ActorClient,
		ActorID:      actorID,
		ResourceType: "refresh_token_family",
		ResourceID:   familyID.String(),
		Outcome:      outcome,
	})
}

func (r *OIDCRepository) recordAuditTx(ctx context.Context, tx pgx.Tx, event auditentity.Event) error {
	if r.audit == nil {
		return nil
	}
	prepared, err := auditusecase.PrepareEvent(ctx, event)
	if err != nil {
		return err
	}
	return insertAuditEventTx(ctx, tx, prepared)
}

// SetUserinfoFromToken resolves the token's granted scopes and claim configuration and populates UserInfo.
func (r *OIDCRepository) SetUserinfoFromToken(ctx context.Context, realmID uuid.UUID, userinfo *zoidc.UserInfo, tokenID, subject string) error {
	tokUUID, err := uuid.Parse(tokenID)
	if err != nil {
		return errors.New("invalid token id")
	}
	subUUID, err := uuid.Parse(subject)
	if err != nil {
		return errors.New("invalid subject id")
	}

	var c cliententity.Client
	var grantedScopes []string
	var rawAttrs, rawSchema, rawRealm, rawClientSettings []byte
	var emailVerified bool
	var avatarPublicToken *string
	var realmSlug string

	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		// The query also loads the (active) client, so token and client come from one snapshot.
		dest := append([]any{&grantedScopes, &rawAttrs, &rawSchema, &rawRealm, &emailVerified, &avatarPublicToken, &realmSlug}, clientScanTargets(&c, &rawClientSettings)...)
		return tx.QueryRow(ctx, `
			SELECT t.scopes, u.attributes,
			       (SELECT s.definition FROM user_schema_versions s WHERE s.realm_id = u.realm_id AND s.status = 'published'),
			       rl.settings, u.email_verified_at IS NOT NULL, u.avatar_public_token, rl.slug, `+clientColumnsC+activeAccessTokenSQL, realmID, tokUUID, subUUID).Scan(dest...)
	})
	if err != nil {
		return errors.New("access token inactive or user disabled")
	}
	if err := json.Unmarshal(rawClientSettings, &c.Settings); err != nil {
		return fmt.Errorf("decode client settings: %w", err)
	}
	sub, err := oidcentity.DecodeClaimSubject(subUUID, rawAttrs, rawSchema, rawRealm)
	if err != nil {
		return err
	}
	sub.EmailVerified = emailVerified
	r.populateAvatarPublicURL(ctx, realmID, realmSlug, avatarPublicToken, &sub)
	r.warnBlockedClaims(ctx, realmID, sub, c)
	populateUserInfo(userinfo, sub, c, grantedScopes, cliententity.DestinationUserInfo)
	return nil
}

// SetUserinfoFromRequest populates the attribute claims released in ID tokens.
func (r *OIDCRepository) SetUserinfoFromRequest(ctx context.Context, realmID uuid.UUID, userinfo *zoidc.UserInfo, subject, clientID string, scopes []string) error {
	sub, c, err := r.loadClaimSubject(ctx, realmID, subject, clientID)
	if err != nil {
		return err
	}
	populateUserInfo(userinfo, sub, c, scopes, cliententity.DestinationIDToken)
	return nil
}

// PrivateClaims returns the attribute claims released in JWT access tokens.
func (r *OIDCRepository) PrivateClaims(ctx context.Context, realmID uuid.UUID, subject, clientID string, scopes []string) (map[string]any, error) {
	sub, c, err := r.loadClaimSubject(ctx, realmID, subject, clientID)
	if err != nil {
		return nil, err
	}
	claims := oidcentity.BuildClaims(sub, c, scopes, cliententity.DestinationAccessToken)
	if len(claims) == 0 {
		return nil, nil
	}
	return claims, nil
}

func (r *OIDCRepository) loadClaimSubject(ctx context.Context, realmID uuid.UUID, subject, clientID string) (oidcentity.ClaimSubject, cliententity.Client, error) {
	subUUID, err := uuid.Parse(subject)
	if err != nil {
		return oidcentity.ClaimSubject{}, cliententity.Client{}, errors.New("invalid subject")
	}
	c, err := r.clientByClientID(ctx, realmID, clientID)
	if err != nil {
		return oidcentity.ClaimSubject{}, cliententity.Client{}, err
	}
	sub, err := reqmemo.Do(ctx, claimSubjectKey{realmID, subUUID}, func() (oidcentity.ClaimSubject, error) {
		var rawAttrs, rawSchema, rawRealm []byte
		var emailVerified bool
		var avatarPublicToken *string
		var realmSlug string
		err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `
			SELECT u.attributes, s.definition, rl.settings, u.email_verified_at IS NOT NULL, u.avatar_public_token, rl.slug FROM users u
			JOIN realms rl ON rl.id = u.realm_id
			LEFT JOIN user_schema_versions s ON s.realm_id = u.realm_id AND s.status = 'published'
			WHERE u.realm_id = $1 AND u.id = $2`, realmID, subUUID).Scan(&rawAttrs, &rawSchema, &rawRealm, &emailVerified, &avatarPublicToken, &realmSlug)
		})
		if err != nil {
			return oidcentity.ClaimSubject{}, err
		}
		sub, err := oidcentity.DecodeClaimSubject(subUUID, rawAttrs, rawSchema, rawRealm)
		sub.EmailVerified = emailVerified
		if err == nil {
			r.populateAvatarPublicURL(ctx, realmID, realmSlug, avatarPublicToken, &sub)
		}
		return sub, err
	})
	if err == nil {
		r.warnBlockedClaims(ctx, realmID, sub, c)
	}
	return sub, c, err
}

func (r *OIDCRepository) populateAvatarPublicURL(ctx context.Context, realmID uuid.UUID, realmSlug string, avatarPublicToken *string, sub *oidcentity.ClaimSubject) {
	if avatarPublicToken == nil || *avatarPublicToken == "" || sub.Schema == nil {
		return
	}
	attr, ok := sub.Schema.AvatarAttribute()
	if !ok || !attr.PublicURL {
		return
	}
	issuer := ""
	if rc, ok := oidcentity.RealmFromContext(ctx); ok && rc.ID == realmID && rc.Issuer != "" {
		issuer = rc.Issuer
	} else if r.publicBaseURL != "" && realmSlug != "" {
		issuer = r.publicBaseURL + "/realms/" + realmSlug
	}
	sub.AvatarPublicURL = identityentity.AvatarPublicURL(issuer, *avatarPublicToken)
}

// warnBlockedClaims reports, once per process for each client and attribute, the mapped claims that are
// withheld because users can edit their source. The value is never logged.
func (r *OIDCRepository) warnBlockedClaims(ctx context.Context, realmID uuid.UUID, sub oidcentity.ClaimSubject, c cliententity.Client) {
	for _, attr := range oidcentity.BlockedClaimSources(sub, c) {
		if _, seen := r.warnedClaims.LoadOrStore(blockedClaimKey{realmID, c.ClientID, attr}, struct{}{}); !seen {
			slog.WarnContext(ctx, "custom claim withheld: its source attribute is editable by users",
				"realm_id", realmID, "client_id", c.ClientID, "attribute", attr)
		}
	}
}

// Memo keys for lookups repeated while one token response is built (see reqmemo).
type (
	clientIDKey struct {
		realmID  uuid.UUID
		clientID string
	}
	clientRefKey     struct{ realmID, id uuid.UUID }
	claimSubjectKey  struct{ realmID, userID uuid.UUID }
	activeSigningKey struct{ realmID uuid.UUID }
)

type blockedClaimKey struct {
	realmID             uuid.UUID
	clientID, attribute string
}

func (r *OIDCRepository) clientByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error) {
	return reqmemo.Do(ctx, clientIDKey{realmID, clientID}, func() (cliententity.Client, error) {
		return r.clients.GetByClientID(ctx, realmID, clientID)
	})
}

func (r *OIDCRepository) clientByID(ctx context.Context, realmID, id uuid.UUID) (cliententity.Client, error) {
	return reqmemo.Do(ctx, clientRefKey{realmID, id}, func() (cliententity.Client, error) {
		return r.clients.GetByID(ctx, realmID, id)
	})
}

func populateUserInfo(userinfo *zoidc.UserInfo, sub oidcentity.ClaimSubject, c cliententity.Client, scopes []string, destination string) {
	userinfo.Subject = sub.UserID.String()
	for k, v := range oidcentity.BuildClaims(sub, c, scopes, destination) {
		userinfo.AppendClaims(k, v)
	}
}

// --- outbound.AuthFlowStore implementation ---

func (r *OIDCRepository) GetPendingAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) (oidcentity.PendingAuthRequest, error) {
	reqUUID, err := uuid.Parse(requestID)
	if err != nil {
		return oidcentity.PendingAuthRequest{}, oidcentity.ErrInvalidAuthorization
	}
	var out oidcentity.PendingAuthRequest
	var rawSettings []byte
	var userID, sessID *uuid.UUID
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT ar.id, ar.client_ref_id, ar.client_id, c.name, ar.redirect_uri, ar.state,
			       ar.scopes, ar.prompt, ar.max_age, c.settings, ar.user_id, ar.user_session_id,
			       ar.authenticated, ar.consented, ar.created_at, EXISTS(SELECT 1 FROM authorization_codes ac WHERE ac.realm_id=ar.realm_id AND ac.auth_request_id=ar.id),
			       ar.login_binding_hash
			FROM auth_requests ar
			JOIN clients c ON c.realm_id = ar.realm_id AND c.id = ar.client_ref_id
			WHERE ar.realm_id = $1 AND ar.id = $2 AND ar.expires_at > NOW() AND c.status = 'active'
		`, realmID, reqUUID).Scan(
			&reqUUID, &out.ClientRefID, &out.ClientID, &out.ClientName, &out.RedirectURI, &out.State,
			&out.Scopes, &out.Prompt, &out.MaxAge, &rawSettings, &userID, &sessID,
			&out.Authenticated, &out.Consented, &out.CreatedAt, &out.CodeIssued,
			&out.LoginBindingHash,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return oidcentity.PendingAuthRequest{}, oidcentity.ErrInvalidAuthorization
	}
	if err != nil {
		return oidcentity.PendingAuthRequest{}, err
	}
	out.ID = reqUUID.String()
	var settings cliententity.Settings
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

func (r *OIDCRepository) HasConsentedScopes(ctx context.Context, realmID, userID, clientRefID uuid.UUID, requiredScopes []string) (bool, error) {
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

func (r *OIDCRepository) CompleteAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string, session authentity.Session, saveConsent bool) error {
	reqUUID, err := uuid.Parse(requestID)
	if err != nil {
		return err
	}
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var clientRefID uuid.UUID
		var grantedScopes []string
		err := tx.QueryRow(ctx, `
			UPDATE auth_requests ar
			SET user_id = us.user_id, user_session_id = us.id, auth_time = us.auth_time, amr = us.amr, acr = us.acr,
			    authenticated = TRUE, consented = TRUE
			FROM user_sessions us, users u, clients c, realms rl
			WHERE ar.realm_id = $1 AND ar.id = $2 AND ar.expires_at > clock_timestamp()
			  AND NOT ar.authenticated AND NOT ar.consented
			  AND us.realm_id = ar.realm_id AND us.id = $3 AND us.user_id = $4
			  AND u.realm_id = us.realm_id AND u.id = us.user_id
			  AND c.realm_id = ar.realm_id AND c.id = ar.client_ref_id AND c.status = 'active'
			  AND rl.id = ar.realm_id AND rl.status = 'active'
			  AND `+activeSessionSQL+`
			RETURNING ar.client_ref_id, ar.scopes
		`, realmID, reqUUID, session.ID, session.UserID).Scan(&clientRefID, &grantedScopes)
		if errors.Is(err, pgx.ErrNoRows) {
			var done bool
			err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM auth_requests WHERE realm_id=$1 AND id=$2 AND authenticated AND consented AND expires_at>clock_timestamp())", realmID, reqUUID).Scan(&done)
			if err != nil {
				return err
			}
			if done {
				return oidcentity.ErrAuthorizationComplete
			}
			return oidcentity.ErrInvalidAuthorization
		}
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

func (r *OIDCRepository) CancelAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) error {
	id, err := uuid.Parse(requestID)
	if err != nil {
		return oidcentity.ErrInvalidAuthorization
	}
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM auth_requests WHERE realm_id=$1 AND id=$2 AND NOT authenticated AND NOT consented AND expires_at>clock_timestamp()", realmID, id)
		if err == nil && tag.RowsAffected() == 0 {
			return oidcentity.ErrInvalidAuthorization
		}
		return err
	})
}

func (r *OIDCRepository) scanAuthRequest(ctx context.Context, tx pgx.Tx, query string, args ...any) (*pgAuthRequest, error) {
	var reqID uuid.UUID
	var out pgAuthRequest
	var authTime *time.Time
	var userID *uuid.UUID
	var respType, respMode, challenge, method string
	var extraAud []string

	err := tx.QueryRow(ctx, query, args...).Scan(
		&reqID, &out.clientRefID, &out.clientID, &extraAud, &out.redirectURI, &out.state, &out.nonce,
		&challenge, &method, &out.scopes, &respType, &respMode,
		&userID, &out.userSessionID, &authTime, &out.amr, &out.acr, &out.authenticated, &out.consented, &out.dpopJKT,
	)
	if err != nil {
		return nil, err
	}
	out.id = reqID.String()
	out.audiences = append([]string{out.clientID}, extraAud...)
	out.responseType = zoidc.ResponseType(respType)
	out.responseMode = zoidc.ResponseMode(respMode)
	out.challenge = &zoidc.CodeChallenge{Challenge: challenge, Method: zoidc.CodeChallengeMethod(method)}
	if userID != nil {
		out.subject = userID.String()
	}
	if authTime != nil {
		out.authTime = *authTime
	}
	return &out, nil
}

// ClientAdapter adapts domain cliententity.Client to zitadel/oidc/v3 op.Client.
type ClientAdapter struct {
	c         cliententity.Client
	realmSlug string
}

// NewClientAdapter wraps cliententity.Client for zitadel/oidc/v3.
func NewClientAdapter(c cliententity.Client, realmSlug string) *ClientAdapter {
	return &ClientAdapter{c: c, realmSlug: realmSlug}
}

func (a *ClientAdapter) GetID() string                    { return a.c.ClientID }
func (a *ClientAdapter) RedirectURIs() []string           { return a.c.RedirectURIs }
func (a *ClientAdapter) PostLogoutRedirectURIs() []string { return a.c.PostLogoutRedirectURIs }
func (a *ClientAdapter) ApplicationType() op.ApplicationType {
	if a.c.ClientType == cliententity.TypePublic {
		return op.ApplicationTypeUserAgent
	}
	return op.ApplicationTypeWeb
}
func (a *ClientAdapter) AuthMethod() zoidc.AuthMethod {
	if a.c.ClientType == cliententity.TypePublic {
		return zoidc.AuthMethodNone
	}
	return zoidc.AuthMethodPrivateKeyJWT
}
func (a *ClientAdapter) ResponseTypes() []zoidc.ResponseType {
	return []zoidc.ResponseType{zoidc.ResponseTypeCode}
}
func (a *ClientAdapter) GrantTypes() []zoidc.GrantType {
	grants := []zoidc.GrantType{zoidc.GrantTypeCode}
	if a.c.Settings.RefreshTokensAllowed() {
		grants = append(grants, zoidc.GrantTypeRefreshToken)
	}
	if a.ServiceAccountPermissions() != nil {
		grants = append(grants, zoidc.GrantTypeClientCredentials)
	}
	return grants
}

// ServiceAccountPermissions returns the management permissions of the client's service account, or
// nil when it is not one. The token endpoint issues no token for an empty list.
func (a *ClientAdapter) ServiceAccountPermissions() []string {
	return slices.Clone(a.c.ServiceAccountPermissions())
}

// AccessTokenLifetime is the client's configured access token validity.
func (a *ClientAdapter) AccessTokenLifetime() time.Duration {
	return a.c.Settings.AccessTokenTTL()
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
	return a.c.Settings.IDTokenTTL()
}
func (a *ClientAdapter) DevMode() bool { return false }
func (a *ClientAdapter) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (a *ClientAdapter) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (a *ClientAdapter) IsScopeAllowed(scope string) bool {
	return a.c.ScopeAllowed(scope)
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
	responseType  zoidc.ResponseType
	responseMode  zoidc.ResponseMode
	challenge     *zoidc.CodeChallenge
	subject       string
	userSessionID *uuid.UUID
	authTime      time.Time
	amr           []string
	acr           string
	authenticated bool
	consented     bool
	dpopJKT       string
}

func (a *pgAuthRequest) GetID() string                          { return a.id }
func (a *pgAuthRequest) GetACR() string                         { return a.acr }
func (a *pgAuthRequest) GetAMR() []string                       { return a.amr }
func (a *pgAuthRequest) GetAudience() []string                  { return a.audiences }
func (a *pgAuthRequest) GetAuthTime() time.Time                 { return a.authTime }
func (a *pgAuthRequest) GetClientID() string                    { return a.clientID }
func (a *pgAuthRequest) GetCodeChallenge() *zoidc.CodeChallenge { return a.challenge }
func (a *pgAuthRequest) GetNonce() string                       { return a.nonce }
func (a *pgAuthRequest) GetRedirectURI() string                 { return a.redirectURI }
func (a *pgAuthRequest) GetResponseType() zoidc.ResponseType    { return a.responseType }
func (a *pgAuthRequest) GetResponseMode() zoidc.ResponseMode    { return a.responseMode }
func (a *pgAuthRequest) GetScopes() []string                    { return a.scopes }
func (a *pgAuthRequest) GetState() string                       { return a.state }
func (a *pgAuthRequest) GetSubject() string                     { return a.subject }
func (a *pgAuthRequest) Done() bool                             { return a.authenticated && a.consented }
func (a *pgAuthRequest) SessionID() *uuid.UUID                  { return a.userSessionID }
func (a *pgAuthRequest) DPoPJKT() string                        { return a.dpopJKT }

type ecdsaSigningKey struct {
	KeyID   string
	Alg     jose.SignatureAlgorithm
	PrivKey *ecdsa.PrivateKey
}

func (k *ecdsaSigningKey) SignatureAlgorithm() jose.SignatureAlgorithm { return k.Alg }
func (k *ecdsaSigningKey) Algorithm() jose.SignatureAlgorithm          { return k.Alg }
func (k *ecdsaSigningKey) ID() string                                  { return k.KeyID }
func (k *ecdsaSigningKey) Key() any                                    { return k.PrivKey }

type publicJWKAdapter struct {
	kid string
	alg jose.SignatureAlgorithm
	pub any
}

func (k *publicJWKAdapter) ID() string                         { return k.kid }
func (k *publicJWKAdapter) Algorithm() jose.SignatureAlgorithm { return k.alg }
func (k *publicJWKAdapter) Use() string                        { return "sig" }
func (k *publicJWKAdapter) Key() any                           { return k.pub }

func sha256Bytes(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

func generateRandomOpaque(bytesLen int) string {
	b := make([]byte, bytesLen)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
