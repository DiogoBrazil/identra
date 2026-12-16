package oidc

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// RealmRepository abstracts realm-scoped persistence required by the OIDC Storage adapter.
type RealmRepository interface {
	Health(ctx context.Context) error
	GetClient(ctx context.Context, realmID uuid.UUID, clientID string) (op.Client, error)
	ActiveSigningKey(ctx context.Context, realmID uuid.UUID) (op.SigningKey, error)
	RealmKeySet(ctx context.Context, realmID uuid.UUID) ([]op.Key, error)
	SignatureAlgorithms(ctx context.Context, realmID uuid.UUID) ([]jose.SignatureAlgorithm, error)
	CreateAuthRequest(ctx context.Context, realmID uuid.UUID, req *zoidc.AuthRequest, userID string) (op.AuthRequest, error)
	AuthRequestByID(ctx context.Context, realmID uuid.UUID, id string) (op.AuthRequest, error)
	SaveAuthCode(ctx context.Context, realmID uuid.UUID, requestID, code string) error
	ConsumeAuthRequestByCode(ctx context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error)
	DeleteAuthRequest(ctx context.Context, realmID uuid.UUID, id string) error
	CreateAccessToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest) (string, time.Time, error)
	RotateRefreshToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error)
	TokenRequestByRefreshToken(ctx context.Context, realmID uuid.UUID, refreshToken string) (op.RefreshTokenRequest, error)
	GetRefreshTokenInfo(ctx context.Context, realmID uuid.UUID, clientID, token string) (string, string, error)
	RevokeToken(ctx context.Context, realmID uuid.UUID, tokenOrID, userID, clientID string) *zoidc.Error
	TerminateSession(ctx context.Context, realmID uuid.UUID, userID, clientID string) error
	TerminateSessionFromRequest(ctx context.Context, realmID uuid.UUID, req *op.EndSessionRequest) (string, error)
	SetIntrospectionFromToken(ctx context.Context, realmID uuid.UUID, resp *zoidc.IntrospectionResponse, tokenID, subject, clientID string) error
	SetUserinfoFromToken(ctx context.Context, realmID uuid.UUID, userinfo *zoidc.UserInfo, tokenID, subject string) error
	SetUserinfoFromRequest(ctx context.Context, realmID uuid.UUID, userinfo *zoidc.UserInfo, subject, clientID string, scopes []string) error
	PrivateClaims(ctx context.Context, realmID uuid.UUID, subject, clientID string, scopes []string) (map[string]any, error)
}

// TransactionalGrantStore is optionally implemented by RealmRepository backends that support
// atomic SELECT ... FOR UPDATE code and refresh-token exchange inside an outbound.TxManager transaction.
type TransactionalGrantStore interface {
	LockPendingCode(ctx context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error)
	MarkCodeConsumed(ctx context.Context, realmID uuid.UUID, code string) error
	LockRefreshGrant(ctx context.Context, realmID uuid.UUID, token string) (op.RefreshTokenRequest, error)
}

type reusableRefreshGrant interface {
	IsRotated() bool
	RevokeReusedFamily(ctx context.Context) error
}

type dpopBoundRequest interface {
	DPoPJKT() string
}

type accessTokenBindingReader interface {
	GetAccessTokenDPoPJKT(ctx context.Context, realmID uuid.UUID, tokenID, subject string) (string, error)
}

// SessionBoundRequest is implemented by token requests tied to an SSO session.
type SessionBoundRequest interface {
	SessionID() *uuid.UUID
}

// Storage adapts RealmRepository to zitadel/oidc/v3's op.Storage interface,
// strictly scoping every operation to the RealmContext present in ctx.
type Storage struct {
	repo RealmRepository
}

// NewStorage creates a Storage adapter over repo.
func NewStorage(repo RealmRepository) *Storage {
	return &Storage{repo: repo}
}

func requireRealm(ctx context.Context) (oidcentity.RealmContext, error) {
	rc, ok := oidcentity.RealmFromContext(ctx)
	if !ok || rc.ID == uuid.Nil() {
		return oidcentity.RealmContext{}, zoidc.ErrServerError().WithDescription("missing realm context")
	}
	return rc, nil
}

func (s *Storage) Health(ctx context.Context) error {
	return s.repo.Health(ctx)
}

func (s *Storage) CreateAuthRequest(ctx context.Context, req *zoidc.AuthRequest, userID string) (op.AuthRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	if req.CodeChallenge == "" || req.CodeChallengeMethod != zoidc.CodeChallengeMethodS256 {
		return nil, zoidc.ErrInvalidRequest().WithDescription("PKCE with S256 code_challenge_method is required")
	}
	jkt, ok := oidcentity.DPoPJKTFromContext(ctx)
	if !ok || httpsec.ValidateDPoPJKT(jkt) != nil {
		return nil, zoidc.ErrInvalidRequest().WithDescription("valid dpop_jkt is required")
	}
	return s.repo.CreateAuthRequest(ctx, rc.ID, req, userID)
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.AuthRequestByID(ctx, rc.ID, id)
}

func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.ConsumeAuthRequestByCode(ctx, rc.ID, code)
}

func (s *Storage) SaveAuthCode(ctx context.Context, requestID, code string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	err = s.repo.SaveAuthCode(ctx, rc.ID, requestID, code)
	if errors.Is(err, oidcentity.ErrAuthorizationComplete) || errors.Is(err, oidcentity.ErrInvalidAuthorization) {
		// Do not redirect an already completed callback back to the RP.
		return zoidc.ErrInvalidRequestRedirectURI().WithDescription("Authorization already used or expired. Restart sign-in.")
	}
	return err
}

func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.DeleteAuthRequest(ctx, rc.ID, id)
}

func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	return s.repo.CreateAccessToken(ctx, rc.ID, req)
}

func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return s.repo.RotateRefreshToken(ctx, rc.ID, req, currentRefreshToken)
}

func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.TokenRequestByRefreshToken(ctx, rc.ID, refreshToken)
}

func (s *Storage) TerminateSession(ctx context.Context, userID, clientID string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.TerminateSession(ctx, rc.ID, userID, clientID)
}

func (s *Storage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", err
	}
	return s.repo.TerminateSessionFromRequest(ctx, rc.ID, req)
}

func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID, userID, clientID string) *zoidc.Error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return zoidc.ErrServerError().WithDescription("missing realm context")
	}
	return s.repo.RevokeToken(ctx, rc.ID, tokenOrTokenID, userID, clientID)
}

func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", "", err
	}
	return s.repo.GetRefreshTokenInfo(ctx, rc.ID, clientID, token)
}

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.ActiveSigningKey(ctx, rc.ID)
}

func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.SignatureAlgorithms(ctx, rc.ID)
}

func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.RealmKeySet(ctx, rc.ID)
}

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.GetClient(ctx, rc.ID, clientID)
}

func (s *Storage) AuthorizeClientIDSecret(context.Context, string, string) error {
	return errors.New("client secret authentication is disabled")
}

func (s *Storage) SetUserinfoFromScopes(context.Context, *zoidc.UserInfo, string, string, []string) error {
	return nil
}

func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *zoidc.UserInfo, request op.IDTokenRequest, scopes []string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	if err := s.repo.SetUserinfoFromRequest(ctx, rc.ID, userinfo, request.GetSubject(), request.GetClientID(), scopes); err != nil {
		return err
	}
	if bound, ok := request.(SessionBoundRequest); ok {
		if sid := bound.SessionID(); sid != nil {
			userinfo.AppendClaims("sid", sid.String())
		}
	}
	return nil
}

func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *zoidc.UserInfo, tokenID, subject, _ string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.SetUserinfoFromToken(ctx, rc.ID, userinfo, tokenID, subject)
}

func (s *Storage) SetIntrospectionFromToken(ctx context.Context, introspection *zoidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.SetIntrospectionFromToken(ctx, rc.ID, introspection, tokenID, subject, clientID)
}

func (s *Storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

func (s *Storage) GetPrivateClaimsFromRequest(ctx context.Context, request op.TokenRequest, _ []string) (map[string]any, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	clientID := ""
	if withClient, ok := request.(interface{ GetClientID() string }); ok {
		clientID = withClient.GetClientID()
	}
	if clientID == "" {
		return nil, nil
	}
	return s.repo.PrivateClaims(ctx, rc.ID, request.GetSubject(), clientID, request.GetScopes())
}

func (s *Storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("client key not found")
}

func (s *Storage) ValidateJWTProfileScopes(_ context.Context, _ string, scopes []string) ([]string, error) {
	return scopes, nil
}

// ECDSASigningKey implements both op.SigningKey (private) and op.Key (public only).
type ECDSASigningKey struct {
	KeyID   string
	Alg     jose.SignatureAlgorithm
	PrivKey *ecdsa.PrivateKey
}

func (k *ECDSASigningKey) SignatureAlgorithm() jose.SignatureAlgorithm { return k.Alg }
func (k *ECDSASigningKey) Algorithm() jose.SignatureAlgorithm          { return k.Alg }
func (k *ECDSASigningKey) ID() string                                  { return k.KeyID }
func (k *ECDSASigningKey) Key() any                                    { return k.PrivKey }

// PublicKeyOnly wraps an ECDSA public key for safe JWKS publication without private material.
type PublicKeyOnly struct {
	KeyID  string
	Alg    jose.SignatureAlgorithm
	PubKey *ecdsa.PublicKey
}

func (k *PublicKeyOnly) ID() string                         { return k.KeyID }
func (k *PublicKeyOnly) Algorithm() jose.SignatureAlgorithm { return k.Alg }
func (k *PublicKeyOnly) Use() string                        { return "sig" }
func (k *PublicKeyOnly) Key() any                           { return k.PubKey }
