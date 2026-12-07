package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// RealmContext identifies the resolved realm for the active HTTP request.
type RealmContext struct {
	ID     uuid.UUID
	Slug   string
	Issuer string
}

type realmCtxKey struct{}

// WithRealmContext attaches RealmContext to ctx.
func WithRealmContext(ctx context.Context, rc RealmContext) context.Context {
	return context.WithValue(ctx, realmCtxKey{}, rc)
}

// RealmFromContext retrieves RealmContext from ctx.
func RealmFromContext(ctx context.Context) (RealmContext, bool) {
	rc, ok := ctx.Value(realmCtxKey{}).(RealmContext)
	return rc, ok
}

// RealmRepository abstracts realm-scoped persistence required by the OIDC Storage adapter.
// Implementations backed by PostgreSQL must execute inside WithinRealmTx.
type RealmRepository interface {
	Health(ctx context.Context) error
	GetClient(ctx context.Context, realmID uuid.UUID, clientID string) (op.Client, error)
	VerifyClientSecret(ctx context.Context, realmID uuid.UUID, clientID, clientSecret string) error
	ActiveSigningKey(ctx context.Context, realmID uuid.UUID) (op.SigningKey, error)
	RealmKeySet(ctx context.Context, realmID uuid.UUID) ([]op.Key, error)
	SignatureAlgorithms(ctx context.Context, realmID uuid.UUID) ([]jose.SignatureAlgorithm, error)
	CreateAuthRequest(ctx context.Context, realmID uuid.UUID, req *oidc.AuthRequest, userID string) (op.AuthRequest, error)
	AuthRequestByID(ctx context.Context, realmID uuid.UUID, id string) (op.AuthRequest, error)
	SaveAuthCode(ctx context.Context, realmID uuid.UUID, requestID, code string) error
	ConsumeAuthRequestByCode(ctx context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error)
	DeleteAuthRequest(ctx context.Context, realmID uuid.UUID, id string) error
	CreateAccessToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest) (string, time.Time, error)
	RotateRefreshToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error)
	TokenRequestByRefreshToken(ctx context.Context, realmID uuid.UUID, refreshToken string) (op.RefreshTokenRequest, error)
	GetRefreshTokenInfo(ctx context.Context, realmID uuid.UUID, clientID, token string) (string, string, error)
	RevokeToken(ctx context.Context, realmID uuid.UUID, tokenOrID, userID, clientID string) *oidc.Error
	TerminateSession(ctx context.Context, realmID uuid.UUID, userID, clientID string) error
	TerminateSessionFromRequest(ctx context.Context, realmID uuid.UUID, req *op.EndSessionRequest) (string, error)
	SetIntrospectionFromToken(ctx context.Context, realmID uuid.UUID, resp *oidc.IntrospectionResponse, tokenID, subject, clientID string) error
	SetUserinfoFromToken(ctx context.Context, realmID uuid.UUID, userinfo *oidc.UserInfo, tokenID, subject string) error
	SetUserinfoFromRequest(ctx context.Context, realmID uuid.UUID, userinfo *oidc.UserInfo, subject, clientID string, scopes []string) error
	PrivateClaims(ctx context.Context, realmID uuid.UUID, subject, clientID string, scopes []string) (map[string]any, error)
}

// sessionBoundRequest is implemented by token requests tied to an SSO session.
type sessionBoundRequest interface {
	sessionID() *uuid.UUID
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

func requireRealm(ctx context.Context) (RealmContext, error) {
	rc, ok := RealmFromContext(ctx)
	if !ok || rc.ID == uuid.Nil {
		return RealmContext{}, oidc.ErrServerError().WithDescription("missing realm context")
	}
	return rc, nil
}

// Health verifies backend readiness.
func (s *Storage) Health(ctx context.Context) error {
	return s.repo.Health(ctx)
}

// CreateAuthRequest enforces mandatory PKCE S256 and persists a new authorization request.
func (s *Storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	if req.CodeChallenge == "" || req.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("PKCE with S256 code_challenge_method is required")
	}
	return s.repo.CreateAuthRequest(ctx, rc.ID, req, userID)
}

// AuthRequestByID retrieves a pending authorization request by ID.
func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.AuthRequestByID(ctx, rc.ID, id)
}

// AuthRequestByCode atomically consumes a single-use authorization code and returns its AuthRequest.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.ConsumeAuthRequestByCode(ctx, rc.ID, code)
}

// SaveAuthCode persists a newly issued authorization code bound to requestID.
func (s *Storage) SaveAuthCode(ctx context.Context, requestID, code string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.SaveAuthCode(ctx, rc.ID, requestID, code)
}

// DeleteAuthRequest removes a completed or expired authorization request.
func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.DeleteAuthRequest(ctx, rc.ID, id)
}

// CreateAccessToken records an issued access token ID and expiration.
func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	return s.repo.CreateAccessToken(ctx, rc.ID, req)
}

// CreateAccessAndRefreshTokens rotates refresh tokens atomically.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return s.repo.RotateRefreshToken(ctx, rc.ID, req, currentRefreshToken)
}

// TokenRequestByRefreshToken resolves an active refresh token.
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.TokenRequestByRefreshToken(ctx, rc.ID, refreshToken)
}

// TerminateSession ends the client/user session for the active realm.
func (s *Storage) TerminateSession(ctx context.Context, userID, clientID string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.TerminateSession(ctx, rc.ID, userID, clientID)
}

// TerminateSessionFromRequest implements op.CanTerminateSessionFromRequest for RP-Initiated & Back-Channel Logout.
func (s *Storage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", err
	}
	return s.repo.TerminateSessionFromRequest(ctx, rc.ID, req)
}

// RevokeToken revokes an access or refresh token within the active realm.
func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID, userID, clientID string) *oidc.Error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return oidc.ErrServerError().WithDescription("missing realm context")
	}
	return s.repo.RevokeToken(ctx, rc.ID, tokenOrTokenID, userID, clientID)
}

// GetRefreshTokenInfo inspects an opaque refresh token.
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return "", "", err
	}
	return s.repo.GetRefreshTokenInfo(ctx, rc.ID, clientID, token)
}

// SigningKey returns the realm's active signing key.
func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.ActiveSigningKey(ctx, rc.ID)
}

// SignatureAlgorithms returns the signature algorithms supported by the realm.
func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.SignatureAlgorithms(ctx, rc.ID)
}

// KeySet returns the public verification keys for the active realm.
func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.RealmKeySet(ctx, rc.ID)
}

// GetClientByClientID loads a client belonging exclusively to the active realm.
func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	rc, err := requireRealm(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.GetClient(ctx, rc.ID, clientID)
}

// AuthorizeClientIDSecret verifies confidential client credentials in the active realm.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.VerifyClientSecret(ctx, rc.ID, clientID, clientSecret)
}

// SetUserinfoFromScopes is deprecated by zitadel/oidc; SetUserinfoFromRequest is used instead.
func (s *Storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}

// SetUserinfoFromRequest populates the ID token's attribute claims and its session ID (sid),
// which RPs need to match back-channel logout tokens (OIDC Back-Channel Logout 1.0 §2.1).
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, request op.IDTokenRequest, scopes []string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	if err := s.repo.SetUserinfoFromRequest(ctx, rc.ID, userinfo, request.GetSubject(), request.GetClientID(), scopes); err != nil {
		return err
	}
	if bound, ok := request.(sessionBoundRequest); ok {
		if sid := bound.sessionID(); sid != nil {
			userinfo.AppendClaims("sid", sid.String())
		}
	}
	return nil
}

// SetUserinfoFromToken populates userinfo claims for the /userinfo endpoint.
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, _ string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.SetUserinfoFromToken(ctx, rc.ID, userinfo, tokenID, subject)
}

// SetIntrospectionFromToken verifies live token/session/user/client state during RFC 7662 introspection.
func (s *Storage) SetIntrospectionFromToken(ctx context.Context, introspection *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	rc, err := requireRealm(ctx)
	if err != nil {
		return err
	}
	return s.repo.SetIntrospectionFromToken(ctx, rc.ID, introspection, tokenID, subject, clientID)
}

// GetPrivateClaimsFromScopes is superseded by GetPrivateClaimsFromRequest, which sees every granted scope.
func (s *Storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

// GetPrivateClaimsFromRequest implements op.CanGetPrivateClaimsFromRequest: it returns the attribute
// claims configured for JWT access tokens. The scopes argument has the userinfo scopes (profile,
// email, ...) stripped by the library, so the request's full granted scopes are used instead.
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

// GetKeyByIDAndClientID resolves per-client public keys for private_key_jwt (Phase 5+).
func (s *Storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("client key not found")
}

// ValidateJWTProfileScopes validates scopes for JWT profile grants.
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

// MemoryPoCRepository is a thread-safe, multi-realm in-memory repository used to validate
// zitadel/oidc/v3 multi-realm isolation and atomic code consumption in tests.
type MemoryPoCRepository struct {
	mu           sync.Mutex
	clients      map[uuid.UUID]map[string]*MemoryClient
	keys         map[uuid.UUID]*ECDSASigningKey
	authRequests map[uuid.UUID]map[string]*MemoryAuthRequest
	codes        map[uuid.UUID]map[string]string
}

// MemoryClient implements op.Client for PoC and unit testing.
type MemoryClient struct {
	ID            string
	SecretHash    string
	Type          op.ApplicationType
	Auth          oidc.AuthMethod
	Redirects     []string
	PostLogouts   []string
	AllowedScopes []string
	LoginPath     string
}

func (c *MemoryClient) GetID() string                       { return c.ID }
func (c *MemoryClient) RedirectURIs() []string              { return c.Redirects }
func (c *MemoryClient) PostLogoutRedirectURIs() []string    { return c.PostLogouts }
func (c *MemoryClient) ApplicationType() op.ApplicationType { return c.Type }
func (c *MemoryClient) AuthMethod() oidc.AuthMethod         { return c.Auth }
func (c *MemoryClient) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (c *MemoryClient) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
}
func (c *MemoryClient) LoginURL(id string) string           { return c.LoginPath + "?authRequestID=" + id }
func (c *MemoryClient) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }
func (c *MemoryClient) IDTokenLifetime() time.Duration      { return 5 * time.Minute }
func (c *MemoryClient) DevMode() bool                       { return false }
func (c *MemoryClient) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c *MemoryClient) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c *MemoryClient) IsScopeAllowed(scope string) bool {
	return slices.Contains(c.AllowedScopes, scope)
}
func (c *MemoryClient) IDTokenUserinfoClaimsAssertion() bool { return false }
func (c *MemoryClient) ClockSkew() time.Duration             { return 0 }

// MemoryAuthRequest implements op.AuthRequest for the PoC.
type MemoryAuthRequest struct {
	ID            string
	ClientID      string
	RedirectURI   string
	State         string
	Nonce         string
	Scopes        []string
	ResponseType  oidc.ResponseType
	ResponseMode  oidc.ResponseMode
	Challenge     *oidc.CodeChallenge
	Subject       string
	AuthTime      time.Time
	Authenticated bool
}

func (a *MemoryAuthRequest) GetID() string                         { return a.ID }
func (a *MemoryAuthRequest) GetACR() string                        { return "" }
func (a *MemoryAuthRequest) GetAMR() []string                      { return []string{"pwd"} }
func (a *MemoryAuthRequest) GetAudience() []string                 { return []string{a.ClientID} }
func (a *MemoryAuthRequest) GetAuthTime() time.Time                { return a.AuthTime }
func (a *MemoryAuthRequest) GetClientID() string                   { return a.ClientID }
func (a *MemoryAuthRequest) GetCodeChallenge() *oidc.CodeChallenge { return a.Challenge }
func (a *MemoryAuthRequest) GetNonce() string                      { return a.Nonce }
func (a *MemoryAuthRequest) GetRedirectURI() string                { return a.RedirectURI }
func (a *MemoryAuthRequest) GetResponseType() oidc.ResponseType    { return a.ResponseType }
func (a *MemoryAuthRequest) GetResponseMode() oidc.ResponseMode    { return a.ResponseMode }
func (a *MemoryAuthRequest) GetScopes() []string                   { return a.Scopes }
func (a *MemoryAuthRequest) GetState() string                      { return a.State }
func (a *MemoryAuthRequest) GetSubject() string                    { return a.Subject }
func (a *MemoryAuthRequest) Done() bool                            { return a.Authenticated }

// NewMemoryPoCRepository constructs an empty in-memory repository for testing.
func NewMemoryPoCRepository() *MemoryPoCRepository {
	return &MemoryPoCRepository{
		clients:      make(map[uuid.UUID]map[string]*MemoryClient),
		keys:         make(map[uuid.UUID]*ECDSASigningKey),
		authRequests: make(map[uuid.UUID]map[string]*MemoryAuthRequest),
		codes:        make(map[uuid.UUID]map[string]string),
	}
}

// RegisterRealmKey registers a signing key for a realm.
func (r *MemoryPoCRepository) RegisterRealmKey(realmID uuid.UUID, key *ECDSASigningKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[realmID] = key
}

// RegisterClient registers a client under a specific realm.
func (r *MemoryPoCRepository) RegisterClient(realmID uuid.UUID, client *MemoryClient) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clients[realmID] == nil {
		r.clients[realmID] = make(map[string]*MemoryClient)
	}
	r.clients[realmID][client.ID] = client
}

// CompleteAuthRequest marks an auth request as authenticated for a subject.
func (r *MemoryPoCRepository) CompleteAuthRequest(realmID uuid.UUID, requestID, subject string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	reqs := r.authRequests[realmID]
	if reqs == nil || reqs[requestID] == nil {
		return errors.New("auth request not found")
	}
	reqs[requestID].Subject = subject
	reqs[requestID].AuthTime = time.Now().UTC()
	reqs[requestID].Authenticated = true
	return nil
}

func (r *MemoryPoCRepository) Health(context.Context) error { return nil }

func (r *MemoryPoCRepository) GetClient(_ context.Context, realmID uuid.UUID, clientID string) (op.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clients[realmID] == nil || r.clients[realmID][clientID] == nil {
		return nil, errors.New("client not found")
	}
	return r.clients[realmID][clientID], nil
}

func (r *MemoryPoCRepository) VerifyClientSecret(_ context.Context, realmID uuid.UUID, clientID, clientSecret string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.clients[realmID][clientID]
	if c == nil || c.SecretHash != hashSecret(clientSecret) {
		return errors.New("invalid client credentials")
	}
	return nil
}

func (r *MemoryPoCRepository) ActiveSigningKey(_ context.Context, realmID uuid.UUID) (op.SigningKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := r.keys[realmID]
	if k == nil {
		return nil, fmt.Errorf("no signing key for realm %s", realmID)
	}
	return k, nil
}

func (r *MemoryPoCRepository) RealmKeySet(_ context.Context, realmID uuid.UUID) ([]op.Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := r.keys[realmID]
	if k == nil {
		return nil, nil
	}
	return []op.Key{&PublicKeyOnly{
		KeyID:  k.KeyID,
		Alg:    k.Alg,
		PubKey: &k.PrivKey.PublicKey,
	}}, nil
}

func (r *MemoryPoCRepository) SignatureAlgorithms(_ context.Context, realmID uuid.UUID) ([]jose.SignatureAlgorithm, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if k := r.keys[realmID]; k != nil {
		return []jose.SignatureAlgorithm{k.Alg}, nil
	}
	return []jose.SignatureAlgorithm{jose.ES256}, nil
}

func (r *MemoryPoCRepository) CreateAuthRequest(_ context.Context, realmID uuid.UUID, req *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.authRequests[realmID] == nil {
		r.authRequests[realmID] = make(map[string]*MemoryAuthRequest)
	}
	id := uuid.NewString()
	ar := &MemoryAuthRequest{
		ID:           id,
		ClientID:     req.ClientID,
		RedirectURI:  req.RedirectURI,
		State:        req.State,
		Nonce:        req.Nonce,
		Scopes:       slices.Clone(req.Scopes),
		ResponseType: req.ResponseType,
		ResponseMode: req.ResponseMode,
		Challenge: &oidc.CodeChallenge{
			Challenge: req.CodeChallenge,
			Method:    req.CodeChallengeMethod,
		},
		Subject: userID,
	}
	r.authRequests[realmID][id] = ar
	return ar, nil
}

func (r *MemoryPoCRepository) AuthRequestByID(_ context.Context, realmID uuid.UUID, id string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.authRequests[realmID] == nil || r.authRequests[realmID][id] == nil {
		return nil, errors.New("auth request not found")
	}
	return r.authRequests[realmID][id], nil
}

func (r *MemoryPoCRepository) SaveAuthCode(_ context.Context, realmID uuid.UUID, requestID, code string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.codes[realmID] == nil {
		r.codes[realmID] = make(map[string]string)
	}
	r.codes[realmID][code] = requestID
	return nil
}

// ConsumeAuthRequestByCode atomically removes the authorization code on first lookup,
// guaranteeing single-use even under concurrent /token requests.
func (r *MemoryPoCRepository) ConsumeAuthRequestByCode(_ context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	realmCodes := r.codes[realmID]
	if realmCodes == nil {
		return nil, errors.New("invalid code")
	}
	reqID, ok := realmCodes[code]
	if !ok {
		return nil, errors.New("code not found or already consumed")
	}
	delete(realmCodes, code)
	ar := r.authRequests[realmID][reqID]
	if ar == nil {
		return nil, errors.New("auth request not found")
	}
	return ar, nil
}

func (r *MemoryPoCRepository) DeleteAuthRequest(_ context.Context, realmID uuid.UUID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.authRequests[realmID] != nil {
		delete(r.authRequests[realmID], id)
	}
	return nil
}

func (r *MemoryPoCRepository) CreateAccessToken(_ context.Context, _ uuid.UUID, _ op.TokenRequest) (string, time.Time, error) {
	return uuid.NewString(), time.Now().UTC().Add(5 * time.Minute), nil
}

func (r *MemoryPoCRepository) RotateRefreshToken(context.Context, uuid.UUID, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, errors.New("refresh token rotation implemented in Phase 6")
}

func (r *MemoryPoCRepository) TokenRequestByRefreshToken(context.Context, uuid.UUID, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}

func (r *MemoryPoCRepository) RevokeToken(context.Context, uuid.UUID, string, string, string) *oidc.Error {
	return nil
}

func (r *MemoryPoCRepository) GetRefreshTokenInfo(context.Context, uuid.UUID, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}

func (r *MemoryPoCRepository) TerminateSession(context.Context, uuid.UUID, string, string) error {
	return nil
}

func (r *MemoryPoCRepository) TerminateSessionFromRequest(_ context.Context, _ uuid.UUID, req *op.EndSessionRequest) (string, error) {
	return req.RedirectURI, nil
}

func (r *MemoryPoCRepository) SetIntrospectionFromToken(_ context.Context, _ uuid.UUID, resp *oidc.IntrospectionResponse, _, subject, clientID string) error {
	resp.Subject = subject
	resp.ClientID = clientID
	return nil
}

func (r *MemoryPoCRepository) SetUserinfoFromToken(_ context.Context, _ uuid.UUID, userinfo *oidc.UserInfo, _, subject string) error {
	userinfo.Subject = subject
	return nil
}

func (r *MemoryPoCRepository) PrivateClaims(context.Context, uuid.UUID, string, string, []string) (map[string]any, error) {
	return nil, nil
}

func (r *MemoryPoCRepository) SetUserinfoFromRequest(_ context.Context, _ uuid.UUID, userinfo *oidc.UserInfo, subject, _ string, _ []string) error {
	userinfo.Subject = subject
	return nil
}

// HashClientSecret returns a deterministic base64 SHA-256 hash for PoC testing.
func HashClientSecret(secret string) string {
	return hashSecret(secret)
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var (
	_ op.CanGetPrivateClaimsFromRequest = (*Storage)(nil)
	_ op.CanSetUserinfoFromRequest      = (*Storage)(nil)
)
