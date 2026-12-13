package fakes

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
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// ECDSASigningKey implements op.SigningKey for in-memory OIDC testing.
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
	accessTokens map[uuid.UUID]map[string]string
	origins      map[uuid.UUID][]string
}

// MemoryClient implements op.Client for PoC and unit testing.
type MemoryClient struct {
	ID            string
	SecretHash    string
	Type          op.ApplicationType
	Auth          zoidc.AuthMethod
	Redirects     []string
	PostLogouts   []string
	AllowedScopes []string
	LoginPath     string
	// Permissions, when non-empty, makes the client a service account (client_credentials).
	Permissions []string
}

// ServiceAccountPermissions returns the service account permissions, or nil.
func (c *MemoryClient) ServiceAccountPermissions() []string {
	if len(c.Permissions) == 0 {
		return nil
	}
	return c.Permissions
}

// AccessTokenLifetime is the access token validity of the client.
func (c *MemoryClient) AccessTokenLifetime() time.Duration { return 5 * time.Minute }

func (c *MemoryClient) GetID() string                       { return c.ID }
func (c *MemoryClient) RedirectURIs() []string              { return c.Redirects }
func (c *MemoryClient) PostLogoutRedirectURIs() []string    { return c.PostLogouts }
func (c *MemoryClient) ApplicationType() op.ApplicationType { return c.Type }
func (c *MemoryClient) AuthMethod() zoidc.AuthMethod        { return c.Auth }
func (c *MemoryClient) ResponseTypes() []zoidc.ResponseType {
	return []zoidc.ResponseType{zoidc.ResponseTypeCode}
}
func (c *MemoryClient) GrantTypes() []zoidc.GrantType {
	return []zoidc.GrantType{zoidc.GrantTypeCode, zoidc.GrantTypeRefreshToken}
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
	ResponseType  zoidc.ResponseType
	ResponseMode  zoidc.ResponseMode
	Challenge     *zoidc.CodeChallenge
	Subject       string
	AuthTime      time.Time
	Authenticated bool
	DpopJKT       string
}

func (a *MemoryAuthRequest) GetID() string                          { return a.ID }
func (a *MemoryAuthRequest) GetACR() string                         { return "" }
func (a *MemoryAuthRequest) GetAMR() []string                       { return []string{"pwd"} }
func (a *MemoryAuthRequest) GetAudience() []string                  { return []string{a.ClientID} }
func (a *MemoryAuthRequest) GetAuthTime() time.Time                 { return a.AuthTime }
func (a *MemoryAuthRequest) GetClientID() string                    { return a.ClientID }
func (a *MemoryAuthRequest) GetCodeChallenge() *zoidc.CodeChallenge { return a.Challenge }
func (a *MemoryAuthRequest) GetNonce() string                       { return a.Nonce }
func (a *MemoryAuthRequest) GetRedirectURI() string                 { return a.RedirectURI }
func (a *MemoryAuthRequest) GetResponseType() zoidc.ResponseType    { return a.ResponseType }
func (a *MemoryAuthRequest) GetResponseMode() zoidc.ResponseMode    { return a.ResponseMode }
func (a *MemoryAuthRequest) GetScopes() []string                    { return a.Scopes }
func (a *MemoryAuthRequest) GetState() string                       { return a.State }
func (a *MemoryAuthRequest) GetSubject() string                     { return a.Subject }
func (a *MemoryAuthRequest) Done() bool                             { return a.Authenticated }
func (a *MemoryAuthRequest) DPoPJKT() string                        { return a.DpopJKT }

// NewMemoryPoCRepository constructs an empty in-memory repository for testing.
func NewMemoryPoCRepository() *MemoryPoCRepository {
	return &MemoryPoCRepository{
		clients:      make(map[uuid.UUID]map[string]*MemoryClient),
		keys:         make(map[uuid.UUID]*ECDSASigningKey),
		authRequests: make(map[uuid.UUID]map[string]*MemoryAuthRequest),
		codes:        make(map[uuid.UUID]map[string]string),
		accessTokens: make(map[uuid.UUID]map[string]string),
		origins:      make(map[uuid.UUID][]string),
	}
}

// RegisterAllowedOrigin records a browser origin that some client of the realm allows.
func (r *MemoryPoCRepository) RegisterAllowedOrigin(realmID uuid.UUID, origin string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.origins[realmID] = append(r.origins[realmID], origin)
}

// RealmAllowsOrigin reports whether a client of the realm lists origin in its allowed origins.
func (r *MemoryPoCRepository) RealmAllowsOrigin(_ context.Context, realmID uuid.UUID, origin string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.origins[realmID], origin), nil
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

func (r *MemoryPoCRepository) CreateAuthRequest(ctx context.Context, realmID uuid.UUID, req *zoidc.AuthRequest, userID string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.authRequests[realmID] == nil {
		r.authRequests[realmID] = make(map[string]*MemoryAuthRequest)
	}
	jkt, _ := oidcentity.DPoPJKTFromContext(ctx)
	id := uuid.NewV7().String()
	ar := &MemoryAuthRequest{
		ID:           id,
		ClientID:     req.ClientID,
		RedirectURI:  req.RedirectURI,
		State:        req.State,
		Nonce:        req.Nonce,
		Scopes:       slices.Clone(req.Scopes),
		ResponseType: req.ResponseType,
		ResponseMode: req.ResponseMode,
		Challenge: &zoidc.CodeChallenge{
			Challenge: req.CodeChallenge,
			Method:    req.CodeChallengeMethod,
		},
		Subject: userID,
		DpopJKT: jkt,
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

// LockPendingCode implements TransactionalGrantStore for in-memory tests.
func (r *MemoryPoCRepository) LockPendingCode(_ context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error) {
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
	ar := r.authRequests[realmID][reqID]
	if ar == nil {
		return nil, errors.New("auth request not found")
	}
	return ar, nil
}

// MarkCodeConsumed implements TransactionalGrantStore for in-memory tests.
func (r *MemoryPoCRepository) MarkCodeConsumed(_ context.Context, realmID uuid.UUID, code string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.codes[realmID] == nil {
		return errors.New("invalid code")
	}
	if _, ok := r.codes[realmID][code]; !ok {
		return errors.New("code already consumed")
	}
	delete(r.codes[realmID], code)
	return nil
}

// LockRefreshGrant implements TransactionalGrantStore for in-memory tests.
func (r *MemoryPoCRepository) LockRefreshGrant(context.Context, uuid.UUID, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}

func (r *MemoryPoCRepository) DeleteAuthRequest(_ context.Context, realmID uuid.UUID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.authRequests[realmID] != nil {
		delete(r.authRequests[realmID], id)
	}
	return nil
}

func (r *MemoryPoCRepository) CreateAccessToken(ctx context.Context, realmID uuid.UUID, _ op.TokenRequest) (string, time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := uuid.NewV7().String()
	if r.accessTokens[realmID] == nil {
		r.accessTokens[realmID] = make(map[string]string)
	}
	jkt, _ := oidcentity.DPoPJKTFromContext(ctx)
	r.accessTokens[realmID][id] = jkt
	return id, time.Now().UTC().Add(5 * time.Minute), nil
}

func (r *MemoryPoCRepository) RotateRefreshToken(context.Context, uuid.UUID, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, errors.New("refresh token rotation not implemented in memory PoC")
}

func (r *MemoryPoCRepository) TokenRequestByRefreshToken(context.Context, uuid.UUID, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}

func (r *MemoryPoCRepository) RevokeToken(context.Context, uuid.UUID, string, string, string) *zoidc.Error {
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

func (r *MemoryPoCRepository) SetIntrospectionFromToken(_ context.Context, realmID uuid.UUID, resp *zoidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	resp.Subject = subject
	resp.ClientID = clientID
	resp.TokenType = "DPoP"
	if jkt := r.accessTokens[realmID][tokenID]; jkt != "" {
		resp.Claims = map[string]any{"cnf": map[string]string{"jkt": jkt}}
	}
	return nil
}

func (r *MemoryPoCRepository) GetAccessTokenDPoPJKT(_ context.Context, realmID uuid.UUID, tokenID, _ string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	jkt, ok := r.accessTokens[realmID][tokenID]
	if !ok || jkt == "" {
		return "", errors.New("access token inactive or unbound")
	}
	return jkt, nil
}

func (r *MemoryPoCRepository) SetUserinfoFromToken(_ context.Context, _ uuid.UUID, userinfo *zoidc.UserInfo, _, subject string) error {
	userinfo.Subject = subject
	return nil
}

func (r *MemoryPoCRepository) PrivateClaims(context.Context, uuid.UUID, string, string, []string) (map[string]any, error) {
	return nil, nil
}

func (r *MemoryPoCRepository) SetUserinfoFromRequest(_ context.Context, _ uuid.UUID, userinfo *zoidc.UserInfo, subject, _ string, _ []string) error {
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
