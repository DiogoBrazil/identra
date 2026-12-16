package oidc_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	inboundhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http"
	authhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http/auth"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	idoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	outcrypto "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	authusecase "github.com/DiogoBrazil/identra/internal/application/usecase/auth"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type ssoHarness struct {
	mu           sync.Mutex
	realms       map[string]realmentity.Realm
	keys         map[uuid.UUID]*idoidc.ECDSASigningKey
	clients      map[uuid.UUID]map[string]cliententity.Client
	schemas      map[uuid.UUID][]identityentity.SchemaVersion
	users        map[uuid.UUID]map[uuid.UUID]identityentity.User
	uniques      map[uuid.UUID]map[uuid.UUID][]identityentity.UniqueAttributeEntry
	creds        map[uuid.UUID]map[uuid.UUID]string
	sessions     map[uuid.UUID]map[uuid.UUID]authentity.Session
	authReqs     map[uuid.UUID]map[string]*ssoAuthReq
	codes        map[uuid.UUID]map[string]string
	consents     map[uuid.UUID]map[string][]string // key: userID:clientRefID
	accessTokens map[uuid.UUID]map[string]ssoTokenMeta
}

type ssoTokenMeta struct {
	clientRefID uuid.UUID
	scopes      []string
	dpopJKT     string
}

type ssoAuthReq struct {
	id            string
	clientRefID   uuid.UUID
	clientID      string
	clientName    string
	audiences     []string
	redirectURI   string
	state         string
	nonce         string
	scopes        []string
	prompt        []string
	maxAge        *int
	requireCons   bool
	responseType  zoidc.ResponseType
	responseMode  zoidc.ResponseMode
	challenge     *zoidc.CodeChallenge
	userID        uuid.UUID
	userSessionID uuid.UUID
	authTime      time.Time
	amr           []string
	acr           string
	authenticated bool
	consented     bool
	createdAt     time.Time
	dpopJKT       string
}

func (a *ssoAuthReq) GetID() string                          { return a.id }
func (a *ssoAuthReq) GetACR() string                         { return a.acr }
func (a *ssoAuthReq) GetAMR() []string                       { return a.amr }
func (a *ssoAuthReq) GetAudience() []string                  { return a.audiences }
func (a *ssoAuthReq) GetAuthTime() time.Time                 { return a.authTime }
func (a *ssoAuthReq) GetClientID() string                    { return a.clientID }
func (a *ssoAuthReq) GetCodeChallenge() *zoidc.CodeChallenge { return a.challenge }
func (a *ssoAuthReq) GetNonce() string                       { return a.nonce }
func (a *ssoAuthReq) GetRedirectURI() string                 { return a.redirectURI }
func (a *ssoAuthReq) GetResponseType() zoidc.ResponseType    { return a.responseType }
func (a *ssoAuthReq) GetResponseMode() zoidc.ResponseMode    { return a.responseMode }
func (a *ssoAuthReq) GetScopes() []string                    { return a.scopes }
func (a *ssoAuthReq) GetState() string                       { return a.state }
func (a *ssoAuthReq) GetSubject() string                     { return a.userID.String() }
func (a *ssoAuthReq) Done() bool                             { return a.authenticated && a.consented }
func (a *ssoAuthReq) DPoPJKT() string                        { return a.dpopJKT }

func newSSOHarness() *ssoHarness {
	return &ssoHarness{
		realms:       make(map[string]realmentity.Realm),
		keys:         make(map[uuid.UUID]*idoidc.ECDSASigningKey),
		clients:      make(map[uuid.UUID]map[string]cliententity.Client),
		schemas:      make(map[uuid.UUID][]identityentity.SchemaVersion),
		users:        make(map[uuid.UUID]map[uuid.UUID]identityentity.User),
		uniques:      make(map[uuid.UUID]map[uuid.UUID][]identityentity.UniqueAttributeEntry),
		creds:        make(map[uuid.UUID]map[uuid.UUID]string),
		sessions:     make(map[uuid.UUID]map[uuid.UUID]authentity.Session),
		authReqs:     make(map[uuid.UUID]map[string]*ssoAuthReq),
		codes:        make(map[uuid.UUID]map[string]string),
		consents:     make(map[uuid.UUID]map[string][]string),
		accessTokens: make(map[uuid.UUID]map[string]ssoTokenMeta),
	}
}

// RealmReader + RealmLookup
func (h *ssoHarness) GetBySlug(_ context.Context, slug string) (realmentity.Realm, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	rl, ok := h.realms[slug]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	return rl, nil
}
func (h *ssoHarness) GetActiveBySlug(ctx context.Context, slug string) (oidcentity.RealmInfo, error) {
	rl, err := h.GetBySlug(ctx, slug)
	if err != nil {
		return oidcentity.RealmInfo{}, err
	}
	return oidcentity.RealmInfo{ID: rl.ID, Slug: rl.Slug}, nil
}

// IdentityRepository subset
func (h *ssoHarness) CreateSchemaDraft(_ context.Context, realmID uuid.UUID, def identityentity.SchemaDefinition, js json.RawMessage) (identityentity.SchemaVersion, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	sv := identityentity.SchemaVersion{ID: uuid.NewV7(), RealmID: realmID, VersionNumber: len(h.schemas[realmID]) + 1, Status: identityentity.SchemaStatusDraft, Definition: def, JSONSchema: js}
	h.schemas[realmID] = append(h.schemas[realmID], sv)
	return sv, nil
}
func (h *ssoHarness) GetPublishedSchema(_ context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sv := range h.schemas[realmID] {
		if sv.Status == identityentity.SchemaStatusPublished {
			return sv, nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotPublished
}
func (h *ssoHarness) GetSchemaVersion(_ context.Context, realmID uuid.UUID, ver int) (identityentity.SchemaVersion, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sv := range h.schemas[realmID] {
		if sv.VersionNumber == ver {
			return sv, nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotFound
}
func (h *ssoHarness) CountUsers(_ context.Context, realmID uuid.UUID) (int64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return int64(len(h.users[realmID])), nil
}
func (h *ssoHarness) PublishSchema(_ context.Context, realmID uuid.UUID, ver int, _ int, _ outbound.UniqueReindexer) (identityentity.SchemaVersion, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.schemas[realmID] {
		if h.schemas[realmID][i].VersionNumber == ver {
			h.schemas[realmID][i].Status = identityentity.SchemaStatusPublished
			return h.schemas[realmID][i], nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotFound
}
func (h *ssoHarness) CreateUser(_ context.Context, realmID uuid.UUID, user identityentity.User, entries []identityentity.UniqueAttributeEntry, pwHash string) (identityentity.User, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.users[realmID] == nil {
		h.users[realmID] = make(map[uuid.UUID]identityentity.User)
		h.uniques[realmID] = make(map[uuid.UUID][]identityentity.UniqueAttributeEntry)
		h.creds[realmID] = make(map[uuid.UUID]string)
	}
	user.Attributes = maps.Clone(user.Attributes)
	h.users[realmID][user.ID] = user
	h.uniques[realmID][user.ID] = slices.Clone(entries)
	if pwHash != "" {
		h.creds[realmID][user.ID] = pwHash
	}
	return user, nil
}
func (h *ssoHarness) GetUserByID(_ context.Context, realmID, userID uuid.UUID) (identityentity.User, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	u, ok := h.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	u.Attributes = maps.Clone(u.Attributes)
	return u, nil
}
func (h *ssoHarness) ListUsers(context.Context, uuid.UUID, int, int) ([]identityentity.User, error) {
	return nil, nil
}
func (h *ssoHarness) UpdateUser(context.Context, uuid.UUID, uuid.UUID, int, map[string]any, int, []identityentity.UniqueAttributeEntry) (identityentity.User, error) {
	return identityentity.User{}, nil
}
func (h *ssoHarness) DisableUser(context.Context, uuid.UUID, uuid.UUID, int) (identityentity.User, error) {
	return identityentity.User{}, nil
}
func (h *ssoHarness) DeleteUser(context.Context, uuid.UUID, uuid.UUID, int) error {
	return nil
}
func (h *ssoHarness) FindByLoginIdentifier(_ context.Context, realmID uuid.UUID, _ int, candidates []outbound.LoginCandidate) (identityentity.User, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for uid, entries := range h.uniques[realmID] {
		for _, e := range entries {
			if e.IsLoginIdentifier && slices.Contains(candidates, outbound.LoginCandidate{AttributeID: e.AttributeID, Value: e.NormalizedValue}) {
				u := h.users[realmID][uid]
				u.Attributes = maps.Clone(u.Attributes)
				return u, nil
			}
		}
	}
	return identityentity.User{}, identityentity.ErrUserNotFound
}
func (h *ssoHarness) SetEmailVerified(_ context.Context, realmID, userID uuid.UUID, verified bool) (identityentity.User, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	u, ok := h.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	u.EmailVerifiedAt = nil
	if verified {
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}
	h.users[realmID][userID] = u
	return u, nil
}

// AuthRepository
func (h *ssoHarness) GetPasswordCredential(_ context.Context, realmID, userID uuid.UUID) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	pw, ok := h.creds[realmID][userID]
	if !ok {
		return "", authentity.ErrInvalidCredentials
	}
	return pw, nil
}
func (h *ssoHarness) UpdatePasswordCredential(context.Context, uuid.UUID, uuid.UUID, string, string) error {
	return nil
}
func (h *ssoHarness) CreateSession(_ context.Context, realmID uuid.UUID, s authentity.Session, verifiedHash, rehash string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if verifiedHash != "" && h.creds[realmID][s.UserID] != verifiedHash {
		return authentity.ErrInvalidCredentials
	}
	if rehash != "" {
		h.creds[realmID][s.UserID] = rehash
	}
	if h.sessions[realmID] == nil {
		h.sessions[realmID] = make(map[uuid.UUID]authentity.Session)
	}
	h.sessions[realmID][s.ID] = s
	return nil
}
func (h *ssoHarness) GetSessionByTokenHash(_ context.Context, realmID uuid.UUID, tokenHash []byte) (authentity.Session, identityentity.User, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range h.sessions[realmID] {
		if slices.Equal(s.SessionTokenHash, tokenHash) {
			u := h.users[realmID][s.UserID]
			u.Attributes = maps.Clone(u.Attributes)
			return s, u, nil
		}
	}
	return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
}
func (h *ssoHarness) TouchSession(context.Context, uuid.UUID, uuid.UUID, time.Time) error { return nil }
func (h *ssoHarness) ListUserSessions(context.Context, uuid.UUID, uuid.UUID) ([]authentity.Session, error) {
	return nil, nil
}
func (h *ssoHarness) RevokeSession(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) ([]authentity.LogoutTarget, error) {
	return nil, nil
}
func (h *ssoHarness) ChangePassword(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, string, string) ([]authentity.LogoutTarget, error) {
	return nil, nil
}
func (h *ssoHarness) RevokeAllUserSessions(context.Context, uuid.UUID, uuid.UUID) ([]authentity.LogoutTarget, error) {
	return nil, nil
}
func (h *ssoHarness) DeleteUserAccount(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, string) ([]authentity.LogoutTarget, error) {
	return nil, nil
}

// ClientRepository
func (h *ssoHarness) Create(_ context.Context, c cliententity.Client) (cliententity.Client, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[c.RealmID] == nil {
		h.clients[c.RealmID] = make(map[string]cliententity.Client)
	}
	h.clients[c.RealmID][c.ClientID] = c
	return c, nil
}
func (h *ssoHarness) GetByID(_ context.Context, realmID, id uuid.UUID) (cliententity.Client, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.clients[realmID] {
		if c.ID == id {
			return c, nil
		}
	}
	return cliententity.Client{}, cliententity.ErrClientNotFound
}
func (h *ssoHarness) GetByClientID(_ context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.clients[realmID][clientID]
	if !ok {
		return cliententity.Client{}, cliententity.ErrClientNotFound
	}
	return c, nil
}
func (h *ssoHarness) List(context.Context, uuid.UUID, int, int) ([]cliententity.Client, error) {
	return nil, nil
}
func (h *ssoHarness) Update(context.Context, uuid.UUID, outbound.ClientUpdateParams) (cliententity.Client, error) {
	return cliententity.Client{}, nil
}
func (h *ssoHarness) Disable(context.Context, uuid.UUID, uuid.UUID, int) (cliententity.Client, error) {
	return cliententity.Client{}, nil
}
func (h *ssoHarness) Delete(context.Context, uuid.UUID, uuid.UUID, int) error {
	return nil
}

// OIDC RealmRepository + AuthFlowStore
func (h *ssoHarness) Health(context.Context) error { return nil }
func (h *ssoHarness) GetClient(ctx context.Context, realmID uuid.UUID, clientID string) (op.Client, error) {
	c, err := h.GetByClientID(ctx, realmID, clientID)
	if err != nil {
		return nil, err
	}
	rc, _ := oidcentity.RealmFromContext(ctx)
	return postgres.NewClientAdapter(c, rc.Slug), nil
}
func (h *ssoHarness) ActiveSigningKey(_ context.Context, realmID uuid.UUID) (op.SigningKey, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.keys[realmID], nil
}
func (h *ssoHarness) RealmKeySet(_ context.Context, realmID uuid.UUID) ([]op.Key, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.keys[realmID]
	return []op.Key{&idoidc.PublicKeyOnly{KeyID: k.KeyID, Alg: k.Alg, PubKey: &k.PrivKey.PublicKey}}, nil
}
func (h *ssoHarness) SignatureAlgorithms(context.Context, uuid.UUID) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.ES256}, nil
}
func (h *ssoHarness) CreateAuthRequest(ctx context.Context, realmID uuid.UUID, req *zoidc.AuthRequest, _ string) (op.AuthRequest, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.clients[realmID][req.ClientID]
	if h.authReqs[realmID] == nil {
		h.authReqs[realmID] = make(map[string]*ssoAuthReq)
	}
	var maxAge *int
	if req.MaxAge != nil {
		v := int(*req.MaxAge)
		maxAge = &v
	}
	ar := &ssoAuthReq{
		id:           uuid.NewV7().String(),
		clientRefID:  c.ID,
		clientID:     c.ClientID,
		clientName:   c.Name,
		audiences:    []string{c.ClientID},
		redirectURI:  req.RedirectURI,
		state:        req.State,
		nonce:        req.Nonce,
		scopes:       slices.Clone(req.Scopes),
		prompt:       slices.Clone(req.Prompt),
		maxAge:       maxAge,
		requireCons:  c.Settings.RequireConsent,
		responseType: req.ResponseType,
		responseMode: req.ResponseMode,
		challenge:    &zoidc.CodeChallenge{Challenge: req.CodeChallenge, Method: req.CodeChallengeMethod},
		createdAt:    time.Now().UTC(),
		dpopJKT:      func() string { j, _ := oidcentity.DPoPJKTFromContext(ctx); return j }(),
	}
	h.authReqs[realmID][ar.id] = ar
	return ar, nil
}
func (h *ssoHarness) AuthRequestByID(_ context.Context, realmID uuid.UUID, id string) (op.AuthRequest, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ar := h.authReqs[realmID][id]
	if ar == nil {
		return nil, errors.New("not found")
	}
	return ar, nil
}
func (h *ssoHarness) SaveAuthCode(_ context.Context, realmID uuid.UUID, reqID, code string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.codes[realmID] == nil {
		h.codes[realmID] = make(map[string]string)
	}
	h.codes[realmID][code] = reqID
	return nil
}
func (h *ssoHarness) ConsumeAuthRequestByCode(_ context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	reqID, ok := h.codes[realmID][code]
	if !ok {
		return nil, errors.New("consumed or invalid code")
	}
	delete(h.codes[realmID], code)
	return h.authReqs[realmID][reqID], nil
}
func (h *ssoHarness) LockPendingCode(_ context.Context, realmID uuid.UUID, code string) (op.AuthRequest, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	reqID, ok := h.codes[realmID][code]
	if !ok {
		return nil, errors.New("consumed or invalid code")
	}
	return h.authReqs[realmID][reqID], nil
}
func (h *ssoHarness) MarkCodeConsumed(_ context.Context, realmID uuid.UUID, code string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.codes[realmID][code]; !ok {
		return errors.New("consumed or invalid code")
	}
	delete(h.codes[realmID], code)
	return nil
}
func (h *ssoHarness) LockRefreshGrant(context.Context, uuid.UUID, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}
func (h *ssoHarness) DeleteAuthRequest(_ context.Context, realmID uuid.UUID, id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.authReqs[realmID], id)
	return nil
}
func (h *ssoHarness) CreateAccessToken(ctx context.Context, realmID uuid.UUID, req op.TokenRequest) (string, time.Time, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ar := req.(*ssoAuthReq)
	tokID := uuid.NewV7().String()
	if h.accessTokens[realmID] == nil {
		h.accessTokens[realmID] = make(map[string]ssoTokenMeta)
	}
	jkt, _ := oidcentity.DPoPJKTFromContext(ctx)
	h.accessTokens[realmID][tokID] = ssoTokenMeta{clientRefID: ar.clientRefID, scopes: slices.Clone(req.GetScopes()), dpopJKT: jkt}
	return tokID, time.Now().UTC().Add(5 * time.Minute), nil
}
func (h *ssoHarness) RotateRefreshToken(context.Context, uuid.UUID, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, errors.New("not implemented")
}
func (h *ssoHarness) TokenRequestByRefreshToken(context.Context, uuid.UUID, string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}
func (h *ssoHarness) GetRefreshTokenInfo(context.Context, uuid.UUID, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}
func (h *ssoHarness) RevokeToken(context.Context, uuid.UUID, string, string, string) *zoidc.Error {
	return nil
}
func (h *ssoHarness) TerminateSession(context.Context, uuid.UUID, string, string) error { return nil }
func (h *ssoHarness) TerminateSessionFromRequest(_ context.Context, _ uuid.UUID, req *op.EndSessionRequest) (string, error) {
	return req.RedirectURI, nil
}
func (h *ssoHarness) SetIntrospectionFromToken(context.Context, uuid.UUID, *zoidc.IntrospectionResponse, string, string, string) error {
	return errors.New("not implemented")
}
func (h *ssoHarness) SetUserinfoFromToken(_ context.Context, realmID uuid.UUID, userinfo *zoidc.UserInfo, tokenID, subject string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	meta, ok := h.accessTokens[realmID][tokenID]
	if !ok {
		return errors.New("token not found")
	}
	subUUID, _ := uuid.Parse(subject)
	u := h.users[realmID][subUUID]
	var cl cliententity.Client
	for _, c := range h.clients[realmID] {
		if c.ID == meta.clientRefID {
			cl = c
		}
	}
	populateTestUserInfo(userinfo, h.claimSubjectLocked(realmID, u), cl, meta.scopes, cliententity.DestinationUserInfo)
	return nil
}
func (h *ssoHarness) GetAccessTokenDPoPJKT(_ context.Context, realmID uuid.UUID, tokenID, _ string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	meta, ok := h.accessTokens[realmID][tokenID]
	if !ok || meta.dpopJKT == "" {
		return "", errors.New("token not found or unbound")
	}
	return meta.dpopJKT, nil
}
func (h *ssoHarness) SetUserinfoFromRequest(_ context.Context, realmID uuid.UUID, userinfo *zoidc.UserInfo, subject, clientID string, scopes []string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	subUUID, _ := uuid.Parse(subject)
	u := h.users[realmID][subUUID]
	cl := h.clients[realmID][clientID]
	populateTestUserInfo(userinfo, h.claimSubjectLocked(realmID, u), cl, scopes, cliententity.DestinationIDToken)
	return nil
}
func (h *ssoHarness) PrivateClaims(_ context.Context, realmID uuid.UUID, subject, clientID string, scopes []string) (map[string]any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	subUUID, _ := uuid.Parse(subject)
	return oidcentity.BuildClaims(h.claimSubjectLocked(realmID, h.users[realmID][subUUID]), h.clients[realmID][clientID], scopes, cliententity.DestinationAccessToken), nil
}
func (h *ssoHarness) claimSubjectLocked(realmID uuid.UUID, u identityentity.User) oidcentity.ClaimSubject {
	sub := oidcentity.ClaimSubject{UserID: u.ID, Attributes: u.Attributes}
	for _, rl := range h.realms {
		if rl.ID == realmID {
			sub.Realm = rl.Settings
		}
	}
	for _, sv := range h.schemas[realmID] {
		if sv.Status == identityentity.SchemaStatusPublished {
			def := sv.Definition
			sub.Schema = &def
		}
	}
	return sub
}

func populateTestUserInfo(userinfo *zoidc.UserInfo, sub oidcentity.ClaimSubject, c cliententity.Client, scopes []string, destination string) {
	userinfo.Subject = sub.UserID.String()
	for k, v := range oidcentity.BuildClaims(sub, c, scopes, destination) {
		userinfo.AppendClaims(k, v)
	}
}

// AuthFlowStore
func (h *ssoHarness) GetPendingAuthRequest(_ context.Context, realmID uuid.UUID, requestID string) (oidcentity.PendingAuthRequest, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ar := h.authReqs[realmID][requestID]
	if ar == nil {
		return oidcentity.PendingAuthRequest{}, errors.New("not found")
	}
	return oidcentity.PendingAuthRequest{
		ID:             ar.id,
		ClientRefID:    ar.clientRefID,
		ClientID:       ar.clientID,
		ClientName:     ar.clientName,
		RedirectURI:    ar.redirectURI,
		State:          ar.state,
		Scopes:         ar.scopes,
		Prompt:         ar.prompt,
		MaxAge:         ar.maxAge,
		RequireConsent: ar.requireCons,
		UserID:         ar.userID,
		UserSessionID:  ar.userSessionID,
		Authenticated:  ar.authenticated,
		Consented:      ar.consented,
		CreatedAt:      ar.createdAt,
	}, nil
}
func (h *ssoHarness) HasConsentedScopes(_ context.Context, realmID, userID, clientRefID uuid.UUID, required []string) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.consents[realmID] == nil {
		return false, nil
	}
	granted := h.consents[realmID][userID.String()+":"+clientRefID.String()]
	for _, s := range required {
		if !slices.Contains(granted, s) {
			return false, nil
		}
	}
	return true, nil
}
func (h *ssoHarness) CompleteAuthRequest(_ context.Context, realmID uuid.UUID, requestID string, session authentity.Session, saveConsent bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	ar := h.authReqs[realmID][requestID]
	if ar == nil {
		return errors.New("not found")
	}
	if saveConsent {
		if h.consents[realmID] == nil {
			h.consents[realmID] = make(map[string][]string)
		}
		h.consents[realmID][session.UserID.String()+":"+ar.clientRefID.String()] = slices.Clone(ar.scopes)
	}
	ar.userID = session.UserID
	ar.userSessionID = session.ID
	ar.authTime = session.AuthTime
	ar.amr = session.AMR
	ar.acr = session.ACR
	ar.authenticated = true
	ar.consented = true
	return nil
}
func (h *ssoHarness) CancelAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) error {
	return h.DeleteAuthRequest(ctx, realmID, requestID)
}

func TestMultiClientSSOAndCrossRealmIsolation(t *testing.T) {
	ctx := context.Background()
	h := newSSOHarness()
	tx := &fakes.TxManager{}
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	cipher, _ := outcrypto.NewEnvelopeCipher(masterKey)
	hasher := outcrypto.NewPasswordHasher(outcrypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	auditSvc := auditusecase.NewService(&fakes.AuditRepository{})

	idSvc := identityusecase.NewService(h, hasher, outcrypto.NewHKDFIndexHasher(masterKey), tx, auditSvc, nil, nil)
	clientSvc := clientusecase.NewService(h, nil, nil, tx, auditSvc, nil)
	authSvc := authusecase.NewService(authusecase.ServiceDeps{
		Repo:     h,
		Identity: idSvc,
		Hasher:   hasher,
		Tx:       tx,
		Audit:    auditSvc,
	})

	realmA := realmentity.Realm{ID: uuid.NewV7(), Slug: "realm-a", DisplayName: "Realm A", Status: realmentity.StatusActive, Settings: realmentity.DefaultSettings()}
	realmB := realmentity.Realm{ID: uuid.NewV7(), Slug: "realm-b", DisplayName: "Realm B", Status: realmentity.StatusActive, Settings: realmentity.DefaultSettings()}
	h.realms[realmA.Slug] = realmA
	h.realms[realmB.Slug] = realmB

	keyA, _ := outcrypto.GenerateES256Key(cipher, realmA.ID.String())
	privA, _ := outcrypto.DecryptES256PrivateKey(cipher, realmA.ID.String(), keyA.PrivateKeyEnc)
	h.keys[realmA.ID] = &idoidc.ECDSASigningKey{KeyID: keyA.KID, Alg: jose.ES256, PrivKey: privA}

	keyB, _ := outcrypto.GenerateES256Key(cipher, realmB.ID.String())
	privB, _ := outcrypto.DecryptES256PrivateKey(cipher, realmB.ID.String(), keyB.PrivateKeyEnc)
	h.keys[realmB.ID] = &idoidc.ECDSASigningKey{KeyID: keyB.KID, Alg: jose.ES256, PrivKey: privB}

	// Setup dynamic schema and user in realm-a (with internal_note that must NOT leak to userinfo)
	draft, _ := idSvc.CreateSchemaDraft(ctx, realmA.ID, nil, identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true},
			{Name: "email", Label: "Email", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
			{Name: "department", Label: "Departamento", Type: identityentity.TypeString},
			{Name: "internal_note", Label: "Nota Interna", Type: identityentity.TypeString},
		},
	})
	_, _, _ = idSvc.PublishSchema(ctx, realmA.ID, nil, draft.VersionNumber)
	userA, err := idSvc.CreateUser(ctx, realmA.ID, "admin", nil, map[string]any{
		"name":          "Carlos Silva",
		"email":         "carlos@example.com",
		"department":    "engineering",
		"internal_note": "secret-hr-note",
	}, "carlos-strong-password-15")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Register App 1 (confidential, require_consent=true, explicit claim mapping department -> dept) and App 2 (public, require_consent=false) in realm-a, plus App B in realm-b
	app1Res, err := clientSvc.Create(ctx, realmA.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID:     "app-1",
		Name:         "App One",
		ClientType:   cliententity.TypeConfidential,
		RedirectURIs: []string{"https://app1.example.com/cb"},
		Settings: &cliententity.Settings{
			AccessTokenTTLSeconds: 300,
			IDTokenTTLSeconds:     300,
			RequireConsent:        true,
			ClaimMappings: []cliententity.ClaimMapping{
				{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "profile"},
			},
		},
	})
	if err != nil {
		t.Fatalf("create app1: %v", err)
	}
	secStore := fakes.NewMemorySecurityStore()
	app1Priv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatalf("GenerateTestP256Key: %v", err)
	}
	const app1KID = "app1-k1"
	secStore.RegisterKey(realmA.ID, "app-1", app1Res.Client.ID, cliententity.KeyPurposeClientAuth, app1KID, &app1Priv.PublicKey)
	_, err = clientSvc.Create(ctx, realmA.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID:     "app-2",
		Name:         "App Two",
		ClientType:   cliententity.TypePublic,
		RedirectURIs: []string{"https://app2.example.com/cb"},
		Settings: &cliententity.Settings{
			AccessTokenTTLSeconds: 300,
			IDTokenTTLSeconds:     300,
			RequireConsent:        false,
		},
	})
	if err != nil {
		t.Fatalf("create app2: %v", err)
	}
	_, err = clientSvc.Create(ctx, realmB.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID:     "app-b",
		Name:         "App B",
		ClientType:   cliententity.TypePublic,
		RedirectURIs: []string{"https://appb.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("create appb: %v", err)
	}

	// Start httptest TLS server
	var srv *httptest.Server
	authHandler, err := authhttp.NewHandler(authhttp.Deps{
		Auth:         authSvc,
		Identity:     idSvc,
		Realms:       ssoRealmReader{h},
		FlowStore:    h,
		CookieSecure: false,
	})
	if err != nil {
		t.Fatalf("authhttp.NewHandler: %v", err)
	}
	authMux := http.NewServeMux()
	authHandler.RegisterRoutes(authMux)

	// Build router placeholder and launch httptest.NewTLSServer so URL is known before NewMultiRealmHandler
	var rootHandler http.Handler
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rootHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	oidcHandler, err := idoidc.NewMultiRealmHandler(idoidc.ProviderConfig{
		PublicBaseURL: srv.URL,
		Lookup:        h,
		Repository:    h,
		Tx:            tx,
		ClientKeys:    secStore,
		Replay:        secStore,
		DPoPNonces:    secStore,
	})
	if err != nil {
		t.Fatalf("NewMultiRealmHandler: %v", err)
	}
	rootHandler = inboundhttp.NewRouter(inboundhttp.Dependencies{
		OIDCHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authhttp.IsAuthUIPath(r.URL.Path) {
				authMux.ServeHTTP(w, r)
				return
			}
			oidcHandler.ServeHTTP(w, r)
		}),
	})

	// Browser client with CookieJar that does NOT follow redirects to external RP callbacks
	jar, _ := cookiejar.New(nil)
	browser := srv.Client()
	browser.Jar = jar
	browser.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host != strings.TrimPrefix(srv.URL, "https://") {
			return http.ErrUseLastResponse
		}
		return nil
	}

	csrfRe := regexp.MustCompile(`name="_csrf" value="([^"]+)"`)
	authReqRe := regexp.MustCompile(`name="auth_request_id" value="([^"]+)"`)

	// --- 1. App 1 Login + Consent ---
	verifier1 := "verifier-app-1-with-sufficient-entropy-1234567890"
	chalSum1 := sha256.Sum256([]byte(verifier1))
	chal1 := base64.RawURLEncoding.EncodeToString(chalSum1[:])
	dpop1Priv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatalf("GenerateTestP256Key dpop1: %v", err)
	}

	authURL1 := srv.URL + "/realms/realm-a/authorize?" + url.Values{
		"client_id":             {"app-1"},
		"redirect_uri":          {"https://app1.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"st-app1"},
		"nonce":                 {"nc-app1"},
		"code_challenge":        {chal1},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {fakes.DPoPJKT(&dpop1Priv.PublicKey)},
	}.Encode()

	respLogin, err := browser.Get(authURL1)
	if err != nil {
		t.Fatalf("GET authorize app1: %v", err)
	}
	loginBodyBytes, _ := io.ReadAll(respLogin.Body)
	respLogin.Body.Close()
	if !strings.HasSuffix(respLogin.Request.URL.Path, "/realms/realm-a/login") {
		t.Fatalf("expected redirect to realm-a login, got %s", respLogin.Request.URL.String())
	}

	csrf1 := csrfRe.FindStringSubmatch(string(loginBodyBytes))[1]
	reqID1 := authReqRe.FindStringSubmatch(string(loginBodyBytes))[1]

	respAfterLogin, err := browser.PostForm(srv.URL+"/realms/realm-a/login", url.Values{
		"_csrf":           {csrf1},
		"auth_request_id": {reqID1},
		"identifier":      {"carlos@example.com"},
		"password":        {"carlos-strong-password-15"},
	})
	if err != nil {
		t.Fatalf("POST login app1: %v", err)
	}
	consentBodyBytes, _ := io.ReadAll(respAfterLogin.Body)
	respAfterLogin.Body.Close()
	if !strings.HasSuffix(respAfterLogin.Request.URL.Path, "/realms/realm-a/consent") {
		t.Fatalf("expected redirect to consent page, got %s", respAfterLogin.Request.URL.String())
	}

	csrfConsent := csrfRe.FindStringSubmatch(string(consentBodyBytes))[1]
	respConsent, err := browser.PostForm(srv.URL+"/realms/realm-a/consent", url.Values{
		"_csrf":           {csrfConsent},
		"auth_request_id": {reqID1},
		"decision":        {"allow"},
	})
	if err != nil {
		t.Fatalf("POST consent app1: %v", err)
	}
	respConsent.Body.Close()
	if respConsent.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect to app1 callback, got %d", respConsent.StatusCode)
	}
	cb1, _ := url.Parse(respConsent.Header.Get("Location"))
	code1 := cb1.Query().Get("code")
	if code1 == "" || cb1.Query().Get("state") != "st-app1" {
		t.Fatalf("unexpected callback URL for app1: %s", cb1.String())
	}

	// Exchange code1 for tokens via private_key_jwt + DPoP (with use_dpop_nonce retry)
	tokenURLA := srv.URL + "/realms/realm-a/token"
	sendApp1Token := func(nonce string) *http.Response {
		app1Assertion, err := fakes.SignClientAssertion(app1Priv, app1KID, "app-1", srv.URL+"/realms/realm-a", uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatalf("SignClientAssertion: %v", err)
		}
		proof, err := fakes.SignDPoPProof(dpop1Priv, http.MethodPost, tokenURLA, nonce, "", uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatalf("SignDPoPProof: %v", err)
		}
		req, _ := http.NewRequest(http.MethodPost, tokenURLA, strings.NewReader(url.Values{
			"grant_type":            {"authorization_code"},
			"code":                  {code1},
			"redirect_uri":          {"https://app1.example.com/cb"},
			"code_verifier":         {verifier1},
			"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
			"client_assertion":      {app1Assertion},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("token do: %v", err)
		}
		return resp
	}
	tokResp1 := sendApp1Token("")
	if tokResp1.StatusCode == http.StatusBadRequest && tokResp1.Header.Get("DPoP-Nonce") != "" {
		n := tokResp1.Header.Get("DPoP-Nonce")
		tokResp1.Body.Close()
		tokResp1 = sendApp1Token(n)
	}
	if tokResp1.StatusCode != http.StatusOK {
		t.Fatalf("token exchange app1 failed: status=%v", tokResp1.StatusCode)
	}
	var tok1 zoidc.AccessTokenResponse
	_ = json.NewDecoder(tokResp1.Body).Decode(&tok1)
	tokResp1.Body.Close()

	// Call /userinfo with DPoP and verify explicit claims + absence of unmapped internal_note
	userinfoURLA := srv.URL + "/realms/realm-a/userinfo"
	uiProof, err := fakes.SignDPoPProof(dpop1Priv, http.MethodGet, userinfoURLA, "", httpsec.ComputeATH(tok1.AccessToken), uuid.NewV7().String(), time.Now())
	if err != nil {
		t.Fatalf("SignDPoPProof userinfo: %v", err)
	}
	uiReq, _ := http.NewRequest(http.MethodGet, userinfoURLA, nil)
	uiReq.Header.Set("Authorization", "DPoP "+tok1.AccessToken)
	uiReq.Header.Set("DPoP", uiProof)
	uiResp, err := srv.Client().Do(uiReq)
	if err != nil || uiResp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo failed: status=%v err=%v", uiResp.StatusCode, err)
	}
	uiBody, _ := io.ReadAll(uiResp.Body)
	uiResp.Body.Close()
	var uiMap map[string]any
	_ = json.Unmarshal(uiBody, &uiMap)
	if uiMap["sub"] != userA.ID.String() || uiMap["email"] != "carlos@example.com" || uiMap["dept"] != "engineering" {
		t.Fatalf("unexpected userinfo claims: %v", uiMap)
	}
	if _, leaked := uiMap["internal_note"]; leaked {
		t.Fatalf("unmapped attribute internal_note leaked in userinfo: %v", uiMap)
	}

	// --- 2. App 2 Transparent SSO in same realm-a (NO login, NO consent) ---
	verifier2 := "verifier-app-2-with-sufficient-entropy-1234567890"
	chalSum2 := sha256.Sum256([]byte(verifier2))
	chal2 := base64.RawURLEncoding.EncodeToString(chalSum2[:])
	dpop2Priv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatalf("GenerateTestP256Key dpop2: %v", err)
	}
	dpop2JKT := fakes.DPoPJKT(&dpop2Priv.PublicKey)

	authURL2 := srv.URL + "/realms/realm-a/authorize?" + url.Values{
		"client_id":             {"app-2"},
		"redirect_uri":          {"https://app2.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {"st-app2"},
		"nonce":                 {"nc-app2"},
		"code_challenge":        {chal2},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {dpop2JKT},
	}.Encode()

	respSSO, err := browser.Get(authURL2)
	if err != nil {
		t.Fatalf("GET authorize app2: %v", err)
	}
	respSSO.Body.Close()
	if respSSO.StatusCode != http.StatusFound {
		t.Fatalf("expected transparent SSO redirect to app2 callback, got status=%d url=%s", respSSO.StatusCode, respSSO.Request.URL.String())
	}
	cb2, _ := url.Parse(respSSO.Header.Get("Location"))
	code2 := cb2.Query().Get("code")
	if code2 == "" || cb2.Query().Get("state") != "st-app2" {
		t.Fatalf("unexpected callback URL for app2 SSO: %s", cb2.String())
	}

	sendApp2Token := func(nonce string) *http.Response {
		proof, err := fakes.SignDPoPProof(dpop2Priv, http.MethodPost, tokenURLA, nonce, "", uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, tokenURLA, strings.NewReader(url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"app-2"},
			"code":          {code2},
			"redirect_uri":  {"https://app2.example.com/cb"},
			"code_verifier": {verifier2},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	tokResp2 := sendApp2Token("")
	if tokResp2.StatusCode == http.StatusBadRequest && tokResp2.Header.Get("DPoP-Nonce") != "" {
		n := tokResp2.Header.Get("DPoP-Nonce")
		tokResp2.Body.Close()
		tokResp2 = sendApp2Token(n)
	}
	if tokResp2.StatusCode != http.StatusOK {
		t.Fatalf("token exchange app2 failed: status=%v", tokResp2.StatusCode)
	}
	var tok2 zoidc.AccessTokenResponse
	_ = json.NewDecoder(tokResp2.Body).Decode(&tok2)
	tokResp2.Body.Close()

	// Verify ID token sub matches userA and iss matches realm-a
	sig2, err := jose.ParseSigned(tok2.IDToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse app2 id_token: %v", err)
	}
	payload2, err := sig2.Verify(&h.keys[realmA.ID].PrivKey.PublicKey)
	if err != nil {
		t.Fatalf("verify app2 id_token: %v", err)
	}
	var claims2 zoidc.IDTokenClaims
	_ = json.Unmarshal(payload2, &claims2)
	if claims2.Subject != userA.ID.String() || claims2.Issuer != srv.URL+"/realms/realm-a" {
		t.Fatalf("unexpected app2 id_token claims: sub=%s iss=%s", claims2.Subject, claims2.Issuer)
	}

	// --- 3. Cross-Realm Isolation: realm-a SSO cookie does NOT authenticate on realm-b ---
	authURLB := srv.URL + "/realms/realm-b/authorize?" + url.Values{
		"client_id":             {"app-b"},
		"redirect_uri":          {"https://appb.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {"st-appb"},
		"nonce":                 {"nc-appb"},
		"code_challenge":        {chal2},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {dpop2JKT},
	}.Encode()

	respB, err := browser.Get(authURLB)
	if err != nil {
		t.Fatalf("GET authorize realm-b: %v", err)
	}
	respB.Body.Close()
	if !strings.HasSuffix(respB.Request.URL.Path, "/realms/realm-b/login") {
		t.Fatalf("expected realm-b to force separate login instead of sharing realm-a SSO, got %s", respB.Request.URL.String())
	}
}

type ssoRealmReader struct {
	h *ssoHarness
}

func (r ssoRealmReader) GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error) {
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	for _, rl := range r.h.realms {
		if rl.ID == id {
			return rl, nil
		}
	}
	return realmentity.Realm{}, realmentity.ErrRealmNotFound
}

func (r ssoRealmReader) GetBySlug(ctx context.Context, slug string) (realmentity.Realm, error) {
	return r.h.GetBySlug(ctx, slug)
}
