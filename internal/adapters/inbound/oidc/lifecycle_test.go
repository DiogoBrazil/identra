package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	idoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	outcrypto "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/httpclient"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

var (
	_ idoidc.RealmRepository         = (*postgres.OIDCRepository)(nil)
	_ idoidc.TransactionalGrantStore = (*postgres.OIDCRepository)(nil)
)

type lifecycleRepo struct {
	mu           sync.Mutex
	realm        realmentity.Realm
	key          *idoidc.ECDSASigningKey
	client       cliententity.Client
	authReqs     map[string]*ssoAuthReq
	codes        map[string]string
	refreshToks  map[string]*memRT
	accessToks   map[string]*memAT
	reuseAudited bool
}

type memRT struct {
	id        uuid.UUID
	familyID  uuid.UUID
	userID    string
	clientID  string
	scopes    []string
	dpopJKT   string
	rotatedAt *time.Time
	revokedAt *time.Time
}

type memAT struct {
	id        string
	userID    string
	clientID  string
	scopes    []string
	dpopJKT   string
	revokedAt *time.Time
}

type memRTRequest struct {
	repo     *lifecycleRepo
	familyID uuid.UUID
	userID   string
	clientID string
	scopes   []string
	dpopJKT  string
	rotated  bool
}

func (r *memRTRequest) GetAMR() []string            { return []string{"pwd"} }
func (r *memRTRequest) GetAudience() []string       { return []string{r.clientID} }
func (r *memRTRequest) GetAuthTime() time.Time      { return time.Now().UTC() }
func (r *memRTRequest) GetClientID() string         { return r.clientID }
func (r *memRTRequest) GetScopes() []string         { return r.scopes }
func (r *memRTRequest) GetSubject() string          { return r.userID }
func (r *memRTRequest) SetCurrentScopes(s []string) { r.scopes = s }
func (r *memRTRequest) DPoPJKT() string             { return r.dpopJKT }
func (r *memRTRequest) IsRotated() bool             { return r.rotated }
func (r *memRTRequest) RevokeReusedFamily(context.Context) error {
	r.repo.mu.Lock()
	defer r.repo.mu.Unlock()
	r.repo.revokeFamilyLocked(r.familyID)
	return nil
}

func generateTestOpaque(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func newLifecycleRepo(t *testing.T) *lifecycleRepo {
	t.Helper()
	cipher, _ := outcrypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	realmID := uuid.NewV7()
	k, _ := outcrypto.GenerateES256Key(cipher, realmID.String())
	priv, _ := outcrypto.DecryptES256PrivateKey(cipher, realmID.String(), k.PrivateKeyEnc)

	return &lifecycleRepo{
		realm: realmentity.Realm{ID: realmID, Slug: "realm-a", DisplayName: "Realm A", Status: realmentity.StatusActive},
		key:   &idoidc.ECDSASigningKey{KeyID: k.KID, Alg: jose.ES256, PrivKey: priv},
		client: cliententity.Client{
			ID:            uuid.NewV7(),
			RealmID:       realmID,
			ClientID:      "app-lifecycle",
			Name:          "Lifecycle App",
			ClientType:    cliententity.TypeConfidential,
			Status:        cliententity.StatusActive,
			RedirectURIs:  []string{"https://app.example.com/cb"},
			AllowedScopes: []string{"openid", "profile", "offline_access"},
			Settings:      cliententity.DefaultSettings(),
		},
		authReqs:    make(map[string]*ssoAuthReq),
		codes:       make(map[string]string),
		refreshToks: make(map[string]*memRT),
		accessToks:  make(map[string]*memAT),
	}
}

func (r *lifecycleRepo) GetActiveBySlug(_ context.Context, slug string) (oidcentity.RealmInfo, error) {
	if slug != r.realm.Slug {
		return oidcentity.RealmInfo{}, errors.New("not found")
	}
	return oidcentity.RealmInfo{ID: r.realm.ID, Slug: r.realm.Slug}, nil
}
func (r *lifecycleRepo) Health(context.Context) error { return nil }
func (r *lifecycleRepo) GetClient(_ context.Context, _ uuid.UUID, clientID string) (op.Client, error) {
	if clientID != r.client.ClientID {
		return nil, errors.New("not found")
	}
	return postgres.NewClientAdapter(r.client, r.realm.Slug), nil
}
func (r *lifecycleRepo) ActiveSigningKey(context.Context, uuid.UUID) (op.SigningKey, error) {
	return r.key, nil
}
func (r *lifecycleRepo) RealmKeySet(context.Context, uuid.UUID) ([]op.Key, error) {
	return []op.Key{&idoidc.PublicKeyOnly{KeyID: r.key.KeyID, Alg: r.key.Alg, PubKey: &r.key.PrivKey.PublicKey}}, nil
}
func (r *lifecycleRepo) SignatureAlgorithms(context.Context, uuid.UUID) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.ES256}, nil
}
func (r *lifecycleRepo) CreateAuthRequest(_ context.Context, _ uuid.UUID, req *zoidc.AuthRequest, userID string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ar := &ssoAuthReq{
		id:           uuid.NewV7().String(),
		clientRefID:  r.client.ID,
		clientID:     r.client.ClientID,
		audiences:    []string{r.client.ClientID},
		redirectURI:  req.RedirectURI,
		state:        req.State,
		nonce:        req.Nonce,
		scopes:       slices.Clone(req.Scopes),
		responseType: req.ResponseType,
		challenge:    &zoidc.CodeChallenge{Challenge: req.CodeChallenge, Method: req.CodeChallengeMethod},
		userID:       uuid.MustParse(userID),
		authTime:     time.Now().UTC(),
		amr:          []string{"pwd"},
		dpopJKT:      func() string { j, _ := oidcentity.DPoPJKTFromContext(context.Background()); return j }(),
	}
	r.authReqs[ar.id] = ar
	return ar, nil
}
func (r *lifecycleRepo) AuthRequestByID(_ context.Context, _ uuid.UUID, id string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ar := r.authReqs[id]
	if ar == nil {
		return nil, errors.New("not found")
	}
	return ar, nil
}
func (r *lifecycleRepo) SaveAuthCode(_ context.Context, _ uuid.UUID, reqID, code string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.codes[code] = reqID
	return nil
}
func (r *lifecycleRepo) ConsumeAuthRequestByCode(_ context.Context, _ uuid.UUID, code string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reqID, ok := r.codes[code]
	if !ok {
		return nil, errors.New("consumed")
	}
	delete(r.codes, code)
	return r.authReqs[reqID], nil
}
func (r *lifecycleRepo) LockPendingCode(_ context.Context, _ uuid.UUID, code string) (op.AuthRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reqID, ok := r.codes[code]
	if !ok {
		return nil, errors.New("consumed")
	}
	return r.authReqs[reqID], nil
}
func (r *lifecycleRepo) MarkCodeConsumed(_ context.Context, _ uuid.UUID, code string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.codes[code]; !ok {
		return errors.New("consumed")
	}
	delete(r.codes, code)
	return nil
}
func (r *lifecycleRepo) LockRefreshGrant(ctx context.Context, realmID uuid.UUID, rt string) (op.RefreshTokenRequest, error) {
	return r.TokenRequestByRefreshToken(ctx, realmID, rt)
}
func (r *lifecycleRepo) DeleteAuthRequest(_ context.Context, _ uuid.UUID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.authReqs, id)
	return nil
}
func (r *lifecycleRepo) CreateAccessToken(ctx context.Context, _ uuid.UUID, req op.TokenRequest) (string, time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := uuid.NewV7().String()
	jkt, _ := oidcentity.DPoPJKTFromContext(ctx)
	r.accessToks[id] = &memAT{id: id, userID: req.GetSubject(), clientID: r.client.ClientID, scopes: slices.Clone(req.GetScopes()), dpopJKT: jkt}
	return id, time.Now().UTC().Add(5 * time.Minute), nil
}
func (r *lifecycleRepo) RotateRefreshToken(ctx context.Context, _ uuid.UUID, req op.TokenRequest, curRT string) (string, string, time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var famID uuid.UUID
	if curRT == "" {
		famID = uuid.NewV7()
	} else {
		cur := r.refreshToks[curRT]
		if cur == nil || cur.rotatedAt != nil || cur.revokedAt != nil {
			if cur != nil {
				r.revokeFamilyLocked(cur.familyID)
			}
			return "", "", time.Time{}, zoidc.ErrInvalidGrant()
		}
		now := time.Now().UTC()
		cur.rotatedAt = &now
		famID = cur.familyID
	}

	newRT, _ := generateTestOpaque(24)
	jkt, _ := oidcentity.DPoPJKTFromContext(ctx)
	familyJKT := jkt
	if bound, ok := req.(interface{ DPoPJKT() string }); ok {
		familyJKT = bound.DPoPJKT()
	}
	r.refreshToks[newRT] = &memRT{
		id:       uuid.NewV7(),
		familyID: famID,
		userID:   req.GetSubject(),
		clientID: r.client.ClientID,
		scopes:   slices.Clone(req.GetScopes()),
		dpopJKT:  familyJKT,
	}
	atID := uuid.NewV7().String()
	r.accessToks[atID] = &memAT{id: atID, userID: req.GetSubject(), clientID: r.client.ClientID, scopes: slices.Clone(req.GetScopes()), dpopJKT: jkt}
	return atID, newRT, time.Now().UTC().Add(5 * time.Minute), nil
}
func (r *lifecycleRepo) TokenRequestByRefreshToken(_ context.Context, _ uuid.UUID, rt string) (op.RefreshTokenRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.refreshToks[rt]
	if cur == nil {
		return nil, op.ErrInvalidRefreshToken
	}
	if cur.revokedAt != nil {
		return nil, op.ErrInvalidRefreshToken
	}
	return &memRTRequest{repo: r, familyID: cur.familyID, userID: cur.userID, clientID: cur.clientID, scopes: slices.Clone(cur.scopes), dpopJKT: cur.dpopJKT, rotated: cur.rotatedAt != nil}, nil
}
func (r *lifecycleRepo) revokeFamilyLocked(famID uuid.UUID) {
	now := time.Now().UTC()
	for _, rt := range r.refreshToks {
		if rt.familyID == famID && rt.revokedAt == nil {
			rt.revokedAt = &now
		}
	}
	r.reuseAudited = true
}
func (r *lifecycleRepo) GetRefreshTokenInfo(_ context.Context, _ uuid.UUID, clientID, tok string) (string, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rt := r.refreshToks[tok]
	if rt == nil || rt.clientID != clientID || rt.revokedAt != nil {
		return "", "", op.ErrInvalidRefreshToken
	}
	return rt.userID, tok, nil
}
func (r *lifecycleRepo) RevokeToken(_ context.Context, _ uuid.UUID, tokOrID, _, _ string) *zoidc.Error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	if at := r.accessToks[tokOrID]; at != nil {
		at.revokedAt = &now
	}
	if rt := r.refreshToks[tokOrID]; rt != nil {
		r.revokeFamilyLocked(rt.familyID)
	}
	return nil
}
func (r *lifecycleRepo) SetIntrospectionFromToken(_ context.Context, _ uuid.UUID, resp *zoidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := r.accessToks[tokenID]
	if at == nil || at.revokedAt != nil {
		return errors.New("inactive")
	}
	resp.Subject = subject
	resp.ClientID = clientID
	resp.TokenType = "DPoP"
	resp.Scope = at.scopes
	if at.dpopJKT != "" {
		resp.Claims = map[string]any{"cnf": map[string]string{"jkt": at.dpopJKT}}
	}
	return nil
}
func (r *lifecycleRepo) GetAccessTokenDPoPJKT(_ context.Context, _ uuid.UUID, tokenID, _ string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := r.accessToks[tokenID]
	if at == nil || at.revokedAt != nil || at.dpopJKT == "" {
		return "", errors.New("inactive")
	}
	return at.dpopJKT, nil
}
func (r *lifecycleRepo) TerminateSession(context.Context, uuid.UUID, string, string) error {
	return nil
}
func (r *lifecycleRepo) TerminateSessionFromRequest(_ context.Context, _ uuid.UUID, req *op.EndSessionRequest) (string, error) {
	return req.RedirectURI, nil
}
func (r *lifecycleRepo) SetUserinfoFromToken(_ context.Context, _ uuid.UUID, u *zoidc.UserInfo, _, sub string) error {
	u.Subject = sub
	return nil
}
func (r *lifecycleRepo) PrivateClaims(context.Context, uuid.UUID, string, string, []string) (map[string]any, error) {
	return nil, nil
}
func (r *lifecycleRepo) SetUserinfoFromRequest(_ context.Context, _ uuid.UUID, u *zoidc.UserInfo, sub, _ string, _ []string) error {
	u.Subject = sub
	return nil
}

func TestRefreshRotationReuseDetectionIntrospectRevokeAndBackChannelSSRF(t *testing.T) {
	repo := newLifecycleRepo(t)
	secStore := fakes.NewMemorySecurityStore()
	clientPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatalf("GenerateTestP256Key: %v", err)
	}
	const clientKID = "lifecycle-k1"
	secStore.RegisterKey(repo.realm.ID, "app-lifecycle", repo.client.ID, cliententity.KeyPurposeClientAuth, clientKID, &clientPriv.PublicKey)
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatalf("GenerateTestP256Key dpop: %v", err)
	}

	handler, err := idoidc.NewMultiRealmHandler(idoidc.ProviderConfig{
		PublicBaseURL: "https://sso.example.com",
		Lookup:        repo,
		Repository:    repo,
		Tx:            &fakes.TxManager{},
		ClientKeys:    secStore,
		Replay:        secStore,
		DPoPNonces:    secStore,
	})
	if err != nil {
		t.Fatalf("NewMultiRealmHandler: %v", err)
	}

	// 1. Issue initial tokens with offline_access
	verifier := "lifecycle-pkce-verifier-with-enough-length-0123456"
	sum := sha256.Sum256([]byte(verifier))
	chal := base64.RawURLEncoding.EncodeToString(sum[:])

	userID := uuid.NewV7()
	ar, err := repo.CreateAuthRequest(context.Background(), repo.realm.ID, &zoidc.AuthRequest{
		ClientID:            "app-lifecycle",
		RedirectURI:         "https://app.example.com/cb",
		ResponseType:        zoidc.ResponseTypeCode,
		Scopes:              []string{"openid", "offline_access"},
		State:               "s1",
		Nonce:               "n1",
		CodeChallenge:       chal,
		CodeChallengeMethod: zoidc.CodeChallengeMethodS256,
	}, userID.String())
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	ar.(*ssoAuthReq).authenticated = true
	ar.(*ssoAuthReq).consented = true
	ar.(*ssoAuthReq).dpopJKT = fakes.DPoPJKT(&dpopPriv.PublicKey)

	recCB := httptest.NewRecorder()
	handler.ServeHTTP(recCB, httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/realm-a/authorize/callback?id="+ar.GetID(), nil))
	loc, _ := url.Parse(recCB.Header().Get("Location"))
	code := loc.Query().Get("code")

	postTokenWithKey := func(form url.Values, proofPriv *ecdsa.PrivateKey) *httptest.ResponseRecorder {
		const tokenURL = "https://sso.example.com/realms/realm-a/token"
		send := func(nonce string) *httptest.ResponseRecorder {
			f := url.Values{}
			for k, v := range form {
				f[k] = slices.Clone(v)
			}
			assertion, err := fakes.SignClientAssertion(clientPriv, clientKID, "app-lifecycle", "https://sso.example.com/realms/realm-a", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatalf("SignClientAssertion: %v", err)
			}
			proof, err := fakes.SignDPoPProof(proofPriv, http.MethodPost, tokenURL, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatalf("SignDPoPProof: %v", err)
			}
			f.Set("client_assertion_type", httpsec.ClientAssertionTypeJWTBearer)
			f.Set("client_assertion", assertion)
			req := httptest.NewRequest(http.MethodPost, tokenURL, strings.NewReader(f.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", proof)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}
		rec := send("")
		if rec.Code == http.StatusBadRequest && rec.Header().Get("DPoP-Nonce") != "" {
			rec = send(rec.Header().Get("DPoP-Nonce"))
		}
		return rec
	}
	postToken := func(form url.Values) *httptest.ResponseRecorder {
		return postTokenWithKey(form, dpopPriv)
	}

	// Verify Basic auth is rejected before consuming the authorization code
	basicReq := httptest.NewRequest(http.MethodPost, "https://sso.example.com/realms/realm-a/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.example.com/cb"},
		"code_verifier": {verifier},
	}.Encode()))
	basicReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basicReq.SetBasicAuth("app-lifecycle", "legacy")
	basicRec := httptest.NewRecorder()
	handler.ServeHTTP(basicRec, basicReq)
	if basicRec.Code != http.StatusUnauthorized || !strings.Contains(basicRec.Body.String(), "invalid_client") {
		t.Fatalf("expected 401 invalid_client for Basic auth, got %d %s", basicRec.Code, basicRec.Body.String())
	}

	rec1 := postToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.example.com/cb"},
		"code_verifier": {verifier},
	})
	if rec1.Code != http.StatusOK {
		t.Fatalf("initial token exchange failed: %d %s", rec1.Code, rec1.Body.String())
	}
	var tok1 zoidc.AccessTokenResponse
	_ = json.Unmarshal(rec1.Body.Bytes(), &tok1)
	if tok1.RefreshToken == "" {
		t.Fatal("expected initial refresh_token")
	}

	// 2. Introspect active access token -> active: true; revoke -> active: false
	introspect := func(token string) bool {
		assertion, err := fakes.SignClientAssertion(clientPriv, clientKID, "app-lifecycle", "https://sso.example.com/realms/realm-a", uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatalf("SignClientAssertion: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "https://sso.example.com/realms/realm-a/introspect", strings.NewReader(url.Values{
			"token":                 {token},
			"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
			"client_assertion":      {assertion},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var resp zoidc.IntrospectionResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp.Active
	}
	if !introspect(tok1.AccessToken) {
		t.Fatal("expected access token active before revocation")
	}

	revAssertion, err := fakes.SignClientAssertion(clientPriv, clientKID, "app-lifecycle", "https://sso.example.com/realms/realm-a", uuid.NewV7().String(), time.Now())
	if err != nil {
		t.Fatalf("SignClientAssertion: %v", err)
	}
	reqRev := httptest.NewRequest(http.MethodPost, "https://sso.example.com/realms/realm-a/revoke", strings.NewReader(url.Values{
		"token":                 {tok1.AccessToken},
		"token_type_hint":       {"access_token"},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {revAssertion},
	}.Encode()))
	reqRev.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recRev := httptest.NewRecorder()
	handler.ServeHTTP(recRev, reqRev)
	if recRev.Code != http.StatusOK {
		t.Fatalf("expected 200 from /revoke, got %d", recRev.Code)
	}
	if introspect(tok1.AccessToken) {
		t.Fatal("expected access token inactive immediately after /revoke")
	}

	// 3. Refresh token rotation RT_1 -> RT_2
	rec2 := postToken(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok1.RefreshToken}})
	if rec2.Code != http.StatusOK {
		t.Fatalf("refresh RT_1 failed: %d %s", rec2.Code, rec2.Body.String())
	}
	var tok2 zoidc.AccessTokenResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &tok2)
	if tok2.RefreshToken == "" || tok2.RefreshToken == tok1.RefreshToken {
		t.Fatal("expected rotated refresh_token RT_2 != RT_1")
	}

	// 4. Reuse of RT_1 revokes ENTIRE family (including RT_2!)
	recReuse := postToken(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok1.RefreshToken}})
	if recReuse.Code == http.StatusOK {
		t.Fatal("expected reuse of RT_1 to be rejected")
	}
	if !repo.reuseAudited {
		t.Fatal("expected token family revocation upon RT_1 reuse")
	}
	recRT2 := postToken(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok2.RefreshToken}})
	if recRT2.Code == http.StatusOK {
		t.Fatal("expected RT_2 to be rejected after family revocation")
	}

	// 5. Back-Channel Logout Token JWT (has events & sid, NO nonce) + Anti-SSRF validation
	dispatcher := httpclient.NewBackChannelLogoutDispatcher(false)
	logoutJWT, err := dispatcher.SignLogoutToken("https://sso.example.com/realms/realm-a", "app-lifecycle", userID.String(), "sess-123", repo.key.KeyID, repo.key.PrivKey)
	if err != nil {
		t.Fatalf("SignLogoutToken: %v", err)
	}
	sig, err := jose.ParseSigned(logoutJWT, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse logout JWT: %v", err)
	}
	payload, err := sig.Verify(&repo.key.PrivKey.PublicKey)
	if err != nil {
		t.Fatalf("verify logout JWT: %v", err)
	}
	var ltMap map[string]any
	_ = json.Unmarshal(payload, &ltMap)
	if _, hasNonce := ltMap["nonce"]; hasNonce {
		t.Fatal("Back-Channel Logout Token MUST NOT contain nonce claim")
	}
	if ltMap["sid"] != "sess-123" || ltMap["events"] == nil {
		t.Fatalf("unexpected logout token claims: %v", ltMap)
	}

	for _, ssrfTarget := range []string{
		"https://127.0.0.1/logout",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.5/internal",
		"https://localhost/logout",
		"http://app.example.com/logout",
	} {
		if err := dispatcher.Dispatch(context.Background(), ssrfTarget, logoutJWT); !errors.Is(err, httpclient.ErrSSRFBlocked) {
			t.Errorf("expected ErrSSRFBlocked for %q, got %v", ssrfTarget, err)
		}
	}
}
