package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	zitadel "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	inboundoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

const (
	lifecycleRedirect   = "https://app.example.test/callback"
	lifecyclePostLogout = "https://app.example.test/logged-out"
	lifecycleVerifier   = "lifecycle-verifier-with-enough-entropy-0123456789abcdef"
)

type multiRealmLookup map[string]realmentity.Realm

func (m multiRealmLookup) GetActiveBySlug(_ context.Context, slug string) (oidcentity.RealmInfo, error) {
	rl, ok := m[slug]
	if !ok {
		return oidcentity.RealmInfo{}, realmentity.ErrRealmNotFound
	}
	return oidcentity.RealmInfo{ID: rl.ID, Slug: rl.Slug}, nil
}

// lifecycleRealm is one realm with a published schema, a user and a registered public client.
type lifecycleRealm struct {
	realm  realmentity.Realm
	client cliententity.Client
	userID uuid.UUID
}

type lifecycleFixture struct {
	t        *testing.T
	ctx      context.Context
	pool     *pgxpool.Pool
	repo     *postgres.OIDCRepository
	handler  *inboundoidc.MultiRealmHandler
	realms   map[string]*lifecycleRealm
	observer func(realmID uuid.UUID) *pgx.Conn

	realmSvc    *realmusecase.Service
	clientSvc   *clientusecase.Service
	identitySvc *identityusecase.Service
	dpopPriv    *ecdsa.PrivateKey
}

func newLifecycleFixture(t *testing.T, clientSettings cliententity.Settings, realmSettings realmentity.Settings, slugs ...string) *lifecycleFixture {
	t.Helper()
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(stop)
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	events := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, events, nil)
	clients := clientusecase.NewService(postgres.NewClientRepository(pool), postgres.NewClientPublicKeyRepository(pool), cryptoadapter.NewClientPublicKeyValidator(), txManager, events, nil)
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	identities := identityusecase.NewService(
		postgres.NewIdentityRepository(pool),
		hasher,
		indexHasher,
		txManager,
		events,
		identityusecase.SchemaReferenceGuard(realms, clients),
		nil,
	)

	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	f := &lifecycleFixture{t: t, ctx: ctx, pool: pool, realms: map[string]*lifecycleRealm{}, realmSvc: realms, clientSvc: clients, identitySvc: identities, dpopPriv: dpopPriv}
	lookup := multiRealmLookup{}
	for _, prefix := range slugs {
		rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: prefix + "-" + uuid.NewV4().String()[:8], DisplayName: "Lifecycle " + prefix})
		if err != nil {
			t.Fatal(err)
		}
		draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
			{Name: "full_name", Label: "Nome", Type: identityentity.TypeString},
			{Name: "department", Label: "Departamento", Type: identityentity.TypeString},
			{Name: "tax_id", Label: "CPF", Type: identityentity.TypeCPF, Sensitive: true},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
			t.Fatal(err)
		}
		rs := realmSettings
		rs.MFAPolicy = "optional"
		version := rl.Version
		rl, err = realms.Update(ctx, "administrator", nil, outbound.RealmUpdateParams{ID: rl.ID, ExpectedVersion: version, Settings: &rs})
		if err != nil {
			t.Fatal(err)
		}
		user, err := identities.CreateUser(ctx, rl.ID, "admin", nil, map[string]any{
			"email": "user@" + rl.Slug + ".test", "full_name": "Synthetic User", "department": "engineering", "tax_id": "529.982.247-25",
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		cs := clientSettings
		registered, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
			ClientID: "lifecycle-app", Name: "Lifecycle App", ClientType: cliententity.TypePublic,
			RedirectURIs: []string{lifecycleRedirect}, PostLogoutRedirectURIs: []string{lifecyclePostLogout},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access", "org"},
			Settings:      &cs,
		})
		if err != nil {
			t.Fatal(err)
		}
		f.realms[prefix] = &lifecycleRealm{realm: rl, client: registered.Client, userID: user.ID}
		lookup[rl.Slug] = rl
	}
	f.repo = postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{
		Pool:    pool,
		KeyGen:  keyGen,
		Clients: clients,
		Audit:   events,
	})
	secStore := postgres.NewSecurityStoreRepository(pool)
	f.handler, err = inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: "https://sso.example.test",
		Lookup:        lookup,
		Repository:    f.repo,
		Tx:            txManager,
		ClientKeys:    postgres.NewClientPublicKeyRepository(pool),
		Replay:        secStore,
		DPoPNonces:    secStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.observer = func(realmID uuid.UUID) *pgx.Conn {
		conn, err := pgx.Connect(ctx, appDSN)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		if _, err := conn.Exec(ctx, `SELECT set_config('identra.realm_id', $1, false)`, realmID.String()); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	return f
}

// newSession inserts an active SSO session and returns its ID and raw cookie value.
func (f *lifecycleFixture) newSession(lr *lifecycleRealm, absolute, idle time.Duration) (uuid.UUID, string) {
	f.t.Helper()
	sessionID, raw := uuid.NewV7(), "raw-session-"+uuid.NewV7().String()
	if err := database.WithinRealmTx(f.ctx, f.pool, lr.realm.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `
			INSERT INTO user_sessions (id, realm_id, user_id, session_token_hash, csrf_token_hash, expires_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5, NOW() + $6::interval, NOW() + $7::interval)`,
			sessionID, lr.realm.ID, lr.userID, authentity.HashSessionToken(raw), []byte(uuid.NewV7().String()),
			absolute.String(), idle.String())
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return sessionID, raw
}

// issueTokens runs the authorization-code exchange for sessionID through the HTTP token endpoint.
func (f *lifecycleFixture) issueTokens(lr *lifecycleRealm, sessionID uuid.UUID, scopes ...string) zitadel.AccessTokenResponse {
	f.t.Helper()
	challenge := sha256.Sum256([]byte(lifecycleVerifier))
	requestID := uuid.NewV7()
	if err := database.WithinRealmTx(f.ctx, f.pool, lr.realm.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `
			INSERT INTO auth_requests (id, realm_id, client_ref_id, client_id, redirect_uri, code_challenge, code_challenge_method,
			    scopes, response_type, nonce, dpop_jkt, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'S256', $7, 'code', 'nonce-1', $8, NOW() + interval '5 minutes')`,
			requestID, lr.realm.ID, lr.client.ID, lr.client.ClientID, lifecycleRedirect,
			base64.RawURLEncoding.EncodeToString(challenge[:]), scopes, fakes.DPoPJKT(&f.dpopPriv.PublicKey))
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	session := authentity.Session{ID: sessionID, RealmID: lr.realm.ID, UserID: lr.userID}
	if err := f.repo.CompleteAuthRequest(f.ctx, lr.realm.ID, requestID.String(), session, true); err != nil {
		f.t.Fatal(err)
	}
	code := uuid.NewV7().String()
	if err := f.repo.SaveAuthCode(f.ctx, lr.realm.ID, requestID.String(), code); err != nil {
		f.t.Fatal(err)
	}
	res := f.post(lr, "/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {lr.client.ClientID},
		"code": {code}, "code_verifier": {lifecycleVerifier}, "redirect_uri": {lifecycleRedirect},
	})
	var body zitadel.AccessTokenResponse
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &body) != nil {
		f.t.Fatalf("code exchange failed: HTTP %d %s", res.Code, res.Body.String())
	}
	return body
}

func (f *lifecycleFixture) post(lr *lifecycleRealm, path string, form url.Values) *httptest.ResponseRecorder {
	targetURL := "https://sso.example.test/realms/" + lr.realm.Slug + path
	send := func(nonce string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, targetURL, strings.NewReader(form.Encode())).WithContext(f.ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if path == "/token" && f.dpopPriv != nil {
			proof, err := fakes.SignDPoPProof(f.dpopPriv, http.MethodPost, targetURL, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				f.t.Fatal(err)
			}
			req.Header.Set("DPoP", proof)
		}
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		return rec
	}
	rec := send("")
	if path == "/token" && rec.Code == http.StatusBadRequest && rec.Header().Get("DPoP-Nonce") != "" {
		rec = send(rec.Header().Get("DPoP-Nonce"))
	}
	return rec
}

// lifecycleCSRF stands for the token the logout confirmation page sets as a cookie and in its form.
const lifecycleCSRF = "logout-confirmation-csrf-token-0123456789"

// postWithCookie posts form as the browser would, with the SSO cookie and a Sec-Fetch-Site value.
// The confirmation page's anti-forgery token is sent too, unless fetchSite is "" (a browser without
// Fetch Metadata posting from a page that never received the token).
func (f *lifecycleFixture) postWithCookie(lr *lifecycleRealm, path string, form url.Values, cookie, fetchSite string) *httptest.ResponseRecorder {
	if fetchSite != "" {
		form.Set("_csrf", lifecycleCSRF)
	}
	req := httptest.NewRequest(http.MethodPost, "https://sso.example.test/realms/"+lr.realm.Slug+path, strings.NewReader(form.Encode())).WithContext(f.ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if fetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", fetchSite)
		req.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: lifecycleCSRF})
	}
	req.AddCookie(&http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: cookie})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func (f *lifecycleFixture) get(lr *lifecycleRealm, pathAndQuery, bearer, cookie string) *httptest.ResponseRecorder {
	fullURL := "https://sso.example.test/realms/" + lr.realm.Slug + pathAndQuery
	req := httptest.NewRequest(http.MethodGet, fullURL, nil).WithContext(f.ctx)
	if bearer != "" {
		req.Header.Set("Authorization", "DPoP "+bearer)
		if f.dpopPriv != nil {
			htu := fullURL
			if q := strings.IndexByte(htu, '?'); q >= 0 {
				htu = htu[:q]
			}
			proof, err := fakes.SignDPoPProof(f.dpopPriv, http.MethodGet, htu, "", httpsec.ComputeATH(bearer), uuid.NewV7().String(), time.Now())
			if err != nil {
				f.t.Fatal(err)
			}
			req.Header.Set("DPoP", proof)
		}
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: cookie})
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func (f *lifecycleFixture) refresh(lr *lifecycleRealm, token string) *httptest.ResponseRecorder {
	return f.post(lr, "/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {lr.client.ClientID}, "refresh_token": {token}})
}

func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected a compact JWT, got %d segments", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// sessionGrantState reports whether a session and every grant bound to it are still active.
func sessionGrantState(t *testing.T, ctx context.Context, conn *pgx.Conn, sessionID uuid.UUID) (sessionActive bool, activeAccess, activeRefresh, activeFamilies int) {
	t.Helper()
	if err := conn.QueryRow(ctx, `
		SELECT (SELECT revoked_at IS NULL FROM user_sessions WHERE id = $1),
		       (SELECT count(*) FROM issued_access_tokens WHERE user_session_id = $1 AND revoked_at IS NULL),
		       (SELECT count(*) FROM refresh_tokens WHERE user_session_id = $1 AND revoked_at IS NULL),
		       (SELECT count(*) FROM refresh_token_families WHERE user_session_id = $1 AND revoked_at IS NULL)`,
		sessionID).Scan(&sessionActive, &activeAccess, &activeRefresh, &activeFamilies); err != nil {
		t.Fatal(err)
	}
	return
}

func TestPostgreSQL19LogoutEndsOnlyTheHintedSessionAndItsTokens(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "logout-a", "logout-b")
	a, b := f.realms["logout-a"], f.realms["logout-b"]
	observer := f.observer(a.realm.ID)

	s1, _ := f.newSession(a, time.Hour, 30*time.Minute)
	s2, cookie2 := f.newSession(a, time.Hour, 30*time.Minute)
	t1 := f.issueTokens(a, s1, "openid", "offline_access")
	t2 := f.issueTokens(a, s2, "openid", "offline_access")

	if sid := jwtClaims(t, t1.IDToken)["sid"]; sid != s1.String() {
		t.Fatalf("ID token must carry the SSO session id, got %v", sid)
	}

	// Cross-realm: realm B must reject a hint signed by realm A and change nothing.
	cross := f.get(b, "/logout?id_token_hint="+url.QueryEscape(t1.IDToken), "", "")
	if cross.Code < 400 {
		t.Fatalf("realm B accepted realm A's id_token_hint: HTTP %d", cross.Code)
	}
	if active, _, _, _ := sessionGrantState(t, f.ctx, observer, s1); !active {
		t.Fatal("cross-realm logout attempt terminated a session of another realm")
	}

	res := f.get(a, "/logout?id_token_hint="+url.QueryEscape(t1.IDToken)+"&post_logout_redirect_uri="+url.QueryEscape(lifecyclePostLogout)+"&state=s", "", "")
	if res.Code != http.StatusFound || !strings.HasPrefix(res.Header().Get("Location"), lifecyclePostLogout) {
		t.Fatalf("expected redirect to post_logout_redirect_uri, got HTTP %d %q", res.Code, res.Header().Get("Location"))
	}
	if active, at, rt, fam := sessionGrantState(t, f.ctx, observer, s1); active || at != 0 || rt != 0 || fam != 0 {
		t.Fatalf("hinted session not fully revoked: active=%v access=%d refresh=%d families=%d", active, at, rt, fam)
	}
	if active, at, rt, fam := sessionGrantState(t, f.ctx, observer, s2); !active || at == 0 || rt == 0 || fam == 0 {
		t.Fatalf("logout leaked to another session of the same user: active=%v access=%d refresh=%d families=%d", active, at, rt, fam)
	}

	if f.refresh(a, t1.RefreshToken).Code == http.StatusOK {
		t.Fatal("refresh token of the logged-out session still works")
	}
	if f.get(a, "/userinfo", t1.AccessToken, "").Code == http.StatusOK {
		t.Fatal("access token of the logged-out session still passes userinfo")
	}
	if f.get(a, "/userinfo", t2.AccessToken, "").Code != http.StatusOK {
		t.Fatal("access token of the other session must stay valid")
	}

	// Without id_token_hint a plain link must not end the session: it asks for confirmation first.
	res = f.get(a, "/logout?client_id="+a.client.ClientID+"&state=s2", "", cookie2)
	if res.Code != http.StatusSeeOther || !strings.HasPrefix(res.Header().Get("Location"), "/realms/"+a.realm.Slug+"/logout/confirm?") ||
		!strings.Contains(res.Header().Get("Location"), "state=s2") {
		t.Fatalf("hint-less GET logout must redirect to the confirmation page: HTTP %d Location=%q", res.Code, res.Header().Get("Location"))
	}
	if active, _, _, _ := sessionGrantState(t, f.ctx, observer, s2); !active {
		t.Fatal("a hint-less GET logout ended the session without confirmation")
	}
	// A cross-site form cannot confirm on the user's behalf.
	if res := f.postWithCookie(a, "/logout", url.Values{}, cookie2, "cross-site"); res.Code != http.StatusForbidden {
		t.Fatalf("cross-site hint-less POST logout: HTTP %d, want 403", res.Code)
	}
	// Nor can a form from a browser that sends no Fetch Metadata, lacking the page's token.
	if res := f.postWithCookie(a, "/logout", url.Values{}, cookie2, ""); res.Code != http.StatusForbidden {
		t.Fatalf("hint-less POST logout without the confirmation token: HTTP %d, want 403", res.Code)
	}
	// The confirmation form posts same-origin; the browser session cookie identifies the session.
	res = f.postWithCookie(a, "/logout", url.Values{}, cookie2, "same-origin")
	if res.Code != http.StatusFound {
		t.Fatalf("cookie logout: HTTP %d %s", res.Code, res.Body.String())
	}
	if active, at, rt, _ := sessionGrantState(t, f.ctx, observer, s2); active || at != 0 || rt != 0 {
		t.Fatalf("cookie session not revoked: active=%v access=%d refresh=%d", active, at, rt)
	}
	cleared := false
	for _, c := range res.Result().Cookies() {
		if c.Name == sessioncookie.UserSessionCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("logout did not clear the SSO session cookie")
	}
}

func TestPostgreSQL19RefreshExtendsIdleAndNeverOutlivesSession(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "refresh")
	lr := f.realms["refresh"]
	observer := f.observer(lr.realm.ID)

	sessionID, _ := f.newSession(lr, 20*time.Minute, time.Minute)
	tokens := f.issueTokens(lr, sessionID, "openid", "offline_access")

	var idle, absolute, refreshExp time.Time
	if err := observer.QueryRow(f.ctx, `
		SELECT us.idle_expires_at, us.expires_at, max(rt.expires_at)
		FROM user_sessions us JOIN refresh_tokens rt ON rt.user_session_id = us.id
		WHERE us.id = $1 GROUP BY us.idle_expires_at, us.expires_at`, sessionID).Scan(&idle, &absolute, &refreshExp); err != nil {
		t.Fatal(err)
	}
	if !idle.Equal(absolute) {
		t.Fatalf("token issuance must extend idle up to the absolute limit: idle=%s absolute=%s", idle, absolute)
	}
	if refreshExp.After(absolute) {
		t.Fatalf("refresh token outlives its session: refresh=%s session=%s", refreshExp, absolute)
	}
	res := f.refresh(lr, tokens.RefreshToken)
	var rotated zitadel.AccessTokenResponse
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &rotated) != nil || rotated.RefreshToken == "" {
		t.Fatalf("refresh failed: HTTP %d %s", res.Code, res.Body.String())
	}
	// Refreshed tokens keep the RFC 9068 profile and the session binding.
	if at := jwtClaims(t, rotated.AccessToken); at["scope"] != "openid offline_access" {
		t.Fatalf("refreshed access token scope = %v", at["scope"])
	}
	if id := jwtClaims(t, rotated.IDToken); id["sid"] != sessionID.String() {
		t.Fatalf("refreshed id token must keep sid %s, got %v", sessionID, id["sid"])
	} else if aud, _ := id["aud"].([]any); len(aud) != 1 || aud[0] != lr.client.ClientID {
		t.Fatalf("refreshed id token aud = %v, want only the client_id", id["aud"])
	}

	// An idle-expired session cannot be revived by its refresh token.
	if _, err := observer.Exec(f.ctx, `UPDATE user_sessions SET idle_expires_at = NOW() - interval '1 second' WHERE id = $1`, sessionID); err != nil {
		t.Fatal(err)
	}
	if res := f.refresh(lr, rotated.RefreshToken); res.Code == http.StatusOK {
		t.Fatal("a refresh token must not revive an idle-expired session")
	}
	second := f.issueTokensExpectFailure(lr, sessionID)
	if second {
		t.Fatal("an idle-expired session must not obtain new tokens")
	}
}

// issueTokensExpectFailure reports whether a code exchange for sessionID unexpectedly succeeded.
func (f *lifecycleFixture) issueTokensExpectFailure(lr *lifecycleRealm, sessionID uuid.UUID) bool {
	f.t.Helper()
	requestID := uuid.NewV7()
	challenge := sha256.Sum256([]byte(lifecycleVerifier))
	if err := database.WithinRealmTx(f.ctx, f.pool, lr.realm.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `
			INSERT INTO auth_requests (id, realm_id, client_ref_id, client_id, redirect_uri, code_challenge, code_challenge_method,
			    scopes, response_type, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'S256', ARRAY['openid','offline_access'], 'code', NOW() + interval '5 minutes')`,
			requestID, lr.realm.ID, lr.client.ID, lr.client.ClientID, lifecycleRedirect, base64.RawURLEncoding.EncodeToString(challenge[:]))
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	session := authentity.Session{ID: sessionID, RealmID: lr.realm.ID, UserID: lr.userID}
	if err := f.repo.CompleteAuthRequest(f.ctx, lr.realm.ID, requestID.String(), session, true); err != nil {
		return false
	}
	return true
}

func TestPostgreSQL19ClaimsFollowRealmAndClientConfiguration(t *testing.T) {
	settings := cliententity.DefaultSettings()
	settings.StandardClaimsInAccessToken = true
	settings.ClaimMappings = []cliententity.ClaimMapping{
		{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org", Destinations: []string{cliententity.DestinationAccessToken}},
		{SourceAttribute: "department", TargetClaim: "team", RequiredScope: "org", Destinations: []string{cliententity.DestinationUserInfo}},
		{SourceAttribute: "tax_id", TargetClaim: "tax", RequiredScope: "org", Destinations: []string{cliententity.DestinationAccessToken, cliententity.DestinationUserInfo}},
	}
	rs := realmentity.DefaultSettings()
	rs.StandardClaims = map[string]string{"email": "email", "name": "full_name"}
	f := newLifecycleFixture(t, settings, rs, "claims")
	lr := f.realms["claims"]

	sessionID, _ := f.newSession(lr, time.Hour, 30*time.Minute)
	tokens := f.issueTokens(lr, sessionID, "openid", "email", "org")

	at := jwtClaims(t, tokens.AccessToken)
	if at["email"] != "user@"+lr.realm.Slug+".test" || at["dept"] != "engineering" {
		t.Fatalf("access token misses configured claims: %v", at)
	}
	for _, forbidden := range []string{"name", "team", "tax", "tax_id", "department"} {
		if _, ok := at[forbidden]; ok {
			t.Fatalf("access token leaked %q: %v", forbidden, at)
		}
	}
	id := jwtClaims(t, tokens.IDToken)
	if _, ok := id["email"]; ok {
		t.Fatalf("ID token must not carry standard claims without opt-in: %v", id)
	}

	res := f.get(lr, "/userinfo", tokens.AccessToken, "")
	var ui map[string]any
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &ui) != nil {
		t.Fatalf("userinfo failed: HTTP %d", res.Code)
	}
	if ui["email"] != at["email"] || ui["team"] != "engineering" {
		t.Fatalf("userinfo misses configured claims: %v", ui)
	}
	for _, forbidden := range []string{"name", "dept", "tax", "tax_id"} {
		if _, ok := ui[forbidden]; ok {
			t.Fatalf("userinfo leaked %q (unrequested scope, other destination or sensitive): %v", forbidden, ui)
		}
	}
}

func TestPostgreSQL19OpaqueAccessTokensAreRevokedImmediately(t *testing.T) {
	settings := cliententity.DefaultSettings()
	settings.AccessTokenFormat = cliententity.AccessTokenFormatOpaque
	f := newLifecycleFixture(t, settings, realmentity.DefaultSettings(), "opaque")
	lr := f.realms["opaque"]

	sessionID, cookie := f.newSession(lr, time.Hour, 30*time.Minute)
	tokens := f.issueTokens(lr, sessionID, "openid")
	if strings.Count(tokens.AccessToken, ".") == 2 {
		t.Fatal("opaque client received a JWT access token")
	}
	if f.get(lr, "/userinfo", tokens.AccessToken, "").Code != http.StatusOK {
		t.Fatal("opaque access token must work at userinfo")
	}
	if res := f.postWithCookie(lr, "/logout", url.Values{}, cookie, "same-origin"); res.Code != http.StatusFound {
		t.Fatalf("logout: HTTP %d", res.Code)
	}
	if f.get(lr, "/userinfo", tokens.AccessToken, "").Code == http.StatusOK {
		t.Fatal("opaque access token still valid after logout")
	}
}

func TestPostgreSQL19PasswordResetIsAtomicAndSingleUse(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "reset")
	lr := f.realms["reset"]
	observer := f.observer(lr.realm.ID)
	tokens := postgres.NewActionTokenRepository(f.pool)

	sessionID, _ := f.newSession(lr, time.Hour, 30*time.Minute)
	issued := f.issueTokens(lr, sessionID, "openid", "offline_access")

	raw := "reset-" + uuid.NewV7().String()
	hash := authentity.HashSessionToken(raw) // same SHA-256 lookup hash as action tokens
	if err := tokens.CreateActionToken(f.ctx, lr.realm.ID, lr.userID, authentity.PurposePasswordReset, nil, "", hash, time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	userID, _, err := tokens.ResetPassword(f.ctx, lr.realm.ID, hash, "$argon2id$synthetic", "email")
	if err != nil || userID != lr.userID {
		t.Fatalf("ResetPassword: user=%s err=%v", userID, err)
	}
	if _, _, err := tokens.ResetPassword(f.ctx, lr.realm.ID, hash, "$argon2id$other", "email"); err == nil {
		t.Fatal("reset token accepted twice")
	}
	if active, at, rt, fam := sessionGrantState(t, f.ctx, observer, sessionID); active || at != 0 || rt != 0 || fam != 0 {
		t.Fatalf("reset must end sessions and tokens: active=%v access=%d refresh=%d families=%d", active, at, rt, fam)
	}
	var stored string
	if err := observer.QueryRow(f.ctx, `SELECT secret_data FROM user_credentials WHERE user_id = $1 AND type = 'password'`, lr.userID).Scan(&stored); err != nil || stored != "$argon2id$synthetic" {
		t.Fatalf("password not replaced: %q err=%v", stored, err)
	}
	if f.refresh(lr, issued.RefreshToken).Code == http.StatusOK {
		t.Fatal("refresh token survived the password reset")
	}
}

func TestPostgreSQL19SchemaPublishProtectsClaimAndRecoveryReferences(t *testing.T) {
	settings := cliententity.DefaultSettings()
	settings.ClaimMappings = []cliententity.ClaimMapping{{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org"}}
	rs := realmentity.DefaultSettings()
	rs.StandardClaims = map[string]string{"name": "full_name"}
	rs.PasswordResetEnabled = true
	rs.RecoveryEmailAttribute = "email"
	f := newLifecycleFixture(t, settings, rs, "guard")
	lr := f.realms["guard"]

	current, err := f.identitySvc.GetPublishedSchema(f.ctx, lr.realm.ID)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(mutate func(*identityentity.SchemaDefinition)) error {
		def := identityentity.SchemaDefinition{Attributes: append([]identityentity.AttributeDefinition(nil), current.Definition.Attributes...)}
		mutate(&def)
		draft, err := f.identitySvc.CreateSchemaDraft(f.ctx, lr.realm.ID, nil, def)
		if err != nil {
			return err
		}
		_, _, err = f.identitySvc.PublishSchema(f.ctx, lr.realm.ID, nil, draft.VersionNumber)
		return err
	}
	attrIndex := func(def *identityentity.SchemaDefinition, name string) int {
		for i, a := range def.Attributes {
			if a.Name == name {
				return i
			}
		}
		t.Fatalf("attribute %s not found", name)
		return -1
	}

	for name, mutate := range map[string]func(*identityentity.SchemaDefinition){
		"realm claim attribute made sensitive": func(d *identityentity.SchemaDefinition) { d.Attributes[attrIndex(d, "full_name")].Sensitive = true },
		"client mapping attribute removed": func(d *identityentity.SchemaDefinition) {
			i := attrIndex(d, "department")
			d.Attributes = append(d.Attributes[:i], d.Attributes[i+1:]...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := publish(mutate); !errors.Is(err, identityentity.ErrIncompatibleSchemaChange) {
				t.Fatalf("expected the publish guard to refuse the schema, got %v", err)
			}
		})
	}
	if err := publish(func(d *identityentity.SchemaDefinition) {
		d.Attributes = append(d.Attributes, identityentity.AttributeDefinition{Name: "nickname", Label: "Apelido", Type: identityentity.TypeString})
	}); err != nil {
		t.Fatalf("an unrelated additive change must publish: %v", err)
	}
}

// TestPostgreSQL19PasswordResetVerifiesOnlyTheAddressItWasSentTo checks that completing a reset
// proves ownership only of the address the link was mailed to: once the account's e-mail changed,
// the old link still resets the password but does not mark the new address verified.
func TestPostgreSQL19PasswordResetVerifiesOnlyTheAddressItWasSentTo(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "resetmail")
	lr := f.realms["resetmail"]
	observer := f.observer(lr.realm.ID)
	tokens := postgres.NewActionTokenRepository(f.pool)
	original := "user@" + lr.realm.Slug + ".test"

	verified := func() bool {
		t.Helper()
		var at *time.Time
		if err := observer.QueryRow(f.ctx, `SELECT email_verified_at FROM users WHERE id = $1`, lr.userID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at != nil
	}
	issue := func(target string) []byte {
		t.Helper()
		hash := authentity.HashSessionToken("reset-" + uuid.NewV7().String())
		if err := tokens.CreateActionToken(f.ctx, lr.realm.ID, lr.userID, authentity.PurposePasswordReset, nil, target, hash, time.Now().Add(15*time.Minute)); err != nil {
			t.Fatal(err)
		}
		return hash
	}
	if _, err := observer.Exec(f.ctx, `UPDATE users SET email_verified_at = NULL WHERE id = $1`, lr.userID); err != nil {
		t.Fatal(err)
	}

	stale := issue(original)
	if _, err := observer.Exec(f.ctx, `UPDATE users SET attributes = jsonb_set(attributes, '{email}', '"attacker@example.test"') WHERE id = $1`, lr.userID); err != nil {
		t.Fatal(err)
	}
	// Changing the recovery address retires links mailed to the old one: whoever still reads that
	// mailbox must not reset the password.
	if _, _, err := tokens.ResetPassword(f.ctx, lr.realm.ID, stale, "$argon2id$synthetic", "email"); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("a link mailed to the previous address must be refused, got %v", err)
	}
	var replaced int
	if err := observer.QueryRow(f.ctx, `SELECT count(*) FROM user_credentials WHERE user_id = $1 AND type = 'password' AND secret_data = '$argon2id$synthetic'`, lr.userID).Scan(&replaced); err != nil || replaced != 0 {
		t.Fatalf("a refused link must not change the password (rows=%d err=%v)", replaced, err)
	}
	if verified() {
		t.Fatal("a link mailed to the previous address must not verify the current one")
	}

	current := issue("attacker@example.test")
	if _, _, err := tokens.ResetPassword(f.ctx, lr.realm.ID, current, "$argon2id$synthetic2", "email"); err != nil {
		t.Fatal(err)
	}
	if !verified() {
		t.Fatal("a link mailed to the current address proves it and must verify it")
	}
}

func TestPostgreSQL19RefreshDropsScopesWithdrawnFromTheClient(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "scopecut")
	lr := f.realms["scopecut"]
	observer := f.observer(lr.realm.ID)
	if _, err := observer.Exec(f.ctx, `UPDATE clients SET allowed_scopes = ARRAY['openid','profile','offline_access'] WHERE id = $1`, lr.client.ID); err != nil {
		t.Fatal(err)
	}
	sessionID, _ := f.newSession(lr, 20*time.Minute, 20*time.Minute)
	tokens := f.issueTokens(lr, sessionID, "openid", "profile", "offline_access")
	if at := jwtClaims(t, tokens.AccessToken); at["scope"] != "openid profile offline_access" {
		t.Fatalf("initial access token scope = %v", at["scope"])
	}

	// The administrator withdraws "profile" from the client: refreshing must not grant it again.
	if _, err := observer.Exec(f.ctx, `UPDATE clients SET allowed_scopes = ARRAY['openid','offline_access'] WHERE id = $1`, lr.client.ID); err != nil {
		t.Fatal(err)
	}
	res := f.refresh(lr, tokens.RefreshToken)
	var rotated zitadel.AccessTokenResponse
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &rotated) != nil {
		t.Fatalf("refresh failed: HTTP %d %s", res.Code, res.Body.String())
	}
	if at := jwtClaims(t, rotated.AccessToken); at["scope"] != "openid offline_access" {
		t.Fatalf("a withdrawn scope survived the refresh: scope = %v", at["scope"])
	}
}
