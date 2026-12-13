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

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	inboundoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type failingReplayStore struct {
	fail bool
	next outbound.ReplayStore
}

func (f *failingReplayStore) Consume(ctx context.Context, realmID uuid.UUID, items ...oidcentity.ReplayItem) error {
	if f.fail {
		return errors.New("simulated database outage")
	}
	return f.next.Consume(ctx, realmID, items...)
}

func signCustomClientAssertion(t *testing.T, priv *ecdsa.PrivateKey, headerOverrides map[string]any, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(httpsec.ClientAssertionJWTType))
	if typ, ok := headerOverrides["typ"]; ok {
		opts = (&jose.SignerOptions{}).WithType(jose.ContentType(typ.(string)))
	}
	jwk := &jose.JSONWebKey{Key: priv}
	if kid, ok := headerOverrides["kid"].(string); ok {
		jwk.KeyID = kid
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jwk}, opts)
	if err != nil {
		t.Fatalf("jose.NewSigner: %v", err)
	}
	rawClaims, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	obj, err := signer.Sign(rawClaims)
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("compact serialize: %v", err)
	}
	return compact
}

// TestPostgreSQL19PrivateKeyJWTAndAntiReplay verifies confidential private_key_jwt across all
// back-channel endpoints, public client grants, strict negative assertions, cross-endpoint replay
// prevention, and fail-closed 503 behavior on persistence outages under PostgreSQL 19 RLS.
func TestPostgreSQL19PrivateKeyJWTAndAntiReplay(t *testing.T) {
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
	custodian := credentialTestAdmin(t, ctx, pool, true)

	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	events := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, events, nil)
	keyRepo := postgres.NewClientPublicKeyRepository(pool)
	clients := clientusecase.NewService(postgres.NewClientRepository(pool), keyRepo, cryptoadapter.NewClientPublicKeyValidator(), txManager, events, nil)
	secStore := postgres.NewSecurityStoreRepository(pool)
	replayWrapper := &failingReplayStore{next: secStore}

	rlA, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "p2-a-" + uuid.NewV4().String()[:8], DisplayName: "Phase2 A"})
	if err != nil {
		t.Fatal(err)
	}
	rlB, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "p2-b-" + uuid.NewV4().String()[:8], DisplayName: "Phase2 B"})
	if err != nil {
		t.Fatal(err)
	}

	const confRedirect = "https://conf.example.test/cb"
	const pubRedirect = "https://pub.example.test/cb"

	confSettings := cliententity.DefaultSettings()
	confSettings.ServiceAccount = &cliententity.ServiceAccount{
		Enabled:     true,
		Permissions: []string{cliententity.PermissionUsersRead},
	}
	confClient, err := clients.Create(ctx, rlA.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID:      "conf-client",
		Name:          "Confidential Client",
		ClientType:    cliententity.TypeConfidential,
		RedirectURIs:  []string{confRedirect},
		AllowedScopes: []string{"openid", "offline_access"},
		Settings:      &confSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubClient, err := clients.Create(ctx, rlA.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID:      "pub-client",
		Name:          "Public Client",
		ClientType:    cliententity.TypePublic,
		RedirectURIs:  []string{pubRedirect},
		AllowedScopes: []string{"openid", "offline_access"},
	})
	if err != nil {
		t.Fatal(err)
	}

	privAuth, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	privHTTP, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	registeredAuthKey, err := clients.RegisterPublicKey(ctx, rlA.ID, "administrator", &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confClient.Client.ID,
		Purpose:     cliententity.KeyPurposeClientAuth,
		KID:         "conf-auth-1",
		PublicJWK:   fakes.PublicJWKBytes(&privAuth.PublicKey, "conf-auth-1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clients.RegisterPublicKey(ctx, rlA.ID, "administrator", &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confClient.Client.ID,
		Purpose:     cliententity.KeyPurposeHTTPSignature,
		KID:         "conf-http-1",
		PublicJWK:   fakes.PublicJWKBytes(&privHTTP.PublicKey, "conf-http-1"),
	}); err != nil {
		t.Fatal(err)
	}

	repo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{
		Pool: pool, KeyGen: keyGen, Clients: clients, Audit: events,
	})
	const baseURL = "https://sso.example.test"
	issuerA := baseURL + "/realms/" + rlA.Slug
	issuerB := baseURL + "/realms/" + rlB.Slug

	handler, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: baseURL,
		Lookup:        multiRealmLookup{rlA.Slug: rlA, rlB.Slug: rlB},
		Repository:    repo,
		Tx:            txManager,
		ClientKeys:    keyRepo,
		Replay:        replayWrapper,
		DPoPNonces:    secStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	dpopJKT := fakes.DPoPJKT(&dpopPriv.PublicKey)

	userID := uuid.NewV7()
	sessionID := uuid.NewV7()
	if err := database.WithinRealmTx(ctx, pool, rlA.ID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, realm_id) VALUES ($1, $2)`, userID, rlA.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO user_sessions (id, realm_id, user_id, session_token_hash, csrf_token_hash, expires_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5, NOW() + interval '30 minutes', NOW() + interval '15 minutes')`,
			sessionID, rlA.ID, userID, []byte(uuid.NewV7().String()), []byte(uuid.NewV7().String()))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	issueAuthCode := func(cl cliententity.Client, redirect, verifier string) string {
		t.Helper()
		sum := sha256.Sum256([]byte(verifier))
		reqID := uuid.NewV7()
		if err := database.WithinRealmTx(ctx, pool, rlA.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO auth_requests (id, realm_id, client_ref_id, client_id, redirect_uri, code_challenge,
					code_challenge_method, scopes, response_type, dpop_jkt, expires_at)
				VALUES ($1, $2, $3, $4, $5, $6, 'S256', ARRAY['openid','offline_access'], 'code', $7, NOW() + interval '5 minutes')`,
				reqID, rlA.ID, cl.ID, cl.ClientID, redirect, base64.RawURLEncoding.EncodeToString(sum[:]), dpopJKT)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := repo.CompleteAuthRequest(ctx, rlA.ID, reqID.String(), authentity.Session{ID: sessionID, RealmID: rlA.ID, UserID: userID}, true); err != nil {
			t.Fatal(err)
		}
		code := uuid.NewV7().String()
		if err := repo.SaveAuthCode(ctx, rlA.ID, reqID.String(), code); err != nil {
			t.Fatal(err)
		}
		return code
	}

	var dpopNonce string
	postFormRaw := func(path, rawBody, basicUser, basicPass, nonce string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, issuerA+path, strings.NewReader(rawBody)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if basicUser != "" {
			req.SetBasicAuth(basicUser, basicPass)
		}
		if path == "/token" {
			proof, err := fakes.SignDPoPProof(dpopPriv, http.MethodPost, issuerA+path, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("DPoP", proof)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	postForm := func(path, rawBody string, basicUser, basicPass string) *httptest.ResponseRecorder {
		rec := postFormRaw(path, rawBody, basicUser, basicPass, dpopNonce)
		if path == "/token" && rec.Code == http.StatusBadRequest && rec.Header().Get("DPoP-Nonce") != "" {
			dpopNonce = rec.Header().Get("DPoP-Nonce")
			// Note: retry must only be used by single-use assertion callers below (they call postTokenWithAssertion);
			// for non-assertion callers (like public client) this handles transparent retry!
			rec = postFormRaw(path, rawBody, basicUser, basicPass, dpopNonce)
		}
		return rec
	}
	postTokenWithAssertion := func(priv *ecdsa.PrivateKey, kid, clientID string, extra url.Values) *httptest.ResponseRecorder {
		send := func(nonce string) *httptest.ResponseRecorder {
			assertion, err := fakes.SignClientAssertion(priv, kid, clientID, issuerA, uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{}
			for k, v := range extra {
				form[k] = v
			}
			form.Set("client_assertion_type", httpsec.ClientAssertionTypeJWTBearer)
			form.Set("client_assertion", assertion)
			return postFormRaw("/token", form.Encode(), "", "", nonce)
		}
		rec := send(dpopNonce)
		if rec.Code == http.StatusBadRequest && rec.Header().Get("DPoP-Nonce") != "" {
			dpopNonce = rec.Header().Get("DPoP-Nonce")
			rec = send(dpopNonce)
		}
		return rec
	}

	// Warm up AS DPoP nonce so fixed assertions below pass directly with 200 on first try.
	warmProof, _ := fakes.SignDPoPProof(dpopPriv, http.MethodPost, issuerA+"/token", "", "", uuid.NewV7().String(), time.Now())
	warmA, _ := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, uuid.NewV7().String(), time.Now())
	warmReq := httptest.NewRequest(http.MethodPost, issuerA+"/token", strings.NewReader(url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {warmA},
	}.Encode())).WithContext(ctx)
	warmReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	warmReq.Header.Set("DPoP", warmProof)
	warmRec := httptest.NewRecorder()
	handler.ServeHTTP(warmRec, warmReq)
	if n := warmRec.Header().Get("DPoP-Nonce"); n != "" {
		dpopNonce = n
	}

	// 1. Confidential authorization_code -> persistence failure returns 503 WITHOUT consuming the code.
	const confVerifier = "conf-verifier-with-sufficient-entropy-0123456789"
	confCode := issueAuthCode(confClient.Client, confRedirect, confVerifier)
	replayWrapper.fail = true
	aFail, err := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, uuid.NewV7().String(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec503 := postForm("/token", url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {confCode},
		"redirect_uri":          {confRedirect},
		"code_verifier":         {confVerifier},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {aFail},
	}.Encode(), "", "")
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("persistence outage: got %d %s, want 503", rec503.Code, rec503.Body.String())
	}
	replayWrapper.fail = false

	// Code must still be redeemable once persistence recovers (with a fresh assertion).
	recOK := postTokenWithAssertion(privAuth, "conf-auth-1", "conf-client", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {confCode},
		"redirect_uri":  {confRedirect},
		"code_verifier": {confVerifier},
	})
	if recOK.Code != http.StatusOK {
		t.Fatalf("confidential authorization_code after outage recovery failed: %d %s", recOK.Code, recOK.Body.String())
	}
	var confTok zoidc.AccessTokenResponse
	if err := json.Unmarshal(recOK.Body.Bytes(), &confTok); err != nil {
		t.Fatal(err)
	}
	if confTok.AccessToken == "" || confTok.RefreshToken == "" {
		t.Fatalf("expected access and refresh tokens, got %+v", confTok)
	}

	// 2. Confidential refresh_token, /introspect, client_credentials, /revoke via private_key_jwt.
	aRef, _ := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, uuid.NewV7().String(), time.Now())
	recRef := postForm("/token", url.Values{
		"grant_type":            {"refresh_token"},
		"refresh_token":         {confTok.RefreshToken},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {aRef},
	}.Encode(), "", "")
	if recRef.Code != http.StatusOK {
		t.Fatalf("confidential refresh_token failed: %d %s", recRef.Code, recRef.Body.String())
	}
	var confTok2 zoidc.AccessTokenResponse
	_ = json.Unmarshal(recRef.Body.Bytes(), &confTok2)

	aIntro, _ := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, uuid.NewV7().String(), time.Now())
	recIntro := postForm("/introspect", url.Values{
		"token":                 {confTok2.AccessToken},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {aIntro},
	}.Encode(), "", "")
	if recIntro.Code != http.StatusOK || !strings.Contains(recIntro.Body.String(), `"active":true`) {
		t.Fatalf("confidential /introspect failed: %d %s", recIntro.Code, recIntro.Body.String())
	}

	aCC, _ := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, uuid.NewV7().String(), time.Now())
	recCC := postForm("/token", url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {aCC},
	}.Encode(), "", "")
	if recCC.Code != http.StatusOK || !strings.Contains(recCC.Body.String(), `"access_token"`) {
		t.Fatalf("confidential client_credentials failed: %d %s", recCC.Code, recCC.Body.String())
	}

	aRev, _ := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, uuid.NewV7().String(), time.Now())
	recRev := postForm("/revoke", url.Values{
		"token":                 {confTok2.AccessToken},
		"token_type_hint":       {"access_token"},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {aRev},
	}.Encode(), "", "")
	if recRev.Code != http.StatusOK {
		t.Fatalf("confidential /revoke failed: %d %s", recRev.Code, recRev.Body.String())
	}

	// 3. Cross-endpoint replay: reusing jti from /token on /introspect and /revoke MUST fail.
	sharedJTI := uuid.NewV7().String()
	sharedAssertion, _ := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, sharedJTI, time.Now())
	recTokReuse := postForm("/token", url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {sharedAssertion},
	}.Encode(), "", "")
	if recTokReuse.Code != http.StatusOK {
		t.Fatalf("initial token with sharedJTI failed: %d %s", recTokReuse.Code, recTokReuse.Body.String())
	}
	for _, ep := range []string{"/introspect", "/revoke"} {
		recReplayed := postForm(ep, url.Values{
			"token":                 {confTok2.AccessToken},
			"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
			"client_assertion":      {sharedAssertion},
		}.Encode(), "", "")
		if recReplayed.Code != http.StatusUnauthorized || !strings.Contains(recReplayed.Body.String(), "invalid_client") {
			t.Fatalf("cross-endpoint replay on %s: got %d %s, want 401 invalid_client", ep, recReplayed.Code, recReplayed.Body.String())
		}
	}

	// 4. Negative assertion / downgrade / duplication / purpose mismatch cases.
	now := time.Now().UTC()
	baseClaims := func() map[string]any {
		return map[string]any{
			"iss": "conf-client",
			"sub": "conf-client",
			"aud": issuerA,
			"iat": now.Unix(),
			"exp": now.Add(45 * time.Second).Unix(),
			"jti": uuid.NewV7().String(),
		}
	}
	negCases := []struct {
		name      string
		rawBody   string
		basicUser string
		basicPass string
		wantCode  int
	}{
		{
			name:      "http basic",
			rawBody:   url.Values{"grant_type": {"client_credentials"}}.Encode(),
			basicUser: "conf-client", basicPass: "legacy-secret", wantCode: http.StatusUnauthorized,
		},
		{
			name: "client_secret in body",
			rawBody: url.Values{
				"grant_type":            {"client_credentials"},
				"client_secret":         {"legacy-secret"},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion":      {aCC},
			}.Encode(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "wrong typ JWT",
			rawBody: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion":      {signCustomClientAssertion(t, privAuth, map[string]any{"kid": "conf-auth-1", "typ": "JWT"}, baseClaims())},
			}.Encode(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "aud points to /token endpoint",
			rawBody: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion": {func() string {
					c := baseClaims()
					c["aud"] = issuerA + "/token"
					return signCustomClientAssertion(t, privAuth, map[string]any{"kid": "conf-auth-1"}, c)
				}()},
			}.Encode(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "aud points to other realm",
			rawBody: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion": {func() string {
					c := baseClaims()
					c["aud"] = issuerB
					return signCustomClientAssertion(t, privAuth, map[string]any{"kid": "conf-auth-1"}, c)
				}()},
			}.Encode(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "aud has multiple entries",
			rawBody: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion": {func() string {
					c := baseClaims()
					c["aud"] = []string{issuerA, "https://other.example.test"}
					return signCustomClientAssertion(t, privAuth, map[string]any{"kid": "conf-auth-1"}, c)
				}()},
			}.Encode(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "exp minus iat exceeds 60s",
			rawBody: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion": {func() string {
					c := baseClaims()
					c["exp"] = now.Add(61 * time.Second).Unix()
					return signCustomClientAssertion(t, privAuth, map[string]any{"kid": "conf-auth-1"}, c)
				}()},
			}.Encode(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "http_signature key rejected for client_auth",
			rawBody: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion":      {signCustomClientAssertion(t, privHTTP, map[string]any{"kid": "conf-http-1"}, baseClaims())},
			}.Encode(),
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "duplicate client_assertion parameter",
			rawBody: "grant_type=client_credentials&client_assertion_type=" + url.QueryEscape(httpsec.ClientAssertionTypeJWTBearer) +
				"&client_assertion=" + url.QueryEscape(signCustomClientAssertion(t, privAuth, map[string]any{"kid": "conf-auth-1"}, baseClaims())) +
				"&client_assertion=" + url.QueryEscape(signCustomClientAssertion(t, privAuth, map[string]any{"kid": "conf-auth-1"}, baseClaims())),
			wantCode: http.StatusBadRequest,
		},
	}
	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postForm("/token", tc.rawBody, tc.basicUser, tc.basicPass)
			if rec.Code != tc.wantCode {
				t.Fatalf("got HTTP %d %s, want %d", rec.Code, rec.Body.String(), tc.wantCode)
			}
		})
	}

	// Revoking conf-auth-1 immediately blocks new assertions signed with it.
	if _, err := clients.RevokePublicKey(ctx, rlA.ID, "administrator", &custodian, confClient.Client.ID, registeredAuthKey.ID); err != nil {
		t.Fatal(err)
	}
	aAfterRevoke, _ := fakes.SignClientAssertion(privAuth, "conf-auth-1", "conf-client", issuerA, uuid.NewV7().String(), time.Now())
	recRevokedKey := postForm("/token", url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {aAfterRevoke},
	}.Encode(), "", "")
	if recRevokedKey.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key still accepted: %d %s", recRevokedKey.Code, recRevokedKey.Body.String())
	}

	// 5. Public client authorization_code, refresh_token, and /revoke with method none.
	const pubVerifier = "pub-verifier-with-sufficient-entropy-0123456789"
	pubCode := issueAuthCode(pubClient.Client, pubRedirect, pubVerifier)
	recPubTok := postForm("/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"pub-client"},
		"code":          {pubCode},
		"redirect_uri":  {pubRedirect},
		"code_verifier": {pubVerifier},
	}.Encode(), "", "")
	if recPubTok.Code != http.StatusOK {
		t.Fatalf("public authorization_code failed: %d %s", recPubTok.Code, recPubTok.Body.String())
	}
	var pubTok zoidc.AccessTokenResponse
	_ = json.Unmarshal(recPubTok.Body.Bytes(), &pubTok)

	recPubRef := postForm("/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"pub-client"},
		"refresh_token": {pubTok.RefreshToken},
	}.Encode(), "", "")
	if recPubRef.Code != http.StatusOK {
		t.Fatalf("public refresh_token failed: %d %s", recPubRef.Code, recPubRef.Body.String())
	}
	var pubTok2 zoidc.AccessTokenResponse
	_ = json.Unmarshal(recPubRef.Body.Bytes(), &pubTok2)

	recPubRev := postForm("/revoke", url.Values{
		"client_id":       {"pub-client"},
		"token":           {pubTok2.RefreshToken},
		"token_type_hint": {"refresh_token"},
	}.Encode(), "", "")
	if recPubRev.Code != http.StatusOK {
		t.Fatalf("public /revoke failed: %d %s", recPubRev.Code, recPubRev.Body.String())
	}
}
