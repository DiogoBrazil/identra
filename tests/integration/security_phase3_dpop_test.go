package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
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
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

// TestPostgreSQL19DPoPEndToEndAndSecurityProperties verifies mandatory RFC 9449 DPoP across
// /authorize, /token (all 3 grants + AS use_dpop_nonce challenge), /userinfo, and /introspect
// under PostgreSQL 19 RLS.
func TestPostgreSQL19DPoPEndToEndAndSecurityProperties(t *testing.T) {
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
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	identities := identityusecase.NewService(postgres.NewIdentityRepository(pool), hasher, cryptoadapter.NewHKDFIndexHasher([]byte("0123456789abcdef0123456789abcdef")), txManager, events, nil, nil)
	secStore := postgres.NewSecurityStoreRepository(pool)

	rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "dpop-" + uuid.NewV4().String()[:8], DisplayName: "DPoP Realm"})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "email", Label: "Email", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
		{Name: "name", Label: "Name", Type: identityentity.TypeString},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}
	user, err := identities.CreateUserWithOptions(ctx, rl.ID, "administrator", nil, map[string]any{
		"email": "dpop.user@example.test", "name": "DPoP User",
	}, "", inbound.CreateUserOptions{EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}

	const pubRedirect = "https://spa.example.test/cb"
	const confRedirect = "https://web.example.test/cb"
	pubRes, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID:      "spa-dpop",
		Name:          "SPA DPoP",
		ClientType:    cliententity.TypePublic,
		RedirectURIs:  []string{pubRedirect},
		AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
	})
	if err != nil {
		t.Fatal(err)
	}

	confSettings := cliententity.DefaultSettings()
	confSettings.ServiceAccount = &cliententity.ServiceAccount{
		Enabled:     true,
		Permissions: []string{cliententity.PermissionUsersRead},
	}
	confRes, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID:      "web-dpop",
		Name:          "Web DPoP",
		ClientType:    cliententity.TypeConfidential,
		RedirectURIs:  []string{confRedirect},
		AllowedScopes: []string{"openid", "profile", "offline_access"},
		Settings:      &confSettings,
	})
	if err != nil {
		t.Fatal(err)
	}

	confAuthPriv, _ := fakes.GenerateTestP256Key()
	confHTTPPriv, _ := fakes.GenerateTestP256Key()
	if _, err := clients.RegisterPublicKey(ctx, rl.ID, "administrator", &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confRes.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "web-auth-1",
		PublicJWK: fakes.PublicJWKBytes(&confAuthPriv.PublicKey, "web-auth-1"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := clients.RegisterPublicKey(ctx, rl.ID, "administrator", &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confRes.Client.ID, Purpose: cliententity.KeyPurposeHTTPSignature, KID: "web-http-1",
		PublicJWK: fakes.PublicJWKBytes(&confHTTPPriv.PublicKey, "web-http-1"),
	}); err != nil {
		t.Fatal(err)
	}

	repo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{
		Pool: pool, KeyGen: keyGen, Clients: clients, Audit: events,
	})
	const baseURL = "https://sso.example.test"
	issuer := baseURL + "/realms/" + rl.Slug
	handler, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: baseURL,
		Lookup:        multiRealmLookup{rl.Slug: rl},
		Repository:    repo,
		Tx:            txManager,
		ClientKeys:    keyRepo,
		Replay:        secStore,
		DPoPNonces:    secStore,
	})
	if err != nil {
		t.Fatal(err)
	}

	sessionID := uuid.NewV7()
	if err := database.WithinRealmTx(ctx, pool, rl.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO user_sessions (id, realm_id, user_id, session_token_hash, csrf_token_hash, expires_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5, NOW() + interval '30 minutes', NOW() + interval '15 minutes')`,
			sessionID, rl.ID, user.ID, []byte(uuid.NewV7().String()), []byte(uuid.NewV7().String()))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Issue authorization code via HTTP /authorize -> repository CompleteAuthRequest -> /authorize/callback
	authorizeCode := func(cl cliententity.Client, redirect, verifier, jkt string) string {
		t.Helper()
		sum := sha256.Sum256([]byte(verifier))
		chal := base64.RawURLEncoding.EncodeToString(sum[:])
		q := url.Values{
			"client_id":             {cl.ClientID},
			"redirect_uri":          {redirect},
			"response_type":         {"code"},
			"scope":                 {"openid profile email offline_access"},
			"state":                 {"st-1"},
			"nonce":                 {"nc-1"},
			"code_challenge":        {chal},
			"code_challenge_method": {"S256"},
		}
		if jkt != "" {
			q.Set("dpop_jkt", jkt)
		}
		recAuth := httptest.NewRecorder()
		handler.ServeHTTP(recAuth, httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+q.Encode(), nil).WithContext(ctx))
		if recAuth.Code != http.StatusFound {
			t.Fatalf("authorize returned %d %s", recAuth.Code, recAuth.Body.String())
		}
		loc, _ := url.Parse(recAuth.Header().Get("Location"))
		if loc.Query().Get("error") != "" {
			t.Fatalf("authorize error redirect: %s", loc.String())
		}
		reqID := loc.Query().Get("authRequestID")
		if err := repo.CompleteAuthRequest(ctx, rl.ID, reqID, authentity.Session{ID: sessionID, RealmID: rl.ID, UserID: user.ID}, true); err != nil {
			t.Fatal(err)
		}
		recCB := httptest.NewRecorder()
		handler.ServeHTTP(recCB, httptest.NewRequest(http.MethodGet, issuer+"/authorize/callback?id="+url.QueryEscape(reqID), nil).WithContext(ctx))
		if recCB.Code != http.StatusFound {
			t.Fatalf("authorize/callback returned %d %s", recCB.Code, recCB.Body.String())
		}
		rpLoc, _ := url.Parse(recCB.Header().Get("Location"))
		code := rpLoc.Query().Get("code")
		if code == "" {
			t.Fatalf("missing code in callback: %s", rpLoc.String())
		}
		return code
	}

	// 1. Missing or invalid dpop_jkt at /authorize must be rejected.
	sum := sha256.Sum256([]byte("verifier-missing-dpop-with-sufficient-entropy-0123"))
	for _, badJKT := range []string{"", "not-valid-thumbprint"} {
		q := url.Values{
			"client_id": {"spa-dpop"}, "redirect_uri": {pubRedirect}, "response_type": {"code"},
			"scope": {"openid"}, "state": {"s1"}, "nonce": {"n1"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		}
		if badJKT != "" {
			q.Set("dpop_jkt", badJKT)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+q.Encode(), nil).WithContext(ctx))
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if loc.Query().Get("error") != "invalid_request" {
			t.Fatalf("expected invalid_request redirect for bad dpop_jkt %q, got code=%d loc=%s", badJKT, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 2. Public client flow: use_dpop_nonce challenge, mismatch JKT does NOT consume code, then valid exchange.
	pubDPoP1, _ := fakes.GenerateTestP256Key()
	wrongDPoP, _ := fakes.GenerateTestP256Key()
	const pubVerifier = "pub-dpop-verifier-with-sufficient-entropy-01234567"
	pubCode := authorizeCode(pubRes.Client, pubRedirect, pubVerifier, fakes.DPoPJKT(&pubDPoP1.PublicKey))

	postToken := func(form url.Values, proof string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode())).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// First call without nonce gets 400 use_dpop_nonce + DPoP-Nonce header.
	codeForm := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"spa-dpop"},
		"code": {pubCode}, "redirect_uri": {pubRedirect}, "code_verifier": {pubVerifier},
	}
	pNoNonce, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodPost, issuer+"/token", "", "", uuid.NewV7().String(), time.Now())
	recNonce := postToken(codeForm, pNoNonce)
	if recNonce.Code != http.StatusBadRequest || !strings.Contains(recNonce.Body.String(), "use_dpop_nonce") || recNonce.Header().Get("DPoP-Nonce") == "" {
		t.Fatalf("expected use_dpop_nonce challenge, got %d %s header=%q", recNonce.Code, recNonce.Body.String(), recNonce.Header().Get("DPoP-Nonce"))
	}
	nonce1 := recNonce.Header().Get("DPoP-Nonce")

	// Wrong DPoP key with its own nonce fails without consuming pubCode.
	pWrong0, _ := fakes.SignDPoPProof(wrongDPoP, http.MethodPost, issuer+"/token", "", "", uuid.NewV7().String(), time.Now())
	recWrongNonce := postToken(codeForm, pWrong0)
	wrongNonce := recWrongNonce.Header().Get("DPoP-Nonce")
	pWrong1, _ := fakes.SignDPoPProof(wrongDPoP, http.MethodPost, issuer+"/token", wrongNonce, "", uuid.NewV7().String(), time.Now())
	recWrongCode := postToken(codeForm, pWrong1)
	if recWrongCode.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for dpop_jkt mismatch, got %d", recWrongCode.Code)
	}

	// Legitimate DPoP key still redeems pubCode!
	pGood1, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodPost, issuer+"/token", nonce1, "", uuid.NewV7().String(), time.Now())
	recPubTok := postToken(codeForm, pGood1)
	if recPubTok.Code != http.StatusOK {
		t.Fatalf("legitimate code exchange failed after wrong-key attempt: %d %s", recPubTok.Code, recPubTok.Body.String())
	}
	var pubTok zoidc.AccessTokenResponse
	_ = json.Unmarshal(recPubTok.Body.Bytes(), &pubTok)
	if pubTok.TokenType != "DPoP" || pubTok.RefreshToken == "" {
		t.Fatalf("expected DPoP token response with refresh_token, got %+v", pubTok)
	}

	// ID token must NOT carry cnf; access token MUST carry cnf.jkt.
	atClaims := jwtClaims(t, pubTok.AccessToken)
	idClaims := jwtClaims(t, pubTok.IDToken)
	if cnf, _ := atClaims["cnf"].(map[string]any); cnf == nil || cnf["jkt"] != fakes.DPoPJKT(&pubDPoP1.PublicKey) {
		t.Fatalf("access token cnf = %v", atClaims["cnf"])
	}
	if idClaims["cnf"] != nil {
		t.Fatalf("id token must NOT have cnf: %v", idClaims["cnf"])
	}

	// 3. Public refresh_token binding: wrong DPoP key must NOT consume or revoke the refresh family!
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa-dpop"}, "refresh_token": {pubTok.RefreshToken}}
	pWrongRef, _ := fakes.SignDPoPProof(wrongDPoP, http.MethodPost, issuer+"/token", wrongNonce, "", uuid.NewV7().String(), time.Now())
	recWrongRef := postToken(refreshForm, pWrongRef)
	if recWrongRef.Code == http.StatusOK {
		t.Fatal("attacker without bound DPoP key refreshed public refresh_token")
	}
	// Legitimate key still rotates RT1 -> RT2 cleanly, and concurrent calls with same nonce + different jtis work!
	pRef1, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodPost, issuer+"/token", nonce1, "", uuid.NewV7().String(), time.Now())
	recPubRef := postToken(refreshForm, pRef1)
	if recPubRef.Code != http.StatusOK {
		t.Fatalf("legitimate refresh failed after wrong-key attempt: %d %s", recPubRef.Code, recPubRef.Body.String())
	}
	var pubTok2 zoidc.AccessTokenResponse
	_ = json.Unmarshal(recPubRef.Body.Bytes(), &pubTok2)

	// Reusing rotated RT1 with wrong key still fails WITHOUT revoking RT2!
	pWrongReused, _ := fakes.SignDPoPProof(wrongDPoP, http.MethodPost, issuer+"/token", wrongNonce, "", uuid.NewV7().String(), time.Now())
	if rec := postToken(refreshForm, pWrongReused); rec.Code == http.StatusOK {
		t.Fatal("wrong key on rotated RT1 succeeded")
	}
	pRef2, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodPost, issuer+"/token", nonce1, "", uuid.NewV7().String(), time.Now())
	recRT2 := postToken(url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa-dpop"}, "refresh_token": {pubTok2.RefreshToken}}, pRef2)
	if recRT2.Code != http.StatusOK {
		t.Fatalf("RT2 should remain valid when third party lacking DPoP key presented RT1: %d %s", recRT2.Code, recRT2.Body.String())
	}
	var pubTok3 zoidc.AccessTokenResponse
	_ = json.Unmarshal(recRT2.Body.Bytes(), &pubTok3)

	// Reusing rotated RT1 WITH legitimate key MUST revoke the entire family (including RT3).
	pReuseLegit, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodPost, issuer+"/token", nonce1, "", uuid.NewV7().String(), time.Now())
	if rec := postToken(refreshForm, pReuseLegit); rec.Code != http.StatusBadRequest {
		t.Fatalf("reuse of RT1 with legit key: got %d", rec.Code)
	}
	pRT3, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodPost, issuer+"/token", nonce1, "", uuid.NewV7().String(), time.Now())
	if rec := postToken(url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa-dpop"}, "refresh_token": {pubTok3.RefreshToken}}, pRT3); rec.Code == http.StatusOK {
		t.Fatal("RT3 must be revoked after legitimate reuse of RT1")
	}

	// 4. UserInfo DPoP enforcement & negative cases, plus Bearer rejection.
	callUserInfo := func(authHeader, proof string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, issuer+"/userinfo", nil).WithContext(ctx)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := callUserInfo("Bearer "+pubTok3.AccessToken, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("UserInfo accepted Bearer: %d", rec.Code)
	}
	badATHProof, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodGet, issuer+"/userinfo", "", httpsec.ComputeATH("wrong-token"), uuid.NewV7().String(), time.Now())
	if rec := callUserInfo("DPoP "+pubTok3.AccessToken, badATHProof); rec.Code != http.StatusUnauthorized {
		t.Fatalf("UserInfo accepted wrong ath: %d", rec.Code)
	}
	// Note: pubTok3 was revoked when RT1 reuse occurred above! So re-issue a fresh pub token to test active UserInfo + Introspect.
	pubCode2 := authorizeCode(pubRes.Client, pubRedirect, pubVerifier, fakes.DPoPJKT(&pubDPoP1.PublicKey))
	pGoodFresh, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodPost, issuer+"/token", nonce1, "", uuid.NewV7().String(), time.Now())
	recFresh := postToken(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"spa-dpop"},
		"code": {pubCode2}, "redirect_uri": {pubRedirect}, "code_verifier": {pubVerifier},
	}, pGoodFresh)
	if recFresh.Code != http.StatusOK {
		t.Fatalf("fresh public code exchange failed: %d %s", recFresh.Code, recFresh.Body.String())
	}
	var activePubTok zoidc.AccessTokenResponse
	_ = json.Unmarshal(recFresh.Body.Bytes(), &activePubTok)

	uiJTI := uuid.NewV7().String()
	uiProof, _ := fakes.SignDPoPProof(pubDPoP1, http.MethodGet, issuer+"/userinfo", "", httpsec.ComputeATH(activePubTok.AccessToken), uiJTI, time.Now())
	if rec := callUserInfo("DPoP "+activePubTok.AccessToken, uiProof); rec.Code != http.StatusOK {
		t.Fatalf("UserInfo valid DPoP failed: %d %s", rec.Code, rec.Body.String())
	}
	// Replaying exact UserInfo DPoP proof must fail.
	if rec := callUserInfo("DPoP "+activePubTok.AccessToken, uiProof); rec.Code != http.StatusUnauthorized {
		t.Fatalf("UserInfo replayed jti succeeded: %d", rec.Code)
	}

	// 5. Confidential client: key separation, refresh DPoP key rotation, concurrent nonce reuse, and /introspect cnf.jkt.
	confDPoP1, _ := fakes.GenerateTestP256Key()
	confDPoP2, _ := fakes.GenerateTestP256Key()
	const confVerifier = "conf-dpop-verifier-with-sufficient-entropy-0123456"
	confCode := authorizeCode(confRes.Client, confRedirect, confVerifier, fakes.DPoPJKT(&confDPoP1.PublicKey))

	postConfToken := func(extra url.Values, proofPriv *ecdsa.PrivateKey, nonce string) *httptest.ResponseRecorder {
		assertion, _ := fakes.SignClientAssertion(confAuthPriv, "web-auth-1", "web-dpop", issuer, uuid.NewV7().String(), time.Now())
		proof, _ := fakes.SignDPoPProof(proofPriv, http.MethodPost, issuer+"/token", nonce, "", uuid.NewV7().String(), time.Now())
		form := url.Values{}
		for k, v := range extra {
			form[k] = v
		}
		form.Set("client_assertion_type", httpsec.ClientAssertionTypeJWTBearer)
		form.Set("client_assertion", assertion)
		return postToken(form, proof)
	}

	// Attempting to use registered client_auth or http_signature key as DPoP key must be rejected.
	for _, registeredKey := range []*ecdsa.PrivateKey{confAuthPriv, confHTTPPriv} {
		recSep := postConfToken(url.Values{"grant_type": {"client_credentials"}}, registeredKey, "")
		if recSep.Code != http.StatusBadRequest || !strings.Contains(recSep.Body.String(), "invalid_dpop_proof") {
			t.Fatalf("registered key accepted as DPoP proof: %d %s", recSep.Code, recSep.Body.String())
		}
	}

	recConfChallenge := postConfToken(url.Values{
		"grant_type": {"authorization_code"}, "code": {confCode},
		"redirect_uri": {confRedirect}, "code_verifier": {confVerifier},
	}, confDPoP1, "")
	confNonce1 := recConfChallenge.Header().Get("DPoP-Nonce")
	if confNonce1 == "" {
		t.Fatalf("expected nonce challenge for confDPoP1, got %d %s", recConfChallenge.Code, recConfChallenge.Body.String())
	}

	// Redeem confCode with confDPoP1, then rotate to confDPoP2 via confidential refresh_token.
	recConfTok := postConfToken(url.Values{
		"grant_type": {"authorization_code"}, "code": {confCode},
		"redirect_uri": {confRedirect}, "code_verifier": {confVerifier},
	}, confDPoP1, confNonce1)
	if recConfTok.Code != http.StatusOK {
		t.Fatalf("confidential code exchange failed: %d %s", recConfTok.Code, recConfTok.Body.String())
	}
	var confTok zoidc.AccessTokenResponse
	_ = json.Unmarshal(recConfTok.Body.Bytes(), &confTok)

	// Refresh with NEW DPoP key confDPoP2 (fetch nonce for confDPoP2 first).
	recConfNonce2 := postConfToken(url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {confTok.RefreshToken},
	}, confDPoP2, "")
	confNonce2 := recConfNonce2.Header().Get("DPoP-Nonce")
	recConfRef := postConfToken(url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {confTok.RefreshToken},
	}, confDPoP2, confNonce2)
	if recConfRef.Code != http.StatusOK {
		t.Fatalf("confidential DPoP key rotation refresh failed: %d %s", recConfRef.Code, recConfRef.Body.String())
	}
	var confTok2 zoidc.AccessTokenResponse
	_ = json.Unmarshal(recConfRef.Body.Bytes(), &confTok2)
	conf2Claims := jwtClaims(t, confTok2.AccessToken)
	if cnf, _ := conf2Claims["cnf"].(map[string]any); cnf == nil || cnf["jkt"] != fakes.DPoPJKT(&confDPoP2.PublicKey) {
		t.Fatalf("rotated access token cnf = %v, want %s", conf2Claims["cnf"], fakes.DPoPJKT(&confDPoP2.PublicKey))
	}

	// Concurrent client_credentials calls sharing one nonce with distinct jtis must both succeed.
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			rec := postConfToken(url.Values{"grant_type": {"client_credentials"}}, confDPoP2, confNonce2)
			if rec.Code != http.StatusOK {
				errs <- context.DeadlineExceeded
			}
		})
	}
	wg.Wait()
	close(errs)
	if len(errs) != 0 {
		t.Fatal("concurrent requests sharing valid DPoP nonce failed")
	}

	// Introspection must return token_type=DPoP and cnf.jkt for active access token.
	introAssertion, _ := fakes.SignClientAssertion(confAuthPriv, "web-auth-1", "web-dpop", issuer, uuid.NewV7().String(), time.Now())
	recIntro := postTokenOrIntrospect(t, handler, ctx, issuer+"/introspect", url.Values{
		"token":                 {confTok2.AccessToken},
		"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
		"client_assertion":      {introAssertion},
	})
	var introMap map[string]any
	_ = json.Unmarshal(recIntro.Body.Bytes(), &introMap)
	if introMap["active"] != true || introMap["token_type"] != "DPoP" {
		t.Fatalf("introspect = %v", introMap)
	}
	if cnf, _ := introMap["cnf"].(map[string]any); cnf == nil || cnf["jkt"] != fakes.DPoPJKT(&confDPoP2.PublicKey) {
		t.Fatalf("introspect cnf = %v", introMap["cnf"])
	}
}

func postTokenOrIntrospect(t *testing.T, handler *inboundoidc.MultiRealmHandler, ctx context.Context, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	_ = jose.ES256
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode())).WithContext(ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}
