package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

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

// TestPostgreSQL19UserInfoEmailVerifiedAndAllowedScopes covers two behaviours of the real flow:
//   - /userinfo releases email_verified=true for a user whose realm e-mail is verified;
//   - standard OpenID scopes outside the client's allowed scopes (here phone) are dropped at
//     /authorize, so they are never stored, consented or granted.
func TestPostgreSQL19UserInfoEmailVerifiedAndAllowedScopes(t *testing.T) {
	t.Run("e-mail sign-in, verified", func(t *testing.T) { testUserInfo(t, false) })
	// An unverified e-mail does not block a realm that signs in with another attribute, and clients
	// are told about it.
	t.Run("CPF sign-in, unverified", func(t *testing.T) { testUserInfo(t, true) })
}

func testUserInfo(t *testing.T, cpfLogin bool) {
	t.Helper()
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(stop)
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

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

	rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "uinfo-" + uuid.NewV4().String()[:8], DisplayName: "UserInfo Realm"})
	if err != nil {
		t.Fatal(err)
	}
	// The realm e-mail attribute is what email_verified refers to.
	if err := database.WithinRealmTx(ctx, pool, rl.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE realms SET settings = settings || '{"recovery_email_attribute":"email"}'::jsonb WHERE id = $1`, rl.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "email", Label: "Email", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: !cpfLogin},
		{Name: "cpf", Label: "CPF", Type: identityentity.TypeCPF, Unique: true, LoginIdentifier: cpfLogin},
		{Name: "phone", Label: "Phone", Type: identityentity.TypeString},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}
	user, err := identities.CreateUserWithOptions(ctx, rl.ID, "administrator", nil, map[string]any{
		"email": "verified.user@example.test", "phone": "+5511999990000",
	}, "", inbound.CreateUserOptions{EmailVerified: !cpfLogin})
	if err != nil {
		t.Fatal(err)
	}

	if rl, err = realms.GetByID(ctx, rl.ID); err != nil || rl.LoginWithoutEmail != cpfLogin {
		t.Fatalf("login_without_email = %v, %v", rl.LoginWithoutEmail, err)
	}

	const redirect = "https://spa.example.test/cb"
	registered, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID: "uinfo-spa", Name: "UserInfo SPA", ClientType: cliententity.TypePublic,
		RedirectURIs: []string{redirect}, AllowedScopes: []string{"openid", "email"},
	})
	if err != nil {
		t.Fatal(err)
	}

	repo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{Pool: pool, KeyGen: keyGen, Clients: clients, Audit: events})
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
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec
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

	// /authorize asks for phone and address, which the client may not receive.
	dpopKey, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	const verifier = "userinfo-verifier-with-sufficient-entropy-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	authRec := serve(httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+url.Values{
		"client_id": {registered.Client.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"openid email phone address"}, "state": {"st"}, "nonce": {"nc"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"dpop_jkt": {fakes.DPoPJKT(&dpopKey.PublicKey)},
	}.Encode(), nil))
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	reqID := loc.Query().Get("authRequestID")
	if authRec.Code != http.StatusFound || reqID == "" {
		t.Fatalf("authorize: %d %s", authRec.Code, authRec.Header().Get("Location"))
	}
	var stored []string
	if err := database.WithinRealmTx(ctx, pool, rl.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT scopes FROM auth_requests WHERE id = $1`, reqID).Scan(&stored)
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stored, []string{"openid", "email"}) {
		t.Fatalf("scopes outside the allowed list must be dropped at /authorize, stored %v", stored)
	}
	pending, err := repo.GetPendingAuthRequest(ctx, rl.ID, reqID)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(pending.Scopes, "phone") || slices.Contains(pending.Scopes, "address") {
		t.Fatalf("consent must not list disallowed scopes, got %v", pending.Scopes)
	}

	if err := repo.CompleteAuthRequest(ctx, rl.ID, reqID, authentity.Session{ID: sessionID, RealmID: rl.ID, UserID: user.ID}, true); err != nil {
		t.Fatal(err)
	}
	cbRec := serve(httptest.NewRequest(http.MethodGet, issuer+"/authorize/callback?id="+url.QueryEscape(reqID), nil))
	cbLoc, _ := url.Parse(cbRec.Header().Get("Location"))
	code := cbLoc.Query().Get("code")
	if code == "" {
		t.Fatalf("authorize/callback: %d %s", cbRec.Code, cbRec.Header().Get("Location"))
	}

	postToken := func(nonce string) *httptest.ResponseRecorder {
		proof, err := fakes.SignDPoPProof(dpopKey, http.MethodPost, issuer+"/token", nonce, "", uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(url.Values{
			"grant_type": {"authorization_code"}, "client_id": {registered.Client.ClientID},
			"code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		return serve(req)
	}
	tokenRec := postToken("")
	if tokenRec.Code == http.StatusBadRequest && tokenRec.Header().Get("DPoP-Nonce") != "" {
		tokenRec = postToken(tokenRec.Header().Get("DPoP-Nonce"))
	}
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("token exchange: %d %s", tokenRec.Code, tokenRec.Body.String())
	}
	var tokens zoidc.AccessTokenResponse
	if err := json.Unmarshal(tokenRec.Body.Bytes(), &tokens); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tokens.Scope.String(), "phone") {
		t.Fatalf("disallowed scope granted: %q", tokens.Scope.String())
	}

	proof, err := fakes.SignDPoPProof(dpopKey, http.MethodGet, issuer+"/userinfo", "", httpsec.ComputeATH(tokens.AccessToken), uuid.NewV7().String(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	uiReq := httptest.NewRequest(http.MethodGet, issuer+"/userinfo", nil)
	uiReq.Header.Set("Authorization", "DPoP "+tokens.AccessToken)
	uiReq.Header.Set("DPoP", proof)
	uiRec := serve(uiReq)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("userinfo: %d %s", uiRec.Code, uiRec.Body.String())
	}
	var claims map[string]any
	if err := json.Unmarshal(uiRec.Body.Bytes(), &claims); err != nil {
		t.Fatal(err)
	}
	if claims["email"] != "verified.user@example.test" || claims["email_verified"] != !cpfLogin {
		t.Fatalf("/userinfo must tell whether the e-mail is verified, got %v", claims)
	}
	var info zoidc.IntrospectionResponse
	at := jwtClaims(t, tokens.AccessToken)
	if err := repo.SetIntrospectionFromToken(ctx, rl.ID, &info, at["jti"].(string), at["sub"].(string), registered.Client.ClientID); err != nil {
		t.Fatalf("introspection: %v", err)
	}
	if cpfLogin {
		// The same token dies as soon as the realm signs in with the e-mail.
		if err := database.WithinRealmTx(ctx, pool, rl.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE realms SET login_without_email = false WHERE id = $1`, rl.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := repo.SetIntrospectionFromToken(ctx, rl.ID, &info, at["jti"].(string), at["sub"].(string), registered.Client.ClientID); err == nil {
			t.Fatal("unverified user of an e-mail realm must not have an active token")
		}
	}
	if _, ok := claims["phone_number"]; ok {
		t.Fatalf("phone_number must not be released without the phone scope, got %v", claims)
	}
}
