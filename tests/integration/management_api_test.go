package integration

import (
	"context"
	"crypto/ecdsa"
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

	"github.com/jackc/pgx/v5"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	managementhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http/management"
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
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type createUserResponseForTest struct {
	ID uuid.UUID `json:"id"`
}

type managementVerifier struct {
	v *inboundoidc.ServiceAccountVerifier
}

func (m managementVerifier) Verify(ctx context.Context, raw string) (managementhttp.Token, error) {
	tok, err := m.v.Verify(ctx, raw)
	return managementhttp.Token{ClientID: tok.ClientID, Scopes: tok.Scopes, DPoPJKT: tok.DPoPJKT}, err
}

// TestPostgreSQL19ServiceAccountManagementAPI drives the client_credentials grant and the realm
// management API against PostgreSQL with RLS: realm isolation, live permission checks, masking
// of sensitive attributes and the audit trail.
func TestPostgreSQL19ServiceAccountManagementAPI(t *testing.T) {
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

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	events := auditusecase.NewService(postgres.NewAuditRepository(pool))
	identityRepo := postgres.NewIdentityRepository(pool)
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, events, identityRepo)
	clients := clientusecase.NewService(postgres.NewClientRepository(pool), postgres.NewClientPublicKeyRepository(pool), cryptoadapter.NewClientPublicKeyValidator(), txManager, events, identityRepo)
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	identities := identityusecase.NewService(identityRepo, hasher, cryptoadapter.NewHKDFIndexHasher(masterKey), txManager, events, nil, nil)

	type realmFixture struct {
		httpPriv *ecdsa.PrivateKey
		realm    realmentity.Realm
		svc      inbound.CreateClientResult
		priv     *ecdsa.PrivateKey
		kid      string
		userID   uuid.UUID
	}
	newRealm := func(prefix string, perms ...string) realmFixture {
		rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: prefix + "-" + uuid.NewV4().String()[:8], DisplayName: prefix})
		if err != nil {
			t.Fatal(err)
		}
		draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
			{Name: "name", Label: "Nome", Type: identityentity.TypeString},
			{Name: "document", Label: "Documento", Type: identityentity.TypeString, Sensitive: true},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
			t.Fatal(err)
		}
		u, err := identities.CreateUserWithOptions(ctx, rl.ID, "administrator", nil,
			map[string]any{"email": "alice@" + prefix + ".test", "name": "Alice " + prefix, "document": "secret-doc"}, "",
			inbound.CreateUserOptions{EmailVerified: true})
		if err != nil {
			t.Fatal(err)
		}
		settings := cliententity.DefaultSettings()
		settings.ServiceAccount = &cliententity.ServiceAccount{Enabled: true, Permissions: perms}
		svc, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
			ClientID: "orders-api", Name: "Orders API", ClientType: cliententity.TypeConfidential, Settings: &settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		priv, err := fakes.GenerateTestP256Key()
		if err != nil {
			t.Fatal(err)
		}
		kid := prefix + "-k1"
		if _, err := clients.RegisterPublicKey(ctx, rl.ID, "administrator", &custodian, inbound.RegisterClientKeyParams{
			ClientRefID: svc.Client.ID,
			Purpose:     cliententity.KeyPurposeClientAuth,
			KID:         kid,
			PublicJWK:   fakes.PublicJWKBytes(&priv.PublicKey, kid),
		}); err != nil {
			t.Fatal(err)
		}
		httpPriv, err := fakes.GenerateTestP256Key()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := clients.RegisterPublicKey(ctx, rl.ID, "administrator", &custodian, inbound.RegisterClientKeyParams{ClientRefID: svc.Client.ID, Purpose: cliententity.KeyPurposeHTTPSignature, KID: "h1", PublicJWK: fakes.PublicJWKBytes(&httpPriv.PublicKey, "h1")}); err != nil {
			t.Fatal(err)
		}
		return realmFixture{httpPriv: httpPriv, realm: rl, svc: svc, priv: priv, kid: kid, userID: u.ID}
	}
	a := newRealm("mgmt-a", cliententity.PermissionUsersRead, cliententity.PermissionUsersWrite)
	b := newRealm("mgmt-b", cliententity.PermissionUsersRead)

	repo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{Pool: pool, KeyGen: keyGen, Clients: clients, Audit: events})
	keyRepo := postgres.NewClientPublicKeyRepository(pool)
	secStore := postgres.NewSecurityStoreRepository(pool)
	management := managementhttp.NewHandler(managementhttp.Deps{
		Verifier:     managementVerifier{inboundoidc.NewServiceAccountVerifier(repo)},
		Signatures:   &httpsec.MessageSignatureVerifier{Keys: keyRepo, Replay: secStore},
		DPoPVerifier: httpsec.NewDPoPVerifier(keyRepo, secStore, secStore),
		Tx:           txManager, Idempotency: secStore,
		Clients: clients, Identity: identities, Realms: realms, Audit: events,
	})
	const base = "https://sso.example.test"
	server, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: base, Repository: repo, Tx: txManager, Management: management,
		ClientKeys: keyRepo,
		Replay:     secStore,
		DPoPNonces: secStore,
		Lookup:     multiRealmLookup{a.realm.Slug: a.realm, b.realm.Slug: b.realm},
	})
	if err != nil {
		t.Fatal(err)
	}
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	do := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}
	tokenWithKey := func(f realmFixture, priv *ecdsa.PrivateKey, kid string) *httptest.ResponseRecorder {
		tokenURL := base + "/realms/" + f.realm.Slug + "/token"
		send := func(nonce string) *httptest.ResponseRecorder {
			assertion, err := fakes.SignClientAssertion(priv, kid, "orders-api", base+"/realms/"+f.realm.Slug, uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			proof, err := fakes.SignDPoPProof(dpopPriv, http.MethodPost, tokenURL, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, tokenURL,
				strings.NewReader(url.Values{
					"grant_type":            {"client_credentials"},
					"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
					"client_assertion":      {assertion},
				}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", proof)
			return do(req)
		}
		resp := send("")
		if resp.Code == http.StatusBadRequest && resp.Header().Get("DPoP-Nonce") != "" {
			resp = send(resp.Header().Get("DPoP-Nonce"))
		}
		return resp
	}
	var callWithBody func(method string, f realmFixture, path, accessToken, body string, headers ...string) *httptest.ResponseRecorder
	callWithBody = func(method string, f realmFixture, path, accessToken, body string, headers ...string) *httptest.ResponseRecorder {
		fullURL := base + "/realms/" + f.realm.Slug + "/api/v1" + path
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, fullURL, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, fullURL, nil)
		}
		req.Header.Set("Authorization", "DPoP "+accessToken)
		htu := fullURL
		if q := strings.IndexByte(htu, '?'); q >= 0 {
			htu = htu[:q]
		}
		proof, err := fakes.SignDPoPProof(dpopPriv, method, htu, "", httpsec.ComputeATH(accessToken), uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("DPoP", proof)
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		if err := fakes.SignManagementRequest(req, f.httpPriv, "h1"); err != nil {
			t.Fatal(err)
		}
		return do(req)
	}
	call := func(method string, f realmFixture, path, accessToken string, headers ...string) *httptest.ResponseRecorder {
		return callWithBody(method, f, path, accessToken, "", headers...)
	}

	wrongPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	if rec := tokenWithKey(a, wrongPriv, a.kid); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong assertion key: %d %s", rec.Code, rec.Body.String())
	}
	basicReq := httptest.NewRequest(http.MethodPost, base+"/realms/"+a.realm.Slug+"/token",
		strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	basicReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basicReq.SetBasicAuth("orders-api", "legacy-secret")
	if rec := do(basicReq); rec.Code != http.StatusUnauthorized {
		t.Fatalf("basic auth must fail: %d %s", rec.Code, rec.Body.String())
	}
	rec := tokenWithKey(a, a.priv, a.kid)
	if rec.Code != http.StatusOK {
		t.Fatalf("client_credentials: %d %s", rec.Code, rec.Body.String())
	}
	var issued zoidc.AccessTokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	at := issued.AccessToken

	// Reads are limited to the token's realm and mask sensitive attributes.
	rec = call(http.MethodGet, a, "/users/"+a.userID.String(), at)
	if rec.Code != http.StatusOK {
		t.Fatalf("get user: %d %s", rec.Code, rec.Body.String())
	}
	var user identityentity.User
	if err := json.Unmarshal(rec.Body.Bytes(), &user); err != nil {
		t.Fatal(err)
	}
	if user.Attributes["name"] != "Alice mgmt-a" || user.Attributes["email"] != "alice@mgmt-a.test" || user.Attributes["document"] != "[SENSITIVE]" {
		t.Fatalf("user attributes = %v", user.Attributes)
	}
	if rec := call(http.MethodGet, a, "/users/"+b.userID.String(), at); rec.Code != http.StatusNotFound {
		t.Fatalf("user of another realm: got %d", rec.Code)
	}
	if rec := call(http.MethodGet, b, "/users", at); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token of realm A on realm B: got %d", rec.Code)
	}
	if rec := call(http.MethodGet, a, "/clients", at); rec.Code != http.StatusForbidden {
		t.Fatalf("clients without permission: got %d", rec.Code)
	}

	// Creation retries use fresh DPoP proofs and HTTP signatures but the same signed
	// Idempotency-Key. The effect and stored response commit in one transaction.
	createBody := func(email, name string) string {
		raw, err := json.Marshal(map[string]any{"attributes": map[string]any{"email": email, "name": name}, "email_verified": true})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	createdID := func(rec *httptest.ResponseRecorder) string {
		var response createUserResponseForTest
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response.ID.String()
	}
	countUsers := func(email string) int {
		var count int
		if err := database.WithinRealmTx(ctx, pool, a.realm.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE realm_id = $1 AND attributes->>'email' = $2`, a.realm.ID, email).Scan(&count)
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	body1 := createBody("idempotent-retry@example.test", "Retry")
	firstCreate := callWithBody(http.MethodPost, a, "/users", at, body1, "Idempotency-Key", "retry-user-1")
	if firstCreate.Code != http.StatusCreated {
		t.Fatalf("initial idempotent create: %d %s", firstCreate.Code, firstCreate.Body.String())
	}
	retryCreate := callWithBody(http.MethodPost, a, "/users", at, body1, "Idempotency-Key", "retry-user-1")
	if retryCreate.Code != http.StatusCreated || createdID(retryCreate) != createdID(firstCreate) || countUsers("idempotent-retry@example.test") != 1 {
		t.Fatalf("idempotent retry duplicated effect: first=%d retry=%d count=%d", firstCreate.Code, retryCreate.Code, countUsers("idempotent-retry@example.test"))
	}
	conflictCreate := callWithBody(http.MethodPost, a, "/users", at, createBody("idempotent-retry@example.test", "Changed"), "Idempotency-Key", "retry-user-1")
	if conflictCreate.Code != http.StatusConflict || countUsers("idempotent-retry@example.test") != 1 {
		t.Fatalf("idempotency conflict = %d %s", conflictCreate.Code, conflictCreate.Body.String())
	}

	bodyConcurrent := createBody("idempotent-concurrent@example.test", "Concurrent")
	concurrentResponses := make([]*httptest.ResponseRecorder, 2)
	var createWG sync.WaitGroup
	for i := range 2 {
		createWG.Add(1)
		go func() {
			defer createWG.Done()
			concurrentResponses[i] = callWithBody(http.MethodPost, a, "/users", at, bodyConcurrent, "Idempotency-Key", "retry-user-concurrent")
		}()
	}
	createWG.Wait()
	if concurrentResponses[0].Code != http.StatusCreated || concurrentResponses[1].Code != http.StatusCreated ||
		createdID(concurrentResponses[0]) != createdID(concurrentResponses[1]) || countUsers("idempotent-concurrent@example.test") != 1 {
		t.Fatalf("concurrent idempotency failed: %d/%d count=%d", concurrentResponses[0].Code, concurrentResponses[1].Code, countUsers("idempotent-concurrent@example.test"))
	}

	// Writes are audited as the client.
	if rec := call(http.MethodDelete, a, "/users/"+a.userID.String(), at, "If-Match", `"1"`); rec.Code != http.StatusNoContent {
		t.Fatalf("delete user: %d %s", rec.Code, rec.Body.String())
	}
	var actorType string
	var actorID uuid.UUID
	if err := database.WithinRealmTx(ctx, pool, a.realm.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT actor_type, actor_id FROM audit_events WHERE realm_id = $1 AND event_type = 'user.deleted'`, a.realm.ID).Scan(&actorType, &actorID)
	}); err != nil {
		t.Fatal(err)
	}
	if actorType != "client" || actorID != a.svc.Client.ID {
		t.Fatalf("audit actor = %s %s, want client %s", actorType, actorID, a.svc.Client.ID)
	}

	// Withdrawing a permission or disabling the client applies to tokens already issued.
	cur, err := clients.GetByID(ctx, a.realm.ID, a.svc.Client.ID)
	if err != nil {
		t.Fatal(err)
	}
	settings := cur.Settings
	settings.ServiceAccount = &cliententity.ServiceAccount{Enabled: true, Permissions: []string{cliententity.PermissionUsersWrite}}
	cur, err = clients.Update(ctx, a.realm.ID, "administrator", nil, outbound.ClientUpdateParams{ID: cur.ID, ExpectedVersion: cur.Version, Settings: &settings})
	if err != nil {
		t.Fatal(err)
	}
	if rec := call(http.MethodGet, a, "/users", at); rec.Code != http.StatusForbidden {
		t.Fatalf("withdrawn permission: got %d", rec.Code)
	}
	if _, err := clients.Disable(ctx, a.realm.ID, "administrator", nil, cur.ID, cur.Version); err != nil {
		t.Fatal(err)
	}
	if rec := call(http.MethodDelete, a, "/users/"+uuid.NewV7().String(), at, "If-Match", `"1"`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled client: got %d", rec.Code)
	}
	if rec := tokenWithKey(a, a.priv, a.kid); rec.Code == http.StatusOK {
		t.Fatal("a disabled client obtained a token")
	}
}
