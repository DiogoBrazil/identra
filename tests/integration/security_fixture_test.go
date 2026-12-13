package integration

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	managementhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http/management"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	inboundoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

// securityFixture is a realm with a confidential service account (client_auth and
// http_signature keys), served by the real OIDC and management handlers over the given pool,
// without rate limiting. Every request it sends carries its own deadline, as the router does.
type securityFixture struct {
	t        testing.TB
	ctx      context.Context
	server   http.Handler
	issuer   string
	deadline time.Duration
	authPriv *ecdsa.PrivateKey
	httpPriv *ecdsa.PrivateKey
	dpopPriv *ecdsa.PrivateKey
	access   string

	mu    sync.Mutex
	nonce string // last DPoP-Nonce seen at the token endpoint
}

func newSecurityFixture(t testing.TB, ctx context.Context, pool *pgxpool.Pool, deadline time.Duration) *securityFixture {
	t.Helper()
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

	rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "pool-" + uuid.NewV4().String()[:8], DisplayName: "Pool"})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}
	settings := cliententity.DefaultSettings()
	settings.ServiceAccount = &cliententity.ServiceAccount{Enabled: true, Permissions: []string{cliententity.PermissionUsersRead, cliententity.PermissionUsersWrite}}
	svc, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID: "pool-api", Name: "Pool API", ClientType: cliententity.TypeConfidential, Settings: &settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	authPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	httpPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []inbound.RegisterClientKeyParams{
		{ClientRefID: svc.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "a1", PublicJWK: fakes.PublicJWKBytes(&authPriv.PublicKey, "a1")},
		{ClientRefID: svc.Client.ID, Purpose: cliententity.KeyPurposeHTTPSignature, KID: "h1", PublicJWK: fakes.PublicJWKBytes(&httpPriv.PublicKey, "h1")},
	} {
		if _, err := clients.RegisterPublicKey(ctx, rl.ID, "administrator", &custodian, k); err != nil {
			t.Fatal(err)
		}
	}

	repo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{Pool: pool, KeyGen: keyGen, Clients: clients, Audit: events})
	keyRepo := postgres.NewClientPublicKeyRepository(pool)
	secStore := postgres.NewSecurityStoreRepository(pool)
	management := managementhttp.NewHandler(managementhttp.Deps{
		Verifier:     managementVerifier{inboundoidc.NewServiceAccountVerifier(repo)},
		Signatures:   &httpsec.MessageSignatureVerifier{Keys: keyRepo},
		DPoPVerifier: httpsec.NewDPoPVerifier(keyRepo, secStore, secStore),
		Tx:           txManager, Idempotency: secStore,
		Clients: clients, Identity: identities, Realms: realms, Audit: events,
	})
	const base = "https://sso.example.test"
	server, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: base, Repository: repo, Tx: txManager, Management: management,
		ClientKeys: keyRepo, Replay: secStore, DPoPNonces: secStore,
		Lookup: multiRealmLookup{rl.Slug: rl},
	})
	if err != nil {
		t.Fatal(err)
	}
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	issuer := base + "/realms/" + rl.Slug

	f := &securityFixture{t: t, ctx: ctx, server: server, issuer: issuer, deadline: deadline, authPriv: authPriv, httpPriv: httpPriv, dpopPriv: dpopPriv}
	f.renewAccessToken()
	return f
}

// renewAccessToken obtains a fresh service account token for the signed management calls. The
// token lives for the client's access token TTL (300 s by default); long runs renew it.
func (f *securityFixture) renewAccessToken() {
	f.t.Helper()
	rec := f.token()
	if rec.Code != http.StatusOK {
		f.t.Fatalf("client_credentials: %d %s", rec.Code, rec.Body.String())
	}
	var issued zoidc.AccessTokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		f.t.Fatal(err)
	}
	f.access = issued.AccessToken
}

func (f *securityFixture) do(req *http.Request) *httptest.ResponseRecorder {
	reqCtx, cancel := context.WithTimeout(f.ctx, f.deadline)
	defer cancel()
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req.WithContext(reqCtx))
	return rec
}

func (f *securityFixture) assertionForm(extra url.Values) string {
	assertion, err := fakes.SignClientAssertion(f.authPriv, "a1", "pool-api", f.issuer, uuid.NewV7().String(), time.Now())
	if err != nil {
		f.t.Error(err)
		return ""
	}
	extra.Set("client_assertion_type", httpsec.ClientAssertionTypeJWTBearer)
	extra.Set("client_assertion", assertion)
	return extra.Encode()
}

// token performs client_credentials with private_key_jwt and DPoP, answering one
// use_dpop_nonce challenge. The last nonce is reused, as a well-behaved client does.
func (f *securityFixture) token() *httptest.ResponseRecorder {
	send := func(nonce string) *httptest.ResponseRecorder {
		proof, err := fakes.SignDPoPProof(f.dpopPriv, http.MethodPost, f.issuer+"/token", nonce, "", uuid.NewV7().String(), time.Now())
		if err != nil {
			f.t.Error(err)
		}
		req := httptest.NewRequest(http.MethodPost, f.issuer+"/token", strings.NewReader(f.assertionForm(url.Values{"grant_type": {"client_credentials"}})))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		rec := f.do(req)
		if n := rec.Header().Get("DPoP-Nonce"); n != "" {
			f.mu.Lock()
			f.nonce = n
			f.mu.Unlock()
		}
		return rec
	}
	f.mu.Lock()
	nonce := f.nonce
	f.mu.Unlock()
	rec := send(nonce)
	if rec.Code == http.StatusBadRequest && rec.Header().Get("DPoP-Nonce") != "" {
		rec = send(rec.Header().Get("DPoP-Nonce"))
	}
	return rec
}

// backchannel calls a confidential back-channel endpoint (introspection, revocation) for an
// unknown token: the cost is the client authentication and its replay protection.
func (f *securityFixture) backchannel(endpoint string) func() *httptest.ResponseRecorder {
	return func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, f.issuer+endpoint, strings.NewReader(f.assertionForm(url.Values{"token": {"unknown-" + uuid.NewV7().String()}})))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return f.do(req)
	}
}

func (f *securityFixture) signed(method, body string, headers ...string) *httptest.ResponseRecorder {
	target := f.issuer + "/api/v1/users"
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "DPoP "+f.access)
	proof, err := fakes.SignDPoPProof(f.dpopPriv, method, target, "", httpsec.ComputeATH(f.access), uuid.NewV7().String(), time.Now())
	if err != nil {
		f.t.Error(err)
	}
	req.Header.Set("DPoP", proof)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	if err := fakes.SignManagementRequest(req, f.httpPriv, "h1"); err != nil {
		f.t.Error(err)
	}
	return f.do(req)
}

func (f *securityFixture) managementRead() *httptest.ResponseRecorder {
	return f.signed(http.MethodGet, "")
}

// managementCreate is an idempotent user creation; it runs inside one realm transaction and every
// read it makes (realm, schema) must reuse that connection. 201 is reported as 200.
func (f *securityFixture) managementCreate() *httptest.ResponseRecorder {
	id := uuid.NewV7().String()
	rec := f.signed(http.MethodPost, `{"attributes":{"email":"pool-`+id+`@example.test"},"email_verified":true}`, "Idempotency-Key", "pool-"+id)
	if rec.Code == http.StatusCreated {
		rec.Code = http.StatusOK
	}
	return rec
}
