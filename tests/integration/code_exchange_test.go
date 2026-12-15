package integration

import (
	"context"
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
	zitadel "github.com/zitadel/oidc/v3/pkg/oidc"

	inboundoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type codeTestRealms struct{ realm realmentity.Realm }

func (r codeTestRealms) GetActiveBySlug(_ context.Context, slug string) (oidcentity.RealmInfo, error) {
	if slug != r.realm.Slug {
		return oidcentity.RealmInfo{}, realmentity.ErrRealmNotFound
	}
	return oidcentity.RealmInfo{ID: r.realm.ID, Slug: r.realm.Slug}, nil
}

func newOAuthGrantFixture(t *testing.T) (context.Context, *pgx.Conn, uuid.UUID, uuid.UUID, uuid.UUID, func(url.Values) *httptest.ResponseRecorder, url.Values) {
	t.Helper()
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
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
	rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "code-tx-" + uuid.NewV4().String()[:8], DisplayName: "Code Transaction"})
	if err != nil {
		t.Fatal(err)
	}
	clients := clientusecase.NewService(postgres.NewClientRepository(pool), postgres.NewClientPublicKeyRepository(pool), cryptoadapter.NewClientPublicKeyValidator(), txManager, events, nil)
	const redirect = "https://app.example.test/callback"
	registered, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID: "code-client", Name: "Code Client", ClientType: cliententity.TypePublic, RedirectURIs: []string{redirect},
	})
	if err != nil {
		t.Fatal(err)
	}
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier-length-ok"
	challenge := sha256.Sum256([]byte(verifier))
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	dpopJKT := fakes.DPoPJKT(&dpopPriv.PublicKey)
	userID, sessionID, requestID := uuid.NewV7(), uuid.NewV7(), uuid.NewV7()
	if err := database.WithinRealmTx(ctx, pool, rl.ID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, realm_id) VALUES ($1, $2)`, userID, rl.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_sessions (id, realm_id, user_id, session_token_hash, csrf_token_hash, expires_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5, NOW() + interval '10 minutes', NOW() + interval '5 minutes')`,
			sessionID, rl.ID, userID, []byte(uuid.NewV7().String()), []byte(uuid.NewV7().String())); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO auth_requests (id, realm_id, client_ref_id, client_id, redirect_uri, code_challenge, code_challenge_method,
			    scopes, response_type, dpop_jkt, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'S256', ARRAY['openid','offline_access'], 'code', $7, NOW() + interval '5 minutes')`,
			requestID, rl.ID, registered.Client.ID, registered.Client.ClientID, redirect, base64.RawURLEncoding.EncodeToString(challenge[:]), dpopJKT)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	repo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{
		Pool:    pool,
		KeyGen:  keyGen,
		Clients: clients,
		Audit:   events,
	})
	session := authentity.Session{ID: sessionID, RealmID: rl.ID, UserID: userID}
	if err := repo.CompleteAuthRequest(ctx, rl.ID, requestID.String(), session, true); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompleteAuthRequest(ctx, rl.ID, requestID.String(), session, true); !errors.Is(err, oidcentity.ErrAuthorizationComplete) {
		t.Fatalf("second completion: %v", err)
	}
	if ok, err := repo.HasConsentedScopes(ctx, rl.ID, userID, registered.Client.ID, []string{"openid", "offline_access"}); err != nil || !ok {
		t.Fatalf("completed request did not persist authorized consent: %v", err)
	}
	if err := repo.CancelAuthRequest(ctx, rl.ID, requestID.String()); !errors.Is(err, oidcentity.ErrInvalidAuthorization) {
		t.Fatalf("late cancel: %v", err)
	}
	type result struct {
		code string
		err  error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			c := uuid.NewV7().String()
			results <- result{c, repo.SaveAuthCode(ctx, rl.ID, requestID.String(), c)}
		}()
	}
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, oidcentity.ErrAuthorizationComplete) {
		t.Fatalf("callback race: %v %v", winner.err, loser.err)
	}
	code := winner.code
	pending, err := repo.GetPendingAuthRequest(ctx, rl.ID, requestID.String())
	if err != nil || !pending.CodeIssued {
		t.Fatalf("missing issued flag %v", err)
	}
	secStore := postgres.NewSecurityStoreRepository(pool)
	server, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: "https://sso.example.test",
		Lookup:        codeTestRealms{realm: rl},
		Repository:    repo,
		Tx:            txManager,
		ClientKeys:    postgres.NewClientPublicKeyRepository(pool),
		Replay:        secStore,
		DPoPNonces:    secStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	tokenURL := "https://sso.example.test/realms/" + rl.Slug + "/token"
	requestToken := func(form url.Values) *httptest.ResponseRecorder {
		send := func(nonce string) *httptest.ResponseRecorder {
			proof, err := fakes.SignDPoPProof(dpopPriv, http.MethodPost, tokenURL, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode())).WithContext(ctx)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", proof)
			response := httptest.NewRecorder()
			server.ServeHTTP(response, req)
			return response
		}
		resp := send("")
		if resp.Code == http.StatusBadRequest && resp.Header().Get("DPoP-Nonce") != "" {
			resp = send(resp.Header().Get("DPoP-Nonce"))
		}
		return resp
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {registered.Client.ClientID},
		"code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect},
	}
	observer, err := pgx.Connect(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observer.Close(context.Background()) })
	if _, err := observer.Exec(ctx, `SELECT set_config('identra.realm_id', $1, false)`, rl.ID.String()); err != nil {
		t.Fatal(err)
	}
	return ctx, observer, registered.Client.ID, userID, sessionID, requestToken, form
}

func TestPostgreSQL19CodeExchangeCommitsWithSessionOrRollsBack(t *testing.T) {
	ctx, observer, clientID, userID, sessionID, requestToken, form := newOAuthGrantFixture(t)
	setKeyStatus := func(status string) {
		t.Helper()
		if _, err := observer.Exec(ctx, `UPDATE signing_keys SET status = $1`, status); err != nil {
			t.Fatal(err)
		}
	}
	assertPersisted := func(wantTokens, wantPendingCodes int) {
		t.Helper()
		var access, refresh, pending, linked int
		if err := observer.QueryRow(ctx, `
				SELECT (SELECT count(*) FROM issued_access_tokens), (SELECT count(*) FROM refresh_tokens),
				       (SELECT count(*) FROM authorization_codes WHERE consumed_at IS NULL),
				       (SELECT count(*) FROM issued_access_tokens WHERE user_session_id = $1 AND client_ref_id = $2 AND user_id = $3) +
				       (SELECT count(*) FROM refresh_tokens WHERE user_session_id = $1 AND client_ref_id = $2 AND user_id = $3)`,
			sessionID, clientID, userID).Scan(&access, &refresh, &pending, &linked); err != nil {
			t.Fatal(err)
		}
		if access != wantTokens || refresh != wantTokens || pending != wantPendingCodes || linked != 2*wantTokens {
			t.Fatalf("unexpected committed grant state: access=%d refresh=%d pending=%d linked=%d", access, refresh, pending, linked)
		}
	}

	setKeyStatus("revoked")
	if status := requestToken(form).Code; status == http.StatusOK {
		t.Fatal("token endpoint reported success without a signing key")
	}
	assertPersisted(0, 1)
	setKeyStatus("active")
	start, results := make(chan struct{}), make(chan int, 2)
	for range 2 {
		go func() {
			<-start
			results <- requestToken(form).Code
		}()
	}
	close(start)
	first, second := <-results, <-results
	if !(first == http.StatusOK && second == http.StatusBadRequest || second == http.StatusOK && first == http.StatusBadRequest) {
		t.Fatalf("expected one successful grant and one rejected grant, got %d and %d", first, second)
	}
	assertPersisted(1, 0)
}

func TestPostgreSQL19RefreshReuseCommitsRevocationDespiteGrantError(t *testing.T) {
	ctx, observer, _, _, _, requestToken, form := newOAuthGrantFixture(t)
	parseRefresh := func(response *httptest.ResponseRecorder) string {
		t.Helper()
		var body zitadel.AccessTokenResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.RefreshToken == "" {
			t.Fatalf("expected a successful token exchange with a refresh token, got HTTP %d", response.Code)
		}
		return body.RefreshToken
	}
	firstRefresh := parseRefresh(requestToken(form))
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {form.Get("client_id")}, "refresh_token": {firstRefresh}}
	start, results := make(chan struct{}), make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			<-start
			results <- requestToken(refreshForm)
		}()
	}
	close(start)
	var successor string
	var denied int
	for range 2 {
		response := <-results
		if response.Code == http.StatusOK {
			successor = parseRefresh(response)
			continue
		}
		var problem struct{ Error string }
		if response.Code != http.StatusBadRequest || json.Unmarshal(response.Body.Bytes(), &problem) != nil || problem.Error != "invalid_grant" {
			t.Fatalf("expected invalid_grant, got %d (%s)", response.Code, problem.Error)
		}
		denied++
	}
	if successor == "" || denied != 1 {
		t.Fatalf("expected one rotation success and one rejection, got %d rejections", denied)
	}
	var refreshes, activeRefreshes, activeAccesses, events int
	if err := observer.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM refresh_tokens),
		       (SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL),
		       (SELECT count(*) FROM issued_access_tokens WHERE revoked_at IS NULL),
		       (SELECT count(*) FROM audit_events WHERE event_type = 'oidc.refresh_token.reuse_detected')`,
	).Scan(&refreshes, &activeRefreshes, &activeAccesses, &events); err != nil {
		t.Fatal(err)
	}
	if refreshes != 2 || activeRefreshes != 0 || activeAccesses != 0 || events != 1 {
		t.Fatalf("unexpected state after reuse: refreshes=%d active refreshes=%d active accesses=%d events=%d", refreshes, activeRefreshes, activeAccesses, events)
	}
	refreshForm.Set("refresh_token", successor)
	if res := requestToken(refreshForm); res.Code != http.StatusBadRequest {
		t.Fatalf("revoked successor returned %d", res.Code)
	}
}

func TestPostgreSQL19AuthorizationCodeRespectsCurrentMFAPolicy(t *testing.T) {
	ctx, observer, _, _, _, requestToken, form := newOAuthGrantFixture(t)
	if _, err := observer.Exec(ctx, `
		UPDATE realms SET settings = jsonb_set(settings, '{mfa_policy}', '"required"')
		WHERE id = current_setting('identra.realm_id')::uuid`); err != nil {
		t.Fatal(err)
	}
	if status := requestToken(form).Code; status != http.StatusBadRequest {
		t.Fatalf("token endpoint did not reject a code bound to a password-only session: HTTP %d", status)
	}
	var issued int
	if err := observer.QueryRow(ctx, `SELECT count(*) FROM issued_access_tokens`).Scan(&issued); err != nil || issued != 0 {
		t.Fatalf("password-only grant had persisted effects: tokens=%d err=%v", issued, err)
	}
}
