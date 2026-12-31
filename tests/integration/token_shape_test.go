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

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	inboundoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

// TestPostgreSQL19TokenShapeAsSeenByResourceServer issues real tokens through /token and inspects them the way
// a resource server would. It documents current behaviour:
//  1. the JWT access token has no "scope" claim;
//  2. the ID token is signed with the same key, carries the same JOSE "typ" and the same "aud"
//     (client_id + client audiences), so a resource server checking signature/iss/aud/exp accepts it.
func TestPostgreSQL19TokenShapeAsSeenByResourceServer(t *testing.T) {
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
	rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "tok-shape-" + uuid.NewV4().String()[:8], DisplayName: "Token Shape"})
	if err != nil {
		t.Fatal(err)
	}

	const apiAudience = "https://api.example.test"
	const redirect = "https://app.example.test/callback"
	clients := clientusecase.NewService(postgres.NewClientRepository(pool), postgres.NewClientPublicKeyRepository(pool), cryptoadapter.NewClientPublicKeyValidator(), txManager, events, nil)
	registered, err := clients.Create(ctx, rl.ID, "administrator", nil, inbound.CreateClientParams{
		ClientID: "shape-client", Name: "Shape Client", ClientType: cliententity.TypePublic,
		RedirectURIs: []string{redirect}, Audiences: []string{apiAudience},
	})
	if err != nil {
		t.Fatal(err)
	}

	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier-length-ok"
	challenge := sha256.Sum256([]byte(verifier))
	userID, sessionID, requestID := uuid.NewV7(), uuid.NewV7(), uuid.NewV7()
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	dpopJKT := fakes.DPoPJKT(&dpopPriv.PublicKey)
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
			INSERT INTO auth_requests (id, realm_id, client_ref_id, client_id, redirect_uri, nonce, code_challenge,
			    code_challenge_method, scopes, response_type, dpop_jkt, expires_at)
			VALUES ($1, $2, $3, $4, $5, 'nonce-1', $6, 'S256', ARRAY['openid','profile'], 'code', $7, NOW() + interval '5 minutes')`,
			requestID, rl.ID, registered.Client.ID, registered.Client.ClientID, redirect,
			base64.RawURLEncoding.EncodeToString(challenge[:]), dpopJKT)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	repo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{Pool: pool, KeyGen: keyGen, Clients: clients, Audit: events})
	session := authentity.Session{ID: sessionID, RealmID: rl.ID, UserID: userID, AuthTime: time.Now().UTC(), AMR: []string{"pwd"}}
	if err := repo.CompleteAuthRequest(ctx, rl.ID, requestID.String(), session, true); err != nil {
		t.Fatal(err)
	}
	code := uuid.NewV7().String()
	if err := repo.SaveAuthCode(ctx, rl.ID, requestID.String(), code); err != nil {
		t.Fatal(err)
	}

	const base = "https://sso.example.test"
	issuer := base + "/realms/" + rl.Slug
	secStore := postgres.NewSecurityStoreRepository(pool)
	server, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: base,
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
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}

	postToken := func(nonce string) *httptest.ResponseRecorder {
		proof, err := fakes.SignDPoPProof(dpopPriv, http.MethodPost, issuer+"/token", nonce, "", uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		tokenReq := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(url.Values{
			"grant_type": {"authorization_code"}, "client_id": {registered.Client.ClientID},
			"code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect},
		}.Encode()))
		tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokenReq.Header.Set("DPoP", proof)
		return serve(tokenReq)
	}
	tokenRec := postToken("")
	if tokenRec.Code == http.StatusBadRequest && tokenRec.Header().Get("DPoP-Nonce") != "" {
		tokenRec = postToken(tokenRec.Header().Get("DPoP-Nonce"))
	}
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", tokenRec.Code, tokenRec.Body.String())
	}
	var tokens zoidc.AccessTokenResponse
	if err := json.Unmarshal(tokenRec.Body.Bytes(), &tokens); err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken == "" || tokens.IDToken == "" || tokens.TokenType != "DPoP" {
		t.Fatalf("expected DPoP access_token and id_token, got %s", tokenRec.Body.String())
	}

	// Resource server: fetch the realm JWKS, as it would through discovery.
	jwksRec := serve(httptest.NewRequest(http.MethodGet, issuer+"/jwks", nil))
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(jwksRec.Body.Bytes(), &jwks); err != nil {
		t.Fatalf("decode jwks: %v (%s)", err, jwksRec.Body.String())
	}

	// naiveResourceServerAccepts applies the checks most resource servers apply to a bearer JWT.
	naiveResourceServerAccepts := func(raw string) (map[string]any, map[string]any, bool) {
		t.Helper()
		sig, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatalf("parse jws: %v", err)
		}
		keys := jwks.Key(sig.Signatures[0].Header.KeyID)
		if len(keys) != 1 {
			return nil, nil, false
		}
		payload, err := sig.Verify(keys[0].Key)
		if err != nil {
			return nil, nil, false
		}
		headerJSON, _ := base64.RawURLEncoding.DecodeString(strings.SplitN(raw, ".", 2)[0])
		var header, claims map[string]any
		_ = json.Unmarshal(headerJSON, &header)
		_ = json.Unmarshal(payload, &claims)
		aud, _ := claims["aud"].([]any)
		exp, _ := claims["exp"].(float64)
		ok := claims["iss"] == issuer && slices.Contains(aud, any(apiAudience)) && time.Unix(int64(exp), 0).After(time.Now())
		return header, claims, ok
	}

	atHeader, atClaims, atOK := naiveResourceServerAccepts(tokens.AccessToken)
	idHeader, idClaims, idOK := naiveResourceServerAccepts(tokens.IDToken)
	t.Logf("access_token header=%v claims=%v", atHeader, atClaims)
	t.Logf("id_token     header=%v claims=%v", idHeader, idClaims)

	if !atOK {
		t.Fatal("resource server should accept the access token")
	}

	// RFC 9068: the access token is typed and carries the granted scopes.
	if atHeader["typ"] != "at+jwt" {
		t.Errorf("access token typ = %v, want at+jwt", atHeader["typ"])
	}
	if atClaims["scope"] != "openid profile" {
		t.Errorf("access token scope = %v, want \"openid profile\"", atClaims["scope"])
	}
	if atClaims["sub"] != userID.String() || atClaims["client_id"] != registered.Client.ClientID {
		t.Errorf("access token lost sub/client_id: %v", atClaims)
	}
	if cnf, _ := atClaims["cnf"].(map[string]any); cnf == nil || cnf["jkt"] != dpopJKT {
		t.Errorf("access token cnf = %v, want jkt=%s", atClaims["cnf"], dpopJKT)
	}
	// RFC 9068 §2.2.1: the sign-in time of the session, the same instant the ID token reports.
	if atAuth, ok := atClaims["auth_time"].(float64); !ok || atAuth != idClaims["auth_time"] {
		t.Errorf("access token auth_time = %v, want the id token's %v", atClaims["auth_time"], idClaims["auth_time"])
	}
	if idClaims["cnf"] != nil {
		t.Errorf("id token must NOT carry cnf claim: %v", idClaims["cnf"])
	}

	// The ID token is meant for the client only: a resource server checking aud must refuse it,
	// and its typ tells it apart from an access token.
	if idOK {
		t.Errorf("resource server accepted the id token as a bearer token (aud=%v)", idClaims["aud"])
	}
	if aud, _ := idClaims["aud"].([]any); len(aud) != 1 || aud[0] != registered.Client.ClientID {
		t.Errorf("id token aud = %v, want only the client_id", idClaims["aud"])
	}
	if idHeader["typ"] == "at+jwt" {
		t.Error("id token must not be typed as an access token")
	}
	for _, claim := range []string{"sid", "nonce", "at_hash", "c_hash", "auth_time"} {
		if _, ok := idClaims[claim]; !ok {
			t.Errorf("id token lost claim %q: %v", claim, idClaims)
		}
	}
}
