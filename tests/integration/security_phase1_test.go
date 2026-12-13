package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	adminhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http/admin"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	adminusecase "github.com/DiogoBrazil/identra/internal/application/usecase/admin"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	"github.com/jackc/pgx/v5"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"context"
	"github.com/jackc/pgx/v5/pgxpool"

	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	maintenanceusecase "github.com/DiogoBrazil/identra/internal/application/usecase/maintenance"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

func mustTestP256JWK(t *testing.T, kid string) (*ecdsa.PrivateKey, json.RawMessage) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	raw, err := json.Marshal(map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"kid": kid,
		"use": "sig",
		"x":   base64.RawURLEncoding.EncodeToString(xb),
		"y":   base64.RawURLEncoding.EncodeToString(yb),
	})
	if err != nil {
		t.Fatal(err)
	}
	return priv, raw
}

func TestPostgreSQL19ClientKeysReplayNonceAndRLS(t *testing.T) {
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
	realmSvc := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, events, nil)
	mkRealm := func(prefix string) uuid.UUID {
		rl, err := realmSvc.Create(ctx, nil, inbound.CreateRealmParams{
			Slug:        prefix + "-" + uuid.NewV4().String()[:8],
			DisplayName: prefix,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rl.ID
	}
	realmA := mkRealm("sec-p1-a")
	realmB := mkRealm("sec-p1-b")

	keyRepo := postgres.NewClientPublicKeyRepository(pool)
	keyVal := cryptoadapter.NewClientPublicKeyValidator()
	clients := clientusecase.NewService(postgres.NewClientRepository(pool), keyRepo, keyVal, txManager, events, nil)
	if allowed, err := clients.CanManageCredentials(ctx, realmB, custodian); err != nil || !allowed {
		t.Fatalf("global administrator must manage credentials in any realm: allowed=%v err=%v", allowed, err)
	}
	secStore := postgres.NewSecurityStoreRepository(pool)

	saSettings := cliententity.DefaultSettings()
	saSettings.ServiceAccount = &cliententity.ServiceAccount{Enabled: true, Permissions: []string{cliententity.PermissionUsersRead}}
	confA, err := clients.Create(ctx, realmA, auditentity.ActorAdministrator, nil, inbound.CreateClientParams{
		ClientID:   "svc-a",
		Name:       "Service A",
		ClientType: cliententity.TypeConfidential,
		Settings:   &saSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	confOtherA, err := clients.Create(ctx, realmA, auditentity.ActorAdministrator, nil, inbound.CreateClientParams{
		ClientID:     "bff-a",
		Name:         "BFF A",
		ClientType:   cliententity.TypeConfidential,
		RedirectURIs: []string{"https://bff.example.test/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubA, err := clients.Create(ctx, realmA, auditentity.ActorAdministrator, nil, inbound.CreateClientParams{
		ClientID:     "spa-a",
		Name:         "SPA A",
		ClientType:   cliententity.TypePublic,
		RedirectURIs: []string{"https://spa.example.test/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("credential delegation is live and realm scoped", func(t *testing.T) {
		member := credentialTestAdmin(t, ctx, pool, false)
		if err := postgres.NewAdminRepository(pool).AssignRealmAdmin(ctx, member, realmA); err != nil {
			t.Fatal(err)
		}
		if _, err := clients.ListPublicKeys(ctx, realmA, auditentity.ActorAdministrator, &member, confA.Client.ID); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("list without delegation: %v", err)
		}
		_, raw := mustTestP256JWK(t, "delegated")
		params := inbound.RegisterClientKeyParams{ClientRefID: confA.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "delegated", PublicJWK: raw}
		if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &member, params); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("without delegation: %v", err)
		}
		if err := clients.SetCredentialDelegation(ctx, realmA, member, member, true); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("self delegation: %v", err)
		}
		if err := clients.SetCredentialDelegation(ctx, realmA, custodian, member, true); err != nil {
			t.Fatal(err)
		}
		if _, err := clients.RegisterPublicKey(ctx, realmB, auditentity.ActorAdministrator, &member, params); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("cross realm: %v", err)
		}
		if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorClient, &member, params); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("service account: %v", err)
		}
		key, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &member, params)
		if err != nil {
			t.Fatal(err)
		}
		listed, err := clients.ListPublicKeys(ctx, realmA, auditentity.ActorAdministrator, &member, confA.Client.ID)
		if err != nil || len(listed) != 1 || listed[0].ID != key.ID {
			t.Fatalf("delegated key listing: keys=%v err=%v", listed, err)
		}
		if _, err := clients.ListPublicKeys(ctx, realmA, auditentity.ActorClient, &member, confA.Client.ID); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("service account key listing: %v", err)
		}
		repo := postgres.NewAdminRepository(pool)
		admins := adminusecase.NewService(repo, nil, nil, nil, txManager, events, nil)
		mux := http.NewServeMux()
		adminhttp.NewHandler(adminhttp.Deps{Admin: admins, Client: clients, Audit: events}).RegisterRoutes(mux)
		rawCookie, csrf := uuid.NewV7().String(), uuid.NewV7().String()
		cookieHash, csrfHash := sha256.Sum256([]byte(rawCookie)), sha256.Sum256([]byte(csrf))
		if err := repo.CreateSession(ctx, adminentity.Session{ID: uuid.NewV7(), AdministratorID: member, TokenHash: cookieHash[:], CSRFTokenHash: csrfHash[:], ExpiresAt: time.Now().Add(time.Hour), IdleExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		call := func(method, path, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, "/api/v1/admin/realms/"+realmA.String()+path, strings.NewReader(body))
			req.AddCookie(&http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: rawCookie})
			req.Header.Set("X-CSRF-Token", csrf)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		if rec := call("GET", "/credential-authority", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"allowed":true`) {
			t.Fatalf("authority before revocation: %d %s", rec.Code, rec.Body.String())
		}
		if rec := call("PUT", "/credential-delegates/"+member.String(), `{"granted":true}`); rec.Code != 403 {
			t.Fatalf("self-delegation via HTTP: %d", rec.Code)
		}
		if err := clients.SetCredentialDelegation(ctx, realmA, custodian, member, false); err != nil {
			t.Fatal(err)
		}
		if _, err := clients.ListPublicKeys(ctx, realmA, auditentity.ActorAdministrator, &member, confA.Client.ID); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("key listing after delegation revocation: %v", err)
		}
		if rec := call("GET", "/clients/"+confA.Client.ID.String()+"/keys", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("key listing after delegation revocation via HTTP: %d %s", rec.Code, rec.Body.String())
		}
		if err := database.WithinRealmTx(ctx, pool, realmA, func(tx pgx.Tx) error {
			var listed, denied int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE realm_id=$1 AND actor_id=$2 AND event_type='client.keys.listed' AND resource_id=$3", realmA, member, confA.Client.ID.String()).Scan(&listed); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE actor_id=$1 AND event_type='admin.access.denied' AND metadata->>'action'='list_client_keys'", member).Scan(&denied); err != nil {
				return err
			}
			if listed != 1 || denied != 1 {
				t.Errorf("key listing audit events: listed=%d denied=%d", listed, denied)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if rec := call("POST", "/clients/"+confA.Client.ID.String()+"/keys/"+key.ID.String()+"/revoke", ""); rec.Code != 403 {
			t.Fatalf("revoked custodian with original session: %d", rec.Code)
		}
		if rec := call("GET", "/credential-authority", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"allowed":false`) {
			t.Fatalf("original session after revocation: %d %s", rec.Code, rec.Body.String())
		}
		if err := database.WithinRealmTx(ctx, pool, realmA, func(tx pgx.Tx) error {
			var count int
			if err := tx.QueryRow(ctx, "SELECT count(DISTINCT event_type) FROM audit_events WHERE realm_id=$1 AND actor_id=$2 AND resource_id=$3 AND event_type IN ('client.credential_delegation.granted','client.credential_delegation.revoked')", realmA, custodian, member.String()).Scan(&count); err != nil {
				return err
			}
			if count != 2 {
				t.Errorf("missing delegation audit events: %d", count)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := clients.RevokePublicKey(ctx, realmA, auditentity.ActorAdministrator, &member, confA.Client.ID, key.ID); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("revoked authority: %v", err)
		}
		if err := clients.Delete(ctx, realmA, auditentity.ActorAdministrator, &member, confA.Client.ID, confA.Client.Version); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("delete after delegation revocation: %v", err)
		}
		if err := clients.Delete(ctx, realmA, auditentity.ActorClient, &confOtherA.Client.ID, confA.Client.ID, confA.Client.Version); !errors.Is(err, cliententity.ErrCredentialAuthority) {
			t.Fatalf("M2M delete with key: %v", err)
		}
		if _, err := clients.RevokePublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, confA.Client.ID, key.ID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("custodian deletes client and records key withdrawals", func(t *testing.T) {
		c, err := clients.Create(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.CreateClientParams{ClientID: "custody-delete", Name: "Custody", ClientType: cliententity.TypeConfidential, RedirectURIs: []string{"https://example.test/cb"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, kid := range []string{"current", "successor"} {
			_, raw := mustTestP256JWK(t, kid)
			p := inbound.RegisterClientKeyParams{ClientRefID: c.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: kid, PublicJWK: raw}
			if kid == "successor" {
				later := time.Now().Add(time.Hour)
				p.NotBefore = &later
			}
			if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, p); err != nil {
				t.Fatal(err)
			}
		}
		if err := clients.Delete(ctx, realmA, auditentity.ActorAdministrator, &custodian, c.Client.ID, c.Client.Version); err != nil {
			t.Fatal(err)
		}
		if err := database.WithinRealmTx(ctx, pool, realmA, func(tx pgx.Tx) error {
			var count int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE realm_id=$1 AND actor_id=$2 AND event_type='client.key.revoked' AND metadata->>'client_ref_id'=$3", realmA, custodian, c.Client.ID.String()).Scan(&count); err != nil {
				return err
			}
			if count != 2 {
				t.Errorf("expected two key withdrawals, got %d", count)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	// 1. Public client cannot register asymmetric keys.
	_, jwkPub := mustTestP256JWK(t, "pub-k1")
	if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: pubA.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "pub-k1", PublicJWK: jwkPub,
	}); !errors.Is(err, cliententity.ErrPublicClientKeysUnsupported) {
		t.Fatalf("expected ErrPublicClientKeysUnsupported, got %v", err)
	}

	// 2. Register two overlapping client_auth keys, verify active lookup, revoke one, and prevent kid recycling.
	_, jwk1 := mustTestP256JWK(t, "auth-k1")
	_, jwk2 := mustTestP256JWK(t, "auth-k2")
	_, jwkHTTP := mustTestP256JWK(t, "http-k1")

	k1, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confA.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "auth-k1", PublicJWK: jwk1, Description: "primary",
	})
	if err != nil {
		t.Fatalf("register k1: %v", err)
	}
	k2, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confA.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "auth-k2", PublicJWK: jwk2, Description: "overlap",
	})
	if err != nil {
		t.Fatalf("register k2: %v", err)
	}
	if _, _, _, err := keyRepo.LookupActivePublicKey(ctx, realmA, "svc-a", cliententity.KeyPurposeClientAuth, "auth-k1"); err != nil {
		t.Fatalf("lookup k1 failed: %v", err)
	}
	if _, _, _, err := keyRepo.LookupActivePublicKey(ctx, realmA, "svc-a", cliententity.KeyPurposeClientAuth, "auth-k2"); err != nil {
		t.Fatalf("lookup k2 failed: %v", err)
	}

	// Same key material cannot be reused for http_signature or another client in the same realm.
	if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confA.Client.ID, Purpose: cliententity.KeyPurposeHTTPSignature, KID: "auth-k1", PublicJWK: jwk1,
	}); !errors.Is(err, cliententity.ErrClientKeyMaterialReused) {
		t.Fatalf("expected ErrClientKeyMaterialReused across purposes, got %v", err)
	}
	if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confOtherA.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "auth-k1", PublicJWK: jwk1,
	}); !errors.Is(err, cliententity.ErrClientKeyMaterialReused) {
		t.Fatalf("expected ErrClientKeyMaterialReused across clients, got %v", err)
	}

	// Register distinct http_signature key.
	if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confA.Client.ID, Purpose: cliententity.KeyPurposeHTTPSignature, KID: "http-k1", PublicJWK: jwkHTTP,
	}); err != nil {
		t.Fatalf("register http_signature key: %v", err)
	}

	// Revoke k1; k2 remains active, k1 cannot be looked up or recycled.
	revoked, err := clients.RevokePublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, confA.Client.ID, k1.ID)
	if err != nil || revoked.Status != cliententity.PublicKeyRevoked {
		t.Fatalf("revoke k1 failed: %v status=%v", err, revoked.Status)
	}
	if _, _, _, err := keyRepo.LookupActivePublicKey(ctx, realmA, "svc-a", cliententity.KeyPurposeClientAuth, "auth-k1"); !errors.Is(err, cliententity.ErrClientKeyNotFound) {
		t.Fatalf("expected revoked k1 lookup to fail, got %v", err)
	}
	if _, _, _, err := keyRepo.LookupActivePublicKey(ctx, realmA, "svc-a", cliententity.KeyPurposeClientAuth, "auth-k2"); err != nil {
		t.Fatalf("expected k2 still active, got %v", err)
	}
	_, jwk1New := mustTestP256JWK(t, "auth-k1")
	if _, err := clients.RegisterPublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, inbound.RegisterClientKeyParams{
		ClientRefID: confA.Client.ID, Purpose: cliententity.KeyPurposeClientAuth, KID: "auth-k1", PublicJWK: jwk1New,
	}); !errors.Is(err, cliententity.ErrClientKeyConflict) {
		t.Fatalf("expected kid recycling conflict, got %v", err)
	}
	_ = k2

	// 3. RLS isolation: realmB cannot list or look up realmA keys, and cannot reuse replay without realm isolation.
	if listB, err := keyRepo.ListPublicKeys(ctx, realmB, confA.Client.ID); err != nil || len(listB) != 0 {
		t.Fatalf("expected 0 keys visible from realmB, got %d (%v)", len(listB), err)
	}
	if _, _, _, err := keyRepo.LookupActivePublicKey(ctx, realmB, "svc-a", cliententity.KeyPurposeClientAuth, "auth-k2"); !errors.Is(err, cliententity.ErrClientKeyNotFound) {
		t.Fatalf("expected realmB lookup to fail, got %v", err)
	}

	// 4. Two independent database pools race the same jti -> exactly 1 winner.
	replicaPool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { replicaPool.Close() })
	replicaStore := postgres.NewSecurityStoreRepository(replicaPool)
	const workers = 16
	var startWG, doneWG sync.WaitGroup
	startWG.Add(1)
	doneWG.Add(workers)
	var accepted, replayed atomic.Int32
	raceItem := oidcentity.ReplayItem{
		Purpose:   oidcentity.ReplayPurposeClientAssertion,
		ScopeKey:  confA.Client.ID.String(),
		TokenID:   "jti-race-" + uuid.NewV7().String(),
		ExpiresAt: time.Now().UTC().Add(2 * time.Minute),
	}
	for i := range workers {
		go func(i int) {
			defer doneWG.Done()
			startWG.Wait()
			store := secStore
			if i%2 == 1 {
				store = replicaStore
			}
			err := store.Consume(ctx, realmA, raceItem)
			switch {
			case err == nil:
				accepted.Add(1)
			case errors.Is(err, oidcentity.ErrReplayDetected):
				replayed.Add(1)
			default:
				t.Errorf("unexpected error in replay race: %v", err)
			}
		}(i)
	}
	startWG.Done()
	doneWG.Wait()
	if accepted.Load() != 1 || replayed.Load() != workers-1 {
		t.Fatalf("expected 1 accepted across independent pools and %d replayed, got accepted=%d replayed=%d", workers-1, accepted.Load(), replayed.Load())
	}
	replicaPool.Close()
	replicaPool, err = database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatalf("reopen replica pool: %v", err)
	}
	replicaStore = postgres.NewSecurityStoreRepository(replicaPool)
	if err := replicaStore.Consume(ctx, realmA, raceItem); !errors.Is(err, oidcentity.ErrReplayDetected) {
		t.Fatalf("restarted replica accepted a consumed jti: %v", err)
	}

	// 5. Outer transaction rollback MUST NOT roll back anti-replay consumption.
	rbItem := oidcentity.ReplayItem{
		Purpose:   oidcentity.ReplayPurposeDPoPAS,
		ScopeKey:  "jkt|token",
		TokenID:   "jti-rollback-" + uuid.NewV7().String(),
		ExpiresAt: time.Now().UTC().Add(2 * time.Minute),
	}
	rollbackErr := errors.New("simulated issuance failure")
	err = txManager.WithinRealm(ctx, realmA, func(txCtx context.Context) error {
		if err := secStore.Consume(txCtx, realmA, rbItem); err != nil {
			return err
		}
		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("expected simulated rollback error, got %v", err)
	}
	if err := secStore.Consume(ctx, realmA, rbItem); !errors.Is(err, oidcentity.ErrReplayDetected) {
		t.Fatalf("expected replay to persist across outer rollback, got %v", err)
	}

	// 6. DPoP server nonce issue/verify and cross-realm isolation.
	jkt := k1.ThumbprintJKT
	nonce, err := secStore.Issue(ctx, realmA, oidcentity.DPoPNonceRoleAS, jkt, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := secStore.Verify(ctx, realmA, oidcentity.DPoPNonceRoleAS, jkt, nonce); err != nil || !ok {
		t.Fatalf("expected nonce valid in realmA, got ok=%v err=%v", ok, err)
	}
	if ok, err := secStore.Verify(ctx, realmB, oidcentity.DPoPNonceRoleAS, jkt, nonce); err != nil || ok {
		t.Fatalf("expected nonce rejected in realmB, got ok=%v err=%v", ok, err)
	}
	if ok, err := secStore.Verify(ctx, realmA, oidcentity.DPoPNonceRoleRS, jkt, nonce); err != nil || ok {
		t.Fatalf("expected AS nonce rejected for RS role, got ok=%v err=%v", ok, err)
	}

	// 7. Retention janitor purges expired replay_nonces and dpop_nonces without deleting live ones.
	expiredItem := oidcentity.ReplayItem{
		Purpose:   oidcentity.ReplayPurposeHTTPSignature,
		ScopeKey:  "client|kid",
		TokenID:   "expired-nonce-" + uuid.NewV7().String(),
		ExpiresAt: time.Now().UTC().Add(-20 * time.Minute),
	}
	if err := secStore.Consume(ctx, realmA, expiredItem); err != nil {
		t.Fatal(err)
	}
	janitor := maintenanceusecase.NewService(postgres.NewMaintenanceRepository(pool))
	if _, err := janitor.RunOnce(ctx); err != nil {
		t.Fatalf("janitor RunOnce: %v", err)
	}
	// Live raceItem must still block replay; expiredItem was purged.
	if err := secStore.Consume(ctx, realmA, raceItem); !errors.Is(err, oidcentity.ErrReplayDetected) {
		t.Fatalf("expected live replay row to survive janitor, got %v", err)
	}
	if err := secStore.Consume(ctx, realmA, expiredItem); err != nil {
		t.Fatalf("expected expired replay row to be purged by janitor, got %v", err)
	}

	// 8. Concurrent key revocation vs FOR SHARE lookup (k2): after revocation completes, lookup must fail.
	var lkStart, lkDone sync.WaitGroup
	lkStart.Add(1)
	lkDone.Add(1)
	go func() {
		defer lkDone.Done()
		lkStart.Wait()
		for range 10 {
			_, _, _, _ = keyRepo.LookupActivePublicKey(ctx, realmA, "svc-a", cliententity.KeyPurposeClientAuth, "auth-k2")
		}
	}()
	lkStart.Done()
	if _, err := clients.RevokePublicKey(ctx, realmA, auditentity.ActorAdministrator, &custodian, confA.Client.ID, k2.ID); err != nil {
		t.Fatalf("concurrent revoke k2: %v", err)
	}
	lkDone.Wait()
	if _, _, _, err := keyRepo.LookupActivePublicKey(ctx, realmA, "svc-a", cliententity.KeyPurposeClientAuth, "auth-k2"); !errors.Is(err, cliententity.ErrClientKeyNotFound) {
		t.Fatalf("expected k2 unavailable immediately after revocation, got %v", err)
	}
}

func credentialTestAdmin(t *testing.T, ctx context.Context, pool *pgxpool.Pool, global bool) uuid.UUID {
	t.Helper()
	id := uuid.NewV7()
	if _, err := pool.Exec(ctx, "INSERT INTO administrators(id,email,password_hash,is_global_admin) VALUES($1,$2,'unusable',$3)", id, id.String()+"@example.invalid", global); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx, "DELETE FROM administrators WHERE id=$1", id); err != nil {
			t.Error(err)
		}
	})
	return id
}
