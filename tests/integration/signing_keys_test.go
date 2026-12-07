package integration

import (
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/oidc"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

func TestPostgreSQL19SigningRotationSerializesAndJWKSExpires(t *testing.T) {
	ctx, observer, _, _, _, _, _ := newOAuthGrantFixture(t)
	var realmID uuid.UUID
	if err := observer.QueryRow(ctx, `SELECT current_setting('identra.realm_id')::uuid`).Scan(&realmID); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, os.Getenv("IDENTRA_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	cipher, err := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	keys := crypto.NewPostgresKeyStoreRepository(pool, nil)
	storage := oidc.NewPostgresRepository(pool, cipher, nil, nil, nil)
	start, done := make(chan struct{}), make(chan error, 2)
	for range 2 {
		key, err := crypto.GenerateES256Key(cipher, realmID.String())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			<-start
			_, err := keys.RotateRealmKey(ctx, realmID, *key, crypto.RotationPeriodic, time.Hour, audit.Event{})
			done <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	var active int
	if err := observer.QueryRow(ctx, `SELECT count(*) FROM signing_keys WHERE status = 'active'`).Scan(&active); err != nil || active != 1 {
		t.Fatalf("expected one active key, got %d (%v)", active, err)
	}
	if jwks, err := storage.RealmKeySet(ctx, realmID); err != nil || len(jwks) != 3 {
		t.Fatalf("expected three keys within coexistence window, got %d (%v)", len(jwks), err)
	}
	if _, err := observer.Exec(ctx, `UPDATE signing_keys SET expires_at = clock_timestamp() - interval '1 second' WHERE status = 'verify_only'`); err != nil {
		t.Fatal(err)
	}
	if jwks, err := storage.RealmKeySet(ctx, realmID); err != nil || len(jwks) != 1 {
		t.Fatalf("expected only the active key after expiration, got %d (%v)", len(jwks), err)
	}
}
