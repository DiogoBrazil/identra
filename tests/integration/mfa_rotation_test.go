package integration

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	authusecase "github.com/DiogoBrazil/identra/internal/application/usecase/auth"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

// TestPostgreSQL19TOTPRotationKeepsActiveFactorUntilConfirmed checks that starting a new TOTP
// enrollment never disables the factor already in use: the old secret keeps authenticating until
// the new one is confirmed, and only then is it replaced.
func TestPostgreSQL19TOTPRotationKeepsActiveFactorUntilConfirmed(t *testing.T) {
	ctx, observer, _, userID, sessionID, _, _ := newOAuthGrantFixture(t)
	var realmID uuid.UUID
	if err := observer.QueryRow(ctx, `SELECT current_setting('identra.realm_id')::uuid`).Scan(&realmID); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, os.Getenv("IDENTRA_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	cipher, err := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc := authusecase.NewMFAService(postgres.NewMFARepository(pool), cipher, cryptoadapter.NewOTPProvider(), postgres.NewTxManager(pool), nil, nil, nil)
	rl := realmentity.Realm{ID: realmID, Slug: "rotation", DisplayName: "Rotation"}

	// Each check below reuses the current time step, so clear the anti-replay marker between them.
	resetReplay := func() {
		t.Helper()
		if _, err := observer.Exec(ctx, `UPDATE user_credentials SET metadata = jsonb_set(metadata, '{last_timestep}', '0') WHERE user_id = $1 AND type = 'totp'`, userID); err != nil {
			t.Fatal(err)
		}
	}
	code := func(secret string) string {
		t.Helper()
		c, err := totp.GenerateCode(secret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	first, err := svc.EnrollTOTP(ctx, rl, userID, "rotation@example.test")
	if err != nil {
		t.Fatal(err)
	}
	// A second session opened with the password alone, before the factor existed.
	var preMFA uuid.UUID
	if err := observer.QueryRow(ctx, `
		INSERT INTO user_sessions (realm_id, user_id, session_token_hash, csrf_token_hash, expires_at, idle_expires_at)
		VALUES ($1,$2,$3,$4,NOW()+interval '5 minutes',NOW()+interval '5 minutes') RETURNING id`,
		realmID, userID, []byte(uuid.NewString()), []byte(uuid.NewString())).Scan(&preMFA); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfirmTOTP(ctx, rl, userID, code(first.Secret), &sessionID); err != nil {
		t.Fatalf("confirm first factor: %v", err)
	}
	revoked := func(id uuid.UUID) bool {
		t.Helper()
		var r bool
		if err := observer.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM user_sessions WHERE id = $1`, id).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if revoked(sessionID) || !revoked(preMFA) {
		t.Fatalf("activation must keep the confirming session and end the others: confirming revoked=%v other revoked=%v", revoked(sessionID), revoked(preMFA))
	}

	second, err := svc.EnrollTOTP(ctx, rl, userID, "rotation@example.test")
	if err != nil {
		t.Fatalf("start rotation: %v", err)
	}
	status, err := svc.Status(ctx, realmID, userID)
	if err != nil || !status.Enabled || !status.Pending {
		t.Fatalf("during rotation MFA must stay enabled with a pending factor, got %+v err=%v", status, err)
	}
	pending, err := svc.PendingEnrollment(ctx, rl, userID, "rotation@example.test")
	if err != nil || pending.Secret != second.Secret {
		t.Fatalf("pending enrollment must expose the new secret, err=%v", err)
	}

	resetReplay()
	if err := svc.VerifyTOTP(ctx, realmID, userID, code(first.Secret)); err != nil {
		t.Fatalf("the active factor must keep working while the new one is pending: %v", err)
	}
	resetReplay()
	if err := svc.VerifyTOTP(ctx, realmID, userID, code(second.Secret)); !errors.Is(err, authentity.ErrInvalidMFACode) {
		t.Fatalf("an unconfirmed factor must not authenticate, got %v", err)
	}

	if _, err := svc.ConfirmTOTP(ctx, rl, userID, code(second.Secret), nil); err != nil {
		t.Fatalf("confirm rotated factor: %v", err)
	}
	status, _ = svc.Status(ctx, realmID, userID)
	if !status.Enabled || status.Pending {
		t.Fatalf("after confirmation no factor should be pending, got %+v", status)
	}
	resetReplay()
	if err := svc.VerifyTOTP(ctx, realmID, userID, code(first.Secret)); !errors.Is(err, authentity.ErrInvalidMFACode) {
		t.Fatalf("the replaced factor must stop working, got %v", err)
	}
	resetReplay()
	if err := svc.VerifyTOTP(ctx, realmID, userID, code(second.Secret)); err != nil {
		t.Fatalf("the confirmed factor must authenticate: %v", err)
	}
	if _, err := svc.ConfirmTOTP(ctx, rl, userID, code(second.Secret), nil); !errors.Is(err, authentity.ErrMFANotConfigured) {
		t.Fatalf("confirming without a pending enrollment must fail, got %v", err)
	}
}
