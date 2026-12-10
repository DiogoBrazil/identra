package integration

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	authusecase "github.com/DiogoBrazil/identra/internal/application/usecase/auth"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var errAuditWriteUnavailable = errors.New("audit write unavailable in test fixture")

type failedPasswordChangeAudit struct{ outbound.AuditRepository }

func (failedPasswordChangeAudit) Record(context.Context, auditentity.Event) error {
	return errAuditWriteUnavailable
}

func TestPostgreSQL19PasswordChangeRollsBackWhenAuditFails(t *testing.T) {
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
	txManager := postgres.NewTxManager(pool)
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{}, 1)
	const oldPassword = "synthetic-original-password"
	const newPassword = "synthetic-replacement-password"
	oldHash, err := hasher.Hash(ctx, oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observer.Exec(ctx, `INSERT INTO user_credentials (realm_id, user_id, type, secret_data) VALUES ($1,$2,'password',$3)`, realmID, userID, oldHash); err != nil {
		t.Fatal(err)
	}
	if _, err := observer.Exec(ctx, `
		INSERT INTO user_sessions (realm_id, user_id, session_token_hash, csrf_token_hash, expires_at, idle_expires_at)
		VALUES ($1,$2,$3,$4,NOW()+interval '5 minutes',NOW()+interval '5 minutes')`,
		realmID, userID, []byte(uuid.NewString()), []byte(uuid.NewString())); err != nil {
		t.Fatal(err)
	}
	failedAudit := auditusecase.NewService(failedPasswordChangeAudit{AuditRepository: postgres.NewAuditRepository(pool)})
	repo := postgres.NewAuthRepository(pool)
	service := authusecase.NewService(authusecase.ServiceDeps{
		Repo:   repo,
		Hasher: hasher,
		Tx:     txManager,
		Audit:  failedAudit,
	})
	if err := service.ChangePassword(ctx, realmentity.Realm{ID: realmID}, authentity.Session{RealmID: realmID, ID: sessionID, UserID: userID}, oldPassword, newPassword); !errors.Is(err, errAuditWriteUnavailable) {
		t.Fatalf("expected audit failure, got %v", err)
	}
	var hash string
	var live int
	if err := observer.QueryRow(ctx, `
		SELECT secret_data, (SELECT count(*) FROM user_sessions WHERE user_id = $1 AND revoked_at IS NULL)
		FROM user_credentials WHERE user_id = $1 AND type = 'password'`, userID).Scan(&hash, &live); err != nil {
		t.Fatal(err)
	}
	if hash != oldHash || live != 2 {
		t.Fatalf("failed password change committed state: password changed=%t active sessions=%d", hash != oldHash, live)
	}
}

func TestPostgreSQL19PasswordChangeRetiresPendingResetLinks(t *testing.T) {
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
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{}, 1)
	const oldPassword = "synthetic-original-password"
	oldHash, err := hasher.Hash(ctx, oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observer.Exec(ctx, `INSERT INTO user_credentials (realm_id, user_id, type, secret_data) VALUES ($1,$2,'password',$3)`, realmID, userID, oldHash); err != nil {
		t.Fatal(err)
	}
	tokens := postgres.NewActionTokenRepository(pool)
	resetHash := authentity.HashSessionToken("reset-" + uuid.NewString())
	if err := tokens.CreateActionToken(ctx, realmID, userID, authentity.PurposePasswordReset, nil, "", resetHash, time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}

	service := authusecase.NewService(authusecase.ServiceDeps{Repo: postgres.NewAuthRepository(pool), Hasher: hasher, Tx: postgres.NewTxManager(pool)})
	if err := service.ChangePassword(ctx, realmentity.Realm{ID: realmID}, authentity.Session{RealmID: realmID, ID: sessionID, UserID: userID}, oldPassword, "synthetic-replacement-password"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, _, err := tokens.ResetPassword(ctx, realmID, resetHash, "$argon2id$synthetic", ""); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("a reset link issued before the password change must be retired, got %v", err)
	}
}
