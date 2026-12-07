package integration

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/auth"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

var errAuditWriteUnavailable = errors.New("audit write unavailable in test fixture")

type failedPasswordChangeAudit struct{ audit.Repository }

func (failedPasswordChangeAudit) RecordTx(context.Context, database.DBTX, audit.Event) error {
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
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{}, 1)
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
	failedAudit := audit.NewService(failedPasswordChangeAudit{Repository: audit.NewPostgresRepository(pool)})
	repo := auth.NewPostgresRepository(pool, failedAudit)
	service := auth.NewService(repo, nil, hasher, failedAudit, nil)
	if err := service.ChangePassword(ctx, realm.Realm{ID: realmID}, auth.Session{RealmID: realmID, ID: sessionID, UserID: userID}, oldPassword, newPassword); !errors.Is(err, errAuditWriteUnavailable) {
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
