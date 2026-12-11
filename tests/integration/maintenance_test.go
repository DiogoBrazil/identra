package integration

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	maintenanceusecase "github.com/DiogoBrazil/identra/internal/application/usecase/maintenance"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// TestPostgreSQL19RetentionCleanupRemovesOnlyDeadRows seeds live and dead rows of every kind the
// janitor handles, runs one pass, and checks that only the dead ones are gone and the live grants
// still work.
func TestPostgreSQL19RetentionCleanupRemovesOnlyDeadRows(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "janitor")
	lr := f.realms["janitor"]
	db := f.observer(lr.realm.ID)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(f.ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(f.ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}

	live, _ := f.newSession(lr, time.Hour, 30*time.Minute)
	liveTokens := f.issueTokens(lr, live, "openid", "offline_access")
	dead, _ := f.newSession(lr, time.Hour, 30*time.Minute)
	f.issueTokens(lr, dead, "openid", "offline_access")
	exec(`UPDATE user_sessions SET expires_at = NOW() - interval '8 days', idle_expires_at = NOW() - interval '8 days' WHERE id = $1`, dead)
	exec(`UPDATE refresh_tokens SET expires_at = NOW() - interval '8 days' WHERE user_session_id = $1`, dead)
	exec(`UPDATE issued_access_tokens SET expires_at = NOW() - interval '2 hours' WHERE user_session_id = $1`, dead)
	// An expired, never-completed authorization request and an expired action token.
	exec(`UPDATE auth_requests SET expires_at = NOW() - interval '2 hours' WHERE user_session_id = $1`, dead)
	exec(`INSERT INTO action_tokens (realm_id, user_id, purpose, token_hash, expires_at) VALUES ($1, $2, 'password_reset', $3, NOW() - interval '2 days')`,
		lr.realm.ID, lr.userID, authentity.HashSessionToken("dead-"+uuid.NewV7().String()))
	exec(`INSERT INTO action_tokens (realm_id, user_id, purpose, token_hash, expires_at) VALUES ($1, $2, 'password_reset', $3, NOW() + interval '10 minutes')`,
		lr.realm.ID, lr.userID, authentity.HashSessionToken("live-"+uuid.NewV7().String()))
	exec(`INSERT INTO notification_outbox (realm_id, channel, recipient_enc, template, payload_enc, status, created_at, sent_at)
		VALUES ($1, 'smtp', 'x', 'password_reset', 'x', 'sent', NOW() - interval '8 days', NOW() - interval '8 days'),
		       ($1, 'smtp', 'x', 'password_reset', 'x', 'pending', NOW() - interval '8 days', NULL)`, lr.realm.ID)

	adminID := uuid.NewV7()
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO administrators (id, email, password_hash) VALUES ($1, $2, 'x')`, adminID, "janitor-"+adminID.String()+"@example.test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.pool.Exec(context.Background(), `DELETE FROM administrators WHERE id = $1`, adminID); err != nil {
			t.Errorf("clean synthetic administrator: %v", err)
		}
	})
	if _, err := f.pool.Exec(f.ctx, `
		INSERT INTO admin_sessions (administrator_id, token_hash, csrf_token_hash, expires_at, idle_expires_at)
		VALUES ($1, $2, 'c', NOW() - interval '2 days', NOW() - interval '2 days'),
		       ($1, $3, 'c', NOW() + interval '1 hour', NOW() + interval '1 hour')`,
		adminID, []byte(uuid.NewV7().String()), []byte(uuid.NewV7().String())); err != nil {
		t.Fatal(err)
	}

	janitor := maintenanceusecase.NewService(postgres.NewMaintenanceRepository(f.pool))
	deleted, err := janitor.RunOnce(f.ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if deleted == 0 {
		t.Fatal("the pass deleted nothing")
	}

	checks := []struct {
		what      string
		got, want int
	}{
		{"dead session", count(`SELECT count(*) FROM user_sessions WHERE id = $1`, dead), 0},
		{"live session", count(`SELECT count(*) FROM user_sessions WHERE id = $1`, live), 1},
		{"dead refresh tokens", count(`SELECT count(*) FROM refresh_tokens WHERE user_session_id = $1`, dead), 0},
		{"live refresh tokens", count(`SELECT count(*) FROM refresh_tokens WHERE user_session_id = $1`, live), 1},
		{"dead families", count(`SELECT count(*) FROM refresh_token_families WHERE user_session_id = $1`, dead), 0},
		{"live families", count(`SELECT count(*) FROM refresh_token_families WHERE user_session_id = $1`, live), 1},
		{"dead access tokens", count(`SELECT count(*) FROM issued_access_tokens WHERE user_session_id = $1`, dead), 0},
		{"live access tokens", count(`SELECT count(*) FROM issued_access_tokens WHERE user_session_id = $1`, live), 1},
		{"expired auth requests", count(`SELECT count(*) FROM auth_requests WHERE user_session_id = $1`, dead), 0},
		{"action tokens left", count(`SELECT count(*) FROM action_tokens WHERE user_id = $1`, lr.userID), 1},
		{"outbox jobs left", count(`SELECT count(*) FROM notification_outbox WHERE realm_id = $1`, lr.realm.ID), 1},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: %d rows, want %d", c.what, c.got, c.want)
		}
	}
	var adminSessions int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM admin_sessions WHERE administrator_id = $1`, adminID).Scan(&adminSessions); err != nil || adminSessions != 1 {
		t.Errorf("admin sessions left: %d (err %v), want only the live one", adminSessions, err)
	}
	// The live grant still works end to end.
	if res := f.refresh(lr, liveTokens.RefreshToken); res.Code != 200 {
		t.Fatalf("live refresh token broken by the cleanup: HTTP %d %s", res.Code, res.Body.String())
	}
}
