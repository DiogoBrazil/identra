package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

// managementMailCapture records the links the management API e-mails.
type managementMailCapture struct {
	mu     sync.Mutex
	verify []string // recipients of verification links
	reset  []string // recipients of password reset links
}

func (m *managementMailCapture) EnqueueEmailVerification(_ context.Context, _ uuid.UUID, recipient, _, _, _ string, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verify = append(m.verify, recipient)
	return nil
}

func (m *managementMailCapture) EnqueuePasswordReset(_ context.Context, _ uuid.UUID, recipient, _, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reset = append(m.reset, recipient)
	return nil
}

type managementAccountEnv struct {
	realms         *realmusecase.Service
	identities     *identityusecase.Service
	mail           *managementMailCapture
	realm          realmentity.Realm
	otherRealmUser uuid.UUID
	verifiedUser   uuid.UUID
	clientRefID    uuid.UUID
	call           func(method, path string) *httptest.ResponseRecorder
	callOther      func(method, path string) *httptest.ResponseRecorder // sends a JSON body
}

// testManagementAccountOperations covers the e-mail lookup, invite and session revocation routes
// against PostgreSQL with RLS. The realm schema makes "email" a login identifier.
func testManagementAccountOperations(t *testing.T, ctx context.Context, pool *pgxpool.Pool, env managementAccountEnv) {
	t.Helper()
	items := func(rec *httptest.ResponseRecorder) []identityentity.User {
		t.Helper()
		var out struct {
			Items []identityentity.User `json:"items"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Items == nil {
			t.Fatalf("lookup: %d %s", rec.Code, rec.Body.String())
		}
		return out.Items
	}
	lookup := func(email string) *httptest.ResponseRecorder {
		return env.call(http.MethodGet, "/users?email="+url.QueryEscape(email))
	}

	// The realm has no recovery e-mail attribute yet, so there is no e-mail to look up by.
	if rec := lookup("alice@mgmt-a.test"); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("lookup without e-mail attribute: %d %s", rec.Code, rec.Body.String())
	}
	rl, err := env.realms.GetByID(ctx, env.realm.ID)
	if err != nil {
		t.Fatal(err)
	}
	settings := rl.Settings
	settings.RecoveryEmailAttribute = "email"
	settings.PasswordResetEnabled = true
	if _, err := env.realms.Update(ctx, "administrator", nil, outbound.RealmUpdateParams{ID: rl.ID, ExpectedVersion: rl.Version, Settings: &settings}); err != nil {
		t.Fatal(err)
	}

	found := items(lookup("ALICE@mgmt-a.test"))
	if len(found) != 1 || found[0].ID != env.verifiedUser || found[0].Attributes["document"] != "[SENSITIVE]" {
		t.Fatalf("lookup found %+v", found)
	}
	if found := items(lookup("nobody@mgmt-a.test")); len(found) != 0 {
		t.Fatalf("unknown address found %+v", found)
	}
	// The user of realm B has the address alice@mgmt-b.test: invisible from realm A.
	if found := items(lookup("alice@mgmt-b.test")); len(found) != 0 {
		t.Fatalf("lookup crossed realms: %+v", found)
	}

	// Invites: an unverified user receives the verification link, a verified one a reset link.
	pending, err := env.identities.CreateUser(ctx, env.realm.ID, "administrator", nil, map[string]any{"email": "pending@mgmt-a.test", "name": "Pending"}, "")
	if err != nil {
		t.Fatal(err)
	}
	invite := func(id uuid.UUID) *httptest.ResponseRecorder {
		return env.call(http.MethodPost, "/users/"+id.String()+"/send-invite")
	}
	if rec := invite(pending.ID); rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "email_verification") {
		t.Fatalf("invite unverified user: %d %s", rec.Code, rec.Body.String())
	}
	if rec := invite(env.verifiedUser); rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "password_reset") {
		t.Fatalf("invite verified user: %d %s", rec.Code, rec.Body.String())
	}
	if len(env.mail.verify) != 1 || env.mail.verify[0] != "pending@mgmt-a.test" || len(env.mail.reset) != 1 || env.mail.reset[0] != "alice@mgmt-a.test" {
		t.Fatalf("mail verify=%v reset=%v", env.mail.verify, env.mail.reset)
	}
	if rec := invite(env.otherRealmUser); rec.Code != http.StatusNotFound {
		t.Fatalf("invite user of another realm: %d", rec.Code)
	}
	if rec := env.callOther(http.MethodPost, "/users/"+pending.ID.String()+"/send-invite"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("invite with a body: %d", rec.Code)
	}
	var issuedByClient int
	if err := database.WithinRealmTx(ctx, pool, env.realm.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE realm_id = $1 AND actor_type = 'client' AND actor_id = $2
			AND event_type IN ('auth.email_verification.issued', 'auth.recovery.password_reset.issued')`, env.realm.ID, env.clientRefID).Scan(&issuedByClient)
	}); err != nil {
		t.Fatal(err)
	}
	if issuedByClient != 2 {
		t.Fatalf("links audited as issued by the client = %d, want 2", issuedByClient)
	}

	// Session revocation ends every session of the user, and only of that user.
	activeSessions := func(userID uuid.UUID) int {
		var n int
		if err := database.WithinRealmTx(ctx, pool, env.realm.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM user_sessions WHERE realm_id = $1 AND user_id = $2 AND revoked_at IS NULL`, env.realm.ID, userID).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, userID := range []uuid.UUID{env.verifiedUser, env.verifiedUser, pending.ID} {
		if err := database.WithinRealmTx(ctx, pool, env.realm.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO user_sessions (id, realm_id, user_id, session_token_hash, csrf_token_hash, expires_at, idle_expires_at)
				VALUES ($1, $2, $3, $4, $5, NOW() + interval '10 minutes', NOW() + interval '5 minutes')`,
				uuid.NewV7(), env.realm.ID, userID, []byte(uuid.NewV7().String()), []byte(uuid.NewV7().String()))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if rec := env.call(http.MethodPost, "/users/"+env.verifiedUser.String()+"/sessions/revoke"); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke sessions: %d %s", rec.Code, rec.Body.String())
	}
	if activeSessions(env.verifiedUser) != 0 || activeSessions(pending.ID) != 1 {
		t.Fatalf("active sessions after revoke: target=%d other=%d", activeSessions(env.verifiedUser), activeSessions(pending.ID))
	}
	if rec := env.call(http.MethodPost, "/users/"+env.otherRealmUser.String()+"/sessions/revoke"); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke user of another realm: %d", rec.Code)
	}
}
