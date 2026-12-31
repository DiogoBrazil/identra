package integration

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	authusecase "github.com/DiogoBrazil/identra/internal/application/usecase/auth"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/migrations"
)

const (
	ecPassword    = "user1-strong-password-15"
	ecNewPassword = "another-strong-password-15"
	ecOldEmail    = "u@example.test"
)

// emailChangeEnv is one realm with a verified, signed-in user over real PostgreSQL.
type emailChangeEnv struct {
	t        *testing.T
	ctx      context.Context
	pool     *pgxpool.Pool
	realms   *realmusecase.Service
	ids      *identityusecase.Service
	auth     *authusecase.Service
	svc      *authusecase.EmailChangeService
	repo     *postgres.EmailChangeRepository
	authRepo *postgres.AuthRepository
	notifier *pgCaptureEmailChangeNotifier
	hasher   outbound.PasswordHasher
	rl       realmentity.Realm
	user     identityentity.User
	session  authentity.Session

	startServices func()
}

func emailChangeAttributes(emailEditable bool) []identityentity.AttributeDefinition {
	return []identityentity.AttributeDefinition{
		{Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
		{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: emailEditable, VisibleToUser: true},
		{Name: "email2", Label: "E-mail 2", Type: identityentity.TypeString, EditableByUser: true, VisibleToUser: true},
	}
}

func newEmailChangeEnv(t *testing.T, policy string) *emailChangeEnv {
	t.Helper()
	appDSN, migratorDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL"), os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	tx := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	events := auditusecase.NewService(postgres.NewAuditRepository(pool))
	e := &emailChangeEnv{
		t: t, ctx: ctx, pool: pool,
		repo:     postgres.NewEmailChangeRepository(pool),
		authRepo: postgres.NewAuthRepository(pool),
		notifier: &pgCaptureEmailChangeNotifier{},
		hasher:   cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2),
	}
	e.startServices = func() {
		e.ids = identityusecase.NewService(postgres.NewIdentityRepository(pool), e.hasher, indexHasher, tx, events, nil, nil)
		e.realms = realmusecase.NewService(postgres.NewRealmRepository(pool), cryptoadapter.NewES256KeyGenerator(cipher), tx, events, e.ids)
		e.auth = authusecase.NewService(authusecase.ServiceDeps{Repo: e.authRepo, Identity: e.ids, Hasher: e.hasher, Tx: tx, Audit: events})
		e.svc = authusecase.NewEmailChangeService(authusecase.EmailChangeDeps{
			Repo: e.repo, Identity: e.ids, Auth: e.auth, IndexHasher: indexHasher, Notifier: e.notifier,
			Tx: tx, Audit: events, PublicBase: "https://id.example.test",
		})
	}
	e.startServices()

	if e.rl, err = e.realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "ech-" + uuid.NewV4().String()[:8], DisplayName: "Hardening"}); err != nil {
		t.Fatal(err)
	}
	e.publish(emailChangeAttributes(true))
	e.updateSettings(func(s *realmentity.Settings) {
		s.RecoveryEmailAttribute = "email"
		s.EmailChangeCurrentConfirmation = policy
	})
	created, err := e.ids.CreateUser(ctx, e.rl.ID, "administrator", nil, map[string]any{"name": "U", "email": ecOldEmail, "email2": "unproven@example.test"}, ecPassword)
	if err != nil {
		t.Fatal(err)
	}
	if e.user, err = e.ids.SetEmailVerified(ctx, e.rl.ID, "administrator", nil, created.ID, true); err != nil {
		t.Fatal(err)
	}
	e.signIn(ecPassword)
	return e
}

func (e *emailChangeEnv) signIn(password string) {
	e.t.Helper()
	res, err := e.auth.AuthenticatePassword(e.ctx, e.rl, e.currentEmail(), password, "10.0.0.1", "ua")
	if err != nil {
		e.t.Fatal(err)
	}
	e.session = res.Session
}

// publish publishes attrs, keeping the IDs of attributes that already exist.
func (e *emailChangeEnv) publish(attrs []identityentity.AttributeDefinition) {
	e.t.Helper()
	if current, err := e.ids.GetPublishedSchema(e.ctx, e.rl.ID); err == nil {
		for i := range attrs {
			for _, c := range current.Definition.Attributes {
				if c.Name == attrs[i].Name {
					attrs[i].ID = c.ID
				}
			}
		}
	}
	draft, err := e.ids.CreateSchemaDraft(e.ctx, e.rl.ID, nil, identityentity.SchemaDefinition{Attributes: attrs})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, _, err := e.ids.PublishSchema(e.ctx, e.rl.ID, nil, draft.VersionNumber); err != nil {
		e.t.Fatal(err)
	}
}

func (e *emailChangeEnv) updateSettings(change func(*realmentity.Settings)) {
	e.t.Helper()
	settings := e.rl.Settings
	change(&settings)
	rl, err := e.realms.Update(e.ctx, "administrator", nil, outbound.RealmUpdateParams{ID: e.rl.ID, ExpectedVersion: e.rl.Version, Settings: &settings})
	if err != nil {
		e.t.Fatal(err)
	}
	e.rl = rl
}

// makeLegacy rewrites every attribute a of the stored schemas with expr, as if an earlier version of
// Identra had published them, and restarts the services without the compiled schema in cache.
func (e *emailChangeEnv) makeLegacy(expr string) {
	e.t.Helper()
	if err := database.WithinRealmTx(e.ctx, e.pool, e.rl.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `
			UPDATE user_schema_versions SET definition = jsonb_set(definition, '{attributes}',
				(SELECT jsonb_agg(`+expr+` ORDER BY n) FROM jsonb_array_elements(definition -> 'attributes') WITH ORDINALITY x(a, n)))
			WHERE realm_id = $1`, e.rl.ID)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	e.startServices()
}

func (e *emailChangeEnv) reloadRealm() {
	e.t.Helper()
	rl, err := e.realms.GetByID(e.ctx, e.rl.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.rl = rl
}

type emailChangeTokens struct{ confirm, approve, cancel string }

func (e *emailChangeEnv) request(newEmail string) emailChangeTokens {
	e.t.Helper()
	if _, err := e.svc.RequestChange(e.ctx, e.rl, e.session, e.user, newEmail, ecPassword, "", ""); err != nil {
		e.t.Fatalf("RequestChange: %v", err)
	}
	return e.lastTokens()
}

func (e *emailChangeEnv) lastTokens() emailChangeTokens {
	e.t.Helper()
	token := func(links []string) string {
		u, err := url.Parse(links[len(links)-1])
		if err != nil {
			e.t.Fatal(err)
		}
		return u.Query().Get("token")
	}
	e.notifier.mu.Lock()
	defer e.notifier.mu.Unlock()
	return emailChangeTokens{token(e.notifier.confirmLinks), token(e.notifier.approveLinks), token(e.notifier.cancelLinks)}
}

func (e *emailChangeEnv) currentEmail() string {
	e.t.Helper()
	u, err := e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	email, _ := u.Attributes["email"].(string)
	return email
}

func (e *emailChangeEnv) scan(query string, args []any, dest ...any) {
	e.t.Helper()
	if err := database.WithinRealmTx(e.ctx, e.pool, e.rl.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, query, args...).Scan(dest...)
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *emailChangeEnv) issueResetToken(raw string) {
	e.t.Helper()
	if err := postgres.NewActionTokenRepository(e.pool).CreateActionToken(e.ctx, e.rl.ID, e.user.ID, authentity.PurposePasswordReset, nil,
		ecOldEmail, authentity.HashSessionToken(raw), time.Now().Add(10*time.Minute)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *emailChangeEnv) resetPassword(raw string) error {
	hash, err := e.hasher.Hash(e.ctx, ecNewPassword)
	if err != nil {
		return err
	}
	_, _, err = postgres.NewActionTokenRepository(e.pool).ResetPassword(e.ctx, e.rl.ID, authentity.HashSessionToken(raw), hash, "email")
	return err
}

// Whoever requested the change with a stolen password must lose it when the owner reacts.
func TestPostgreSQL19SecurityEventsCancelPendingEmailChange(t *testing.T) {
	for _, tc := range []struct {
		reason string
		act    func(*emailChangeEnv) error
	}{
		{authentity.EmailChangeCancelledByPasswordChange, func(e *emailChangeEnv) error {
			return e.auth.ChangePassword(e.ctx, e.rl, e.session, ecPassword, ecNewPassword)
		}},
		{authentity.EmailChangeCancelledByPasswordReset, func(e *emailChangeEnv) error {
			e.issueResetToken("raw-reset")
			return e.resetPassword("raw-reset")
		}},
		{authentity.EmailChangeCancelledBySessionsRevoked, func(e *emailChangeEnv) error {
			return e.auth.RevokeAllSessions(e.ctx, e.rl, e.user.ID, "administrator", nil)
		}},
		{authentity.EmailChangeCancelledByAccountDisabled, func(e *emailChangeEnv) error {
			_, err := postgres.NewIdentityRepository(e.pool).DisableUser(e.ctx, e.rl.ID, e.user.ID, e.user.Version)
			return err
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
			tokens := e.request("attacker@example.test")
			if err := tc.act(e); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.CompleteChange(e.ctx, e.rl, tokens.confirm, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
				t.Fatalf("confirm link must be dead, got %v", err)
			}
			if got := e.currentEmail(); got != ecOldEmail {
				t.Fatalf("e-mail became %q", got)
			}
			var status, reason string
			e.scan(`SELECT status, COALESCE(cancel_reason, '') FROM email_change_requests WHERE realm_id = $1`, []any{e.rl.ID}, &status, &reason)
			if status != "cancelled" || reason != tc.reason {
				t.Fatalf("status=%q reason=%q", status, reason)
			}
			var live int
			e.scan(`SELECT count(*) FROM action_tokens WHERE realm_id = $1 AND request_id IS NOT NULL AND consumed_at IS NULL`, []any{e.rl.ID}, &live)
			if live != 0 {
				t.Fatalf("%d live tokens left", live)
			}
		})
	}
}

func TestPostgreSQL19EmailChangeRevalidatesStepUp(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
	hash, err := e.authRepo.GetPasswordCredential(e.ctx, e.rl.ID, e.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	params := outbound.EmailChangeCreateParams{
		RealmID: e.rl.ID, UserID: e.user.ID, AttributeID: uuid.NewV7(), AttributeName: "email",
		OldEmail: ecOldEmail, NewEmail: "n@example.test", NewEmailNormalized: "n@example.test",
		RequestedSessionID: e.session.ID, VerifiedPasswordHash: hash,
		ConfirmTokenHash: authentity.HashSessionToken("c"), ExpiresAt: time.Now().Add(time.Hour),
	}

	stale := params
	stale.VerifiedPasswordHash = "hash-of-the-previous-password"
	if _, err := e.repo.CreateEmailChangeRequest(e.ctx, stale); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("password changed after the step-up: %v", err)
	}
	if _, err := e.authRepo.RevokeSession(e.ctx, e.rl.ID, e.session.ID, e.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.repo.CreateEmailChangeRequest(e.ctx, params); !errors.Is(err, authentity.ErrSessionInvalid) {
		t.Fatalf("session ended after the step-up: %v", err)
	}
}

func TestPostgreSQL19EmailChangeTwoSidedConfirmation(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationWithoutMFA)
	first := e.request("new@example.test")
	if res, err := e.svc.CompleteChange(e.ctx, e.rl, first.confirm, nil); err != nil || res.Completed {
		t.Fatalf("first confirmation: %+v, %v", res, err)
	}
	if e.currentEmail() != ecOldEmail {
		t.Fatal("the new address alone must not change the account")
	}

	// Resending reaches only the current address; the cancel link already mailed keeps working.
	if err := database.WithinRealmTx(e.ctx, e.pool, e.rl.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE email_change_requests SET last_sent_at = last_sent_at - interval '1 hour' WHERE realm_id = $1`, e.rl.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResendPending(e.ctx, e.rl, e.user.ID, ""); err != nil {
		t.Fatal(err)
	}
	if len(e.notifier.confirmLinks) != 1 {
		t.Fatal("the confirmed address must not be mailed again")
	}
	second := e.lastTokens()
	if _, err := e.svc.InspectCancelToken(e.ctx, e.rl, first.cancel); err != nil {
		t.Fatalf("first cancel link: %v", err)
	}
	if _, err := e.svc.ApproveChange(e.ctx, e.rl, first.approve, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("replaced approve link: %v", err)
	}
	if res, err := e.svc.ApproveChange(e.ctx, e.rl, second.approve, &e.session.ID); err != nil || !res.Completed || !res.PreservedSession {
		t.Fatalf("second confirmation: %+v, %v", res, err)
	}
	if e.currentEmail() != "new@example.test" || len(e.notifier.completedTo) != 1 || e.notifier.completedTo[0] != ecOldEmail {
		t.Fatalf("email=%q notified=%v", e.currentEmail(), e.notifier.completedTo)
	}

	// A veto after the first confirmation still wins.
	e.user, _ = e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID)
	again := e.request("third@example.test")
	if _, err := e.svc.ApproveChange(e.ctx, e.rl, again.approve, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CancelByToken(e.ctx, e.rl, again.cancel); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, again.confirm, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("after veto: %v", err)
	}
}

func TestPostgreSQL19EmailChangeFollowsCurrentRealmRules(t *testing.T) {
	t.Run("self-service disabled", func(t *testing.T) {
		e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
		tokens := e.request("new@example.test")
		e.publish(emailChangeAttributes(false))
		if _, err := e.svc.CompleteChange(e.ctx, e.rl, tokens.confirm, nil); !errors.Is(err, authentity.ErrEmailChangeNotEditable) {
			t.Fatalf("got %v", err)
		}
		if e.currentEmail() != ecOldEmail {
			t.Fatal("change applied")
		}
	})
	t.Run("e-mail attribute switched", func(t *testing.T) {
		e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
		tokens := e.request("new@example.test")
		staleRealm := e.rl
		e.makeLegacy(`a || CASE WHEN a ->> 'name' = 'email2' THEN '{"type": "email"}'::jsonb ELSE '{}'::jsonb END`)
		e.scan(`UPDATE realms SET settings = settings || '{"recovery_email_attribute": "email2"}' WHERE id = $1 RETURNING id`, []any{e.rl.ID}, &e.rl.ID)
		e.reloadRealm()
		if _, err := e.ids.SetEmailVerified(e.ctx, e.rl.ID, "administrator", nil, e.user.ID, false); err != nil {
			t.Fatal(err)
		}
		// staleRealm stands for a request that read the realm just before the administrator's change.
		for name, rl := range map[string]realmentity.Realm{"fresh": e.rl, "stale": staleRealm} {
			if _, err := e.svc.CompleteChange(e.ctx, rl, tokens.confirm, nil); !errors.Is(err, authentity.ErrEmailChangeNotEditable) {
				t.Fatalf("%s realm: got %v", name, err)
			}
		}
		u, err := e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID)
		if err != nil || u.EmailVerified() {
			t.Fatalf("an unproven address became verified (err=%v)", err)
		}
	})
}

func TestPostgreSQL19PublishedSchemaWithNewlyReservedNameKeepsWorking(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
	with := func(name string) []identityentity.AttributeDefinition {
		return append(emailChangeAttributes(true), identityentity.AttributeDefinition{Name: name, Label: "Perm", Type: identityentity.TypeString, VisibleToUser: true})
	}
	if _, err := e.ids.CreateSchemaDraft(e.ctx, e.rl.ID, nil, identityentity.SchemaDefinition{Attributes: with("permissions")}); !errors.Is(err, identityentity.ErrReservedAttributeName) {
		t.Fatalf("new attribute: %v", err)
	}
	e.publish(with("permissionz"))
	e.makeLegacy(`replace(a::text, 'permissionz', 'permissions')::jsonb`)
	e.signIn(ecPassword)
	e.publish(with("permissions"))
	e.signIn(ecPassword)
}

// Two flows of the same user must wait for each other: a deadlock would surface as a random failure.
func TestPostgreSQL19EmailChangeConcurrentFlowsDoNotDeadlock(t *testing.T) {
	const rounds = 30
	expected := []error{
		authentity.ErrActionTokenInvalid, authentity.ErrEmailChangeNoPending, authentity.ErrInvalidCredentials, authentity.ErrSessionInvalid,
	}
	for _, tc := range []struct {
		name string
		a, b func(e *emailChangeEnv, tokens emailChangeTokens, round string) error
		// fresh replaces the user on every round, because the flows change their address or password.
		fresh bool
	}{
		{name: "veto and cancel", a: cancelByToken, b: cancelPending},
		{name: "veto and confirm", a: cancelByToken, b: confirmNew, fresh: true},
		{name: "confirm and approve", a: confirmNew, b: approveCurrent, fresh: true},
		{name: "veto and new request", a: cancelByToken, b: requestAnother},
		{name: "confirm and reset", a: confirmNew, b: resetWithToken, fresh: true},
		{name: "request and password change", a: requestAnother, b: changePassword, fresh: true},
		{name: "reset and password change", a: resetWithToken, b: changePassword, fresh: true},
		{name: "confirm and revoke all", a: confirmNew, b: revokeAll, fresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := realmentity.EmailChangeConfirmationNever
			if tc.name == "confirm and approve" {
				policy = realmentity.EmailChangeConfirmationWithoutMFA
			}
			e := newEmailChangeEnv(t, policy)
			for i := range rounds {
				round := uuid.NewV4().String()[:8]
				if tc.fresh && i > 0 {
					e.restore()
				}
				tokens := e.request("z" + round + "@example.test")
				e.issueResetToken(round)
				var wg sync.WaitGroup
				var errs [2]error
				for n, act := range []func(*emailChangeEnv, emailChangeTokens, string) error{tc.a, tc.b} {
					wg.Go(func() { errs[n] = act(e, tokens, round) })
				}
				wg.Wait()
				for n, err := range errs {
					if err != nil && strings.Contains(err.Error(), "40P01") {
						t.Fatalf("round %d, flow %d: deadlock: %v", i, n, err)
					}
					if err == nil {
						continue
					}
					known := false
					for _, want := range expected {
						known = known || errors.Is(err, want)
					}
					if !known {
						t.Fatalf("round %d, flow %d: unexpected error: %v", i, n, err)
					}
				}
				// Whatever the order, a password change must not leave a request behind.
				if tc.name == "request and password change" && errs[1] == nil {
					if pending, err := e.repo.GetPendingEmailChange(e.ctx, e.rl.ID, e.user.ID); err != nil || pending != nil {
						t.Fatalf("round %d: request survived the password change: %+v, %v", i, pending, err)
					}
				}
			}
		})
	}
}

func cancelByToken(e *emailChangeEnv, k emailChangeTokens, _ string) error {
	return e.svc.CancelByToken(e.ctx, e.rl, k.cancel)
}

func cancelPending(e *emailChangeEnv, _ emailChangeTokens, _ string) error {
	return e.svc.CancelPending(e.ctx, e.rl, e.user.ID)
}

func confirmNew(e *emailChangeEnv, k emailChangeTokens, _ string) error {
	_, err := e.svc.CompleteChange(e.ctx, e.rl, k.confirm, nil)
	return err
}

func approveCurrent(e *emailChangeEnv, k emailChangeTokens, _ string) error {
	_, err := e.svc.ApproveChange(e.ctx, e.rl, k.approve, nil)
	return err
}

func requestAnother(e *emailChangeEnv, _ emailChangeTokens, round string) error {
	_, err := e.svc.RequestChange(e.ctx, e.rl, e.session, e.user, "y"+round+"@example.test", ecPassword, "", "")
	return err
}

func resetWithToken(e *emailChangeEnv, _ emailChangeTokens, round string) error {
	return e.resetPassword(round)
}

func changePassword(e *emailChangeEnv, _ emailChangeTokens, _ string) error {
	return e.auth.ChangePassword(e.ctx, e.rl, e.session, ecPassword, ecNewPassword)
}

func revokeAll(e *emailChangeEnv, _ emailChangeTokens, _ string) error {
	return e.auth.RevokeAllSessions(e.ctx, e.rl, e.user.ID, "administrator", nil)
}

// restore replaces the user with a fresh one that has the original address and password.
func (e *emailChangeEnv) restore() {
	e.t.Helper()
	current, err := e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := postgres.NewIdentityRepository(e.pool).DeleteUser(e.ctx, e.rl.ID, current.ID, current.Version); err != nil {
		e.t.Fatal(err)
	}
	created, err := e.ids.CreateUser(e.ctx, e.rl.ID, "administrator", nil, map[string]any{"name": "U", "email": ecOldEmail}, ecPassword)
	if err != nil {
		e.t.Fatal(err)
	}
	if e.user, err = e.ids.SetEmailVerified(e.ctx, e.rl.ID, "administrator", nil, created.ID, true); err != nil {
		e.t.Fatal(err)
	}
	e.signIn(ecPassword)
}

// The version before 00023 completes a change with the new address alone, so rolling back must cancel
// requests that still wait for the current address.
func TestPostgreSQL19EmailChangeHardeningRollback(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationWithoutMFA)
	e.request("new@example.test")

	config, err := pgx.ParseConfig(os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*config)
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(e.ctx, 22); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	var status string
	var live int
	e.scan(`SELECT status FROM email_change_requests WHERE realm_id = $1`, []any{e.rl.ID}, &status)
	e.scan(`SELECT count(*) FROM action_tokens WHERE realm_id = $1 AND request_id IS NOT NULL AND consumed_at IS NULL`, []any{e.rl.ID}, &live)
	if _, err := provider.Up(e.ctx); err != nil {
		t.Fatalf("migrate again: %v", err)
	}
	if status != "cancelled" || live != 0 {
		t.Fatalf("status=%q live tokens=%d", status, live)
	}
}
