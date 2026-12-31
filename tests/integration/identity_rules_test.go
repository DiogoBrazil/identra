package integration

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/migrations"
)

func cpfLoginAttributes() []identityentity.AttributeDefinition {
	attrs := emailChangeAttributes(true)
	attrs[1].LoginIdentifier = false
	return append(attrs, identityentity.AttributeDefinition{Name: "cpf", Label: "CPF", Type: identityentity.TypeCPF, LoginIdentifier: true, Unique: true, VisibleToUser: true})
}

// useCPFLogin gives the user a CPF and makes it the login of the realm.
func (e *emailChangeEnv) useCPFLogin(cpf string) {
	e.t.Helper()
	attrs := cpfLoginAttributes()
	e.publish(attrs)
	e.reloadRealm()
	u, err := e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	res, err := e.ids.UpdateUser(e.ctx, e.rl, "administrator", nil, u.ID, u.Version, inbound.UserUpdate{Attributes: map[string]any{"cpf": cpf}})
	if err != nil {
		e.t.Fatal(err)
	}
	e.user = res.User
}

func (e *emailChangeEnv) setVerified(verified bool) {
	e.t.Helper()
	u, err := e.ids.SetEmailVerified(e.ctx, e.rl.ID, "administrator", nil, e.user.ID, verified)
	if err != nil {
		e.t.Fatal(err)
	}
	e.user = u
}

func (e *emailChangeEnv) login(identifier string) (authentity.Session, string, error) {
	res, err := e.auth.AuthenticatePassword(e.ctx, e.rl, identifier, ecPassword, "10.0.0.1", "ua")
	return res.Session, res.RawSessionToken, err
}

func TestPostgreSQL19IdentityValuesAreUniqueWithinTheRealmOnly(t *testing.T) {
	values := map[identityentity.AttributeType][2]string{
		identityentity.TypeCPF:   {"529.982.247-25", "52998224725"},
		identityentity.TypeCNPJ:  {"12.ABC.345/01DE-35", "12abc34501de35"},
		identityentity.TypePhone: {"+55 (11) 98765-4321", "+5511987654321"},
	}
	realms := []*emailChangeEnv{newEmailChangeEnv(t, ""), newEmailChangeEnv(t, "")}
	for _, e := range realms {
		attrs := emailChangeAttributes(true)
		for typ := range values {
			// Not marked as unique: the server does it.
			attrs = append(attrs, identityentity.AttributeDefinition{Name: string(typ), Label: string(typ), Type: typ})
		}
		e.publish(attrs)
		for typ, v := range values {
			var wg sync.WaitGroup
			errs := make([]error, 4)
			for i := range errs {
				wg.Go(func() {
					_, errs[i] = e.ids.CreateUser(e.ctx, e.rl.ID, "administrator", nil, map[string]any{
						"name": "N", "email": uuid.NewV4().String() + "@example.test", string(typ): v[i%2]}, "")
				})
			}
			wg.Wait()
			created := 0
			for _, err := range errs {
				if err == nil {
					created++
				} else if !errors.Is(err, identityentity.ErrDuplicateAttribute) {
					t.Errorf("%s: %v", typ, err)
				}
			}
			if created != 1 {
				t.Errorf("%s: %d users share the value", typ, created)
			}
		}
	}
}

func TestPostgreSQL19SchemaOutsideTheRulesKeepsWorkingButMustBeFixedToPublish(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
	e.makeLegacy(`a || CASE a ->> 'name' WHEN 'email2' THEN '{"type": "email"}'::jsonb WHEN 'name' THEN '{"login_identifier": true, "unique": true}'::jsonb ELSE '{}'::jsonb END`)
	e.signIn(ecPassword)

	current, err := e.ids.GetPublishedSchema(e.ctx, e.rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ids.CreateSchemaDraft(e.ctx, e.rl.ID, nil, current.Definition); !errors.Is(err, identityentity.ErrInvalidSchemaDefinition) || !strings.Contains(err.Error(), "found") {
		t.Fatalf("draft outside the rules: %v", err)
	}
	// The draft stored by the earlier version cannot be published either.
	draft, err := postgres.NewIdentityRepository(e.pool).CreateSchemaDraft(e.ctx, e.rl.ID, current.Definition, current.JSONSchema)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.ids.PublishSchema(e.ctx, e.rl.ID, nil, draft.VersionNumber); !errors.Is(err, identityentity.ErrInvalidSchemaDefinition) {
		t.Fatalf("publication outside the rules: %v", err)
	}

	// The realm cannot move its verified e-mail to the other attribute, but saves everything else.
	change := func(mutate func(*realmentity.Settings)) error {
		settings := e.rl.Settings
		mutate(&settings)
		rl, err := e.realms.Update(e.ctx, "administrator", nil, outbound.RealmUpdateParams{ID: e.rl.ID, ExpectedVersion: e.rl.Version, Settings: &settings})
		if err == nil {
			e.rl = rl
		}
		return err
	}
	if err := change(func(s *realmentity.Settings) { s.RecoveryEmailAttribute = "email2" }); !errors.Is(err, realmentity.ErrInvalidSettings) {
		t.Fatalf("switching the e-mail attribute: %v", err)
	}
	if err := change(func(s *realmentity.Settings) { s.SelfDeletionEnabled = true }); err != nil {
		t.Fatalf("unrelated setting: %v", err)
	}
	if err := change(func(s *realmentity.Settings) { s.RecoveryEmailAttribute = "" }); err != nil {
		t.Fatalf("turning the e-mail off: %v", err)
	}
	if err := change(func(s *realmentity.Settings) { s.RecoveryEmailAttribute = "email2" }); !errors.Is(err, realmentity.ErrInvalidSettings) {
		t.Fatalf("turning on the other e-mail: %v", err)
	}
}

func TestPostgreSQL19UnverifiedEmailBlocksOnlyEmailSignIn(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationWithoutMFA)
	if e.rl.LoginWithoutEmail {
		t.Fatal("realm signs in with e-mail")
	}
	_, raw, err := e.login(ecOldEmail)
	if err != nil {
		t.Fatal(err)
	}
	e.setVerified(false)
	if _, _, err := e.login(ecOldEmail); !errors.Is(err, authentity.ErrEmailNotVerified) {
		t.Fatalf("e-mail sign-in: %v", err)
	}
	if _, _, err := e.auth.ValidateSession(e.ctx, e.rl, raw); err == nil {
		t.Fatal("session of an unverified user must not be valid")
	}

	e.useCPFLogin("529.982.247-25")
	if !e.rl.LoginWithoutEmail {
		t.Fatal("publishing must record that the login is no longer the e-mail")
	}
	session, raw, err := e.login("52998224725")
	if err != nil {
		t.Fatalf("CPF sign-in: %v", err)
	}
	if _, _, err := e.auth.ValidateSession(e.ctx, e.rl, raw); err != nil {
		t.Fatalf("session: %v", err)
	}
	if _, _, err := e.login(ecOldEmail); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("the e-mail is not a login any more: %v", err)
	}

	// The unverified address has no say over the change, and is told nothing.
	e.session = session
	if _, err := e.svc.RequestChange(e.ctx, e.rl, e.session, e.user, "right@example.test", ecPassword, "", ""); err != nil {
		t.Fatal(err)
	}
	if len(e.notifier.approveLinks)+len(e.notifier.cancelLinks) != 0 {
		t.Fatal("an address that was never verified must not be mailed")
	}
	if e.currentEmail() != ecOldEmail {
		t.Fatal("the new address must wait for confirmation")
	}
	link := e.notifier.confirmLinks[len(e.notifier.confirmLinks)-1]
	res, err := e.svc.CompleteChange(e.ctx, e.rl, link[strings.LastIndex(link, "token=")+len("token="):], nil)
	if err != nil || !res.Completed || !res.SessionsKept || res.RevokedSessionCount != 0 {
		t.Fatalf("completion: %+v, %v", res, err)
	}
	if len(e.notifier.completedTo) != 0 {
		t.Fatalf("notified %v", e.notifier.completedTo)
	}
	_, u, err := e.auth.ValidateSession(e.ctx, e.rl, raw)
	if err != nil || !u.EmailVerified() || u.Attributes["email"] != "right@example.test" {
		t.Fatalf("session after the change: %+v, %v", u.Attributes, err)
	}

	// Back to e-mail: the verified user keeps the session, an unverified one loses it.
	e.publish(emailChangeAttributesWithCPF())
	e.reloadRealm()
	if _, _, err := e.auth.ValidateSession(e.ctx, e.rl, raw); err != nil || e.rl.LoginWithoutEmail {
		t.Fatalf("back to e-mail: %v", err)
	}
	e.setVerified(false)
	if _, _, err := e.auth.ValidateSession(e.ctx, e.rl, raw); err == nil {
		t.Fatal("unverified user of an e-mail realm must lose access")
	}
}

func emailChangeAttributesWithCPF() []identityentity.AttributeDefinition {
	attrs := cpfLoginAttributes()
	attrs[1].LoginIdentifier, attrs[3].LoginIdentifier = true, false
	return attrs
}

func TestPostgreSQL19VerifiedEmailChangeWithCPFSignInKeepsSessions(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationWithoutMFA)
	e.useCPFLogin("529.982.247-25")
	_, other, err := e.login("52998224725")
	if err != nil {
		t.Fatal(err)
	}
	tokens := e.request("new@example.test")
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, tokens.confirm, nil); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.ApproveChange(e.ctx, e.rl, tokens.approve, &e.session.ID)
	if err != nil || !res.Completed || !res.PreservedSession || len(e.notifier.completedTo) != 1 {
		t.Fatalf("completion: %+v, %v", res, err)
	}
	if _, _, err := e.auth.ValidateSession(e.ctx, e.rl, other); err != nil {
		t.Fatalf("other session: %v", err)
	}
}

func TestPostgreSQL19ExpiredEmailChangeKeepsTheOldAddress(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
	tokens := e.request("new@example.test")
	if err := database.WithinRealmTx(e.ctx, e.pool, e.rl.ID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, `UPDATE action_tokens SET created_at = created_at - interval '2 days', expires_at = expires_at - interval '2 days' WHERE realm_id = $1`, e.rl.ID); err != nil {
			return err
		}
		_, err := tx.Exec(e.ctx, `UPDATE email_change_requests SET created_at = created_at - interval '2 days', expires_at = expires_at - interval '2 days' WHERE realm_id = $1`, e.rl.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, tokens.confirm, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("expired link: %v", err)
	}
	if pending, err := e.svc.GetPending(e.ctx, e.rl.ID, e.user.ID); err != nil || pending != nil {
		t.Fatalf("pending after expiry: %+v, %v", pending, err)
	}
	e.signIn(ecPassword)
	if e.currentEmail() != ecOldEmail || !e.user.EmailVerified() {
		t.Fatal("the old address must stay current and verified")
	}
}

func TestPostgreSQL19RecreatedEmailAttributeDoesNotInheritVerification(t *testing.T) {
	e := newEmailChangeEnv(t, realmentity.EmailChangeConfirmationNever)
	e.useCPFLogin("529.982.247-25")
	e.updateSettings(func(s *realmentity.Settings) { s.RecoveryEmailAttribute = "" })

	// Editing the address while the realm manages none also drops the verification.
	edit := func(v any) {
		t.Helper()
		u, err := e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := e.ids.UpdateUser(e.ctx, e.rl, "administrator", nil, u.ID, u.Version, inbound.UserUpdate{Attributes: map[string]any{"email": v}})
		if err != nil {
			t.Fatal(err)
		}
		e.user = res.User
	}
	if !e.user.EmailVerified() {
		t.Fatal("fixture must start verified")
	}
	edit("unproven@example.test")
	if e.user.EmailVerified() {
		t.Fatal("an edited address must not stay verified")
	}

	optional := cpfLoginAttributes()
	optional[1].Required = false
	e.publish(optional)
	edit(nil)
	e.setVerifiedAt()
	e.publish(append(cpfLoginAttributes()[:1], cpfLoginAttributes()[2:]...))
	if u, err := e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID); err != nil || u.EmailVerified() {
		t.Fatalf("verification outlived its attribute (err=%v)", err)
	}
}

// setVerifiedAt leaves a verification behind, as removing the address did in earlier versions.
func (e *emailChangeEnv) setVerifiedAt() {
	e.t.Helper()
	var id uuid.UUID
	e.scan(`UPDATE users SET email_verified_at = now() WHERE realm_id = $1 RETURNING id`, []any{e.rl.ID}, &id)
}

func TestPostgreSQL19LoginWithoutEmailMigration(t *testing.T) {
	byEmail, byCPF, both := newEmailChangeEnv(t, ""), newEmailChangeEnv(t, ""), newEmailChangeEnv(t, "")
	byCPF.useCPFLogin("529.982.247-25")
	both.useCPFLogin("529.982.247-25")
	both.makeLegacy(`a || CASE a ->> 'name' WHEN 'email' THEN '{"login_identifier": true}'::jsonb ELSE '{}'::jsonb END`)
	without, err := byEmail.realms.Create(byEmail.ctx, nil, inbound.CreateRealmParams{Slug: "noschema-" + uuid.NewV4().String()[:8], DisplayName: "No schema"})
	if err != nil {
		t.Fatal(err)
	}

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
	for range 2 {
		if _, err := provider.DownTo(byEmail.ctx, 23); err != nil {
			t.Fatalf("down: %v", err)
		}
		if _, err := provider.Up(byEmail.ctx); err != nil {
			t.Fatalf("up: %v", err)
		}
	}
	for name, tc := range map[string]struct {
		id   uuid.UUID
		want bool
	}{
		"e-mail": {byEmail.rl.ID, false}, "CPF": {byCPF.rl.ID, true}, "both (legacy)": {both.rl.ID, false}, "no schema": {without.ID, false},
	} {
		// A fresh connection: the pools cached plans from before the rollback.
		rl, err := byEmail.freshRealm(tc.id)
		if err != nil || rl.LoginWithoutEmail != tc.want {
			t.Errorf("%s: login_without_email = %v, %v", name, rl.LoginWithoutEmail, err)
		}
	}
}

func (e *emailChangeEnv) freshRealm(id uuid.UUID) (realmentity.Realm, error) {
	e.pool.Reset()
	return postgres.NewRealmRepository(e.pool).GetByID(e.ctx, id)
}
