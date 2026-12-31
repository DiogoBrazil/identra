package auth

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/pquerna/otp/totp"

	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

const confirmationPassword = "alice-strong-password-15"

type confirmationEnv struct {
	t        *testing.T
	ctx      context.Context
	svc      *EmailChangeService
	auth     *Service
	ids      *identityusecase.Service
	mfa      *MFAService
	repo     *memEmailChangeRepo
	notifier *captureEmailChangeNotifier
	rl       realmentity.Realm
	now      *time.Time
	user     identityentity.User
	session  authentity.Session
}

func newConfirmationEnv(t *testing.T, policy string) *confirmationEnv {
	t.Helper()
	e := &confirmationEnv{t: t, ctx: context.Background()}
	e.svc, e.auth, e.ids, e.mfa, _, e.repo, e.notifier, _, e.rl, e.now = setupEmailChangeTestEnv(t)
	e.rl.Settings.EmailChangeCurrentConfirmation = policy
	user, err := e.ids.CreateUser(e.ctx, e.rl.ID, "administrator", nil, map[string]any{"name": "Alice", "email": "alice@example.com"}, confirmationPassword)
	if err != nil {
		t.Fatal(err)
	}
	if e.user, err = e.ids.SetEmailVerified(e.ctx, e.rl.ID, "administrator", nil, user.ID, true); err != nil {
		t.Fatal(err)
	}
	res, err := e.auth.AuthenticatePassword(e.ctx, e.rl, "alice@example.com", confirmationPassword, "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	e.session = res.Session
	return e
}

// activateTOTP enrolls a factor and returns its recovery codes.
func (e *confirmationEnv) activateTOTP() []string {
	e.t.Helper()
	enrollment, err := e.mfa.EnrollTOTP(e.ctx, e.rl, e.user.ID, "alice")
	if err != nil {
		e.t.Fatal(err)
	}
	code, err := totp.GenerateCode(enrollment.Secret, time.Now().UTC())
	if err != nil {
		e.t.Fatal(err)
	}
	codes, err := e.mfa.ConfirmTOTP(e.ctx, e.rl, e.user.ID, code, &e.session.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return codes
}

func (e *confirmationEnv) request(code string) authentity.EmailChangeRequest {
	e.t.Helper()
	req, err := e.svc.RequestChange(e.ctx, e.rl, e.session, e.user, "new@example.com", confirmationPassword, code, "10.0.0.1")
	if err != nil {
		e.t.Fatalf("RequestChange: %v", err)
	}
	return req
}

func (e *confirmationEnv) lastToken(links []string) string {
	e.t.Helper()
	if len(links) == 0 || links[len(links)-1] == "" {
		e.t.Fatal("expected a link")
	}
	return extractToken(e.t, links[len(links)-1])
}

func (e *confirmationEnv) email() any {
	e.t.Helper()
	u, err := e.ids.GetUser(e.ctx, e.rl.ID, e.user.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return u.Attributes["email"]
}

func TestEmailChangeConfirmationMatrix(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		totpAge      time.Duration
		withTOTP     bool
		want         bool
	}{
		{"no factor", realmentity.EmailChangeConfirmationWithoutMFA, 0, false, true},
		{"recent factor", realmentity.EmailChangeConfirmationWithoutMFA, 24 * time.Hour, true, true},
		{"established factor", realmentity.EmailChangeConfirmationWithoutMFA, 8 * 24 * time.Hour, true, false},
		{"realm opted out", realmentity.EmailChangeConfirmationNever, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newConfirmationEnv(t, tc.policy)
			code := ""
			if tc.withTOTP {
				code = e.activateTOTP()[0]
				*e.now = e.now.Add(tc.totpAge)
			}
			req := e.request(code)
			if req.RequiresCurrentConfirmation != tc.want {
				t.Fatalf("RequiresCurrentConfirmation = %v, want %v", req.RequiresCurrentConfirmation, tc.want)
			}
			if hasLink := e.notifier.approveLinks[0] != ""; hasLink != tc.want {
				t.Fatalf("approve link sent = %v, want %v", hasLink, tc.want)
			}
			if e.notifier.noticeLinks[0] == "" {
				t.Fatal("the current address must always be able to cancel")
			}
			res, err := e.svc.CompleteChange(e.ctx, e.rl, e.lastToken(e.notifier.confirmLinks), nil)
			if err != nil || res.Completed == tc.want {
				t.Fatalf("new address alone: completed=%v err=%v", res.Completed, err)
			}
		})
	}
}

func TestEmailChangeCompletesOnlyAfterBothAddressesInEitherOrder(t *testing.T) {
	for _, newFirst := range []bool{true, false} {
		e := newConfirmationEnv(t, "")
		e.request("")
		confirm := func() (authentity.EmailChangeResult, error) {
			return e.svc.CompleteChange(e.ctx, e.rl, e.lastToken(e.notifier.confirmLinks), &e.session.ID)
		}
		approve := func() (authentity.EmailChangeResult, error) {
			return e.svc.ApproveChange(e.ctx, e.rl, e.lastToken(e.notifier.approveLinks), &e.session.ID)
		}
		first, second := confirm, approve
		if !newFirst {
			first, second = approve, confirm
		}
		if res, err := first(); err != nil || res.Completed {
			t.Fatalf("newFirst=%v: first confirmation: %+v, %v", newFirst, res, err)
		}
		if e.email() != "alice@example.com" || len(e.notifier.completedTo) != 0 {
			t.Fatalf("newFirst=%v: nothing may change after one confirmation", newFirst)
		}
		if _, err := first(); !errors.Is(err, authentity.ErrActionTokenInvalid) {
			t.Fatalf("newFirst=%v: the same side must not count twice, got %v", newFirst, err)
		}
		if res, err := second(); err != nil || !res.Completed || !res.PreservedSession {
			t.Fatalf("newFirst=%v: second confirmation: %+v, %v", newFirst, res, err)
		}
		if e.email() != "new@example.com" {
			t.Fatalf("newFirst=%v: change not applied", newFirst)
		}
		if len(e.notifier.completedTo) != 1 || e.notifier.completedTo[0] != "alice@example.com" {
			t.Fatalf("newFirst=%v: the previous address must be told, got %v", newFirst, e.notifier.completedTo)
		}
	}
}

func TestEmailChangeTokensAreBoundToTheirSide(t *testing.T) {
	e := newConfirmationEnv(t, "")
	e.request("")
	confirm, approve := e.lastToken(e.notifier.confirmLinks), e.lastToken(e.notifier.approveLinks)
	if _, err := e.svc.ApproveChange(e.ctx, e.rl, confirm, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("the new address must not approve for the current one, got %v", err)
	}
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, approve, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("the current address must not confirm the new one, got %v", err)
	}
	if err := e.svc.CancelByToken(e.ctx, e.rl, confirm); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("only the cancel link cancels, got %v", err)
	}
}

func TestEmailChangeVetoAfterFirstConfirmation(t *testing.T) {
	e := newConfirmationEnv(t, "")
	e.request("")
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, e.lastToken(e.notifier.confirmLinks), nil); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CancelByToken(e.ctx, e.rl, e.lastToken(e.notifier.noticeLinks)); err != nil {
		t.Fatalf("veto after the first confirmation: %v", err)
	}
	if _, err := e.svc.ApproveChange(e.ctx, e.rl, e.lastToken(e.notifier.approveLinks), nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("a vetoed change must stay cancelled, got %v", err)
	}
	if e.email() != "alice@example.com" {
		t.Fatal("vetoed change was applied")
	}
}

func TestEmailChangeResendTargetsOnlyMissingSides(t *testing.T) {
	e := newConfirmationEnv(t, "")
	e.request("")
	firstCancel := e.lastToken(e.notifier.noticeLinks)
	firstApprove := e.lastToken(e.notifier.approveLinks)
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, e.lastToken(e.notifier.confirmLinks), nil); err != nil {
		t.Fatal(err)
	}
	*e.now = e.now.Add(2 * authentity.EmailChangeResendCooldown)
	if _, err := e.svc.ResendPending(e.ctx, e.rl, e.user.ID, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if len(e.notifier.confirmLinks) != 1 || len(e.notifier.approveLinks) != 2 {
		t.Fatalf("resend must reach only the side still missing: confirm=%d approve=%d", len(e.notifier.confirmLinks), len(e.notifier.approveLinks))
	}
	if _, err := e.svc.InspectApproveToken(e.ctx, e.rl, firstApprove); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("the previous approve link must be retired, got %v", err)
	}
	if _, err := e.svc.InspectCancelToken(e.ctx, e.rl, firstCancel); err != nil {
		t.Fatalf("the first cancel link must keep working: %v", err)
	}
	if res, err := e.svc.ApproveChange(e.ctx, e.rl, e.lastToken(e.notifier.approveLinks), nil); err != nil || !res.Completed {
		t.Fatalf("approve after resend: %+v, %v", res, err)
	}
}

func TestEmailChangeRefusedOnceRealmDisablesIt(t *testing.T) {
	e := newConfirmationEnv(t, realmentity.EmailChangeConfirmationNever)
	e.request("")
	token := e.lastToken(e.notifier.confirmLinks)

	sv, err := e.ids.GetPublishedSchema(e.ctx, e.rl.ID)
	if err != nil {
		t.Fatal(err)
	}
	def := identityentity.SchemaDefinition{Attributes: append([]identityentity.AttributeDefinition(nil), sv.Definition.Attributes...)}
	for i := range def.Attributes {
		if def.Attributes[i].Name == "email" {
			def.Attributes[i].EditableByUser = false
		}
	}
	draft, err := e.ids.CreateSchemaDraft(e.ctx, e.rl.ID, nil, def)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.ids.PublishSchema(e.ctx, e.rl.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}
	*e.now = e.now.Add(2 * authentity.EmailChangeResendCooldown)
	if _, err := e.svc.InspectConfirmToken(e.ctx, e.rl, token); !errors.Is(err, authentity.ErrEmailChangeNotEditable) {
		t.Errorf("inspect: %v", err)
	}
	if _, err := e.svc.ResendPending(e.ctx, e.rl, e.user.ID, ""); !errors.Is(err, authentity.ErrEmailChangeNotEditable) {
		t.Errorf("resend: %v", err)
	}
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, token, nil); !errors.Is(err, authentity.ErrEmailChangeNotEditable) {
		t.Errorf("complete: %v", err)
	}
	if err := e.svc.CancelPending(e.ctx, e.rl, e.user.ID); err != nil {
		t.Errorf("the user must still be able to cancel: %v", err)
	}
}

func TestEmailChangeRetriesSchemaConflictOnce(t *testing.T) {
	e := newConfirmationEnv(t, realmentity.EmailChangeConfirmationNever)
	e.request("")
	token := e.lastToken(e.notifier.confirmLinks)
	conflict := identityentity.ErrSchemaVersionConflict

	e.repo.confirmErrs = []error{conflict, conflict}
	if _, err := e.svc.CompleteChange(e.ctx, e.rl, token, nil); !errors.Is(err, conflict) {
		t.Fatalf("a second conflict must surface, got %v", err)
	}
	e.repo.confirmErrs = []error{conflict}
	if res, err := e.svc.CompleteChange(e.ctx, e.rl, token, nil); err != nil || !res.Completed {
		t.Fatalf("one conflict must be retried: %+v, %v", res, err)
	}
}

func TestMFAActivationWarnsVerifiedAddress(t *testing.T) {
	e := newConfirmationEnv(t, "")
	e.activateTOTP()
	if len(e.notifier.mfaTo) != 1 || e.notifier.mfaTo[0] != "alice@example.com" {
		t.Fatalf("expected a notice to the verified address, got %v", e.notifier.mfaTo)
	}

	other := newConfirmationEnv(t, "")
	if _, err := other.ids.SetEmailVerified(other.ctx, other.rl.ID, "administrator", nil, other.user.ID, false); err != nil {
		t.Fatal(err)
	}
	other.activateTOTP()
	if len(other.notifier.mfaTo) != 0 {
		t.Fatalf("an unverified address must not be mailed, got %v", other.notifier.mfaTo)
	}
}

type brokenStatusMFA struct{ stubAccountMFA }

func (*brokenStatusMFA) Status(context.Context, uuid.UUID, uuid.UUID) (authentity.TOTPStatus, error) {
	return authentity.TOTPStatus{}, errors.New("database unavailable")
}

func TestReauthenticationFailsWhenSecondFactorStateIsUnknown(t *testing.T) {
	e := newConfirmationEnv(t, "")
	e.auth.mfa = &brokenStatusMFA{stubAccountMFA{enabled: true}}
	if _, err := e.auth.ReauthenticateForSensitiveChange(e.ctx, e.rl, e.user.ID, confirmationPassword, ""); err == nil {
		t.Fatal("the password alone must not be enough when the second factor cannot be checked")
	}
	if _, err := e.svc.RequestChange(e.ctx, e.rl, e.session, e.user, "new@example.com", confirmationPassword, "", ""); err == nil {
		t.Fatal("the change must not be requested")
	}
}
