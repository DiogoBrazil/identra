package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type mailCall struct {
	userID    uuid.UUID
	actorType string
	actorID   *uuid.UUID
}

type fakeVerification struct {
	inbound.VerificationUseCase
	err   error
	calls []mailCall
}

func (f *fakeVerification) SendVerification(_ context.Context, _ realmentity.Realm, u identityentity.User, actorType string, actorID *uuid.UUID, _ string) error {
	f.calls = append(f.calls, mailCall{u.ID, actorType, actorID})
	return f.err
}

type fakeRecovery struct {
	err   error
	calls []mailCall
}

func (f *fakeRecovery) SendPasswordReset(_ context.Context, _ realmentity.Realm, u identityentity.User, actorType string, actorID *uuid.UUID) error {
	f.calls = append(f.calls, mailCall{u.ID, actorType, actorID})
	return f.err
}

type fakeSessions struct {
	err   error
	calls []mailCall
}

func (f *fakeSessions) RevokeAllSessions(_ context.Context, _ realmentity.Realm, userID uuid.UUID, actorType string, actorID *uuid.UUID) error {
	f.calls = append(f.calls, mailCall{userID, actorType, actorID})
	return f.err
}

// recordingLimiter allows everything except the policies in deny, and records every check.
type recordingLimiter struct {
	deny   map[outbound.RateLimitPolicy]bool
	checks []outbound.RateLimitPolicy
	users  []string
}

func (l *recordingLimiter) Allow(_ context.Context, policy outbound.RateLimitPolicy, _ uuid.UUID, subjects ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	l.checks = append(l.checks, policy)
	for _, s := range subjects {
		if s.Dimension == outbound.DimUser {
			l.users = append(l.users, s.Key)
		}
	}
	if l.deny[policy] {
		return outbound.RateLimitDecision{Allowed: false, RetryAfter: 30 * time.Second}, nil
	}
	return outbound.RateLimitDecision{Allowed: true}, nil
}

func (l *recordingLimiter) Refund(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) error {
	return nil
}

func withEmailLogin(h *harness) {
	h.realms.settings = realmentity.Settings{RecoveryEmailAttribute: "email"}
	h.identity.schema.Definition.Attributes[1] = identityentity.AttributeDefinition{Name: "email", Unique: true, LoginIdentifier: true}
}

func decodeItems(t *testing.T, body []byte) []identityentity.User {
	t.Helper()
	var out struct {
		Items []identityentity.User `json:"items"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if out.Items == nil {
		t.Fatalf("items must be a JSON array, got %s", body)
	}
	return out.Items
}

func TestUserLookupByEmail(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionUsersRead)
	withEmailLogin(h)
	alice := h.identity.user
	h.identity.byLogin = map[string]identityentity.User{
		"alice@example.com": alice,
		// A user whose username is someone else's e-mail address.
		"bob@example.com": {ID: uuid.NewV7(), Attributes: map[string]any{"name": "Robert", "email": "robert@example.com"}},
	}

	rec := h.do(http.MethodGet, "/api/v1/users?email=ALICE%40example.com", "token-svc", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("lookup: %d %s", rec.Code, rec.Body.String())
	}
	items := decodeItems(t, rec.Body.Bytes())
	if len(items) != 1 || items[0].ID != alice.ID || items[0].Attributes["cpf"] != "[SENSITIVE]" {
		t.Fatalf("lookup items = %+v", items)
	}

	for name, query := range map[string]string{"unknown": "nobody%40example.com", "other identifier": "bob%40example.com"} {
		rec := h.do(http.MethodGet, "/api/v1/users?email="+query, "token-svc", "")
		if rec.Code != http.StatusOK || len(decodeItems(t, rec.Body.Bytes())) != 0 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}

	for name, query := range map[string]string{
		"empty":    "email=",
		"repeated": "email=a%40example.com&email=b%40example.com",
		"paged":    "email=a%40example.com&limit=1",
		"too long": "email=" + strings.Repeat("a", maxEmailLookupLen) + "%40example.com",
	} {
		if rec := h.do(http.MethodGet, "/api/v1/users?"+query, "token-svc", ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, rec.Code)
		}
	}

	h.identity.lookupErr = errors.New("database down")
	if rec := h.do(http.MethodGet, "/api/v1/users?email=alice%40example.com", "token-svc", ""); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "database") {
		t.Fatalf("lookup failure: %d %s", rec.Code, rec.Body.String())
	}
}

func TestUserLookupByEmailNeedsEmailLoginIdentifier(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionUsersRead)
	h.identity.byLogin = map[string]identityentity.User{"alice@example.com": h.identity.user}
	// No e-mail attribute configured for the realm.
	if rec := h.do(http.MethodGet, "/api/v1/users?email=alice%40example.com", "token-svc", ""); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("realm without e-mail attribute: got %d", rec.Code)
	}
	// E-mail attribute configured but not a login identifier.
	h.realms.settings = realmentity.Settings{RecoveryEmailAttribute: "email"}
	if rec := h.do(http.MethodGet, "/api/v1/users?email=alice%40example.com", "token-svc", ""); rec.Code != http.StatusPreconditionFailed || !strings.Contains(rec.Body.String(), "email_lookup_unavailable") {
		t.Fatalf("e-mail not a login identifier: got %d %s", rec.Code, rec.Body.String())
	}
	// Listing without the filter keeps working.
	if rec := h.do(http.MethodGet, "/api/v1/users", "token-svc", ""); rec.Code != http.StatusOK {
		t.Fatalf("plain list: got %d", rec.Code)
	}
}

type inviteHarness struct {
	*harness
	verification *fakeVerification
	recovery     *fakeRecovery
	limiter      *recordingLimiter
	path         string
}

func newInviteHarness(perms ...string) *inviteHarness {
	h := newHarness(perms, perms...)
	withEmailLogin(h)
	h.identity.user.Enabled = true
	ih := &inviteHarness{
		harness:      h,
		verification: &fakeVerification{},
		recovery:     &fakeRecovery{},
		limiter:      &recordingLimiter{},
		path:         "/api/v1/users/" + h.identity.user.ID.String() + "/send-invite",
	}
	h.h.deps.Verification = ih.verification
	h.h.deps.Recovery = ih.recovery
	h.h.deps.Limiter = ih.limiter
	return ih
}

func TestSendInviteChoosesTheLinkByVerificationState(t *testing.T) {
	h := newInviteHarness(cliententity.PermissionUsersWrite)
	rec := h.do(http.MethodPost, h.path, "token-svc", "")
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"delivery":"email_verification"`) {
		t.Fatalf("unverified user: %d %s", rec.Code, rec.Body.String())
	}
	if len(h.verification.calls) != 1 || len(h.recovery.calls) != 0 {
		t.Fatalf("calls: verification=%d recovery=%d", len(h.verification.calls), len(h.recovery.calls))
	}
	call := h.verification.calls[0]
	if call.userID != h.identity.user.ID || call.actorType != auditentity.ActorClient || call.actorID == nil || *call.actorID != h.svc.ID {
		t.Fatalf("verification call = %+v", call)
	}

	verifiedAt := time.Now()
	h.identity.user.EmailVerifiedAt = &verifiedAt
	rec = h.do(http.MethodPost, h.path, "token-svc", "")
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"delivery":"password_reset"`) {
		t.Fatalf("verified user: %d %s", rec.Code, rec.Body.String())
	}
	if len(h.recovery.calls) != 1 || h.recovery.calls[0].actorType != auditentity.ActorClient || *h.recovery.calls[0].actorID != h.svc.ID {
		t.Fatalf("recovery calls = %+v", h.recovery.calls)
	}

	userKey := h.identity.user.ID.String()
	want := []outbound.RateLimitPolicy{outbound.PolicyAuthVerifyResend, outbound.PolicyAuthRecoveryUser}
	var perUser []outbound.RateLimitPolicy
	for _, p := range h.limiter.checks {
		if p == outbound.PolicyAuthVerifyResend || p == outbound.PolicyAuthRecoveryUser {
			perUser = append(perUser, p)
		}
	}
	if len(perUser) != 2 || perUser[0] != want[0] || perUser[1] != want[1] || len(h.limiter.users) != 2 || h.limiter.users[0] != userKey {
		t.Fatalf("per-user limits = %v users=%v", h.limiter.checks, h.limiter.users)
	}
}

func TestSendInviteRefusals(t *testing.T) {
	t.Run("disabled user", func(t *testing.T) {
		h := newInviteHarness(cliententity.PermissionUsersWrite)
		h.identity.user.Enabled = false
		if rec := h.do(http.MethodPost, h.path, "token-svc", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "user_disabled") {
			t.Fatalf("got %d %s", rec.Code, rec.Body.String())
		}
		if len(h.verification.calls)+len(h.recovery.calls) != 0 {
			t.Fatal("an e-mail was sent to a disabled user")
		}
	})
	t.Run("unknown user", func(t *testing.T) {
		h := newInviteHarness(cliententity.PermissionUsersWrite)
		if rec := h.do(http.MethodPost, "/api/v1/users/"+uuid.NewV7().String()+"/send-invite", "token-svc", ""); rec.Code != http.StatusNotFound {
			t.Fatalf("got %d", rec.Code)
		}
	})
	t.Run("rate limited", func(t *testing.T) {
		h := newInviteHarness(cliententity.PermissionUsersWrite)
		h.limiter.deny = map[outbound.RateLimitPolicy]bool{outbound.PolicyAuthVerifyResend: true}
		rec := h.do(http.MethodPost, h.path, "token-svc", "")
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" || len(h.verification.calls) != 0 {
			t.Fatalf("got %d retry=%q calls=%d", rec.Code, rec.Header().Get("Retry-After"), len(h.verification.calls))
		}
	})
	t.Run("read permission only", func(t *testing.T) {
		h := newInviteHarness(cliententity.PermissionUsersRead)
		if rec := h.do(http.MethodPost, h.path, "token-svc", ""); rec.Code != http.StatusForbidden || len(h.verification.calls) != 0 {
			t.Fatalf("got %d", rec.Code)
		}
	})
	t.Run("request body", func(t *testing.T) {
		h := newInviteHarness(cliententity.PermissionUsersWrite)
		if rec := h.do(http.MethodPost, h.path, "token-svc", `{"x":1}`); rec.Code != http.StatusUnauthorized || len(h.verification.calls) != 0 {
			t.Fatalf("got %d", rec.Code)
		}
	})

	errorCases := []struct {
		name     string
		verified bool
		err      error
		code     int
		problem  string
	}{
		{"verification unavailable", false, authentity.ErrVerificationUnavailable, http.StatusPreconditionFailed, "verification_unavailable"},
		{"reset unavailable", true, authentity.ErrRecoveryUnavailable, http.StatusPreconditionFailed, "password_reset_unavailable"},
		{"no address", false, authentity.ErrNoEmailAddress, http.StatusUnprocessableEntity, "no_email_address"},
		{"no address for reset", true, authentity.ErrNoEmailAddress, http.StatusUnprocessableEntity, "no_email_address"},
		{"outbox down", false, errors.New("outbox down"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newInviteHarness(cliententity.PermissionUsersWrite)
			h.verification.err, h.recovery.err = tc.err, tc.err
			if tc.verified {
				now := time.Now()
				h.identity.user.EmailVerifiedAt = &now
			}
			rec := h.do(http.MethodPost, h.path, "token-svc", "")
			if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.problem) || strings.Contains(rec.Body.String(), "outbox") {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
	t.Run("not wired", func(t *testing.T) {
		h := newInviteHarness(cliententity.PermissionUsersWrite)
		h.h.deps.Verification = nil
		if rec := h.do(http.MethodPost, h.path, "token-svc", ""); rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("got %d", rec.Code)
		}
	})
}

func TestRevokeUserSessions(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionUsersWrite}, cliententity.PermissionUsersWrite)
	sessions := &fakeSessions{}
	h.h.deps.Sessions = sessions
	path := "/api/v1/users/" + h.identity.user.ID.String() + "/sessions/revoke"

	if rec := h.do(http.MethodPost, path, "token-svc", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	if len(sessions.calls) != 1 || sessions.calls[0].userID != h.identity.user.ID || sessions.calls[0].actorType != auditentity.ActorClient || *sessions.calls[0].actorID != h.svc.ID {
		t.Fatalf("revoke calls = %+v", sessions.calls)
	}
	if rec := h.do(http.MethodPost, "/api/v1/users/"+uuid.NewV7().String()+"/sessions/revoke", "token-svc", ""); rec.Code != http.StatusNotFound || len(sessions.calls) != 1 {
		t.Fatalf("unknown user: %d", rec.Code)
	}
	sessions.err = errors.New("database down")
	if rec := h.do(http.MethodPost, path, "token-svc", ""); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "database") {
		t.Fatalf("failure: %d %s", rec.Code, rec.Body.String())
	}
	h.h.deps.Sessions = nil
	if rec := h.do(http.MethodPost, path, "token-svc", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("not wired: %d", rec.Code)
	}

	readOnly := newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionUsersRead)
	readOnly.h.deps.Sessions = &fakeSessions{}
	if rec := readOnly.do(http.MethodPost, "/api/v1/users/"+readOnly.identity.user.ID.String()+"/sessions/revoke", "token-svc", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("read permission only: %d", rec.Code)
	}
}
