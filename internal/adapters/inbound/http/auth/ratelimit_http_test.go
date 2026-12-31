package authhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type fixedErrorAuthEnv struct {
	*testEnv
	err error
}

func (e *fixedErrorAuthEnv) AuthenticatePassword(context.Context, realmentity.Realm, string, string, string, string) (authentity.AuthResult, error) {
	return authentity.AuthResult{}, e.err
}
func (e *fixedErrorAuthEnv) RegisterSelf(context.Context, realmentity.Realm, map[string]any, string, string) (identityentity.User, error) {
	return identityentity.User{}, e.err
}
func (e *fixedErrorAuthEnv) ChangePassword(context.Context, realmentity.Realm, authentity.Session, string, string) error {
	return e.err
}
func (e *fixedErrorAuthEnv) ReauthenticateForSensitiveChange(context.Context, realmentity.Realm, uuid.UUID, string, string) (authentity.ReauthProof, error) {
	return authentity.ReauthProof{}, e.err
}
func (e *fixedErrorAuthEnv) DeleteOwnAccount(context.Context, realmentity.Realm, authentity.Session, string, string) error {
	return e.err
}
func (e *fixedErrorAuthEnv) EnrollAccountTOTP(context.Context, realmentity.Realm, uuid.UUID, string, string, string) error {
	return e.err
}
func (e *fixedErrorAuthEnv) DisableAccountTOTP(context.Context, realmentity.Realm, uuid.UUID, string, string) error {
	return e.err
}
func (e *fixedErrorAuthEnv) ConfirmTOTP(context.Context, realmentity.Realm, uuid.UUID, string, *uuid.UUID) ([]string, error) {
	return nil, e.err
}
func (e *fixedErrorAuthEnv) Available(realmentity.Realm) bool { return true }
func (e *fixedErrorAuthEnv) CanSend(realmentity.Realm) bool   { return true }
func (e *fixedErrorAuthEnv) RequestPasswordReset(context.Context, realmentity.Realm, string, string, string) error {
	return e.err
}
func (e *fixedErrorAuthEnv) RequestPublicResend(context.Context, realmentity.Realm, string, string, string) error {
	return e.err
}

func TestRegression_AllAuthAndAccountEndpointsReturn429WithDynamicRetryAfterAnd503OnStoreFailure(t *testing.T) {
	cases := []struct {
		name           string
		err            error
		wantStatus     int
		wantRetryAfter string
	}{
		{
			name:           "rate limited returns 429 with dynamic Retry-After",
			err:            authentity.RateLimitError{RetryAfter: 23 * time.Second},
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: "23",
		},
		{
			name:           "store unavailable returns 503 without Retry-After",
			err:            authentity.ErrRateLimitUnavailable,
			wantStatus:     http.StatusServiceUnavailable,
			wantRetryAfter: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(true)
			rl := env.realm
			env.enableVerification(&rl)
			rl.Settings.PasswordResetEnabled = true
			rl.Settings.SelfDeletionEnabled = true
			// Make email editable so profile edit triggers sensitive reauthentication.
			for i := range env.schema.Definition.Attributes {
				if env.schema.Definition.Attributes[i].Name == "email" {
					env.schema.Definition.Attributes[i].EditableByUser = true
				}
			}
			env.realm = rl

			userID := uuid.NewV7()
			csrfRaw := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			sessRaw := "sess-token-regression-1234567890123456"
			now := time.Now().UTC()
			env.users[userID] = identityentity.User{
				ID:      userID,
				RealmID: rl.ID,
				Version: 1,
				Enabled: true,
				Attributes: map[string]any{
					"name":  "Alice",
					"email": "alice@acme.test",
				},
			}
			env.sessions[sessRaw] = authentity.Session{
				ID:            uuid.NewV7(),
				RealmID:       rl.ID,
				UserID:        userID,
				CSRFTokenHash: authentity.HashSessionToken(csrfRaw),
				ExpiresAt:     now.Add(time.Hour),
				IdleExpiresAt: now.Add(time.Hour),
			}

			wrapped := &fixedErrorAuthEnv{testEnv: env, err: tc.err}
			ecFake := newFakeEmailChangeSvc(env)
			ecFake.forcedErr = tc.err
			h, err := NewHandler(Deps{
				Auth:         wrapped,
				Identity:     wrapped,
				Realms:       mapRealmReader{rl.Slug: rl},
				Recovery:     wrapped,
				Verification: wrapped,
				EmailChange:  ecFake,
				MFA:          wrapped,
			})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			h.RegisterRoutes(mux)

			endpoints := []struct {
				path string
				form url.Values
				auth bool
			}{
				{"/realms/acme/login", url.Values{"_csrf": {csrfRaw}, "identifier": {"alice@acme.test"}, "password": {"x"}}, false},
				{"/realms/acme/register", url.Values{"_csrf": {csrfRaw}, "attr_name": {"Alice"}, "attr_email": {"new@acme.test"}}, false},
				{"/realms/acme/forgot-password", url.Values{"_csrf": {csrfRaw}, "identifier": {"alice@acme.test"}}, false},
				{"/realms/acme/resend-verification", url.Values{"_csrf": {csrfRaw}, "identifier": {"alice@acme.test"}}, false},
				{"/realms/acme/account/password", url.Values{"_csrf": {csrfRaw}, "current_password": {"old"}, "new_password": {"NewValidPassword123!"}, "confirm_password": {"NewValidPassword123!"}}, true},
				{"/realms/acme/account/profile", url.Values{"_csrf": {csrfRaw}, "attr_name": {"Alice"}, "attr_email": {"changed@acme.test"}, "current_password": {"old"}}, true},
				{"/realms/acme/account/email/change", url.Values{"_csrf": {csrfRaw}, "new_email": {"changed@acme.test"}, "current_password": {"old"}}, true},
				{"/realms/acme/account/email/resend", url.Values{"_csrf": {csrfRaw}}, true},
				{"/realms/acme/account/delete", url.Values{"_csrf": {csrfRaw}, "confirm_delete": {"true"}, "current_password": {"old"}}, true},
				{"/realms/acme/account/mfa/enroll", url.Values{"_csrf": {csrfRaw}, "current_password": {"old"}}, true},
				{"/realms/acme/account/mfa/confirm", url.Values{"_csrf": {csrfRaw}, "code": {"123456"}}, true},
				{"/realms/acme/account/mfa/disable", url.Values{"_csrf": {csrfRaw}, "current_password": {"old"}, "code": {"123456"}}, true},
			}

			for _, ep := range endpoints {
				req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(ep.form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: csrfRaw})
				if ep.auth {
					req.AddCookie(&http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: sessRaw})
				}
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != tc.wantStatus {
					t.Errorf("%s: status = %d, want %d", ep.path, rec.Code, tc.wantStatus)
				}
				if gotRA := rec.Header().Get("Retry-After"); gotRA != tc.wantRetryAfter {
					t.Errorf("%s: Retry-After = %q, want %q", ep.path, gotRA, tc.wantRetryAfter)
				}
			}
		})
	}
}
