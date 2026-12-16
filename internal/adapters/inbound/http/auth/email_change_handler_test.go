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
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type fakeEmailChangeSvc struct {
	env           *testEnv
	canChange     bool
	pending       map[uuid.UUID]*authentity.EmailChangeRequest
	confirmTokens map[string]*authentity.EmailChangeRequest
	cancelTokens  map[string]*authentity.EmailChangeRequest
	forcedErr     error
}

var _ inbound.EmailChangeUseCase = (*fakeEmailChangeSvc)(nil)

func newFakeEmailChangeSvc(env *testEnv) *fakeEmailChangeSvc {
	return &fakeEmailChangeSvc{
		env:           env,
		canChange:     true,
		pending:       map[uuid.UUID]*authentity.EmailChangeRequest{},
		confirmTokens: map[string]*authentity.EmailChangeRequest{},
		cancelTokens:  map[string]*authentity.EmailChangeRequest{},
	}
}

func (f *fakeEmailChangeSvc) CanChange(rl realmentity.Realm) bool {
	return f.canChange && authentity.EmailVerificationRequired(rl)
}

func (f *fakeEmailChangeSvc) GetPending(_ context.Context, _, userID uuid.UUID) (*authentity.EmailChangeRequest, error) {
	if p := f.pending[userID]; p != nil && p.Status == "pending" {
		cp := *p
		return &cp, nil
	}
	return nil, nil
}

func (f *fakeEmailChangeSvc) RequestChange(ctx context.Context, rl realmentity.Realm, sess authentity.Session, user identityentity.User, newEmail, currentPassword, mfaCode, _ string) (authentity.EmailChangeRequest, error) {
	if f.forcedErr != nil {
		return authentity.EmailChangeRequest{}, f.forcedErr
	}
	if err := f.env.ReauthenticateForSensitiveChange(ctx, rl, user.ID, currentPassword, mfaCode); err != nil {
		return authentity.EmailChangeRequest{}, err
	}
	oldEmail, _ := user.Attributes[rl.Settings.RecoveryEmailAttribute].(string)
	if strings.EqualFold(strings.TrimSpace(oldEmail), strings.TrimSpace(newEmail)) {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeSameAddress
	}
	sessID := sess.ID
	req := &authentity.EmailChangeRequest{
		ID:                 uuid.NewV7(),
		RealmID:            rl.ID,
		UserID:             user.ID,
		AttributeName:      rl.Settings.RecoveryEmailAttribute,
		OldEmail:           oldEmail,
		NewEmail:           strings.TrimSpace(newEmail),
		NewEmailNormalized: strings.ToLower(strings.TrimSpace(newEmail)),
		RequestedSessionID: &sessID,
		Status:             "pending",
		ExpiresAt:          time.Now().UTC().Add(24 * time.Hour),
		LastSentAt:         time.Now().UTC(),
	}
	f.pending[user.ID] = req
	f.confirmTokens["confirm-"+req.ID.String()] = req
	f.cancelTokens["cancel-"+req.ID.String()] = req
	return *req, nil
}

func (f *fakeEmailChangeSvc) ResendPending(_ context.Context, _ realmentity.Realm, userID uuid.UUID, _ string) (authentity.EmailChangeRequest, error) {
	if f.forcedErr != nil {
		return authentity.EmailChangeRequest{}, f.forcedErr
	}
	req := f.pending[userID]
	if req == nil || req.Status != "pending" {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeNoPending
	}
	return *req, nil
}

func (f *fakeEmailChangeSvc) CancelPending(_ context.Context, _ realmentity.Realm, userID uuid.UUID) error {
	req := f.pending[userID]
	if req == nil || req.Status != "pending" {
		return authentity.ErrEmailChangeNoPending
	}
	req.Status = "cancelled"
	delete(f.pending, userID)
	return nil
}

func (f *fakeEmailChangeSvc) InspectConfirmToken(_ context.Context, _ realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error) {
	req := f.confirmTokens[rawToken]
	if req == nil || req.Status != "pending" {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	return authentity.EmailChangePreview{RequestID: req.ID, UserID: req.UserID, OldEmail: req.OldEmail, NewEmail: req.NewEmail, ExpiresAt: req.ExpiresAt}, nil
}

func (f *fakeEmailChangeSvc) CompleteChange(_ context.Context, _ realmentity.Realm, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error) {
	req := f.confirmTokens[rawToken]
	if req == nil || req.Status != "pending" {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}
	req.Status = "completed"
	delete(f.confirmTokens, rawToken)
	delete(f.pending, req.UserID)

	f.env.mu.Lock()
	u := f.env.users[req.UserID]
	u.Attributes[req.AttributeName] = req.NewEmail
	now := time.Now().UTC()
	u.EmailVerifiedAt = &now
	f.env.users[req.UserID] = u
	f.env.mu.Unlock()

	preserved := callerSessionID != nil && req.RequestedSessionID != nil && *callerSessionID == *req.RequestedSessionID
	return authentity.EmailChangeResult{
		UserID:           req.UserID,
		NewEmail:         req.NewEmail,
		PreservedSession: preserved,
	}, nil
}

func (f *fakeEmailChangeSvc) InspectCancelToken(_ context.Context, _ realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error) {
	req := f.cancelTokens[rawToken]
	if req == nil || req.Status != "pending" {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	return authentity.EmailChangePreview{RequestID: req.ID, UserID: req.UserID, OldEmail: req.OldEmail, NewEmail: req.NewEmail, ExpiresAt: req.ExpiresAt}, nil
}

func (f *fakeEmailChangeSvc) CancelByToken(_ context.Context, _ realmentity.Realm, rawToken string) error {
	req := f.cancelTokens[rawToken]
	if req == nil || req.Status != "pending" {
		return authentity.ErrActionTokenInvalid
	}
	req.Status = "cancelled"
	delete(f.cancelTokens, rawToken)
	delete(f.pending, req.UserID)
	return nil
}

func TestAccountEmailChangeHTTPFlowsAndPublicResend(t *testing.T) {
	env := newTestEnv(false)
	env.verifyCanSend = true
	rl := env.realm
	rl.Settings.RecoveryEmailAttribute = "email"
	env.schema.Definition = identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{ID: uuid.NewV7(), Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
			{ID: uuid.NewV7(), Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: true, VisibleToUser: true},
			{ID: uuid.NewV7(), Name: "department", Label: "Departamento", Type: identityentity.TypeString, EditableByUser: false, VisibleToUser: true},
		},
	}
	ecSvc := newFakeEmailChangeSvc(env)

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		Verification: env,
		EmailChange:  ecSvc,
		MFA:          env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	reg := env.seedUserSession(t, rl, map[string]any{
		"name":       "Ana Souza",
		"email":      "ana@example.com",
		"department": "TI",
	}, "ana-strong-password-15")
	now := time.Now().UTC()
	env.mu.Lock()
	u := env.users[reg.User.ID]
	u.EmailVerifiedAt = &now
	env.users[reg.User.ID] = u
	env.mu.Unlock()

	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken}

	// 1. Account page renders dedicated Account E-mail section (not raw attr_email input) and preserves managed department
	getProfile := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile", nil)
	getProfile.AddCookie(ssoCookie)
	getProfile.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, getProfile)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET account status = %d", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`action="/realms/acme/account/email/change"`,
		`ana@example.com`,
		`E-mail verificado`,
		`Alterar endereço de e-mail`,
		`TI`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("account HTML missing %q", want)
		}
	}
	if strings.Contains(html, `name="attr_email"`) {
		t.Fatal("verified recovery email must not render as raw attr_email input")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP weakened: %q", csp)
	}

	// 2. Request email change via POST /account/email/change -> 303 with notice
	form := url.Values{
		"_csrf":            {reg.RawCSRFToken},
		"new_email":        {"ana.new@example.com"},
		"current_password": {"ana-strong-password-15"},
	}
	reqChange := httptest.NewRequest(http.MethodPost, "/realms/acme/account/email/change", strings.NewReader(form.Encode()))
	reqChange.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqChange.AddCookie(ssoCookie)
	reqChange.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, reqChange)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "notice=email_requested") {
		t.Fatalf("POST /account/email/change got status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Pending state renders in Account with Resend and Cancel actions
	getPending := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile&notice=email_requested", nil)
	getPending.AddCookie(ssoCookie)
	getPending.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, getPending)
	pendingHTML := rec.Body.String()
	for _, want := range []string{
		`ana.new@example.com`,
		`action="/realms/acme/account/email/resend"`,
		`action="/realms/acme/account/email/cancel"`,
		`Solicitação registrada`,
	} {
		if !strings.Contains(pendingHTML, want) {
			t.Fatalf("pending account HTML missing %q", want)
		}
	}

	// 3. GET /verify-email-change is read-only (does not consume token, has no password fields)
	pendingReq := ecSvc.pending[reg.User.ID]
	confirmTok := "confirm-" + pendingReq.ID.String()
	getConfirm := httptest.NewRequest(http.MethodGet, "/realms/acme/verify-email-change?token="+confirmTok, nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, getConfirm)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /verify-email-change status = %d", rec.Code)
	}
	confirmHTML := rec.Body.String()
	if !strings.Contains(confirmHTML, "ana.new@example.com") || strings.Contains(confirmHTML, `name="new_password"`) {
		t.Fatalf("verify_email_change must preview new email and never ask for a new password")
	}
	if ecSvc.pending[reg.User.ID] == nil {
		t.Fatal("GET /verify-email-change must NOT consume token")
	}

	// Extract double-submit CSRF cookie issued on GET
	var preAuthCSRF string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
			preAuthCSRF = c.Value
		}
	}

	// 4. POST /verify-email-change from the SAME session -> 303 /account?tab=profile&notice=email_changed
	confirmForm := url.Values{"_csrf": {preAuthCSRF}, "token": {confirmTok}}
	postConfirm := httptest.NewRequest(http.MethodPost, "/realms/acme/verify-email-change", strings.NewReader(confirmForm.Encode()))
	postConfirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postConfirm.AddCookie(ssoCookie)
	postConfirm.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: preAuthCSRF})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, postConfirm)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/realms/acme/account?tab=profile&notice=email_changed" {
		t.Fatalf("POST /verify-email-change same-session got status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 5. Confirming from a different browser (no session cookie) renders login confirmation without creating a session
	reqChange2 := httptest.NewRequest(http.MethodPost, "/realms/acme/account/email/change", strings.NewReader(url.Values{
		"_csrf":            {reg.RawCSRFToken},
		"new_email":        {"ana.third@example.com"},
		"current_password": {"ana-strong-password-15"},
	}.Encode()))
	reqChange2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqChange2.AddCookie(ssoCookie)
	reqChange2.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, reqChange2)
	confirmTok2 := "confirm-" + ecSvc.pending[reg.User.ID].ID.String()

	postConfirmAnon := httptest.NewRequest(http.MethodPost, "/realms/acme/verify-email-change", strings.NewReader(url.Values{
		"_csrf": {preAuthCSRF},
		"token": {confirmTok2},
	}.Encode()))
	postConfirmAnon.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postConfirmAnon.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: preAuthCSRF})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, postConfirmAnon)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Novo endereço de e-mail confirmado") {
		t.Fatalf("anonymous confirmation expected login success screen, status=%d", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessioncookie.UserSessionCookieName && c.Value != "" {
			t.Fatal("confirmation link must never auto-create an authenticated session")
		}
	}

	// 6. Public /resend-verification on login page (anti-enumeration)
	getLogin := httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, getLogin)
	if !strings.Contains(rec.Body.String(), `/realms/acme/resend-verification`) {
		t.Fatal("login page should link to /resend-verification when verification sending is enabled")
	}

	getResend := httptest.NewRequest(http.MethodGet, "/realms/acme/resend-verification", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, getResend)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /resend-verification status = %d", rec.Code)
	}
	var resendCSRF string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
			resendCSRF = c.Value
		}
	}
	postResendUnknown := httptest.NewRequest(http.MethodPost, "/realms/acme/resend-verification", strings.NewReader(url.Values{
		"_csrf":      {resendCSRF},
		"identifier": {"nobody@example.com"},
	}.Encode()))
	postResendUnknown.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResendUnknown.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: resendCSRF})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, postResendUnknown)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Se existir uma conta com verificação pendente") {
		t.Fatalf("expected neutral anti-enumeration response, status=%d", rec.Code)
	}
}
