package authhttp

import (
	"context"
	"errors"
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
	// requiresCurrent makes new requests need both confirmations; approveTokens confirm the current side.
	requiresCurrent bool
	approveTokens   map[string]*authentity.EmailChangeRequest
}

var _ inbound.EmailChangeUseCase = (*fakeEmailChangeSvc)(nil)

func newFakeEmailChangeSvc(env *testEnv) *fakeEmailChangeSvc {
	return &fakeEmailChangeSvc{
		env:           env,
		canChange:     true,
		pending:       map[uuid.UUID]*authentity.EmailChangeRequest{},
		confirmTokens: map[string]*authentity.EmailChangeRequest{},
		cancelTokens:  map[string]*authentity.EmailChangeRequest{},
		approveTokens: map[string]*authentity.EmailChangeRequest{},
	}
}

func (f *fakeEmailChangeSvc) CanChange(rl realmentity.Realm) bool {
	return f.canChange && authentity.HasAccountEmail(rl)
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
	if _, err := f.env.ReauthenticateForSensitiveChange(ctx, rl, user.ID, currentPassword, mfaCode); err != nil {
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

		RequiresCurrentConfirmation: f.requiresCurrent,
	}
	f.pending[user.ID] = req
	f.confirmTokens["confirm-"+req.ID.String()] = req
	f.cancelTokens["cancel-"+req.ID.String()] = req
	if f.requiresCurrent {
		f.approveTokens["approve-"+req.ID.String()] = req
	}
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
	return f.inspect(f.confirmTokens, rawToken)
}

func (f *fakeEmailChangeSvc) InspectApproveToken(_ context.Context, _ realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error) {
	return f.inspect(f.approveTokens, rawToken)
}

func (f *fakeEmailChangeSvc) inspect(tokens map[string]*authentity.EmailChangeRequest, rawToken string) (authentity.EmailChangePreview, error) {
	if f.forcedErr != nil {
		return authentity.EmailChangePreview{}, f.forcedErr
	}
	req := tokens[rawToken]
	if req == nil || req.Status != "pending" {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	return authentity.EmailChangePreview{RequestID: req.ID, UserID: req.UserID, OldEmail: req.OldEmail, NewEmail: req.NewEmail, ExpiresAt: req.ExpiresAt}, nil
}

func (f *fakeEmailChangeSvc) CompleteChange(_ context.Context, _ realmentity.Realm, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error) {
	return f.confirm(f.confirmTokens, rawToken, callerSessionID, func(r *authentity.EmailChangeRequest, at *time.Time) { r.NewConfirmedAt = at })
}

func (f *fakeEmailChangeSvc) ApproveChange(_ context.Context, _ realmentity.Realm, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error) {
	return f.confirm(f.approveTokens, rawToken, callerSessionID, func(r *authentity.EmailChangeRequest, at *time.Time) { r.CurrentConfirmedAt = at })
}

func (f *fakeEmailChangeSvc) confirm(tokens map[string]*authentity.EmailChangeRequest, rawToken string, callerSessionID *uuid.UUID, mark func(*authentity.EmailChangeRequest, *time.Time)) (authentity.EmailChangeResult, error) {
	if f.forcedErr != nil {
		return authentity.EmailChangeResult{}, f.forcedErr
	}
	req := tokens[rawToken]
	if req == nil || req.Status != "pending" {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}
	at := time.Now().UTC()
	mark(req, &at)
	delete(tokens, rawToken)
	if req.AwaitingNew() || req.AwaitingCurrent() {
		return authentity.EmailChangeResult{RequestID: req.ID, UserID: req.UserID, NewEmail: req.NewEmail}, nil
	}
	req.Status = "completed"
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
		Completed:        true,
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

// emailChangeLinkFixture signs a user in, files an e-mail change and returns a client for the link pages.
type emailChangeLinkFixture struct {
	t       *testing.T
	mux     *http.ServeMux
	svc     *fakeEmailChangeSvc
	session *http.Cookie
	csrf    *http.Cookie
	req     *authentity.EmailChangeRequest
}

func newEmailChangeLinkFixture(t *testing.T, requiresCurrent bool) *emailChangeLinkFixture {
	t.Helper()
	env := newTestEnv(false)
	env.verifyCanSend = true
	rl := env.realm
	rl.Settings.RecoveryEmailAttribute = "email"
	env.schema.Definition = identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{ID: uuid.NewV7(), Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
		{ID: uuid.NewV7(), Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: true, VisibleToUser: true},
	}}
	svc := newFakeEmailChangeSvc(env)
	svc.requiresCurrent = requiresCurrent
	h, err := NewHandler(Deps{Auth: env, Identity: env, Realms: mapRealmReader{rl.Slug: rl}, Verification: env, EmailChange: svc, MFA: env, CookieSecure: true})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	reg := env.seedUserSession(t, rl, map[string]any{"name": "Ana", "email": "ana@example.com"}, "ana-strong-password-15")
	now := time.Now().UTC()
	env.mu.Lock()
	u := env.users[reg.User.ID]
	u.EmailVerifiedAt = &now
	env.users[reg.User.ID] = u
	env.mu.Unlock()
	if _, err := svc.RequestChange(context.Background(), rl, reg.Session, u, "new@example.com", "ana-strong-password-15", "", ""); err != nil {
		t.Fatal(err)
	}
	return &emailChangeLinkFixture{
		t: t, mux: mux, svc: svc, req: svc.pending[reg.User.ID],
		session: &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken},
		csrf:    &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken},
	}
}

func (f *emailChangeLinkFixture) get(path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/realms/acme/"+path, nil)
	r.AddCookie(f.session)
	r.AddCookie(f.csrf)
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, r)
	return rec
}

func (f *emailChangeLinkFixture) post(path, token string, signedIn bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/realms/acme/"+path, strings.NewReader(url.Values{"_csrf": {f.csrf.Value}, "token": {token}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(f.csrf)
	if signedIn {
		r.AddCookie(f.session)
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, r)
	return rec
}

func TestEmailChangeTwoSidedConfirmationPages(t *testing.T) {
	f := newEmailChangeLinkFixture(t, true)
	id := f.req.ID.String()

	pending := f.get("account?tab=profile").Body.String()
	if strings.Count(pending, "Aguardando confirmação") != 2 || !strings.Contains(pending, "Sem acesso ao e-mail atual?") {
		t.Fatal("account must show both confirmations as missing and what to do without the current address")
	}
	if !strings.Contains(f.get("account?tab=security").Body.String(), "Alterar a senha cancela a alteração de e-mail pendente") {
		t.Fatal("security tab must warn that a password change cancels the pending request")
	}

	page := f.get("approve-email-change?token=approve-" + id)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/realms/acme/approve-email-change"`) || !strings.Contains(page.Body.String(), "new@example.com") {
		t.Fatalf("approve page: status=%d", page.Code)
	}
	if f.req.CurrentConfirmedAt != nil {
		t.Fatal("GET must not approve")
	}
	if page := f.get("approve-email-change?token=confirm-" + id); page.Code != http.StatusBadRequest {
		t.Fatalf("a new-address token must not open the approve page, got %d", page.Code)
	}

	first := f.post("approve-email-change", "approve-"+id, false)
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), "abra também o link enviado ao novo e-mail") {
		t.Fatalf("first confirmation must say what is missing, status=%d", first.Code)
	}
	pending = f.get("account?tab=profile").Body.String()
	if strings.Count(pending, "Aguardando confirmação") != 1 || strings.Contains(pending, "Sem acesso ao e-mail atual?") {
		t.Fatal("account must show the current address as confirmed")
	}
	last := f.post("verify-email-change", "confirm-"+id, true)
	if last.Code != http.StatusSeeOther || !strings.HasSuffix(last.Header().Get("Location"), "notice=email_changed") {
		t.Fatalf("last confirmation: status=%d loc=%q", last.Code, last.Header().Get("Location"))
	}
}

func TestEmailChangeFirstConfirmationKeepsSignedInOwnerOnAccount(t *testing.T) {
	f := newEmailChangeLinkFixture(t, true)
	rec := f.post("verify-email-change", "confirm-"+f.req.ID.String(), true)
	if rec.Code != http.StatusSeeOther || !strings.HasSuffix(rec.Header().Get("Location"), "notice=email_confirmed_new") {
		t.Fatalf("status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if !strings.Contains(f.get("account?tab=profile&notice=email_confirmed_new").Body.String(), "abra também o link enviado ao seu e-mail atual") {
		t.Fatal("account must explain the missing confirmation")
	}
}

func TestEmailChangeLinkErrorsAreDistinguished(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		text   string
	}{
		{"spent link", authentity.ErrActionTokenInvalid, http.StatusBadRequest, "inválido, expirado ou já utilizado"},
		{"address taken", identityentity.ErrDuplicateAttribute, http.StatusConflict, "já está em uso"},
		{"self-service disabled", authentity.ErrEmailChangeNotEditable, http.StatusConflict, "não pode mais ser concluída"},
		{"profile no longer valid", identityentity.ErrInvalidUserAttributes, http.StatusConflict, "não pode mais ser concluída"},
		{"temporary failure", errors.New("connection reset"), http.StatusServiceUnavailable, "ele continua válido"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEmailChangeLinkFixture(t, true)
			f.svc.forcedErr = tc.err
			for _, page := range []string{"verify-email-change", "approve-email-change"} {
				for method, rec := range map[string]*httptest.ResponseRecorder{"GET": f.get(page + "?token=x"), "POST": f.post(page, "x", false)} {
					if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.text) {
						t.Errorf("%s %s: status=%d, want %d with %q", method, page, rec.Code, tc.status, tc.text)
					}
					if strings.Contains(rec.Body.String(), "connection reset") {
						t.Errorf("%s %s leaks the internal error", method, page)
					}
				}
			}
		})
	}
}

func TestApproveEmailChangeIsAuthUIPath(t *testing.T) {
	if !IsAuthUIPath("/realms/acme/approve-email-change") {
		t.Fatal("the OIDC provider would answer the approve page")
	}
}

// accountEmailFixture signs in a user of a realm whose login is either the e-mail or another attribute.
func accountEmailFixture(t *testing.T, emailLogin, verified bool) (*testEnv, *emailChangeLinkFixture) {
	t.Helper()
	env := newTestEnv(false)
	env.verifyCanSend = true
	rl := env.realm
	rl.Settings.RecoveryEmailAttribute = "email"
	rl.LoginWithoutEmail = !emailLogin
	env.schema.Definition = identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{ID: uuid.NewV7(), Name: "cpf", Label: "CPF", Type: identityentity.TypeCPF, Unique: true, LoginIdentifier: !emailLogin, VisibleToUser: true},
		{ID: uuid.NewV7(), Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: emailLogin, EditableByUser: true, VisibleToUser: true},
	}}
	h, err := NewHandler(Deps{Auth: env, Identity: env, Realms: mapRealmReader{rl.Slug: rl}, Verification: env, EmailChange: newFakeEmailChangeSvc(env), MFA: env, CookieSecure: true})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	reg := env.seedUserSession(t, rl, map[string]any{"cpf": "52998224725", "email": "ana@example.com"}, "ana-strong-password-15")
	if !verified {
		env.mu.Lock()
		u := env.users[reg.User.ID]
		u.EmailVerifiedAt = nil
		env.users[reg.User.ID] = u
		env.mu.Unlock()
	}
	return env, &emailChangeLinkFixture{
		t: t, mux: mux,
		session: &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken},
		csrf:    &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken},
	}
}

func TestAccountAsksForConfirmationOnlyWhenTheEmailIsTheLogin(t *testing.T) {
	const opensDialog, dialog, verify = `data-confirm-dialog="email-change-dialog"`, `<dialog id="email-change-dialog"`, "/account/email/verify"
	for _, tc := range []struct {
		name                             string
		emailLogin, verified             bool
		wantDialog, wantVerify, wantBoth bool
	}{
		{"e-mail login", true, true, true, false, true},
		{"other login, verified", false, true, false, false, false},
		{"other login, unverified", false, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, f := accountEmailFixture(t, tc.emailLogin, tc.verified)
			body := f.get("account?tab=profile").Body.String()
			if got := strings.Contains(body, opensDialog) && strings.Contains(body, dialog); got != tc.wantDialog {
				t.Errorf("dialog = %v", got)
			}
			if got := strings.Contains(body, "<noscript>"); got != tc.wantDialog {
				t.Errorf("text without JavaScript = %v", got)
			}
			if got := strings.Contains(body, "Os dois precisam confirmar"); got != tc.wantBoth {
				t.Errorf("mentions both addresses = %v", got)
			}
			if got := strings.Contains(body, verify); got != tc.wantVerify {
				t.Errorf("offers verification = %v", got)
			}
			if strings.Contains(body, `name="attr_email"`) {
				t.Error("the e-mail must not be an ordinary profile field")
			}
		})
	}
}

func TestAccountEmailVerifySendsTheLinkAgain(t *testing.T) {
	env, f := accountEmailFixture(t, false, false)
	if rec := f.post("account/email/verify", "", false); rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "/login") || len(env.verifyLinks) != 0 {
		t.Fatalf("without a session: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	noCSRF := httptest.NewRequest(http.MethodPost, "/realms/acme/account/email/verify", nil)
	noCSRF.AddCookie(f.session)
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, noCSRF)
	if rec.Code != http.StatusForbidden || len(env.verifyLinks) != 0 {
		t.Fatalf("without CSRF token: %d", rec.Code)
	}
	if rec := f.post("account/email/verify", "", true); rec.Code != http.StatusSeeOther || !strings.HasSuffix(rec.Header().Get("Location"), "notice=verification_sent") {
		t.Fatalf("verify: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if len(env.verifyLinks) != 1 || env.verifyRecips[0] != "ana@example.com" {
		t.Fatalf("links sent to %v", env.verifyRecips)
	}
	if body := f.get("account?tab=profile&notice=verification_sent").Body.String(); !strings.Contains(body, "Ele vale por 24 horas") {
		t.Fatal("missing confirmation")
	}
	if !IsAuthUIPath("/realms/acme/account/email/verify") {
		t.Fatal("the OIDC provider would answer the request")
	}
}
