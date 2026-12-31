package authhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

func TestFormatAttributeAndDuplicateErrors(t *testing.T) {
	reqPT := httptest.NewRequest(http.MethodGet, "/?lang=pt-BR", nil)
	msgPT := authweb.ResolveMessages(reqPT, "pt-BR")

	reqEN := httptest.NewRequest(http.MethodGet, "/?lang=en", nil)
	msgEN := authweb.ResolveMessages(reqEN, "en")

	dupErr := &identityentity.DuplicateAttributeError{
		AttributeID:    uuid.NewV7(),
		AttributeName:  "phone",
		AttributeLabel: "Telefone",
	}
	if got := formatProfileDuplicateError(msgPT, dupErr); !strings.Contains(got, `"Telefone"`) || !strings.Contains(got, "já está em uso") {
		t.Fatalf("pt-BR duplicate error = %q, expected field label Telefone", got)
	}
	if got := formatProfileDuplicateError(msgEN, dupErr); !strings.Contains(got, `"Telefone"`) || !strings.Contains(got, "already in use") {
		t.Fatalf("en duplicate error = %q, expected field label Telefone", got)
	}

	// Bare sentinel falls back gracefully without exposing format specifiers.
	if got := formatProfileDuplicateError(msgPT, identityentity.ErrDuplicateAttribute); strings.Contains(got, "%s") || got != msgPT.ProfileDuplicateError {
		t.Fatalf("bare duplicate error = %q, want %q", got, msgPT.ProfileDuplicateError)
	}

	phoneErr := &identityentity.AttributeValidationError{
		AttributeName:  "phone",
		AttributeLabel: "Telefone",
		Code:           identityentity.ValidationInvalidPhone,
	}
	if got := formatAttributeValidationError(msgPT, phoneErr, msgPT.RegistrationGeneric); !strings.Contains(got, `"Telefone"`) || !strings.Contains(got, "+55") {
		t.Fatalf("pt-BR phone validation error = %q", got)
	}
	if got := formatAttributeValidationError(msgEN, phoneErr, msgEN.RegistrationGeneric); !strings.Contains(got, `"Telefone"`) || !strings.Contains(got, "international format") {
		t.Fatalf("en phone validation error = %q", got)
	}

	minLenErr := &identityentity.AttributeValidationError{
		AttributeName:  "nickname",
		AttributeLabel: "Apelido",
		Code:           identityentity.ValidationMinLength,
		Limit:          "3",
	}
	if got := formatAttributeValidationError(msgPT, minLenErr, msgPT.ProfileValidationError); !strings.Contains(got, `"Apelido"`) || !strings.Contains(got, "3") {
		t.Fatalf("pt-BR min_length error = %q", got)
	}

	// Authenticated password / MFA errors distinguish current password and reused TOTP code.
	if got := accountMFAError(msgPT, authentity.ErrInvalidCredentials); got != msgPT.CurrentPasswordIncorrect {
		t.Fatalf("accountMFAError(ErrInvalidCredentials) = %q, want %q", got, msgPT.CurrentPasswordIncorrect)
	}
	if got := emailChangeError(msgPT, authentity.ErrInvalidCredentials); got != msgPT.CurrentPasswordIncorrect {
		t.Fatalf("emailChangeError(ErrInvalidCredentials) = %q, want %q", got, msgPT.CurrentPasswordIncorrect)
	}
	if got := emailChangeError(msgPT, authentity.ErrMFACodeReused); got != msgPT.MFACodeReused {
		t.Fatalf("emailChangeError(ErrMFACodeReused) = %q, want %q", got, msgPT.MFACodeReused)
	}
}

func TestPublicRegisterValidationVsAntiEnumeration(t *testing.T) {
	env := newTestEnv(true)
	rlA := env.realm
	env.enableVerification(&rlA)
	// Add a unique phone and an integer attribute to the realm schema so we test format validation and uniqueness.
	env.schema.Definition.Attributes = append(env.schema.Definition.Attributes,
		identityentity.AttributeDefinition{
			ID:             uuid.NewV7(),
			Name:           "phone",
			Label:          "Telefone",
			Type:           identityentity.TypePhone,
			Unique:         true,
			VisibleToUser:  true,
			EditableByUser: true,
			DisplayOrder:   3,
		},
		identityentity.AttributeDefinition{
			ID:             uuid.NewV7(),
			Name:           "age",
			Label:          "Idade",
			Type:           identityentity.TypeInteger,
			VisibleToUser:  true,
			EditableByUser: true,
			DisplayOrder:   4,
		},
	)
	compiled, err := identityentity.PrepareAndCompile(env.schema.Definition)
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	env.schema.Definition = compiled.Definition

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rlA.Slug: rlA},
		Verification: env,
		CookieSecure: false,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// Obtain CSRF cookie on GET /register
	wGet := httptest.NewRecorder()
	mux.ServeHTTP(wGet, httptest.NewRequest(http.MethodGet, "/realms/acme/register", nil))
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET /register status = %d", wGet.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range wGet.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing CSRF cookie on GET /register")
	}

	// 1. Pre-database format validation error (invalid integer) returns clear field-level message.
	badIntForm := url.Values{
		"_csrf":      {csrfCookie.Value},
		"attr_email": {"ana@example.com"},
		"attr_name":  {"Ana"},
		"attr_age":   {"abc"},
	}
	reqBadInt := httptest.NewRequest(http.MethodPost, "/realms/acme/register", strings.NewReader(badIntForm.Encode()))
	reqBadInt.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadInt.AddCookie(csrfCookie)
	wBadInt := httptest.NewRecorder()
	mux.ServeHTTP(wBadInt, reqBadInt)
	if wBadInt.Code != http.StatusBadRequest {
		t.Fatalf("bad integer register status = %d, want 400", wBadInt.Code)
	}
	if !strings.Contains(wBadInt.Body.String(), "Idade") || !strings.Contains(wBadInt.Body.String(), "número inteiro válido") {
		t.Fatalf("expected clear field-level integer error on /register, got body=%s", wBadInt.Body.String())
	}

	// 2. Duplicate registration stays anti-enumeration (neutral RegistrationGeneric, never leaks "Telefone" or "already exists").
	validForm := url.Values{
		"_csrf":      {csrfCookie.Value},
		"attr_email": {"carlos@example.com"},
		"attr_name":  {"Carlos"},
	}
	req1 := httptest.NewRequest(http.MethodPost, "/realms/acme/register", strings.NewReader(validForm.Encode()))
	req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req1.AddCookie(csrfCookie)
	w1 := httptest.NewRecorder()
	mux.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("first register status = %d", w1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/realms/acme/register", strings.NewReader(validForm.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.AddCookie(csrfCookie)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("duplicate register status = %d, want 400", w2.Code)
	}
	body2 := w2.Body.String()
	if strings.Contains(strings.ToLower(body2), "already exists") || strings.Contains(body2, "já está em uso") {
		t.Fatalf("duplicate public registration leaked account existence: %s", body2)
	}
	if !strings.Contains(body2, "Não foi possível concluir o cadastro") {
		t.Fatalf("expected neutral RegistrationGeneric message, got: %s", body2)
	}

	// 3. Direct check that profileUpdateError unwraps ErrDuplicateAttribute and AttributeValidationError cleanly.
	msgPT := authweb.ResolveMessages(httptest.NewRequest(http.MethodGet, "/?lang=pt-BR", nil), "pt-BR")
	dupPhone := &identityentity.DuplicateAttributeError{AttributeName: "phone", AttributeLabel: "Telefone"}
	if !errors.Is(dupPhone, identityentity.ErrDuplicateAttribute) {
		t.Fatal("DuplicateAttributeError must unwrap to ErrDuplicateAttribute")
	}
	if got := profileUpdateError(msgPT, dupPhone); !strings.Contains(got, `"Telefone"`) {
		t.Fatalf("profileUpdateError(dupPhone) = %q, want field label Telefone", got)
	}
}
