package adminhttp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var pngSignature = []byte("\x89PNG\r\n\x1a\n")

// fakeSanitize mimics the image sanitizer contract: PNG-looking input passes, SVG is an
// unsupported format, anything else is invalid.
func fakeSanitize(raw []byte) (realmentity.Logo, error) {
	switch {
	case len(raw) > realmentity.MaxLogoUploadBytes:
		return realmentity.Logo{}, realmentity.ErrLogoTooLarge
	case bytes.HasPrefix(raw, pngSignature) && len(raw) > len(pngSignature):
		sum := sha256.Sum256(raw)
		return realmentity.Logo{ContentType: "image/png", Data: raw, SHA256: hex.EncodeToString(sum[:]), Width: 64, Height: 64}, nil
	case bytes.HasPrefix(raw, []byte("<svg")):
		return realmentity.Logo{}, realmentity.ErrUnsupportedLogoFormat
	default:
		return realmentity.Logo{}, errors.Join(realmentity.ErrInvalidLogo, errors.New("the image is damaged"))
	}
}

type adminSession struct {
	cookie *http.Cookie
	csrf   string
}

type brandingHarness struct {
	t      *testing.T
	mux    *http.ServeMux
	admins *fakeAdminUseCase
	realms *fakeRealmUseCase
	audit  *fakeAuditUseCase
}

func newBrandingHarness(t *testing.T) *brandingHarness {
	t.Helper()
	h := &brandingHarness{t: t, admins: newFakeAdminUseCase(), realms: newFakeRealmUseCase(), audit: newFakeAuditUseCase()}
	h.realms.sanitize = fakeSanitize
	handler := NewHandler(Deps{Admin: h.admins, Realm: h.realms, Audit: h.audit})
	h.mux = http.NewServeMux()
	handler.RegisterRoutes(h.mux)
	return h
}

func (h *brandingHarness) login(email, password string) adminSession {
	h.t.Helper()
	rec := h.do(adminSession{}, http.MethodPost, "/api/v1/admin/auth/login", strings.NewReader(`{"email":"`+email+`","password":"`+password+`"}`), "Content-Type", "application/json")
	if rec.Code != http.StatusOK {
		h.t.Fatalf("login %s: %d %s", email, rec.Code, rec.Body.String())
	}
	var out struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessioncookie.AdminSessionCookieName {
			return adminSession{cookie: c, csrf: out.CSRFToken}
		}
	}
	h.t.Fatal("no session cookie")
	return adminSession{}
}

func (h *brandingHarness) do(s adminSession, method, target string, body io.Reader, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	if s.cookie != nil {
		req.AddCookie(s.cookie)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	return rec
}

// write sends a state-changing request with the session's CSRF token and the given realm version.
func (h *brandingHarness) write(s adminSession, method, target string, body []byte, version int) *httptest.ResponseRecorder {
	header := []string{"X-CSRF-Token", s.csrf}
	if version > 0 {
		header = append(header, "If-Match", `"`+strconv.Itoa(version)+`"`)
	}
	return h.do(s, method, target, bytes.NewReader(body), header...)
}

func decodeRealm(t *testing.T, rec *httptest.ResponseRecorder) realmentity.Realm {
	t.Helper()
	var out realmentity.Realm
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode realm: %v (%s)", err, rec.Body.String())
	}
	return out
}

func problemType(rec *httptest.ResponseRecorder) string {
	var p struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	return p.Type
}

func TestAdminRealmSubtitleCreateUpdateAndValidation(t *testing.T) {
	h := newBrandingHarness(t)
	if _, err := h.admins.BootstrapGlobalAdmin(context.Background(), "g@example.com", "global-admin-strong-password-1"); err != nil {
		t.Fatal(err)
	}
	g := h.login("g@example.com", "global-admin-strong-password-1")

	rec := h.write(g, http.MethodPost, "/api/v1/admin/realms", []byte(`{"slug":"acme","display_name":"Acme"}`), 0)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	rl := decodeRealm(t, rec)
	if rl.Subtitle != "" || rl.Logo != nil {
		t.Fatalf("a new realm must have no subtitle and the default logo, got %+v", rl)
	}
	if !strings.Contains(rec.Body.String(), `"logo":null`) {
		t.Fatalf("expected logo: null in the realm JSON: %s", rec.Body.String())
	}

	rec = h.write(g, http.MethodPatch, "/api/v1/admin/realms/"+rl.ID.String(), []byte(`{"subtitle":"  Portal   do cliente "}`), rl.Version)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch subtitle: %d %s", rec.Code, rec.Body.String())
	}
	rl = decodeRealm(t, rec)
	if rl.Subtitle != "Portal do cliente" || rl.Slug != "acme" {
		t.Fatalf("expected normalized subtitle and unchanged slug, got %q / %q", rl.Subtitle, rl.Slug)
	}

	rec = h.write(g, http.MethodPatch, "/api/v1/admin/realms/"+rl.ID.String(), []byte(`{"subtitle":"`+strings.Repeat("x", 61)+`"}`), rl.Version)
	if rec.Code != http.StatusBadRequest || !strings.Contains(problemType(rec), "invalid_subtitle") {
		t.Fatalf("expected 400 invalid_subtitle, got %d %s", rec.Code, rec.Body.String())
	}

	rec = h.write(g, http.MethodPatch, "/api/v1/admin/realms/"+rl.ID.String(), []byte(`{"subtitle":""}`), rl.Version)
	if rec.Code != http.StatusOK || decodeRealm(t, rec).Subtitle != "" {
		t.Fatalf("expected the subtitle to be removed, got %d %s", rec.Code, rec.Body.String())
	}

	// The logo is no longer part of the theme.
	rec = h.write(g, http.MethodPatch, "/api/v1/admin/realms/"+rl.ID.String(), []byte(`{"theme":{"logo_mime":"image/png","logo_base64":"iVBORw0KGgo="}}`), rl.Version+1)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for the removed theme.logo_* fields, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestAdminRealmLogoUploadReplaceRemove(t *testing.T) {
	h := newBrandingHarness(t)
	if _, err := h.admins.BootstrapGlobalAdmin(context.Background(), "g@example.com", "global-admin-strong-password-1"); err != nil {
		t.Fatal(err)
	}
	g := h.login("g@example.com", "global-admin-strong-password-1")
	rl := decodeRealm(t, h.write(g, http.MethodPost, "/api/v1/admin/realms", []byte(`{"slug":"acme","display_name":"Acme"}`), 0))
	logoURL := "/api/v1/admin/realms/" + rl.ID.String() + "/logo"

	if rec := h.do(g, http.MethodGet, logoURL, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("no logo yet: expected 404, got %d", rec.Code)
	}

	first := append(append([]byte{}, pngSignature...), "first"...)
	rec := h.write(g, http.MethodPut, logoURL, first, rl.Version)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	rl = decodeRealm(t, rec)
	if rl.Logo == nil || rl.Version != 2 || rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("expected logo and version 2, got %+v (ETag %s)", rl, rec.Header().Get("ETag"))
	}
	firstDigest := rl.Logo.SHA256

	got := h.do(g, http.MethodGet, logoURL, nil)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), first) ||
		got.Header().Get("Content-Type") != "image/png" || got.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("preview: %d %v", got.Code, got.Header())
	}
	if rec := h.do(g, http.MethodGet, logoURL, nil, "If-None-Match", `"`+firstDigest+`"`); rec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 for the current digest, got %d", rec.Code)
	}

	second := append(append([]byte{}, pngSignature...), "second"...)
	rec = h.write(g, http.MethodPut, logoURL, second, rl.Version)
	if rec.Code != http.StatusOK {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body.String())
	}
	rl = decodeRealm(t, rec)
	if rl.Logo == nil || rl.Logo.SHA256 == firstDigest {
		t.Fatal("replacing must change the logo digest")
	}
	if got := h.do(g, http.MethodGet, logoURL, nil); !bytes.Equal(got.Body.Bytes(), second) {
		t.Fatal("the replaced logo is still served")
	}

	rec = h.write(g, http.MethodDelete, logoURL, nil, rl.Version)
	if rec.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body.String())
	}
	rl = decodeRealm(t, rec)
	if rl.Logo != nil {
		t.Fatal("expected the default logo after removal")
	}
	if rec := h.do(g, http.MethodGet, logoURL, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("removed logo: expected 404, got %d", rec.Code)
	}
	if rec := h.write(g, http.MethodDelete, logoURL, nil, rl.Version); rec.Code != http.StatusNotFound || problemType(rec) == "" {
		t.Fatalf("removing twice: expected 404, got %d", rec.Code)
	}
}

func TestAdminRealmLogoRejections(t *testing.T) {
	h := newBrandingHarness(t)
	if _, err := h.admins.BootstrapGlobalAdmin(context.Background(), "g@example.com", "global-admin-strong-password-1"); err != nil {
		t.Fatal(err)
	}
	g := h.login("g@example.com", "global-admin-strong-password-1")
	rl := decodeRealm(t, h.write(g, http.MethodPost, "/api/v1/admin/realms", []byte(`{"slug":"acme","display_name":"Acme"}`), 0))
	logoURL := "/api/v1/admin/realms/" + rl.ID.String() + "/logo"
	valid := append(append([]byte{}, pngSignature...), "ok"...)

	cases := []struct {
		name    string
		body    []byte
		version int
		code    int
		typ     string
	}{
		{"svg", []byte(`<svg onload="alert(1)"/>`), 1, http.StatusUnsupportedMediaType, "unsupported_logo_format"},
		{"damaged", []byte("not an image"), 1, http.StatusBadRequest, "invalid_logo"},
		{"too large", append(append([]byte{}, pngSignature...), make([]byte, realmentity.MaxLogoUploadBytes)...), 1, http.StatusRequestEntityTooLarge, "logo_too_large"},
		{"stale version", valid, 7, http.StatusPreconditionFailed, "version_conflict"},
		{"no version", valid, 0, http.StatusPreconditionRequired, "version_required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := h.write(g, http.MethodPut, logoURL, tc.body, tc.version)
			if rec.Code != tc.code || !strings.Contains(problemType(rec), tc.typ) {
				t.Fatalf("expected %d %s, got %d %s", tc.code, tc.typ, rec.Code, rec.Body.String())
			}
		})
	}
	if cur, _ := h.realms.GetByID(context.Background(), rl.ID); cur.Logo != nil || cur.Version != 1 {
		t.Fatalf("rejected uploads must not change the realm: %+v", cur)
	}

	// The declared Content-Type is ignored: a PNG sent as image/svg+xml is accepted.
	rec := h.do(g, http.MethodPut, logoURL, bytes.NewReader(valid), "X-CSRF-Token", g.csrf, "If-Match", `"1"`, "Content-Type", "image/svg+xml")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected the format to come from the content, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestAdminRealmLogoAuthorization(t *testing.T) {
	h := newBrandingHarness(t)
	if _, err := h.admins.BootstrapGlobalAdmin(context.Background(), "g@example.com", "global-admin-strong-password-1"); err != nil {
		t.Fatal(err)
	}
	g := h.login("g@example.com", "global-admin-strong-password-1")
	realmA := decodeRealm(t, h.write(g, http.MethodPost, "/api/v1/admin/realms", []byte(`{"slug":"company-a","display_name":"A"}`), 0))
	realmB := decodeRealm(t, h.write(g, http.MethodPost, "/api/v1/admin/realms", []byte(`{"slug":"company-b","display_name":"B"}`), 0))
	valid := append(append([]byte{}, pngSignature...), "ok"...)
	urlA := "/api/v1/admin/realms/" + realmA.ID.String() + "/logo"
	urlB := "/api/v1/admin/realms/" + realmB.ID.String() + "/logo"

	// No session.
	if rec := h.do(adminSession{}, http.MethodPut, urlA, bytes.NewReader(valid), "If-Match", `"1"`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without a session, got %d", rec.Code)
	}
	// No CSRF token.
	if rec := h.do(g, http.MethodPut, urlA, bytes.NewReader(valid), "If-Match", `"1"`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}
	if rec := h.do(g, http.MethodDelete, urlA, nil, "If-Match", `"1"`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on delete, got %d", rec.Code)
	}
	// Cross-site request.
	if rec := h.do(g, http.MethodPut, urlA, bytes.NewReader(valid), "X-CSRF-Token", g.csrf, "If-Match", `"1"`, "Sec-Fetch-Site", "cross-site"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a cross-site upload, got %d", rec.Code)
	}

	// A realm administrator manages only its own realm's branding.
	h.admins.AddRealmAdmin("ra@example.com", "realm-admin-strong-password-1", realmA.ID)
	ra := h.login("ra@example.com", "realm-admin-strong-password-1")
	if rec := h.write(ra, http.MethodPut, urlA, valid, 1); rec.Code != http.StatusOK {
		t.Fatalf("realm admin must update its own realm logo, got %d %s", rec.Code, rec.Body.String())
	}
	for _, rec := range []*httptest.ResponseRecorder{
		h.write(ra, http.MethodPut, urlB, valid, 1),
		h.write(ra, http.MethodDelete, urlB, nil, 1),
		h.do(ra, http.MethodGet, urlB, nil),
		h.write(ra, http.MethodPatch, "/api/v1/admin/realms/"+realmB.ID.String(), []byte(`{"subtitle":"x"}`), 1),
	} {
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on another realm, got %d %s", rec.Code, rec.Body.String())
		}
	}
	if cur, _ := h.realms.GetByID(context.Background(), realmB.ID); cur.Logo != nil || cur.Subtitle != "" {
		t.Fatal("realm B must be unchanged")
	}

	denied := 0
	for _, ev := range h.audit.events {
		if ev.EventType == "admin.access.denied" && ev.RealmID != nil && *ev.RealmID == realmB.ID {
			denied++
		}
	}
	if denied != 4 {
		t.Fatalf("expected 4 denied audit events on realm B, got %d", denied)
	}
}
