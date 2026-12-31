package authhttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"uuid"

	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// logoReader serves one realm's logo, like the realm use case does under RLS.
type logoReader struct {
	realmID uuid.UUID
	logo    realmentity.Logo
	reads   int
}

func (l *logoReader) GetLogo(_ context.Context, realmID uuid.UUID) (realmentity.Logo, error) {
	l.reads++
	if realmID != l.realmID {
		return realmentity.Logo{}, realmentity.ErrLogoNotFound
	}
	return l.logo, nil
}

// newLogoReader gives rl a logo made of data and returns the reader serving it.
func newLogoReader(rl *realmentity.Realm, data []byte) *logoReader {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	rl.Logo = &realmentity.LogoRef{SHA256: digest}
	return &logoReader{realmID: rl.ID, logo: realmentity.Logo{ContentType: "image/png", Data: data, SHA256: digest}}
}

func brandingMux(t *testing.T, rl realmentity.Realm, logos *logoReader) *http.ServeMux {
	t.Helper()
	env := newTestEnv(false)
	deps := Deps{Auth: env, Identity: env, Realms: mapRealmReader{rl.Slug: rl}, MFA: env}
	if logos != nil {
		deps.Logos = logos
	}
	h, err := NewHandler(deps)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return mux
}

func get(mux *http.ServeMux, target string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

// Pages that share the realm branding header, reachable without a session.
var brandedPages = []string{"/realms/acme/login", "/realms/acme/forgot-password", "/realms/acme/logout/confirm"}

func TestBrandingWithoutSubtitleShowsNeitherSlugNorEmptyElement(t *testing.T) {
	rl := newTestEnv(false).realm
	rl.DisplayName = "Acme Corporation"
	mux := brandingMux(t, rl, nil)
	for _, page := range brandedPages {
		body := get(mux, page).Body.String()
		if !strings.Contains(body, `<div class="brand-name">Acme Corporation</div>`) {
			t.Fatalf("%s: realm name missing", page)
		}
		if strings.Contains(body, "brand-subtitle") || strings.Contains(body, "brand-realm") || strings.Contains(body, ">acme<") {
			t.Fatalf("%s: expected no subtitle and no slug under the name:\n%s", page, body)
		}
		if !strings.Contains(body, "/static/logo-mark.png") || strings.Contains(body, "/static/logo?") {
			t.Fatalf("%s: expected the default Identra mark", page)
		}
	}
}

func TestBrandingSubtitleIsEscapedPlainText(t *testing.T) {
	rl := newTestEnv(false).realm
	rl.Subtitle = `Portal <script>alert("x")</script>`
	mux := brandingMux(t, rl, nil)
	for _, page := range brandedPages {
		body := get(mux, page).Body.String()
		if strings.Contains(body, `<script>alert`) {
			t.Fatalf("%s: subtitle was rendered as HTML", page)
		}
		if !strings.Contains(body, `<p class="brand-subtitle">Portal &lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;</p>`) {
			t.Fatalf("%s: escaped subtitle missing:\n%s", page, body)
		}
	}
}

func TestBrandingCustomLogoReplacesDefaultMark(t *testing.T) {
	rl := newTestEnv(false).realm
	logos := newLogoReader(&rl, minimalValidPNG)
	mux := brandingMux(t, rl, logos)
	for _, page := range brandedPages {
		body := get(mux, page).Body.String()
		want := `<span class="brand-logo">`
		if !strings.Contains(body, want) || !strings.Contains(body, "/realms/acme/static/logo?v="+rl.Logo.SHA256) {
			t.Fatalf("%s: custom logo missing:\n%s", page, body)
		}
		if strings.Contains(body, `class="brand-mark"`) {
			t.Fatalf("%s: default mark still shown next to the custom logo", page)
		}
	}
}

func TestRealmLogoEndpointHeadersAndCaching(t *testing.T) {
	rl := newTestEnv(false).realm
	logos := newLogoReader(&rl, minimalValidPNG)
	mux := brandingMux(t, rl, logos)

	w := get(mux, "/realms/acme/static/logo?v="+rl.Logo.SHA256)
	if w.Code != http.StatusOK || w.Body.String() != string(minimalValidPNG) {
		t.Fatalf("expected the logo bytes, got %d", w.Code)
	}
	for name, want := range map[string]string{
		"Content-Type":                 "image/png",
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      "default-src 'none'; sandbox",
		"Cross-Origin-Resource-Policy": "cross-origin",
		"Cache-Control":                "public, max-age=31536000, immutable",
		"ETag":                         `"` + rl.Logo.SHA256 + `"`,
	} {
		if got := w.Header().Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}

	if got := get(mux, "/realms/acme/static/logo?v=stale").Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Fatalf("a stale version must not be cached as immutable, got %q", got)
	}

	reads := logos.reads
	w304 := get(mux, "/realms/acme/static/logo", "If-None-Match", `"`+rl.Logo.SHA256+`"`)
	if w304.Code != http.StatusNotModified || w304.Body.Len() != 0 || logos.reads != reads {
		t.Fatalf("expected 304 without reading the logo, got %d (reads %d→%d)", w304.Code, reads, logos.reads)
	}
}

func TestRealmLogoEndpointNotFoundCases(t *testing.T) {
	rl := newTestEnv(false).realm
	if w := get(brandingMux(t, rl, nil), "/realms/acme/static/logo"); w.Code != http.StatusNotFound {
		t.Fatalf("realm without logo: expected 404, got %d", w.Code)
	}

	disabled := rl
	logos := newLogoReader(&disabled, minimalValidPNG)
	disabled.Status = realmentity.StatusDisabled
	if w := get(brandingMux(t, disabled, logos), "/realms/acme/static/logo"); w.Code != http.StatusNotFound {
		t.Fatalf("disabled realm: expected 404, got %d", w.Code)
	}

	other := rl
	other.ID = uuid.NewV7()
	otherLogos := newLogoReader(&other, minimalValidPNG)
	otherLogos.realmID = uuid.NewV7() // the stored logo belongs to another realm
	if w := get(brandingMux(t, other, otherLogos), "/realms/acme/static/logo"); w.Code != http.StatusNotFound {
		t.Fatalf("logo of another realm: expected 404, got %d", w.Code)
	}
}
