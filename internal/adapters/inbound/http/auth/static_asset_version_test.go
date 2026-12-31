package authhttp

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authweb "github.com/DiogoBrazil/identra/web/auth"
)

// Browsers keep auth.css and auth.js for an hour, so pages must link to a URL that changes with
// the content; otherwise a deploy renders new markup with the old stylesheet.
func TestStaticAssetsAreVersionedByContent(t *testing.T) {
	env := newTestEnv(true)
	h, err := NewHandler(Deps{
		Auth:     env,
		Identity: env,
		Realms:   mapRealmReader{env.realm.Slug: env.realm},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	get := func(target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		return w
	}
	page := get("/realms/acme/login").Body.String()

	for _, name := range []string{"auth.css", "auth.js"} {
		content, err := fs.ReadFile(authweb.StaticFS(), name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		sum := sha256.Sum256(content)
		path := "/realms/acme/static/" + name
		versioned := path + "?v=" + hex.EncodeToString(sum[:])[:12]
		if !strings.Contains(page, `"`+versioned+`"`) {
			t.Errorf("login page does not link to %s", versioned)
		}

		for target, wantCache := range map[string]string{
			versioned: "public, max-age=3600",
			path:      "public, max-age=3600",
			// Another build's version (rolling deploy): serve the file, but do not keep it.
			path + "?v=000000000000": "no-store",
		} {
			w := get(target)
			if w.Code != http.StatusOK || w.Body.String() != string(content) {
				t.Errorf("GET %s: status %d, %d bytes; want 200 with the embedded file", target, w.Code, w.Body.Len())
			}
			if got := w.Header().Get("Cache-Control"); got != wantCache {
				t.Errorf("GET %s: Cache-Control = %q, want %q", target, got, wantCache)
			}
		}
	}
}
