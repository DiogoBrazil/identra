package adminweb

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestAdminSPAHandlerAssetsAndFallback(t *testing.T) {
	mockFS := fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><html><body>Admin</body></html>")},
		"theme-init.js":     {Data: []byte("/* theme init */")},
		"assets/app-123.js": {Data: []byte("console.log('ok');")},
	}
	h := newHandlerFromFS(mockFS)

	// 0. Root theme-init.js is served with no-cache so FOUC-prevention script stays fresh
	recInit := httptest.NewRecorder()
	h.ServeHTTP(recInit, httptest.NewRequest(http.MethodGet, "/admin/theme-init.js", nil))
	if recInit.Code != http.StatusOK || recInit.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("expected 200 no-cache on /admin/theme-init.js, got %d (%q)", recInit.Code, recInit.Header().Get("Cache-Control"))
	}

	// 1. Root serves index.html with Cache-Control: no-store
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "/admin/", nil))
	if recRoot.Code != http.StatusOK || !strings.Contains(recRoot.Body.String(), "Admin") {
		t.Fatalf("expected 200 index.html on /admin/, got %d", recRoot.Code)
	}
	if recRoot.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control no-store on index.html, got %q", recRoot.Header().Get("Cache-Control"))
	}

	// 2. Client-side route falls back to index.html
	recFallback := httptest.NewRecorder()
	h.ServeHTTP(recFallback, httptest.NewRequest(http.MethodGet, "/admin/realms/abc", nil))
	if recFallback.Code != http.StatusOK || !strings.Contains(recFallback.Body.String(), "Admin") {
		t.Fatalf("expected 200 SPA fallback on /admin/realms/abc, got %d", recFallback.Code)
	}

	// 3. Immutable asset served with long cache header
	recAsset := httptest.NewRecorder()
	h.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "/admin/assets/app-123.js", nil))
	if recAsset.Code != http.StatusOK || !strings.Contains(recAsset.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected 200 immutable asset, got %d (%q)", recAsset.Code, recAsset.Header().Get("Cache-Control"))
	}

	// 4. Missing asset returns 404 (not index.html)
	recMissing := httptest.NewRecorder()
	h.ServeHTTP(recMissing, httptest.NewRequest(http.MethodGet, "/admin/assets/missing.js", nil))
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing asset, got %d", recMissing.Code)
	}

	// 5. Embedded dist/ contains built index.html when compiled after npm run build
	sub, _ := fs.Sub(distFS, "dist")
	if _, err := fs.Stat(sub, "index.html"); err == nil {
		recBuilt := httptest.NewRecorder()
		Handler().ServeHTTP(recBuilt, httptest.NewRequest(http.MethodGet, "/admin/", nil))
		if recBuilt.Code != http.StatusOK || !strings.Contains(recBuilt.Body.String(), "<html lang=\"pt-BR\">") {
			t.Fatalf("expected built embedded index.html, got %d", recBuilt.Code)
		}
	}
}
