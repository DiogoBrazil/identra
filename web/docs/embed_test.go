package docsweb

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":             {Data: []byte("<h1>home</h1>")},
		"404.html":               {Data: []byte("<h1>nao encontrada</h1>")},
		"comecando/index.html":   {Data: []byte("<h1>comecando</h1>")},
		"semindex/arquivo.txt":   {Data: []byte("x")},
		"_astro/app.abc123.js":   {Data: []byte("console.log(1)")},
		"pagefind/pagefind.js":   {Data: []byte("//")},
		"favicon.png":            {Data: []byte("png")},
		"llm/frontend-spa.md":    {Data: []byte("# Identra: Frontend (SPA)")},
		"llms.txt":               {Data: []byte("# Identra")},
		"_csp/script-hashes.txt": {Data: []byte("sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\nnot-a-hash 'unsafe-inline'\n")},
	}
}

func serve(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestDocsHandlerRoutes(t *testing.T) {
	h := NewHandlerFromFS(testFS())
	cases := []struct {
		target   string
		status   int
		location string
		body     string
		cache    string
	}{
		{"/docs", http.StatusMovedPermanently, "/docs/", "", ""},
		{"/docs?q=1", http.StatusMovedPermanently, "/docs/?q=1", "", ""},
		{"/docs/", http.StatusOK, "", "home", "no-cache"},
		{"/docs/comecando", http.StatusMovedPermanently, "/docs/comecando/", "", ""},
		{"/docs/comecando/", http.StatusOK, "", "comecando", "no-cache"},
		{"/docs/_astro/app.abc123.js", http.StatusOK, "", "console.log", "public, max-age=31536000, immutable"},
		{"/docs/pagefind/pagefind.js", http.StatusOK, "", "//", "public, max-age=31536000, immutable"},
		{"/docs/favicon.png", http.StatusOK, "", "png", "public, max-age=3600"},
		{"/docs/llm/frontend-spa.md", http.StatusOK, "", "# Identra: Frontend", "public, max-age=3600"},
		{"/docs/llms.txt", http.StatusOK, "", "# Identra", "public, max-age=3600"},
		{"/docs/nao-existe/", http.StatusNotFound, "", "nao encontrada", "no-cache"},
		{"/docs/semindex/", http.StatusNotFound, "", "nao encontrada", ""},
		{"/docs/favicon.png/", http.StatusNotFound, "", "nao encontrada", ""},
		{"/docs/_csp/script-hashes.txt", http.StatusNotFound, "", "nao encontrada", ""},
		{"/docs/../web/docs/embed.go", http.StatusNotFound, "", "", ""},
		{"/docs/a/../../etc/passwd", http.StatusNotFound, "", "", ""},
		{"/docsx", http.StatusNotFound, "", "", ""},
	}
	for _, tc := range cases {
		rec := serve(t, h, http.MethodGet, tc.target)
		if rec.Code != tc.status {
			t.Fatalf("GET %s: status %d, want %d", tc.target, rec.Code, tc.status)
		}
		if tc.location != "" && rec.Header().Get("Location") != tc.location {
			t.Fatalf("GET %s: Location %q, want %q", tc.target, rec.Header().Get("Location"), tc.location)
		}
		if tc.body != "" && !strings.Contains(rec.Body.String(), tc.body) {
			t.Fatalf("GET %s: body %q does not contain %q", tc.target, rec.Body.String(), tc.body)
		}
		if tc.cache != "" && rec.Header().Get("Cache-Control") != tc.cache {
			t.Fatalf("GET %s: Cache-Control %q, want %q", tc.target, rec.Header().Get("Cache-Control"), tc.cache)
		}
	}
}

func TestDocsHandlerRejectsWritesAndSetsCSP(t *testing.T) {
	h := NewHandlerFromFS(testFS())
	rec := serve(t, h, http.MethodPost, "/docs/")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status %d, want 405", rec.Code)
	}
	rec = serve(t, h, http.MethodHead, "/docs/")
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD status %d, want 200", rec.Code)
	}
	csp := serve(t, h, http.MethodGet, "/docs/").Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'",
		"script-src 'self' 'wasm-unsafe-eval' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='",
		"frame-ancestors 'none'",
		"object-src 'none'",
		"form-action 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP %q does not contain %q", csp, want)
		}
	}
	if strings.Contains(csp, "not-a-hash") || strings.Contains(strings.SplitN(strings.SplitN(csp, "script-src", 2)[1], ";", 2)[0], "unsafe-inline") {
		t.Fatalf("CSP accepted a malformed hashes line: %q", csp)
	}
}

func TestDocsHandlerWithoutBuild(t *testing.T) {
	h := NewHandlerFromFS(fstest.MapFS{".gitkeep": {Data: nil}})
	if rec := serve(t, h, http.MethodGet, "/docs/"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
}

var inlineScript = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
var srcAttr = regexp.MustCompile(`(?i)<script[^>]*\ssrc\s*=`)

// TestEmbeddedBuildInlineScriptsAreHashed guards the CSP: every inline script of the embedded
// build must be listed in the hashes file, or the browser would block it.
func TestEmbeddedBuildInlineScriptsAreHashed(t *testing.T) {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		t.Skip("documentation is not built (run make docs-build)")
	}
	allowed := map[string]bool{}
	for _, h := range ScriptHashes(sub) {
		allowed[strings.Trim(h, "'")] = true
	}
	pages := 0
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		pages++
		data, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		for _, m := range inlineScript.FindAllSubmatchIndex(data, -1) {
			tag := data[m[0]:m[1]]
			body := data[m[2]:m[3]]
			if srcAttr.Match(tag) || len(body) == 0 {
				continue
			}
			sum := sha256.Sum256(body)
			h := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
			if !allowed[h] {
				t.Errorf("%s: inline script %q... is not in %s", p, string(body[:min(len(body), 60)]), hashesFile)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pages == 0 {
		t.Fatal("no HTML pages in the build")
	}
}

func TestDocsHandlerTextTypes(t *testing.T) {
	h := NewHandlerFromFS(testFS())
	for target, want := range map[string]string{
		"/docs/llm/frontend-spa.md": "text/markdown; charset=utf-8",
		"/docs/llms.txt":            "text/plain; charset=utf-8",
	} {
		rec := serve(t, h, http.MethodGet, target)
		if got := rec.Header().Get("Content-Type"); got != want {
			t.Fatalf("GET %s: Content-Type %q, want %q", target, got, want)
		}
	}
}
