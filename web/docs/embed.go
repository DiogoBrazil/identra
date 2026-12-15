// Package docsweb serves the public developer portal (Astro Starlight build in dist/) under /docs/.
package docsweb

import (
	"bufio"
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// Prefix is the URL path the portal is mounted at.
const Prefix = "/docs"

// hashesFile lists the SHA-256 of the inline scripts of the build (scripts/csp-hashes.mjs).
const hashesFile = "_csp/script-hashes.txt"

// textTypes fixes the Content-Type of text files whose extension is not in every MIME table.
var textTypes = map[string]string{
	".md":  "text/markdown; charset=utf-8",
	".txt": "text/plain; charset=utf-8",
}

var cspHashPattern = regexp.MustCompile(`^sha256-[A-Za-z0-9+/]{43}=$`)

// Handler returns the handler for /docs and /docs/..., serving the embedded static build.
func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic(err)
	}
	return NewHandlerFromFS(sub)
}

// NewHandlerFromFS serves a Starlight build (directory format) from fsys.
func NewHandlerFromFS(fsys fs.FS) http.Handler {
	csp := contentSecurityPolicy(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The portal is static and public: it replaces the console CSP with its own, which allows
		// only the build's own scripts (by hash) and the WebAssembly of the offline search.
		w.Header().Set("Content-Security-Policy", csp)

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		rel, ok := relativePath(r.URL.Path)
		if !ok {
			notFound(w, r, fsys)
			return
		}
		if rel == "" {
			if r.URL.Path == Prefix {
				redirect(w, r, Prefix+"/")
				return
			}
			rel = "."
		}
		if strings.HasPrefix(rel, "_csp/") || rel == "_csp" {
			notFound(w, r, fsys)
			return
		}

		info, err := fs.Stat(fsys, rel)
		switch {
		case err == nil && info.IsDir():
			if !strings.HasSuffix(r.URL.Path, "/") {
				redirect(w, r, r.URL.Path+"/")
				return
			}
			index := path.Join(rel, "index.html")
			if st, err := fs.Stat(fsys, index); err != nil || st.IsDir() {
				if rel == "." {
					http.Error(w, "documentation assets are not built", http.StatusServiceUnavailable)
					return
				}
				notFound(w, r, fsys)
				return
			}
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFileFS(w, r, fsys, index)
		case err == nil:
			if strings.HasSuffix(r.URL.Path, "/") {
				notFound(w, r, fsys)
				return
			}
			if strings.HasPrefix(rel, "_astro/") || strings.HasPrefix(rel, "pagefind/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "public, max-age=3600")
			}
			// Markdown bundles for agents (/docs/llm/*.md) and llms.txt: the MIME table of the
			// host may not know .md, so the type does not depend on it.
			if ct, ok := textTypes[path.Ext(rel)]; ok {
				w.Header().Set("Content-Type", ct)
			}
			http.ServeFileFS(w, r, fsys, rel)
		default:
			notFound(w, r, fsys)
		}
	})
}

// relativePath maps /docs/... to a path inside the build. ok is false for anything outside the
// prefix or not in canonical form.
func relativePath(urlPath string) (string, bool) {
	if urlPath != Prefix && !strings.HasPrefix(urlPath, Prefix+"/") {
		return "", false
	}
	rel := strings.Trim(strings.TrimPrefix(urlPath, Prefix), "/")
	if rel == "" {
		return "", true
	}
	if path.Clean(rel) != rel || strings.HasPrefix(rel, "../") || rel == ".." || strings.Contains(rel, "\\") {
		return "", false
	}
	return rel, fs.ValidPath(rel)
}

func redirect(w http.ResponseWriter, r *http.Request, target string) {
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

func notFound(w http.ResponseWriter, r *http.Request, fsys fs.FS) {
	page, err := fs.ReadFile(fsys, "404.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = w.Write(page)
	}
}

func contentSecurityPolicy(fsys fs.FS) string {
	scripts := []string{"'self'", "'wasm-unsafe-eval'"}
	scripts = append(scripts, ScriptHashes(fsys)...)
	return strings.Join([]string{
		"default-src 'self'",
		"script-src " + strings.Join(scripts, " "),
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"worker-src 'self'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		"base-uri 'self'",
		"form-action 'none'",
	}, "; ")
}

// ScriptHashes returns the quoted CSP source expressions listed in the build's hashes file.
// Malformed lines are ignored, so the file can never widen the policy beyond script hashes.
func ScriptHashes(fsys fs.FS) []string {
	data, err := fs.ReadFile(fsys, hashesFile)
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		h := strings.TrimSpace(sc.Text())
		if cspHashPattern.MatchString(h) {
			out = append(out, "'"+h+"'")
		}
	}
	return out
}
