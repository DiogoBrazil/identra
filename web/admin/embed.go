package adminweb

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// Handler returns an HTTP handler serving the compiled Svelte Admin SPA from /admin/.
func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic(err)
	}
	return newHandlerFromFS(sub)
}

func newHandlerFromFS(sub fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/admin")
		rel = strings.TrimLeft(rel, "/")
		if rel != "" {
			rel = path.Clean(rel)
			if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
				http.NotFound(w, r)
				return
			}
		}

		if strings.HasPrefix(rel, "assets/") {
			info, err := fs.Stat(sub, rel)
			if err != nil || info.IsDir() {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			http.ServeFileFS(w, r, sub, rel)
			return
		}

		if rel != "" && rel != "index.html" {
			if info, err := fs.Stat(sub, rel); err == nil && !info.IsDir() {
				if strings.HasSuffix(rel, ".js") {
					w.Header().Set("Cache-Control", "no-cache")
				}
				http.ServeFileFS(w, r, sub, rel)
				return
			}
		}

		info, err := fs.Stat(sub, "index.html")
		if err != nil || info.IsDir() {
			http.Error(w, "admin UI assets are not built", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFileFS(w, r, sub, "index.html")
	})
}
