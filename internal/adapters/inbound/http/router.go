// Package http implements the root HTTP router and transport middlewares
// (request ID, access logging, metrics, security headers, body size cap, host split).
package http

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/infrastructure/telemetry"
	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

const (
	maxRequestBodyBytes       int64 = 1 << 20             // 1 MiB
	maxAvatarRequestBodyBytes int64 = 2<<20 + (512 << 10) // 2.5 MiB (2 MiB image + multipart overhead)
)

// RequestDeadline bounds every request context below the server WriteTimeout (30s). Database
// operations, pool acquisition, and outbound calls honor it, so no request waits indefinitely.
const RequestDeadline = 20 * time.Second

var safeRequestIDRegexp = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Dependencies groups HTTP handlers and readiness probes for the root Identra router.
type Dependencies struct {
	Logger         *slog.Logger
	Metrics        *telemetry.Metrics
	CookieSecure   bool
	ReadyCheck     func(ctx context.Context) error
	OIDCHandler    http.Handler
	AdminUIHandler http.Handler
	// DocsHandler serves the public developer portal at /docs on every host (it sets its own CSP).
	DocsHandler http.Handler
	RegisterAPI func(mux *http.ServeMux)
	PublicHost  string
	AdminHost   string
	// TrustedProxies are the peers whose X-Forwarded-Host selects the public or admin host.
	TrustedProxies []netip.Prefix
	// PublicRateLimiter optionally bounds public non-realm routes such as /docs.
	PublicRateLimiter outbound.RateLimiter
}

// NewRouter builds the root http.Handler with security headers, request IDs, payload limits,
// health/readiness probes, OIDC endpoints, and administrative routes.
func NewRouter(deps Dependencies) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if deps.ReadyCheck != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := deps.ReadyCheck(ctx); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "unavailable"})
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
	})

	adminMux := mux
	if deps.AdminHost != "" {
		adminMux = http.NewServeMux()
	}
	if deps.OIDCHandler != nil {
		mux.Handle("/realms/", deps.OIDCHandler)
	}
	if deps.AdminUIHandler != nil {
		adminMux.Handle("/admin/", deps.AdminUIHandler)
		adminMux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/admin/", http.StatusFound)
		})
		adminMux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/admin/", http.StatusFound)
		})
	}
	if deps.RegisterAPI != nil {
		deps.RegisterAPI(adminMux)
	}
	if deps.DocsHandler != nil {
		docsHandler := deps.DocsHandler
		if deps.PublicRateLimiter != nil {
			docsHandler = publicRateLimitMiddleware(deps.PublicRateLimiter, deps.TrustedProxies, docsHandler)
		}
		mux.Handle("/docs", docsHandler)
		mux.Handle("/docs/", docsHandler)
		if adminMux != mux {
			adminMux.Handle("/docs", docsHandler)
			adminMux.Handle("/docs/", docsHandler)
		}
	}

	var handler http.Handler = mux
	if deps.AdminHost != "" {
		defaultPort := ":80"
		if deps.CookieSecure {
			defaultPort = ":443"
		}
		publicHost := strings.TrimSuffix(deps.PublicHost, defaultPort)
		adminHost := strings.TrimSuffix(deps.AdminHost, defaultPort)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isHealthProbe(r) {
				mux.ServeHTTP(w, r)
				return
			}
			host := strings.TrimSuffix(httpsec.EffectiveHost(r, deps.TrustedProxies), defaultPort)
			switch {
			case strings.EqualFold(host, adminHost):
				adminMux.ServeHTTP(w, r)
			case strings.EqualFold(host, publicHost):
				mux.ServeHTTP(w, r)
			default:
				http.NotFound(w, r)
			}
		})
	}
	handler = maxBodyMiddleware(maxRequestBodyBytes, handler)
	handler = canonicalPathMiddleware(handler)
	handler = deadlineMiddleware(RequestDeadline, handler)
	handler = securityHeadersMiddleware(deps.CookieSecure, handler)
	handler = requestContextAndLogMiddleware(deps.Logger, deps.Metrics, deps.TrustedProxies, handler)
	return handler
}

func requestContextAndLogMiddleware(logger *slog.Logger, metrics *telemetry.Metrics, trustedProxies []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if !safeRequestIDRegexp.MatchString(reqID) {
			reqID = uuid.NewV7().String()
		}
		clientIP := clientip.From(r, trustedProxies)
		ctx := correlation.WithRequestID(r.Context(), reqID)
		ctx = correlation.WithCorrelationID(ctx, reqID)
		ctx = correlation.WithClientIP(ctx, clientIP)
		w.Header().Set("X-Request-ID", reqID)

		start := time.Now()
		rw := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r.WithContext(ctx))

		dur := time.Since(start)
		if metrics != nil {
			metrics.ObserveHTTPRequest(r.Method, telemetry.ClassifyRoute(r.URL.Path), rw.status, dur)
		}

		if logger != nil {
			level := slog.LevelInfo
			if rw.status < http.StatusBadRequest && isHealthProbe(r) {
				level = slog.LevelDebug
			}
			logger.Log(r.Context(), level, "http_request",
				"request_id", reqID,
				"client_ip", clientIP,
				"method", r.Method,
				"path", r.URL.Path,
				"status", rw.status,
				"duration_ms", dur.Milliseconds(),
			)
		}
	})
}

func publicRateLimitMiddleware(limiter outbound.RateLimiter, trustedProxies []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dec, err := limiter.Allow(r.Context(), outbound.PolicyPublicRead, uuid.Nil(),
			outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: clientip.From(r, trustedProxies)},
		)
		if err != nil {
			http.Error(w, "service temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if !dec.Allowed {
			httpapi.SetRetryAfter(w, dec.RetryAfter)
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isHealthProbe(r *http.Request) bool {
	return r.Method == http.MethodGet && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz")
}

func securityHeadersMiddleware(hsts bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		// Cross-origin isolation (R-2): keep Identra's documents out of other sites' browsing-context
		// group and forbid no-cors embedding of its resources. CORS fetches (discovery/token from
		// SPAs) are governed by CORS headers, not CORP, so they are unaffected.
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		// img-src allows blob: so the console can preview a logo file before uploading it.
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// canonicalPathMiddleware rejects request paths that are not in canonical form (empty, dot or
// repeated-slash segments). http.ServeMux would otherwise answer them with a redirect to the
// cleaned path; Identra refuses them outright, as it does for other ambiguous encodings.
func canonicalPathMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		clean := path.Clean(p)
		if strings.HasSuffix(p, "/") && clean != "/" {
			clean += "/"
		}
		if p == "" || p[0] != '/' || clean != p {
			http.Error(w, "invalid request path", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func deadlineMiddleware(d time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), d)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func maxBodyMiddleware(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			reqLimit := limit
			if isAvatarUploadRoute(r.Method, r.URL.Path) && maxAvatarRequestBodyBytes > reqLimit {
				reqLimit = maxAvatarRequestBodyBytes
			}
			r.Body = http.MaxBytesReader(w, r.Body, reqLimit)
		}
		next.ServeHTTP(w, r)
	})
}

func isAvatarUploadRoute(method, p string) bool {
	if method == http.MethodPost && strings.HasPrefix(p, "/realms/") {
		rest := strings.TrimPrefix(p, "/realms/")
		idx := strings.IndexByte(rest, '/')
		if idx > 0 {
			sub := rest[idx:]
			return sub == "/register" || sub == "/account/avatar"
		}
		return false
	}
	if method == http.MethodPut && strings.HasPrefix(p, "/api/v1/admin/realms/") && strings.HasSuffix(p, "/avatar") {
		parts := strings.Split(strings.TrimPrefix(p, "/api/v1/admin/realms/"), "/")
		return len(parts) == 4 && parts[0] != "" && parts[1] == "users" && parts[2] != "" && parts[3] == "avatar"
	}
	return false
}

type statusResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
