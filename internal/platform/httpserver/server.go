package httpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/platform/telemetry"
)

const maxRequestBodyBytes int64 = 1 << 20 // 1 MiB

var safeRequestIDRegexp = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Dependencies groups HTTP handlers and readiness probes for the Identra server.
type Dependencies struct {
	Logger         *slog.Logger
	Metrics        *telemetry.Metrics
	CookieSecure   bool
	ReadyCheck     func(ctx context.Context) error
	OIDCHandler    http.Handler
	AdminUIHandler http.Handler
	RegisterAPI    func(mux *http.ServeMux)
	PublicHost     string
	AdminHost      string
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

	var handler http.Handler = mux
	if deps.AdminHost != "" {
		defaultPort := ":80"
		if deps.CookieSecure {
			defaultPort = ":443"
		}
		publicHost := strings.TrimSuffix(deps.PublicHost, defaultPort)
		adminHost := strings.TrimSuffix(deps.AdminHost, defaultPort)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Internal probes use the listener address. All other requests must
			// use the configured host as supplied by the TLS ingress.
			if isHealthProbe(r) {
				mux.ServeHTTP(w, r)
				return
			}
			host := strings.TrimSuffix(r.Host, defaultPort)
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
	handler = securityHeadersMiddleware(deps.CookieSecure, handler)
	handler = requestContextAndLogMiddleware(deps.Logger, deps.Metrics, handler)
	return handler
}

// NewServer creates an *http.Server configured with hardened timeouts.
func NewServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

func requestContextAndLogMiddleware(logger *slog.Logger, metrics *telemetry.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if !safeRequestIDRegexp.MatchString(reqID) {
			reqID = uuid.NewString()
		}
		ctx := telemetry.WithRequestID(r.Context(), reqID)
		ctx = telemetry.WithCorrelationID(ctx, reqID)
		w.Header().Set("X-Request-ID", reqID)

		start := time.Now()
		rw := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r.WithContext(ctx))

		dur := time.Since(start)
		if metrics != nil {
			metrics.ObserveHTTPRequest(r.Method, telemetry.ClassifyRoute(r.URL.Path), rw.status, dur)
		}

		if logger != nil {
			// Successful health probes run every few seconds (container healthchecks,
			// orchestrators); keep them at debug so they do not drown real traffic.
			level := slog.LevelInfo
			if rw.status < http.StatusBadRequest && isHealthProbe(r) {
				level = slog.LevelDebug
			}
			logger.Log(r.Context(), level, "http_request",
				"request_id", reqID,
				"method", r.Method,
				"path", r.URL.Path,
				"status", rw.status,
				"duration_ms", dur.Milliseconds(),
			)
		}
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
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func maxBodyMiddleware(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

type statusResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
