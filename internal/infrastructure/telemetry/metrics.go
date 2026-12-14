package telemetry

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type metricKey struct {
	method     string
	routeGroup string
	status     string
}

type seriesCounter struct {
	count          atomic.Uint64
	durationMicros atomic.Uint64
}

// Metrics collects low-cardinality HTTP request counts and durations for Prometheus exposition.
type Metrics struct {
	mu     sync.RWMutex
	series map[metricKey]*seriesCounter
}

// NewMetrics initializes a thread-safe Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		series: make(map[metricKey]*seriesCounter),
	}
}

// ClassifyRoute maps request paths to bounded, PII-free route groups so metrics never suffer label explosion.
func ClassifyRoute(path string) string {
	switch {
	case path == "/healthz":
		return "/healthz"
	case path == "/readyz":
		return "/readyz"
	case path == "/metrics":
		return "/metrics"
	case path == "/docs" || strings.HasPrefix(path, "/docs/"):
		return "/docs/*"
	case path == "/" || path == "/admin" || strings.HasPrefix(path, "/admin/"):
		return "/admin/*"
	case strings.HasPrefix(path, "/api/v1/admin/auth/"):
		return "/api/v1/admin/auth/*"
	case strings.HasPrefix(path, "/api/v1/admin/audit-events"):
		return "/api/v1/admin/audit-events"
	case strings.HasPrefix(path, "/api/v1/admin/realms"):
		return "/api/v1/admin/realms/*"
	case strings.HasPrefix(path, "/realms/"):
		parts := strings.Split(strings.TrimPrefix(path, "/realms/"), "/")
		if len(parts) < 2 || parts[1] == "" {
			return "/realms/*"
		}
		switch parts[1] {
		case ".well-known":
			return "/realms/*/.well-known/*"
		case "oauth":
			if len(parts) >= 3 && parts[2] != "" {
				switch parts[2] {
				case "authorize", "token", "userinfo", "revoke", "introspect", "keys", "jwks", "end_session":
					return "/realms/*/oauth/" + parts[2]
				}
			}
			return "/realms/*/oauth/*"
		case "login", "register", "consent", "account", "logout", "mfa", "password-reset":
			return "/realms/*/" + parts[1]
		case "static":
			return "/realms/*/static/*"
		case "api":
			return "/realms/*/api/*"
		default:
			return "/realms/*"
		}
	default:
		return "other"
	}
}

// ObserveHTTPRequest records a single HTTP request count and duration using bounded labels.
func (m *Metrics) ObserveHTTPRequest(method, routeGroup string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	key := metricKey{
		method:     normalizeMethod(method),
		routeGroup: routeGroup,
		status:     statusClass(status),
	}

	m.mu.RLock()
	sc := m.series[key]
	m.mu.RUnlock()

	if sc == nil {
		m.mu.Lock()
		sc = m.series[key]
		if sc == nil {
			sc = &seriesCounter{}
			m.series[key] = sc
		}
		m.mu.Unlock()
	}

	sc.count.Add(1)
	if duration > 0 {
		sc.durationMicros.Add(uint64(duration.Microseconds()))
	}
}

// Handler exposes metrics in Prometheus text exposition format (v0.0.4).
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte(m.RenderPrometheus()))
	})
}

// RenderPrometheus renders all recorded series in deterministic order.
func (m *Metrics) RenderPrometheus() string {
	m.mu.RLock()
	keys := make([]metricKey, 0, len(m.series))
	vals := make(map[metricKey]struct {
		count uint64
		secs  float64
	}, len(m.series))
	for k, sc := range m.series {
		keys = append(keys, k)
		vals[k] = struct {
			count uint64
			secs  float64
		}{
			count: sc.count.Load(),
			secs:  float64(sc.durationMicros.Load()) / 1_000_000.0,
		}
	}
	m.mu.RUnlock()

	sort.Slice(keys, func(i, j int) bool {
		if keys[i].routeGroup != keys[j].routeGroup {
			return keys[i].routeGroup < keys[j].routeGroup
		}
		if keys[i].method != keys[j].method {
			return keys[i].method < keys[j].method
		}
		return keys[i].status < keys[j].status
	})

	var b strings.Builder
	b.WriteString("# HELP identra_http_requests_total Total number of HTTP requests processed.\n")
	b.WriteString("# TYPE identra_http_requests_total counter\n")
	for _, k := range keys {
		v := vals[k]
		fmt.Fprintf(&b, "identra_http_requests_total{method=%q,route=%q,status=%q} %d\n",
			k.method, k.routeGroup, k.status, v.count)
	}

	b.WriteString("# HELP identra_http_request_duration_seconds_sum Cumulative HTTP request handling duration in seconds.\n")
	b.WriteString("# TYPE identra_http_request_duration_seconds_sum counter\n")
	for _, k := range keys {
		v := vals[k]
		fmt.Fprintf(&b, "identra_http_request_duration_seconds_sum{method=%q,route=%q,status=%q} %.6f\n",
			k.method, k.routeGroup, k.status, v.secs)
	}

	b.WriteString("# HELP identra_http_request_duration_seconds_count Total HTTP requests timed.\n")
	b.WriteString("# TYPE identra_http_request_duration_seconds_count counter\n")
	for _, k := range keys {
		v := vals[k]
		fmt.Fprintf(&b, "identra_http_request_duration_seconds_count{method=%q,route=%q,status=%q} %d\n",
			k.method, k.routeGroup, k.status, v.count)
	}
	return b.String()
}

func normalizeMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return m
	default:
		return "OTHER"
	}
}

func statusClass(code int) string {
	if code < 100 || code > 599 {
		return "unknown"
	}
	return strconv.Itoa(code/100) + "xx"
}
