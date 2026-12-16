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

type rlDecisionKey struct {
	policy    string
	outcome   string
	dimension string
	store     string
}

type rlDurationKey struct {
	policy string
	store  string
}

type rlStoreErrKey struct {
	store  string
	action string
}

// Metrics collects low-cardinality HTTP and rate-limiting counts, durations, and gauges for Prometheus exposition.
type Metrics struct {
	mu              sync.RWMutex
	series          map[metricKey]*seriesCounter
	rlDecisions     map[rlDecisionKey]*atomic.Uint64
	rlDurations     map[rlDurationKey]*seriesCounter
	rlActiveBuckets map[string]*atomic.Int64
	rlEvictions     map[string]*atomic.Uint64
	rlStoreErrors   map[rlStoreErrKey]*atomic.Uint64
}

// NewMetrics initializes a thread-safe Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		series:          make(map[metricKey]*seriesCounter),
		rlDecisions:     make(map[rlDecisionKey]*atomic.Uint64),
		rlDurations:     make(map[rlDurationKey]*seriesCounter),
		rlActiveBuckets: make(map[string]*atomic.Int64),
		rlEvictions:     make(map[string]*atomic.Uint64),
		rlStoreErrors:   make(map[rlStoreErrKey]*atomic.Uint64),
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

// ObserveRateLimitDecision records a rate-limit evaluation outcome and duration using bounded labels.
func (m *Metrics) ObserveRateLimitDecision(policy string, allowed bool, dimension, store string, duration time.Duration) {
	if m == nil {
		return
	}
	outcome := "allowed"
	if !allowed {
		outcome = "denied"
	}
	dk := rlDecisionKey{policy: policy, outcome: outcome, dimension: dimension, store: store}
	m.mu.RLock()
	ctr := m.rlDecisions[dk]
	m.mu.RUnlock()
	if ctr == nil {
		m.mu.Lock()
		ctr = m.rlDecisions[dk]
		if ctr == nil {
			ctr = &atomic.Uint64{}
			m.rlDecisions[dk] = ctr
		}
		m.mu.Unlock()
	}
	ctr.Add(1)

	durKey := rlDurationKey{policy: policy, store: store}
	m.mu.RLock()
	sc := m.rlDurations[durKey]
	m.mu.RUnlock()
	if sc == nil {
		m.mu.Lock()
		sc = m.rlDurations[durKey]
		if sc == nil {
			sc = &seriesCounter{}
			m.rlDurations[durKey] = sc
		}
		m.mu.Unlock()
	}
	sc.count.Add(1)
	if duration > 0 {
		sc.durationMicros.Add(uint64(duration.Microseconds()))
	}
}

// ObserveRateLimitActiveBuckets sets the current active bucket gauge for store.
func (m *Metrics) ObserveRateLimitActiveBuckets(store string, count int64) {
	if m == nil {
		return
	}
	m.mu.RLock()
	g := m.rlActiveBuckets[store]
	m.mu.RUnlock()
	if g == nil {
		m.mu.Lock()
		g = m.rlActiveBuckets[store]
		if g == nil {
			g = &atomic.Int64{}
			m.rlActiveBuckets[store] = g
		}
		m.mu.Unlock()
	}
	g.Store(count)
}

// ObserveRateLimitEvictions increments the eviction counter for reason.
func (m *Metrics) ObserveRateLimitEvictions(reason string, count int64) {
	if m == nil || count <= 0 {
		return
	}
	m.mu.RLock()
	c := m.rlEvictions[reason]
	m.mu.RUnlock()
	if c == nil {
		m.mu.Lock()
		c = m.rlEvictions[reason]
		if c == nil {
			c = &atomic.Uint64{}
			m.rlEvictions[reason] = c
		}
		m.mu.Unlock()
	}
	c.Add(uint64(count))
}

// ObserveRateLimitStoreError increments the store error counter for (store, action).
func (m *Metrics) ObserveRateLimitStoreError(store, action string) {
	if m == nil {
		return
	}
	k := rlStoreErrKey{store: store, action: action}
	m.mu.RLock()
	c := m.rlStoreErrors[k]
	m.mu.RUnlock()
	if c == nil {
		m.mu.Lock()
		c = m.rlStoreErrors[k]
		if c == nil {
			c = &atomic.Uint64{}
			m.rlStoreErrors[k] = c
		}
		m.mu.Unlock()
	}
	c.Add(1)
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

	m.renderRateLimitPrometheus(&b)
	return b.String()
}

func (m *Metrics) renderRateLimitPrometheus(b *strings.Builder) {
	m.mu.RLock()
	decKeys := make([]rlDecisionKey, 0, len(m.rlDecisions))
	decVals := make(map[rlDecisionKey]uint64, len(m.rlDecisions))
	for k, c := range m.rlDecisions {
		decKeys = append(decKeys, k)
		decVals[k] = c.Load()
	}
	durKeys := make([]rlDurationKey, 0, len(m.rlDurations))
	durVals := make(map[rlDurationKey]struct {
		count uint64
		secs  float64
	}, len(m.rlDurations))
	for k, sc := range m.rlDurations {
		durKeys = append(durKeys, k)
		durVals[k] = struct {
			count uint64
			secs  float64
		}{count: sc.count.Load(), secs: float64(sc.durationMicros.Load()) / 1_000_000.0}
	}
	bucketStores := make([]string, 0, len(m.rlActiveBuckets))
	bucketVals := make(map[string]int64, len(m.rlActiveBuckets))
	for s, g := range m.rlActiveBuckets {
		bucketStores = append(bucketStores, s)
		bucketVals[s] = g.Load()
	}
	evictReasons := make([]string, 0, len(m.rlEvictions))
	evictVals := make(map[string]uint64, len(m.rlEvictions))
	for r, c := range m.rlEvictions {
		evictReasons = append(evictReasons, r)
		evictVals[r] = c.Load()
	}
	errKeys := make([]rlStoreErrKey, 0, len(m.rlStoreErrors))
	errVals := make(map[rlStoreErrKey]uint64, len(m.rlStoreErrors))
	for k, c := range m.rlStoreErrors {
		errKeys = append(errKeys, k)
		errVals[k] = c.Load()
	}
	m.mu.RUnlock()

	if len(decKeys) > 0 {
		sort.Slice(decKeys, func(i, j int) bool {
			if decKeys[i].policy != decKeys[j].policy {
				return decKeys[i].policy < decKeys[j].policy
			}
			if decKeys[i].outcome != decKeys[j].outcome {
				return decKeys[i].outcome < decKeys[j].outcome
			}
			if decKeys[i].dimension != decKeys[j].dimension {
				return decKeys[i].dimension < decKeys[j].dimension
			}
			return decKeys[i].store < decKeys[j].store
		})
		b.WriteString("# HELP identra_ratelimit_decisions_total Total rate limit evaluations by policy, outcome, dimension, and store.\n")
		b.WriteString("# TYPE identra_ratelimit_decisions_total counter\n")
		for _, k := range decKeys {
			fmt.Fprintf(b, "identra_ratelimit_decisions_total{policy=%q,outcome=%q,dimension=%q,store=%q} %d\n",
				k.policy, k.outcome, k.dimension, k.store, decVals[k])
		}
	}
	if len(durKeys) > 0 {
		sort.Slice(durKeys, func(i, j int) bool {
			if durKeys[i].policy != durKeys[j].policy {
				return durKeys[i].policy < durKeys[j].policy
			}
			return durKeys[i].store < durKeys[j].store
		})
		b.WriteString("# HELP identra_ratelimit_duration_seconds_sum Cumulative rate limit evaluation duration in seconds.\n")
		b.WriteString("# TYPE identra_ratelimit_duration_seconds_sum counter\n")
		for _, k := range durKeys {
			fmt.Fprintf(b, "identra_ratelimit_duration_seconds_sum{policy=%q,store=%q} %.6f\n",
				k.policy, k.store, durVals[k].secs)
		}
		b.WriteString("# HELP identra_ratelimit_duration_seconds_count Total rate limit evaluations timed.\n")
		b.WriteString("# TYPE identra_ratelimit_duration_seconds_count counter\n")
		for _, k := range durKeys {
			fmt.Fprintf(b, "identra_ratelimit_duration_seconds_count{policy=%q,store=%q} %d\n",
				k.policy, k.store, durVals[k].count)
		}
	}
	if len(bucketStores) > 0 {
		sort.Strings(bucketStores)
		b.WriteString("# HELP identra_ratelimit_active_buckets Current number of live rate-limit buckets.\n")
		b.WriteString("# TYPE identra_ratelimit_active_buckets gauge\n")
		for _, s := range bucketStores {
			fmt.Fprintf(b, "identra_ratelimit_active_buckets{store=%q} %d\n", s, bucketVals[s])
		}
	}
	if len(evictReasons) > 0 {
		sort.Strings(evictReasons)
		b.WriteString("# HELP identra_ratelimit_evictions_total Total in-memory rate-limit bucket evictions by reason.\n")
		b.WriteString("# TYPE identra_ratelimit_evictions_total counter\n")
		for _, r := range evictReasons {
			fmt.Fprintf(b, "identra_ratelimit_evictions_total{reason=%q} %d\n", r, evictVals[r])
		}
	}
	if len(errKeys) > 0 {
		sort.Slice(errKeys, func(i, j int) bool {
			if errKeys[i].store != errKeys[j].store {
				return errKeys[i].store < errKeys[j].store
			}
			return errKeys[i].action < errKeys[j].action
		})
		b.WriteString("# HELP identra_ratelimit_store_errors_total Total rate-limit store errors by store and action.\n")
		b.WriteString("# TYPE identra_ratelimit_store_errors_total counter\n")
		for _, k := range errKeys {
			fmt.Fprintf(b, "identra_ratelimit_store_errors_total{store=%q,action=%q} %d\n",
				k.store, k.action, errVals[k])
		}
	}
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
	if code == http.StatusTooManyRequests {
		return "429"
	}
	if code < 100 || code > 599 {
		return "unknown"
	}
	return strconv.Itoa(code/100) + "xx"
}
