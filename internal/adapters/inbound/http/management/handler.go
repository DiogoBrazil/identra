// Package management implements the realm management REST API used by service accounts:
// confidential clients that obtained a token through the client_credentials grant.
//
// It is served under /realms/{slug}/api/v1/ on the public host, apart from the cookie-based
// admin API. Every request is limited to the realm in the request context (resolved from the
// URL by the OIDC handler), carries a bearer token addressed to this API, and is re-checked
// against the client's current status and permissions, so disabling a client or withdrawing a
// permission takes effect immediately.
package management

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// Token is the verified content of a service account access token.
type Token struct {
	ClientID string
	Scopes   []string
}

// TokenVerifier verifies a service account bearer token for the realm in ctx: signature, type,
// issuer, audience, validity window and that the token was issued to a client for itself.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (Token, error)
}

// Deps groups the use cases and settings of the management API.
type Deps struct {
	Verifier     TokenVerifier
	Clients      inbound.ClientUseCase
	Identity     inbound.IdentityUseCase
	Realms       inbound.RealmUseCase
	Verification inbound.VerificationUseCase
	Audit        inbound.AuditUseCase
	// Limiter, when set, caps requests per client IP and per (realm, client IP).
	Limiter        outbound.AuthRateLimiter
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
}

// Handler serves the management API.
type Handler struct {
	deps Deps
	mux  *http.ServeMux
}

// Principal is the service account authenticated for a request.
type Principal struct {
	RealmID     uuid.UUID
	ClientRefID uuid.UUID
	ClientID    string
}

// ProblemDetail implements RFC 9457 Problem Details, as the admin API does.
type ProblemDetail struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// NewHandler builds the management API handler.
func NewHandler(deps Deps) *Handler {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	h := &Handler{deps: deps, mux: http.NewServeMux()}
	h.registerUserRoutes()
	h.registerClientRoutes()
	h.registerRealmRoutes()
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusNotFound, "not_found", "Management endpoint not found")
	})
	return h
}

// ServeHTTP expects the path below /realms/{slug} (for example /api/v1/users) and the realm in
// the request context.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rc, ok := oidcentity.RealmFromContext(r.Context())
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		return
	}
	if h.deps.Limiter != nil && !h.deps.Limiter.AllowAttempt(rc.ID, clientip.From(r, h.deps.TrustedProxies), "") {
		w.Header().Set("Retry-After", "60")
		writeProblem(w, r, http.StatusTooManyRequests, "rate_limited", "Too many requests; retry later")
		return
	}
	h.mux.ServeHTTP(w, r)
}

type principalHandler func(http.ResponseWriter, *http.Request, Principal)

// requirePermission authenticates the bearer token and checks, live, that the client is active,
// keeps its service account and holds permission both in the token and in its current settings.
func (h *Handler) requirePermission(permission string, next principalHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc, _ := oidcentity.RealmFromContext(r.Context())
		raw, ok := bearerToken(r)
		if !ok {
			writeUnauthorized(w, r, "", "Bearer access token required")
			return
		}
		tok, err := h.deps.Verifier.Verify(r.Context(), raw)
		if err != nil {
			h.deps.Logger.InfoContext(r.Context(), "management token rejected", "realm_id", rc.ID, "error", err)
			writeUnauthorized(w, r, "invalid_token", "Invalid or expired access token")
			return
		}
		client, err := h.deps.Clients.GetByClientID(r.Context(), rc.ID, tok.ClientID)
		if err != nil || client.Status != cliententity.StatusActive || client.ClientType != cliententity.TypeConfidential || !client.Settings.ServiceAccountEnabled() {
			writeUnauthorized(w, r, "invalid_token", "The client is no longer authorized")
			return
		}
		p := Principal{RealmID: rc.ID, ClientRefID: client.ID, ClientID: client.ClientID}
		if !slices.Contains(tok.Scopes, permission) || !client.Settings.HasPermission(permission) {
			h.recordDenied(r, p, permission)
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+permission+`"`)
			writeProblem(w, r, http.StatusForbidden, "insufficient_scope", "Permission "+permission+" is required")
			return
		}
		next(w, r, p)
	})
}

func (h *Handler) recordDenied(r *http.Request, p Principal, permission string) {
	if h.deps.Audit == nil {
		return
	}
	_ = h.deps.Audit.Record(r.Context(), auditentity.Event{
		RealmID:      &p.RealmID,
		EventType:    "management.access_denied",
		ActorType:    auditentity.ActorClient,
		ActorID:      &p.ClientRefID,
		ResourceType: "management_api",
		ResourceID:   r.Method + " " + r.URL.Path,
		Outcome:      auditentity.OutcomeDenied,
		Metadata:     map[string]any{"permission": permission, "client_id": p.ClientID},
	})
}

func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func writeUnauthorized(w http.ResponseWriter, r *http.Request, oauthError, detail string) {
	challenge := `Bearer realm="identra-management"`
	if oauthError != "" {
		challenge += `, error="` + oauthError + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	writeProblem(w, r, http.StatusUnauthorized, "unauthorized", detail)
}

func decodeStrictJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func extractExpectedVersion(ifMatch string, bodyVersion *int) (int, bool) {
	if ifMatch != "" {
		cleaned := strings.Trim(strings.TrimPrefix(strings.TrimSpace(ifMatch), "W/"), `"`)
		if v, err := strconv.Atoi(cleaned); err == nil && v > 0 {
			return v, true
		}
		return 0, false
	}
	if bodyVersion != nil && *bodyVersion > 0 {
		return *bodyVersion, true
	}
	return 0, false
}

func formatVersionETag(version int) string {
	return `"` + strconv.Itoa(version) + `"`
}

func parseIntQuery(r *http.Request, name string, fallback int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return fallback
	}
	return v
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ProblemDetail{
		Type:     "https://identra.dev/problems/" + code,
		Title:    http.StatusText(status),
		Status:   status,
		Detail:   detail,
		Instance: r.URL.Path,
	})
}
