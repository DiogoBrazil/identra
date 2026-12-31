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
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// Token is the verified content of a service account access token.
type Token struct {
	ClientID string
	Scopes   []string
	DPoPJKT  string
}

// TokenVerifier verifies a service account DPoP access token for the realm in ctx: signature, type,
// issuer, audience, cnf.jkt, validity window and that the token was issued to a client for itself.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (Token, error)
}

// SessionRevoker ends every session of a user and the grants issued from them.
type SessionRevoker interface {
	RevokeAllSessions(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, actorType string, actorID *uuid.UUID) error
}

// Deps groups the use cases and settings of the management API.
type Deps struct {
	Signatures   *httpsec.MessageSignatureVerifier
	Verifier     TokenVerifier
	DPoPVerifier *httpsec.DPoPVerifier
	Tx           outbound.TxManager
	Idempotency  outbound.IdempotencyStore
	Clients      inbound.ClientUseCase
	Identity     inbound.IdentityUseCase
	UserAvatars  inbound.UserAvatarUseCase
	Realms       inbound.RealmUseCase
	Verification inbound.VerificationUseCase
	Recovery     inbound.PasswordResetIssuer
	Sessions     SessionRevoker
	Audit        inbound.AuditUseCase
	// Limiter, when set, enforces read/write Token Bucket policies per IP prefix (pre-auth)
	// and per authenticated service-account client_id (post-auth).
	Limiter        outbound.RateLimiter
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

// NewHandler builds the management API handler.
func NewHandler(deps Deps) *Handler {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.UserAvatars == nil {
		if ua, ok := deps.Identity.(inbound.UserAvatarUseCase); ok {
			deps.UserAvatars = ua
		}
	}
	h := &Handler{deps: deps, mux: http.NewServeMux()}
	h.registerUserRoutes()
	h.registerClientRoutes()
	h.registerRealmRoutes()
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		httpapi.WriteProblem(w, r, http.StatusNotFound, "not_found", "Management endpoint not found")
	})
	return h
}

func managementPolicy(method string) outbound.RateLimitPolicy {
	if method == http.MethodGet || method == http.MethodHead {
		return outbound.PolicyManagementRead
	}
	return outbound.PolicyManagementWrite
}

// ServeHTTP expects the path below /realms/{slug} (for example /api/v1/users) and the realm in
// the request context.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rc, ok := oidcentity.RealmFromContext(r.Context())
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		return
	}
	if h.deps.Limiter != nil {
		dec, err := h.deps.Limiter.Allow(r.Context(), managementPolicy(r.Method), rc.ID,
			outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: clientip.From(r, h.deps.TrustedProxies)},
		)
		if err != nil {
			httpapi.WriteRateLimitUnavailable(w, r)
			return
		}
		if !dec.Allowed {
			httpapi.WriteRateLimited(w, r, dec.RetryAfter, "Too many requests; retry later")
			return
		}
	}
	h.mux.ServeHTTP(w, r)
}

type principalHandler func(http.ResponseWriter, *http.Request, Principal)

// requirePermission authenticates the bearer token and checks, live, that the client is active,
// keeps its service account and holds permission both in the token and in its current settings.
func (h *Handler) requirePermission(permission string, next principalHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc, _ := oidcentity.RealmFromContext(r.Context())
		if httpsec.TargetErrorFromContext(r.Context()) != nil {
			writeUnauthorized(w, r, "invalid_request", "Invalid request target")
			return
		}
		raw, err := httpsec.ParseDPoPAuthorizationHeader(r)
		if err != nil {
			writeUnauthorized(w, r, "", "Authorization: DPoP access token required")
			return
		}
		tok, err := h.deps.Verifier.Verify(r.Context(), raw)
		if err != nil {
			h.deps.Logger.InfoContext(r.Context(), "management token rejected", "realm_id", rc.ID, "error", err)
			writeUnauthorized(w, r, "invalid_token", "Invalid or expired access token")
			return
		}
		if httpsec.ValidateDPoPJKT(tok.DPoPJKT) != nil {
			writeUnauthorized(w, r, "invalid_token", "Access token missing DPoP binding")
			return
		}
		if h.deps.DPoPVerifier == nil {
			httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "Security verifier not configured")
			return
		}
		target, ok := oidcentity.RequestTargetFromContext(r.Context())
		if !ok {
			writeUnauthorized(w, r, "invalid_request", "Missing canonical request target")
			return
		}
		if _, err := h.deps.DPoPVerifier.Verify(r.Context(), httpsec.DPoPVerifyInput{
			RealmID:              rc.ID,
			Request:              r,
			Target:               target,
			Purpose:              oidcentity.ReplayPurposeDPoPManagement,
			AccessToken:          raw,
			ExpectedJKT:          tok.DPoPJKT,
			RequireATH:           true,
			RejectRegisteredKeys: true,
		}); err != nil {
			if errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
				httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "Security persistence unavailable")
				return
			}
			h.deps.Logger.InfoContext(r.Context(), "management DPoP proof rejected", "realm_id", rc.ID, "error", err)
			writeUnauthorized(w, r, "invalid_dpop_proof", "Invalid DPoP proof")
			return
		}
		if err := h.deps.Signatures.Verify(r, target, rc.ID, tok.ClientID); err != nil {
			if errors.Is(err, httpsec.ErrInvalidMessageSignature) {
				writeUnauthorized(w, r, "invalid_request", "Valid HTTP message signature required")
				return
			}
			httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "Security verification unavailable")
			return
		}
		client, err := h.deps.Clients.GetByClientID(r.Context(), rc.ID, tok.ClientID)
		if err != nil || !client.IsServiceAccount() {
			writeUnauthorized(w, r, "invalid_token", "The client is no longer authorized")
			return
		}
		if h.deps.Limiter != nil {
			dec, rlErr := h.deps.Limiter.Allow(r.Context(), managementPolicy(r.Method), rc.ID,
				outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: client.ClientID},
			)
			if rlErr != nil {
				httpapi.WriteRateLimitUnavailable(w, r)
				return
			}
			if !dec.Allowed {
				httpapi.WriteRateLimited(w, r, dec.RetryAfter, "Too many requests for client; retry later")
				return
			}
		}
		p := Principal{RealmID: rc.ID, ClientRefID: client.ID, ClientID: client.ClientID}
		if !slices.Contains(tok.Scopes, permission) || !client.Settings.HasPermission(permission) {
			h.recordDenied(r, p, permission)
			w.Header().Set("WWW-Authenticate", `DPoP error="insufficient_scope", scope="`+permission+`", algs="ES256"`)
			httpapi.WriteProblem(w, r, http.StatusForbidden, "insufficient_scope", "Permission "+permission+" is required")
			return
		}
		if isIdempotentCreation(r) {
			h.serveIdempotentCreate(w, r, p, next)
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

func writeUnauthorized(w http.ResponseWriter, r *http.Request, oauthError, detail string) {
	challenge := `DPoP realm="identra-management", algs="ES256"`
	if oauthError != "" {
		challenge = `DPoP realm="identra-management", error="` + oauthError + `", algs="ES256"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	httpapi.WriteProblem(w, r, http.StatusUnauthorized, "unauthorized", detail)
}
