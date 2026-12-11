// Package oidc implements the multi-realm OAuth 2.0 / OpenID Connect HTTP inbound adapter
// backed by zitadel/oidc/v3.
package oidc

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// MultiRealmHandler serves OAuth 2.0 / OIDC endpoints under /realms/{slug}/...
// using a single zitadel/oidc/v3 Provider whose issuer is strictly bound to
// the trusted PUBLIC_BASE_URL and resolved realm slug.
type MultiRealmHandler struct {
	publicBaseURL string
	lookup        outbound.RealmLookup
	provider      *op.Provider
	management    http.Handler
}

// ProviderConfig holds initialization parameters for MultiRealmHandler.
type ProviderConfig struct {
	PublicBaseURL string
	AllowInsecure bool
	TokenEncKey   [32]byte
	TokenEncKeyID string
	CookieSecure  bool
	Lookup        outbound.RealmLookup
	Repository    RealmRepository
	Tx            outbound.TxManager
	// EndpointLimiter, when set, caps requests per client IP to the back-channel endpoints that
	// authenticate clients and look up tokens (/token, /introspect).
	EndpointLimiter outbound.AuthRateLimiter
	// TrustedProxies are the proxies whose X-Forwarded-For names the client IP.
	TrustedProxies []netip.Prefix
	// Management, when set, serves the realm management API under /realms/{slug}/api/v1/,
	// with the resolved realm in the request context.
	Management http.Handler
}

// rateLimitedEndpoints are the paths the EndpointLimiter applies to.
var rateLimitedEndpoints = map[string]bool{"/token": true, "/introspect": true}

// writeRateLimited answers a throttled back-channel request in the OAuth 2.0 error format.
func writeRateLimited(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "60")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "too many requests; retry later",
	})
}

// NewMultiRealmHandler constructs a multi-realm OIDC handler backed by zitadel/oidc/v3.
func NewMultiRealmHandler(cfg ProviderConfig) (*MultiRealmHandler, error) {
	if cfg.PublicBaseURL == "" {
		return nil, errors.New("PublicBaseURL is required")
	}
	if cfg.Lookup == nil {
		return nil, errors.New("RealmLookup is required")
	}
	if cfg.Repository == nil {
		return nil, errors.New("RealmRepository is required")
	}
	if cfg.TokenEncKey == ([32]byte{}) {
		cfg.TokenEncKey = sha256.Sum256([]byte("identra-dev-ephemeral-token-key"))
	}
	if cfg.TokenEncKeyID == "" {
		cfg.TokenEncKeyID = "identra-enc-1"
	}

	baseURL := strings.TrimRight(cfg.PublicBaseURL, "/")
	storage := NewStorage(cfg.Repository)

	opCfg := &op.Config{
		CryptoKey:                         cfg.TokenEncKey,
		CryptoKeyId:                       cfg.TokenEncKeyID,
		CodeMethodS256:                    true,
		AuthMethodPost:                    false,
		AuthMethodPrivateKeyJWT:           false,
		GrantTypeRefreshToken:             true,
		RequestObjectSupported:            false,
		SupportedUILocales:                []language.Tag{language.MustParse("pt-BR"), language.English},
		BackChannelLogoutSupported:        true,
		BackChannelLogoutSessionSupported: true,
	}

	opts := []op.Option{
		op.WithCustomEndpoints(
			op.NewEndpoint("authorize"),
			op.NewEndpoint("token"),
			op.NewEndpoint("userinfo"),
			op.NewEndpoint("revoke"),
			op.NewEndpoint("logout"),
			op.NewEndpoint("jwks"),
		),
		op.WithCustomIntrospectionEndpoint(op.NewEndpoint("introspect")),
		op.WithCORSOptions(corsOptions(cfg.Repository)),
	}
	if cfg.AllowInsecure {
		opts = append(opts, op.WithAllowInsecure())
	}

	grantStore, hasGrants := cfg.Repository.(TransactionalGrantStore)
	transactional := hasGrants && cfg.Tx != nil
	var codeExchange, refreshExchange, clientCredentials http.Handler
	var provider *op.Provider
	opts = append(opts, op.WithHttpInterceptors(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method == http.MethodGet && req.URL.Path == zoidc.DiscoveryEndpoint {
				metadata := op.CreateDiscoveryConfig(req.Context(), provider, storage)
				metadata.GrantTypesSupported = []zoidc.GrantType{zoidc.GrantTypeCode, zoidc.GrantTypeRefreshToken, zoidc.GrantTypeClientCredentials}
				metadata.ResponseTypesSupported = []string{string(zoidc.ResponseTypeCode)}
				metadata.DeviceAuthorizationEndpoint = ""
				op.Discover(w, metadata)
				return
			}
			if cfg.EndpointLimiter != nil && rateLimitedEndpoints[req.URL.Path] {
				rc, _ := oidcentity.RealmFromContext(req.Context())
				if !cfg.EndpointLimiter.AllowAttempt(rc.ID, clientip.From(req, cfg.TrustedProxies), "") {
					writeRateLimited(w)
					return
				}
			}
			if req.URL.Path == "/logout" {
				if !logoutConfirmed(w, req) {
					return
				}
				lw, lr := withLogoutState(w, req, cfg.CookieSecure)
				next.ServeHTTP(lw, lr)
				return
			}
			if req.URL.Path == "/token" {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				if req.Method != http.MethodPost {
					w.Header().Set("Allow", http.MethodPost)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if req.URL.RawQuery != "" || req.ParseForm() != nil {
					op.RequestError(w, req, zoidc.ErrInvalidRequest(), nil)
					return
				}
				switch zoidc.GrantType(req.Form.Get("grant_type")) {
				case zoidc.GrantTypeCode:
					if transactional {
						codeExchange.ServeHTTP(w, req)
						return
					}
				case zoidc.GrantTypeRefreshToken:
					if transactional {
						refreshExchange.ServeHTTP(w, req)
						return
					}
				case zoidc.GrantTypeClientCredentials:
					clientCredentials.ServeHTTP(w, req)
					return
				case "":
				default:
					op.RequestError(w, req, zoidc.ErrUnsupportedGrantType(), nil)
					return
				}
			}
			next.ServeHTTP(w, req)
		})
	}))

	issuerFn := func(insecure bool) (op.IssuerFromRequest, error) {
		if err := op.ValidateIssuer(baseURL+"/realms/validation", insecure); err != nil {
			return nil, fmt.Errorf("validate base issuer: %w", err)
		}
		return func(r *http.Request) string {
			rc, ok := oidcentity.RealmFromContext(r.Context())
			if !ok {
				return ""
			}
			return rc.Issuer
		}, nil
	}

	var err error
	provider, err = op.NewProvider(opCfg, storage, issuerFn, opts...)
	if err != nil {
		return nil, fmt.Errorf("create zitadel oidc provider: %w", err)
	}
	clientCredentials = clientCredentialsHandler(provider)
	if transactional {
		codeExchange = codeExchangeHandler(provider, grantStore, cfg.Tx)
		refreshExchange = refreshExchangeHandler(provider, grantStore, cfg.Tx)
	}

	return &MultiRealmHandler{
		publicBaseURL: baseURL,
		lookup:        cfg.Lookup,
		provider:      provider,
		management:    cfg.Management,
	}, nil
}

// Provider exposes the underlying *op.Provider for AuthCallbackURL construction in login flows.
func (h *MultiRealmHandler) Provider() *op.Provider {
	return h.provider
}

// ServeHTTP resolves /realms/{slug}/... into a trusted RealmContext and strips the prefix
// before delegating to the zitadel/oidc/v3 Provider router.
func (h *MultiRealmHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	slug, rest, ok := splitRealmPath(r.URL.Path)
	if !ok {
		writeOIDCNotFound(w, "realm endpoint not found")
		return
	}

	realm, err := h.lookup.GetActiveBySlug(r.Context(), slug)
	if err != nil {
		writeOIDCNotFound(w, "realm not found or disabled")
		return
	}

	rc := oidcentity.RealmContext{
		ID:     realm.ID,
		Slug:   realm.Slug,
		Issuer: h.publicBaseURL + "/realms/" + realm.Slug,
	}
	ctx := oidcentity.WithRealmContext(r.Context(), rc)
	r2 := r.Clone(ctx)
	r2.URL.Path = rest
	if r2.URL.RawPath != "" {
		r2.URL.RawPath = rest
	}
	if h.management != nil && isManagementPath(rest) {
		h.management.ServeHTTP(w, r2)
		return
	}
	h.provider.ServeHTTP(w, r2)
}

// isManagementPath reports whether rest, the path below /realms/{slug}, belongs to the management API.
func isManagementPath(rest string) bool {
	return rest == oidcentity.ManagementAPIPath || strings.HasPrefix(rest, oidcentity.ManagementAPIPath+"/")
}

func splitRealmPath(path string) (slug, rest string, ok bool) {
	if !strings.HasPrefix(path, "/realms/") {
		return "", "", false
	}
	trimmed := strings.TrimPrefix(path, "/realms/")
	idx := strings.IndexByte(trimmed, '/')
	if idx <= 0 {
		return "", "", false
	}
	slug = trimmed[:idx]
	rest = trimmed[idx:]
	if slug == "" || slug == "." || slug == ".." || strings.Contains(slug, "\\") {
		return "", "", false
	}
	return slug, rest, true
}

func writeOIDCNotFound(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "invalid_request",
		"error_description": msg,
	})
}
