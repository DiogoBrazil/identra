// Package oidc implements the multi-realm OAuth 2.0 / OpenID Connect HTTP inbound adapter
// backed by zitadel/oidc/v3.
package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// MultiRealmHandler serves OAuth 2.0 / OIDC endpoints under /realms/{slug}/...
// using a single zitadel/oidc/v3 Provider whose issuer is strictly bound to
// the trusted PUBLIC_BASE_URL and resolved realm slug.
type MultiRealmHandler struct {
	publicBaseURL  string
	trustedProxies []netip.Prefix
	lookup         outbound.RealmLookup
	provider       *op.Provider
	management     http.Handler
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
	ClientKeys    httpsec.ClientKeyLookup
	Replay        outbound.ReplayStore
	DPoPNonces    outbound.DPoPNonceStore
	// EndpointLimiter, when set, enforces per-endpoint Token Bucket policies on OIDC routes
	// (IP prefix pre-auth + individualized client_id / sub post-auth).
	EndpointLimiter outbound.RateLimiter
	// TrustedProxies are the proxies whose X-Forwarded-For names the client IP.
	TrustedProxies []netip.Prefix
	// Management, when set, serves the realm management API under /realms/{slug}/api/v1/,
	// with the resolved realm in the request context.
	Management http.Handler
}

// writeRateLimited answers a throttled OIDC request in the OAuth 2.0 error format with dynamic Retry-After.
func writeRateLimited(w http.ResponseWriter, retryAfter time.Duration) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	httpapi.SetRetryAfter(w, retryAfter)
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "too many requests; retry later",
	})
}

func allowOIDCLimit(w http.ResponseWriter, req *http.Request, limiter outbound.RateLimiter, policy outbound.RateLimitPolicy, subjects ...outbound.RateLimitSubject) bool {
	if limiter == nil {
		return true
	}
	rc, _ := oidcentity.RealmFromContext(req.Context())
	dec, err := limiter.Allow(req.Context(), policy, rc.ID, subjects...)
	if err != nil {
		writePersistenceUnavailable(w)
		return false
	}
	if !dec.Allowed {
		writeRateLimited(w, dec.RetryAfter)
		return false
	}
	return true
}

func oidcPreAuthPolicy(path string) (outbound.RateLimitPolicy, bool) {
	switch path {
	case "/authorize":
		return outbound.PolicyOIDCAuthorize, true
	case "/token":
		return outbound.PolicyOIDCToken, true
	case "/introspect":
		return outbound.PolicyOIDCIntrospect, true
	case "/revoke":
		return outbound.PolicyOIDCRevoke, true
	case "/userinfo":
		return outbound.PolicyOIDCUserInfo, true
	case zoidc.DiscoveryEndpoint, "/jwks", "/logout":
		return outbound.PolicyPublicRead, true
	default:
		return "", false
	}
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
	grantStore, hasGrants := cfg.Repository.(TransactionalGrantStore)
	if !hasGrants || cfg.Tx == nil {
		return nil, errors.New("TransactionalGrantStore and TxManager are required")
	}
	if cfg.ClientKeys == nil || cfg.Replay == nil || cfg.DPoPNonces == nil {
		return nil, errors.New("ClientKeys, Replay, and DPoPNonces stores are required")
	}
	if cfg.TokenEncKey == ([32]byte{}) {
		cfg.TokenEncKey = sha256.Sum256([]byte("identra-dev-ephemeral-token-key"))
	}
	if cfg.TokenEncKeyID == "" {
		cfg.TokenEncKeyID = "identra-enc-1"
	}

	baseURL := strings.TrimRight(cfg.PublicBaseURL, "/")
	storage := NewStorage(cfg.Repository)
	assertions := httpsec.NewClientAssertionVerifier(cfg.ClientKeys)
	dpop := httpsec.NewDPoPVerifier(cfg.ClientKeys, cfg.Replay, cfg.DPoPNonces)

	opCfg := &op.Config{
		CryptoKey:                         cfg.TokenEncKey,
		CryptoKeyId:                       cfg.TokenEncKeyID,
		CodeMethodS256:                    true,
		AuthMethodPost:                    false,
		AuthMethodPrivateKeyJWT:           true,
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

	var codeExchange, refreshExchange, clientCredentials, introspect, revoke, userinfo http.Handler
	var provider *op.Provider
	opts = append(opts, op.WithHttpInterceptors(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if cfg.EndpointLimiter != nil {
				if policy, ok := oidcPreAuthPolicy(req.URL.Path); ok {
					subjects := []outbound.RateLimitSubject{
						{Dimension: outbound.DimIPPrefix, Key: clientip.From(req, cfg.TrustedProxies)},
					}
					if req.URL.Path == "/authorize" {
						if cid := strings.TrimSpace(req.URL.Query().Get("client_id")); cid != "" {
							subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: cid})
						}
					}
					if !allowOIDCLimit(w, req, cfg.EndpointLimiter, policy, subjects...) {
						return
					}
				}
			}
			if req.Method == http.MethodGet && req.URL.Path == zoidc.DiscoveryEndpoint {
				metadata := op.CreateDiscoveryConfig(req.Context(), provider, storage)
				metadata.GrantTypesSupported = []zoidc.GrantType{zoidc.GrantTypeCode, zoidc.GrantTypeRefreshToken, zoidc.GrantTypeClientCredentials}
				metadata.ResponseTypesSupported = []string{string(zoidc.ResponseTypeCode)}
				metadata.DeviceAuthorizationEndpoint = ""
				metadata.TokenEndpointAuthMethodsSupported = []zoidc.AuthMethod{zoidc.AuthMethodNone, zoidc.AuthMethodPrivateKeyJWT}
				metadata.TokenEndpointAuthSigningAlgValuesSupported = []string{"ES256"}
				metadata.IntrospectionEndpointAuthMethodsSupported = []zoidc.AuthMethod{zoidc.AuthMethodPrivateKeyJWT}
				metadata.IntrospectionEndpointAuthSigningAlgValuesSupported = []string{"ES256"}
				metadata.RevocationEndpointAuthMethodsSupported = []zoidc.AuthMethod{zoidc.AuthMethodNone, zoidc.AuthMethodPrivateKeyJWT}
				metadata.RevocationEndpointAuthSigningAlgValuesSupported = []string{"ES256"}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(struct {
					zoidc.DiscoveryConfiguration
					DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported"`
				}{DiscoveryConfiguration: *metadata, DPoPSigningAlgValuesSupported: []string{"ES256"}})
				return
			}
			if req.URL.Path == "/logout" {
				if !logoutConfirmed(w, req) {
					return
				}
				lw, lr := withLogoutState(w, req, cfg.CookieSecure)
				next.ServeHTTP(lw, lr)
				return
			}
			if req.URL.Path == "/introspect" {
				introspect.ServeHTTP(w, req)
				return
			}
			if req.URL.Path == "/revoke" {
				revoke.ServeHTTP(w, req)
				return
			}
			if req.URL.Path == "/userinfo" {
				userinfo.ServeHTTP(w, req)
				return
			}
			if req.URL.Path == "/authorize" {
				if httpsec.TargetErrorFromContext(req.Context()) != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"error":             "invalid_request",
						"error_description": "invalid request target",
					})
					return
				}
				var dpopJKT string
				if req.Method == http.MethodPost {
					_ = req.ParseForm()
					vals := req.PostForm["dpop_jkt"]
					if len(vals) == 1 {
						dpopJKT = vals[0]
					} else if len(vals) > 1 {
						dpopJKT = "invalid"
					}
				} else {
					vals := req.URL.Query()["dpop_jkt"]
					if len(vals) == 1 {
						dpopJKT = vals[0]
					} else if len(vals) > 1 {
						dpopJKT = "invalid"
					}
				}
				if dpopJKT != "" {
					req = req.WithContext(oidcentity.WithDPoPJKT(req.Context(), dpopJKT))
				}
				// Bind the pending authorization request to this browser: set a per-request
				// opaque cookie and persist only its SHA-256. The browser that later completes
				// login/consent must present the same cookie, defeating code injection / login CSRF.
				if rc, ok := oidcentity.RealmFromContext(req.Context()); ok && rc.Slug != "" {
					nonce := make([]byte, 32)
					if _, err := rand.Read(nonce); err == nil {
						sum := sha256.Sum256(nonce)
						req = req.WithContext(oidcentity.WithLoginBinding(req.Context(), sum[:]))
						http.SetCookie(w, &http.Cookie{
							Name:     sessioncookie.LoginBindingCookieName,
							Value:    base64.RawURLEncoding.EncodeToString(nonce),
							Path:     "/realms/" + rc.Slug,
							HttpOnly: true,
							Secure:   cfg.CookieSecure,
							SameSite: http.SameSiteLaxMode,
							MaxAge:   int((10 * time.Minute).Seconds()),
						})
					}
				}
				next.ServeHTTP(w, req)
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
				form, err := httpsec.ParseStrictOAuthForm(req,
					"grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type",
					"code", "redirect_uri", "code_verifier", "refresh_token", "scope",
				)
				if err != nil {
					op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("%s", err.Error()), nil)
					return
				}
				reqWithForm := req.WithContext(withParsedTokenForm(req.Context(), form))
				switch zoidc.GrantType(form.Get("grant_type")) {
				case zoidc.GrantTypeCode:
					codeExchange.ServeHTTP(w, reqWithForm)
					return
				case zoidc.GrantTypeRefreshToken:
					refreshExchange.ServeHTTP(w, reqWithForm)
					return
				case zoidc.GrantTypeClientCredentials:
					clientCredentials.ServeHTTP(w, reqWithForm)
					return
				case "":
					op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("grant_type is required"), nil)
					return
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
	clientCredentials = clientCredentialsHandler(provider, assertions, dpop, cfg.EndpointLimiter)
	codeExchange = codeExchangeHandler(provider, grantStore, cfg.Tx, assertions, dpop, cfg.EndpointLimiter)
	refreshExchange = refreshExchangeHandler(provider, grantStore, cfg.Tx, assertions, dpop, cfg.EndpointLimiter)
	introspect = introspectHandler(provider, assertions, cfg.EndpointLimiter)
	revoke = revokeHandler(provider, assertions, cfg.EndpointLimiter)
	userinfo = userinfoHandler(provider, cfg.Repository, dpop, cfg.EndpointLimiter)

	return &MultiRealmHandler{
		publicBaseURL:  baseURL,
		trustedProxies: cfg.TrustedProxies,
		lookup:         cfg.Lookup,
		provider:       provider,
		management:     cfg.Management,
	}, nil
}

// Provider exposes the underlying *op.Provider for AuthCallbackURL construction in login flows.
func (h *MultiRealmHandler) Provider() *op.Provider {
	return h.provider
}

// ServeHTTP resolves /realms/{slug}/... into a trusted RealmContext and strips the prefix
// before delegating to the zitadel/oidc/v3 Provider router.
func (h *MultiRealmHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := httpsec.ValidatePathSafety(r); err != nil {
		writeOIDCInvalidRequest(w, "ambiguous or malformed request path")
		return
	}
	target, targetErr := httpsec.ExtractPublicTarget(r, h.publicBaseURL, h.trustedProxies)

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
	ctx = oidcentity.WithRequestTarget(ctx, target)
	ctx = httpsec.WithTargetError(ctx, targetErr)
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

func writeOIDCInvalidRequest(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "invalid_request",
		"error_description": msg,
	})
}
