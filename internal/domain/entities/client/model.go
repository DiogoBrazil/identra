package client

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// ClientType defines whether the OAuth client holds confidential credentials.
type ClientType string

const (
	TypePublic       ClientType = "public"
	TypeConfidential ClientType = "confidential"
)

// Status represents client lifecycle state.
type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

var (
	clientIDRegexp = regexp.MustCompile(`^[A-Za-z0-9._-]{3,128}$`)
	claimNameRegex = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

	scopeRegexp = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

	reservedClaims = []string{
		"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp",
		"auth_time", "acr", "amr", "sid", "jti", "at_hash", "c_hash",
		"scope", "client_id", "typ", "cnf", "act", "may_act", "events",
		"s_hash", "sub_jwk", "token_type",
	}

	ErrClientNotFound      = errors.New("client not found")
	ErrClientConflict      = errors.New("client version conflict or duplicate client_id")
	ErrInvalidClientConfig = errors.New("invalid client configuration")
	ErrReservedClaim       = errors.New("target claim is reserved by OIDC/JWT specifications")
	ErrInvalidRedirectURI  = errors.New("invalid redirect_uri")
)

// Token destinations a claim mapping can target.
const (
	DestinationAccessToken = "access_token"
	DestinationIDToken     = "id_token"
	DestinationUserInfo    = "userinfo"
)

// Access token formats.
const (
	AccessTokenFormatJWT    = "jwt"
	AccessTokenFormatOpaque = "opaque"
)

const maxClaimMappings = 32

// ClaimMapping explicitly maps a dynamic realm user attribute to a custom claim when RequiredScope is granted.
type ClaimMapping struct {
	SourceAttribute string `json:"source_attribute"`
	TargetClaim     string `json:"target_claim"`
	RequiredScope   string `json:"required_scope"`
	// Destinations lists where the claim is emitted. Empty keeps the legacy behaviour (ID token and UserInfo).
	Destinations []string `json:"destinations,omitempty"`
}

// EffectiveDestinations returns the destinations the mapping applies to.
func (m ClaimMapping) EffectiveDestinations() []string {
	if len(m.Destinations) == 0 {
		return []string{DestinationIDToken, DestinationUserInfo}
	}
	return m.Destinations
}

// Settings holds per-client token lifetimes, formats, consent, and explicit claim mappings.
type Settings struct {
	AccessTokenTTLSeconds  int  `json:"access_token_ttl_seconds"`
	IDTokenTTLSeconds      int  `json:"id_token_ttl_seconds"`
	RefreshTokenTTLSeconds int  `json:"refresh_token_ttl_seconds"`
	RequireConsent         bool `json:"require_consent"`
	// AccessTokenFormat is "jwt" (default, validated locally by resource servers) or
	// "opaque" (reference token, validated through introspection, revoked immediately).
	AccessTokenFormat string `json:"access_token_format,omitempty"`
	// RefreshTokenEnabled allows the offline_access scope to obtain refresh tokens. nil means enabled.
	RefreshTokenEnabled *bool `json:"refresh_token_enabled,omitempty"`
	// StandardClaimsInIDToken copies granted realm standard claims into the ID token (always present in UserInfo).
	StandardClaimsInIDToken bool `json:"standard_claims_in_id_token"`
	// StandardClaimsInAccessToken copies granted realm standard claims into JWT access tokens.
	StandardClaimsInAccessToken bool           `json:"standard_claims_in_access_token"`
	ClaimMappings               []ClaimMapping `json:"claim_mappings,omitempty"`
	// ServiceAccount lets a confidential client obtain its own tokens (client_credentials) to call
	// the realm management API with the permissions listed. nil means disabled.
	ServiceAccount *ServiceAccount `json:"service_account,omitempty"`
}

// Management API permissions a service account can hold. They are requested and carried as OAuth
// scopes, always limited to the client's own realm.
const (
	PermissionUsersRead    = "identra:users:read"
	PermissionUsersWrite   = "identra:users:write"
	PermissionClientsRead  = "identra:clients:read"
	PermissionClientsWrite = "identra:clients:write"
	PermissionRealmRead    = "identra:realm:read"
	PermissionRealmWrite   = "identra:realm:write"

	// ReservedScopePrefix marks scopes that only the client_credentials grant issues. Regular
	// clients cannot list them, so a user's token never carries a management permission.
	ReservedScopePrefix = "identra:"
)

// ManagementPermissions lists every permission a service account may be granted.
var ManagementPermissions = []string{
	PermissionUsersRead, PermissionUsersWrite,
	PermissionClientsRead, PermissionClientsWrite,
	PermissionRealmRead, PermissionRealmWrite,
}

// ServiceAccount configures machine-to-machine access for a confidential client.
type ServiceAccount struct {
	Enabled     bool     `json:"enabled"`
	Permissions []string `json:"permissions"`
}

// ServiceAccountEnabled reports whether the client may use the client_credentials grant.
func (s Settings) ServiceAccountEnabled() bool {
	return s.ServiceAccount != nil && s.ServiceAccount.Enabled
}

// GrantedPermissions returns the management permissions currently granted, or nil when the
// service account is disabled.
func (s Settings) GrantedPermissions() []string {
	if !s.ServiceAccountEnabled() {
		return nil
	}
	return s.ServiceAccount.Permissions
}

// HasPermission reports whether the enabled service account currently holds permission.
func (s Settings) HasPermission(permission string) bool {
	return slices.Contains(s.GrantedPermissions(), permission)
}

// IsReservedScope reports whether scope belongs to the management namespace.
func IsReservedScope(scope string) bool {
	return strings.HasPrefix(scope, ReservedScopePrefix)
}

// ValidateServiceAccount checks the service account settings against the client type: only an
// enabled, confidential client with JWT access tokens may hold known, non-repeated permissions.
func (s Settings) ValidateServiceAccount(clientType ClientType) error {
	sa := s.ServiceAccount
	if sa == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(sa.Permissions))
	for _, p := range sa.Permissions {
		if !slices.Contains(ManagementPermissions, p) {
			return fmt.Errorf("%w: unknown service account permission %q", ErrInvalidClientConfig, p)
		}
		if _, dup := seen[p]; dup {
			return fmt.Errorf("%w: duplicate service account permission %q", ErrInvalidClientConfig, p)
		}
		seen[p] = struct{}{}
	}
	if !sa.Enabled {
		return nil
	}
	if clientType != TypeConfidential {
		return fmt.Errorf("%w: only confidential clients can have a service account", ErrInvalidClientConfig)
	}
	if s.OpaqueAccessTokens() {
		return fmt.Errorf("%w: a service account requires JWT access tokens", ErrInvalidClientConfig)
	}
	return nil
}

// DefaultSettings returns Secure-by-Default token TTLs (5m access/ID, 7d refresh).
func DefaultSettings() Settings {
	enabled := true
	return Settings{
		AccessTokenTTLSeconds:  300,
		IDTokenTTLSeconds:      300,
		RefreshTokenTTLSeconds: 7 * 86400,
		RequireConsent:         true,
		AccessTokenFormat:      AccessTokenFormatJWT,
		RefreshTokenEnabled:    &enabled,
	}
}

// AccessTokenTTL returns the configured access token lifetime or the default.
func (s Settings) AccessTokenTTL() time.Duration {
	return ttlOrDefault(s.AccessTokenTTLSeconds, DefaultSettings().AccessTokenTTLSeconds)
}

// IDTokenTTL returns the configured ID token lifetime or the default.
func (s Settings) IDTokenTTL() time.Duration {
	return ttlOrDefault(s.IDTokenTTLSeconds, DefaultSettings().IDTokenTTLSeconds)
}

// RefreshTokenTTL returns the configured refresh token lifetime or the default.
func (s Settings) RefreshTokenTTL() time.Duration {
	return ttlOrDefault(s.RefreshTokenTTLSeconds, DefaultSettings().RefreshTokenTTLSeconds)
}

func ttlOrDefault(seconds, def int) time.Duration {
	if seconds <= 0 {
		seconds = def
	}
	return time.Duration(seconds) * time.Second
}

// RefreshTokensAllowed reports whether the client may receive refresh tokens.
func (s Settings) RefreshTokensAllowed() bool {
	return s.RefreshTokenEnabled == nil || *s.RefreshTokenEnabled
}

// OpaqueAccessTokens reports whether access tokens are opaque reference tokens.
func (s Settings) OpaqueAccessTokens() bool {
	return s.AccessTokenFormat == AccessTokenFormatOpaque
}

// Validate enforces safe token lifetime bounds and blocks reserved or ambiguous claim mappings.
func (s Settings) Validate() error {
	if s.AccessTokenTTLSeconds != 0 && (s.AccessTokenTTLSeconds < 60 || s.AccessTokenTTLSeconds > 900) {
		return fmt.Errorf("%w: access_token_ttl_seconds must be 60..900", ErrInvalidClientConfig)
	}
	if s.IDTokenTTLSeconds != 0 && (s.IDTokenTTLSeconds < 60 || s.IDTokenTTLSeconds > 900) {
		return fmt.Errorf("%w: id_token_ttl_seconds must be 60..900", ErrInvalidClientConfig)
	}
	if s.RefreshTokenTTLSeconds != 0 && (s.RefreshTokenTTLSeconds < 300 || s.RefreshTokenTTLSeconds > 30*86400) {
		return fmt.Errorf("%w: refresh_token_ttl_seconds must be 300..2592000", ErrInvalidClientConfig)
	}
	switch s.AccessTokenFormat {
	case "", AccessTokenFormatJWT, AccessTokenFormatOpaque:
	default:
		return fmt.Errorf("%w: access_token_format must be jwt or opaque", ErrInvalidClientConfig)
	}
	if s.OpaqueAccessTokens() && s.StandardClaimsInAccessToken {
		return fmt.Errorf("%w: opaque access tokens cannot carry claims", ErrInvalidClientConfig)
	}
	if len(s.ClaimMappings) > maxClaimMappings {
		return fmt.Errorf("%w: at most %d claim mappings are allowed", ErrInvalidClientConfig, maxClaimMappings)
	}
	seen := make(map[string]struct{}, len(s.ClaimMappings))
	for _, m := range s.ClaimMappings {
		if m.SourceAttribute == "" || m.TargetClaim == "" || m.RequiredScope == "" {
			return fmt.Errorf("%w: claim mapping fields must be non-empty", ErrInvalidClientConfig)
		}
		if !claimNameRegex.MatchString(m.TargetClaim) {
			return fmt.Errorf("%w: invalid target_claim %q", ErrInvalidClientConfig, m.TargetClaim)
		}
		if !claimNameRegex.MatchString(m.SourceAttribute) {
			return fmt.Errorf("%w: invalid source_attribute %q", ErrInvalidClientConfig, m.SourceAttribute)
		}
		if !scopeRegexp.MatchString(m.RequiredScope) {
			return fmt.Errorf("%w: invalid required_scope %q", ErrInvalidClientConfig, m.RequiredScope)
		}
		if IsReservedClaim(m.TargetClaim) {
			return fmt.Errorf("%w: %q", ErrReservedClaim, m.TargetClaim)
		}
		if _, dup := seen[m.TargetClaim]; dup {
			return fmt.Errorf("%w: duplicate target_claim %q", ErrInvalidClientConfig, m.TargetClaim)
		}
		seen[m.TargetClaim] = struct{}{}
		dests := make(map[string]struct{}, len(m.Destinations))
		for _, d := range m.Destinations {
			switch d {
			case DestinationAccessToken, DestinationIDToken, DestinationUserInfo:
			default:
				return fmt.Errorf("%w: invalid destination %q", ErrInvalidClientConfig, d)
			}
			if _, dup := dests[d]; dup {
				return fmt.Errorf("%w: duplicate destination %q", ErrInvalidClientConfig, d)
			}
			dests[d] = struct{}{}
		}
		if _, toAT := dests[DestinationAccessToken]; toAT && s.OpaqueAccessTokens() {
			return fmt.Errorf("%w: opaque access tokens cannot carry claims", ErrInvalidClientConfig)
		}
	}
	return nil
}

// IsReservedClaim reports whether name is a protocol claim (JWT, OIDC, RFC 9068, back-channel
// logout) or a standard OIDC claim governed by the realm, which client mappings may not override.
func IsReservedClaim(name string) bool {
	return slices.Contains(reservedClaims, name) || realmentity.IsStandardClaim(name)
}

// Client represents a registered OAuth 2.0 / OIDC Relying Party scoped to a realm.
type Client struct {
	ID                     uuid.UUID  `json:"id"`
	RealmID                uuid.UUID  `json:"realm_id"`
	ClientID               string     `json:"client_id"`
	Name                   string     `json:"name"`
	Description            string     `json:"description,omitempty"`
	ClientType             ClientType `json:"client_type"`
	Status                 Status     `json:"status"`
	RedirectURIs           []string   `json:"redirect_uris"`
	PostLogoutRedirectURIs []string   `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string   `json:"allowed_origins"`
	Audiences              []string   `json:"audiences"`
	AllowedScopes          []string   `json:"allowed_scopes"`
	DefaultScopes          []string   `json:"default_scopes"`
	BackChannelLogoutURI   string     `json:"backchannel_logout_uri,omitempty"`
	Settings               Settings   `json:"settings"`
	Version                int        `json:"version"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

// ScopeAllowed reports whether the client may be granted scope: it must be one of the
// allowed scopes, and offline_access also needs refresh tokens enabled.
func (c Client) ScopeAllowed(scope string) bool {
	if scope == "offline_access" && !c.Settings.RefreshTokensAllowed() {
		return false
	}
	return slices.Contains(c.AllowedScopes, scope)
}

// FilterRequestedScopes keeps the requested scopes the client may be granted, dropping the
// others silently. openid is always kept: it marks the request as OpenID Connect.
func (c Client) FilterRequestedScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if (s == "openid" || c.ScopeAllowed(s)) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// IsServiceAccount reports whether the client may act through the management API: active,
// confidential and with its service account enabled. An enabled account may hold no permission.
func (c Client) IsServiceAccount() bool {
	return c.Status == StatusActive && c.ClientType == TypeConfidential && c.Settings.ServiceAccountEnabled()
}

// ServiceAccountPermissions returns the management permissions of a service account, or nil when
// the client is not one.
func (c Client) ServiceAccountPermissions() []string {
	if !c.IsServiceAccount() {
		return nil
	}
	return c.Settings.GrantedPermissions()
}

// ValidateClientID verifies client_id format.
func ValidateClientID(id string) error {
	if !clientIDRegexp.MatchString(id) {
		return fmt.Errorf("%w: invalid client_id format", ErrInvalidClientConfig)
	}
	return nil
}

// ValidateRedirectURI enforces exact redirect URIs (no wildcards, no fragments, HTTPS except RFC 8252 loopback).
func ValidateRedirectURI(raw string) error {
	if raw == "" || len(raw) > 2048 || strings.Contains(raw, "*") || strings.Contains(raw, "#") {
		return ErrInvalidRedirectURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ErrInvalidRedirectURI
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "127.0.0.1" || host == "localhost" || host == "::1" {
			return nil
		}
		return fmt.Errorf("%w: http scheme only allowed for loopback hosts", ErrInvalidRedirectURI)
	default:
		return fmt.Errorf("%w: unsupported scheme %q", ErrInvalidRedirectURI, u.Scheme)
	}
}
