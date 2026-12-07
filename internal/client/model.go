package client

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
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

	reservedClaims = []string{
		"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp",
		"auth_time", "acr", "amr", "sid", "jti", "at_hash", "c_hash",
	}

	ErrClientNotFound      = errors.New("client not found")
	ErrClientConflict      = errors.New("client version conflict or duplicate client_id")
	ErrInvalidClientConfig = errors.New("invalid client configuration")
	ErrReservedClaim       = errors.New("target claim is reserved by OIDC/JWT specifications")
	ErrInvalidRedirectURI  = errors.New("invalid redirect_uri")
	ErrInvalidClientSecret = errors.New("invalid client credentials")
)

// ClaimMapping explicitly maps a dynamic realm user attribute to an OIDC claim when RequiredScope is granted.
type ClaimMapping struct {
	SourceAttribute string `json:"source_attribute"`
	TargetClaim     string `json:"target_claim"`
	RequiredScope   string `json:"required_scope"`
}

// Settings holds per-client token lifetimes, consent, and explicit claim mappings.
type Settings struct {
	AccessTokenTTLSeconds  int            `json:"access_token_ttl_seconds"`
	IDTokenTTLSeconds      int            `json:"id_token_ttl_seconds"`
	RefreshTokenTTLSeconds int            `json:"refresh_token_ttl_seconds"`
	RequireConsent         bool           `json:"require_consent"`
	ClaimMappings          []ClaimMapping `json:"claim_mappings,omitempty"`
}

// DefaultSettings returns Secure-by-Default token TTLs (5m access/ID, 7d refresh).
func DefaultSettings() Settings {
	return Settings{
		AccessTokenTTLSeconds:  300,
		IDTokenTTLSeconds:      300,
		RefreshTokenTTLSeconds: 7 * 86400,
		RequireConsent:         true,
	}
}

// Validate enforces safe token lifetime bounds and blocks reserved claim overrides.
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
	for _, m := range s.ClaimMappings {
		if m.SourceAttribute == "" || m.TargetClaim == "" || m.RequiredScope == "" {
			return fmt.Errorf("%w: claim mapping fields must be non-empty", ErrInvalidClientConfig)
		}
		if !claimNameRegex.MatchString(m.TargetClaim) {
			return fmt.Errorf("%w: invalid target_claim %q", ErrInvalidClientConfig, m.TargetClaim)
		}
		if slices.Contains(reservedClaims, m.TargetClaim) {
			return fmt.Errorf("%w: %q", ErrReservedClaim, m.TargetClaim)
		}
	}
	return nil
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

// ClientSecret represents a hashed secret belonging to a confidential client.
type ClientSecret struct {
	ID          uuid.UUID
	RealmID     uuid.UUID
	ClientRefID uuid.UUID
	SecretHash  string
	Description string
	ExpiresAt   *time.Time
	RevokedAt   *time.Time
	CreatedAt   time.Time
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
