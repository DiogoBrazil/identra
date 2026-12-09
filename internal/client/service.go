package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
)

// CreateParams defines inputs to register an OAuth 2.0 / OIDC client in a realm.
type CreateParams struct {
	ClientID               string
	Name                   string
	Description            string
	ClientType             ClientType
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedOrigins         []string
	Audiences              []string
	AllowedScopes          []string
	DefaultScopes          []string
	BackChannelLogoutURI   string
	Settings               *Settings
}

// CreateResult contains the persisted client and the raw secret (populated once only for confidential clients).
type CreateResult struct {
	Client       Client `json:"client"`
	ClientSecret string `json:"client_secret,omitempty"`
}

// Service manages OAuth 2.0 / OIDC clients and confidential credentials within a realm.
type Service struct {
	repo Repository
}

// NewService creates a client Service.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// Create validates URIs, scopes, and claim mappings, generates a one-time client secret
// for confidential clients, and persists the client.
func (s *Service) Create(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, params CreateParams) (CreateResult, error) {
	if err := ValidateClientID(params.ClientID); err != nil {
		return CreateResult{}, err
	}
	name := strings.TrimSpace(params.Name)
	if name == "" || len(name) > 120 {
		return CreateResult{}, fmt.Errorf("%w: name must be 1..120 characters", ErrInvalidClientConfig)
	}
	if params.ClientType != TypePublic && params.ClientType != TypeConfidential {
		return CreateResult{}, fmt.Errorf("%w: client_type must be public or confidential", ErrInvalidClientConfig)
	}
	if len(params.RedirectURIs) == 0 {
		return CreateResult{}, fmt.Errorf("%w: at least one redirect_uri is required", ErrInvalidClientConfig)
	}
	for _, uri := range params.RedirectURIs {
		if err := ValidateRedirectURI(uri); err != nil {
			return CreateResult{}, err
		}
	}
	for _, uri := range params.PostLogoutRedirectURIs {
		if err := ValidateRedirectURI(uri); err != nil {
			return CreateResult{}, err
		}
	}

	settings := DefaultSettings()
	if params.Settings != nil {
		settings = *params.Settings
		def := DefaultSettings()
		if settings.AccessTokenTTLSeconds == 0 {
			settings.AccessTokenTTLSeconds = def.AccessTokenTTLSeconds
		}
		if settings.IDTokenTTLSeconds == 0 {
			settings.IDTokenTTLSeconds = def.IDTokenTTLSeconds
		}
		if settings.RefreshTokenTTLSeconds == 0 {
			settings.RefreshTokenTTLSeconds = def.RefreshTokenTTLSeconds
		}
		if settings.AccessTokenFormat == "" {
			settings.AccessTokenFormat = def.AccessTokenFormat
		}
	}
	if err := settings.Validate(); err != nil {
		return CreateResult{}, err
	}

	allowedScopes := normalizeScopes(params.AllowedScopes, []string{"openid", "profile", "email", "phone", "offline_access"})
	defaultScopes := normalizeScopes(params.DefaultScopes, []string{"openid"})
	if err := validateMappingScopes(settings, allowedScopes); err != nil {
		return CreateResult{}, err
	}

	var rawSecret, secretHash string
	if params.ClientType == TypeConfidential {
		var err error
		rawSecret, secretHash, err = generateClientSecret()
		if err != nil {
			return CreateResult{}, err
		}
	}

	id, err := uuid.NewV7()
	if err != nil {
		return CreateResult{}, err
	}

	c := Client{
		ID:                     id,
		RealmID:                realmID,
		ClientID:               params.ClientID,
		Name:                   name,
		Description:            strings.TrimSpace(params.Description),
		ClientType:             params.ClientType,
		Status:                 StatusActive,
		RedirectURIs:           params.RedirectURIs,
		PostLogoutRedirectURIs: params.PostLogoutRedirectURIs,
		AllowedOrigins:         params.AllowedOrigins,
		Audiences:              params.Audiences,
		AllowedScopes:          allowedScopes,
		DefaultScopes:          defaultScopes,
		BackChannelLogoutURI:   strings.TrimSpace(params.BackChannelLogoutURI),
		Settings:               settings,
		Version:                1,
	}

	ev := audit.Event{
		EventType:    "client.created",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "client",
		Outcome:      audit.OutcomeSuccess,
		Metadata:     map[string]any{"client_id": params.ClientID, "client_type": string(params.ClientType)},
	}
	created, err := s.repo.Create(ctx, c, secretHash, ev)
	if err != nil {
		return CreateResult{}, err
	}
	return CreateResult{Client: created, ClientSecret: rawSecret}, nil
}

// GetByID returns a client by UUID within realmID.
func (s *Service) GetByID(ctx context.Context, realmID, id uuid.UUID) (Client, error) {
	return s.repo.GetByID(ctx, realmID, id)
}

// GetByClientID returns a client by OAuth client_id within realmID.
func (s *Service) GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (Client, error) {
	return s.repo.GetByClientID(ctx, realmID, clientID)
}

// List returns paginated clients for realmID.
func (s *Service) List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]Client, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if offset < 0 {
		offset = 0
	}
	return s.repo.List(ctx, realmID, limit, offset)
}

// Update validates mutable client fields and updates with optimistic concurrency.
func (s *Service) Update(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, params UpdateParams) (Client, error) {
	if params.Name != nil {
		trimmed := strings.TrimSpace(*params.Name)
		if trimmed == "" || len(trimmed) > 120 {
			return Client{}, fmt.Errorf("%w: name must be 1..120 characters", ErrInvalidClientConfig)
		}
		params.Name = &trimmed
	}
	if params.Status != nil && *params.Status != StatusActive && *params.Status != StatusDisabled {
		return Client{}, fmt.Errorf("%w: invalid client status", ErrInvalidClientConfig)
	}
	if params.RedirectURIs != nil {
		if len(params.RedirectURIs) == 0 {
			return Client{}, fmt.Errorf("%w: at least one redirect_uri is required", ErrInvalidClientConfig)
		}
		for _, uri := range params.RedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return Client{}, err
			}
		}
	}
	for _, uri := range params.PostLogoutRedirectURIs {
		if err := ValidateRedirectURI(uri); err != nil {
			return Client{}, err
		}
	}
	if params.Settings != nil {
		if params.Settings.AccessTokenFormat == "" {
			params.Settings.AccessTokenFormat = AccessTokenFormatJWT
		}
		if err := params.Settings.Validate(); err != nil {
			return Client{}, err
		}
	}
	if params.AllowedScopes != nil {
		params.AllowedScopes = normalizeScopes(params.AllowedScopes, []string{"openid"})
	}
	if params.DefaultScopes != nil {
		params.DefaultScopes = normalizeScopes(params.DefaultScopes, []string{"openid"})
	}
	if params.Settings != nil || params.AllowedScopes != nil {
		cur, err := s.repo.GetByID(ctx, realmID, params.ID)
		if err != nil {
			return Client{}, err
		}
		settings, scopes := cur.Settings, cur.AllowedScopes
		if params.Settings != nil {
			settings = *params.Settings
		}
		if params.AllowedScopes != nil {
			scopes = params.AllowedScopes
		}
		if err := validateMappingScopes(settings, scopes); err != nil {
			return Client{}, err
		}
	}

	ev := audit.Event{
		EventType:    "client.updated",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "client",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.Update(ctx, realmID, params, ev)
}

// Disable marks a client disabled.
func (s *Service) Disable(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (Client, error) {
	ev := audit.Event{
		EventType:    "client.disabled",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "client",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.Disable(ctx, realmID, id, expectedVersion, ev)
}

// Delete permanently removes a client and its associated secrets, consents, and tokens.
func (s *Service) Delete(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error {
	ev := audit.Event{
		EventType:    "client.deleted",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "client",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.Delete(ctx, realmID, id, expectedVersion, ev)
}

// RotateSecret generates a new confidential client secret, applying an optional transition grace period.
func (s *Service) RotateSecret(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, clientRefID uuid.UUID, gracePeriod time.Duration) (string, error) {
	c, err := s.repo.GetByID(ctx, realmID, clientRefID)
	if err != nil {
		return "", err
	}
	if c.ClientType != TypeConfidential {
		return "", fmt.Errorf("%w: public clients do not have secrets", ErrInvalidClientConfig)
	}

	raw, hash, err := generateClientSecret()
	if err != nil {
		return "", err
	}
	var prevExpires *time.Time
	if gracePeriod > 0 {
		t := time.Now().UTC().Add(gracePeriod)
		prevExpires = &t
	}

	ev := audit.Event{
		EventType:    "client.secret.rotated",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "client",
		Outcome:      audit.OutcomeSuccess,
	}
	if err := s.repo.RotateSecret(ctx, realmID, clientRefID, hash, "rotated", prevExpires, ev); err != nil {
		return "", err
	}
	return raw, nil
}

// VerifySecret checks rawSecret against all active non-expired hashes for clientID in realmID in constant time.
func (s *Service) VerifySecret(ctx context.Context, realmID uuid.UUID, clientID, rawSecret string) error {
	if rawSecret == "" {
		return ErrInvalidClientSecret
	}
	hashes, err := s.repo.ListActiveSecretHashes(ctx, realmID, clientID)
	if err != nil || len(hashes) == 0 {
		return ErrInvalidClientSecret
	}
	candidate := hashClientSecret(rawSecret)
	matched := false
	for _, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(h)) == 1 {
			matched = true
		}
	}
	if !matched {
		return ErrInvalidClientSecret
	}
	return nil
}

// validateMappingScopes requires every claim mapping to depend on a scope the client may request,
// so a mapping can never be unreachable or silently granted through an unrelated scope.
func validateMappingScopes(settings Settings, allowedScopes []string) error {
	for _, m := range settings.ClaimMappings {
		if !slices.Contains(allowedScopes, m.RequiredScope) {
			return fmt.Errorf("%w: claim %q requires scope %q, which is not an allowed scope", ErrInvalidClientConfig, m.TargetClaim, m.RequiredScope)
		}
	}
	return nil
}

func normalizeScopes(in, fallback []string) []string {
	if len(in) == 0 {
		return slices.Clone(fallback)
	}
	out := make([]string, 0, len(in)+1)
	if !slices.Contains(in, "openid") {
		out = append(out, "openid")
	}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func generateClientSecret() (raw, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate client secret: %w", err)
	}
	raw = "identra_cs_" + base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashClientSecret(raw), nil
}

func hashClientSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
