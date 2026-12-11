// Package client implements application use cases for OAuth 2.0 / OIDC clients and confidential secrets.
package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

var _ inbound.ClientUseCase = (*Service)(nil)

// SchemaLookup provides read-only access to a realm's published schema for claim source validation.
type SchemaLookup interface {
	GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error)
}

// Service manages OAuth 2.0 / OIDC clients and confidential credentials within a realm.
type Service struct {
	repo  outbound.ClientRepository
	tx    outbound.TxManager
	audit inbound.AuditUseCase
}

// NewService creates a client Service.
func NewService(repo outbound.ClientRepository, tx outbound.TxManager, audit inbound.AuditUseCase) *Service {
	return &Service{repo: repo, tx: tx, audit: audit}
}

func (s *Service) Create(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params inbound.CreateClientParams) (inbound.CreateClientResult, error) {
	if err := cliententity.ValidateClientID(params.ClientID); err != nil {
		return inbound.CreateClientResult{}, err
	}
	name := strings.TrimSpace(params.Name)
	if name == "" || len(name) > 120 {
		return inbound.CreateClientResult{}, fmt.Errorf("%w: name must be 1..120 characters", cliententity.ErrInvalidClientConfig)
	}
	if params.ClientType != cliententity.TypePublic && params.ClientType != cliententity.TypeConfidential {
		return inbound.CreateClientResult{}, fmt.Errorf("%w: client_type must be public or confidential", cliententity.ErrInvalidClientConfig)
	}
	for _, uri := range params.RedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return inbound.CreateClientResult{}, err
		}
	}
	for _, uri := range params.PostLogoutRedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return inbound.CreateClientResult{}, err
		}
	}

	settings := cliententity.DefaultSettings()
	if params.Settings != nil {
		settings = *params.Settings
		def := cliententity.DefaultSettings()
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
		return inbound.CreateClientResult{}, err
	}
	if err := validateClientShape(params.ClientType, settings, params.RedirectURIs); err != nil {
		return inbound.CreateClientResult{}, err
	}

	allowedScopes := normalizeScopes(params.AllowedScopes, []string{"openid", "profile", "email", "phone", "offline_access"})
	defaultScopes := normalizeScopes(params.DefaultScopes, []string{"openid"})
	if err := validateRegularScopes(allowedScopes, defaultScopes); err != nil {
		return inbound.CreateClientResult{}, err
	}
	if err := validateMappingScopes(settings, allowedScopes); err != nil {
		return inbound.CreateClientResult{}, err
	}

	var rawSecret, secretHash string
	if params.ClientType == cliententity.TypeConfidential {
		var err error
		rawSecret, secretHash, err = generateClientSecret()
		if err != nil {
			return inbound.CreateClientResult{}, err
		}
	}

	id, err := uuid.NewV7()
	if err != nil {
		return inbound.CreateClientResult{}, err
	}

	c := cliententity.Client{
		ID:                     id,
		RealmID:                realmID,
		ClientID:               params.ClientID,
		Name:                   name,
		Description:            strings.TrimSpace(params.Description),
		ClientType:             params.ClientType,
		Status:                 cliententity.StatusActive,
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

	var created cliententity.Client
	run := func(txCtx context.Context) error {
		var err error
		created, err = s.repo.Create(txCtx, c, secretHash)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "client.created",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "client",
				ResourceID:   created.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
				Metadata:     map[string]any{"client_id": params.ClientID, "client_type": string(params.ClientType)},
			})
		}
		return nil
	}
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, realmID, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return inbound.CreateClientResult{}, err
	}
	return inbound.CreateClientResult{Client: created, PlainSecret: rawSecret}, nil
}

func (s *Service) GetByID(ctx context.Context, realmID, id uuid.UUID) (cliententity.Client, error) {
	return s.repo.GetByID(ctx, realmID, id)
}

func (s *Service) GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error) {
	return s.repo.GetByClientID(ctx, realmID, clientID)
}

func (s *Service) List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]cliententity.Client, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if offset < 0 {
		offset = 0
	}
	return s.repo.List(ctx, realmID, limit, offset)
}

func (s *Service) Update(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error) {
	if params.Name != nil {
		trimmed := strings.TrimSpace(*params.Name)
		if trimmed == "" || len(trimmed) > 120 {
			return cliententity.Client{}, fmt.Errorf("%w: name must be 1..120 characters", cliententity.ErrInvalidClientConfig)
		}
		params.Name = &trimmed
	}
	if params.Status != nil && *params.Status != cliententity.StatusActive && *params.Status != cliententity.StatusDisabled {
		return cliententity.Client{}, fmt.Errorf("%w: invalid client status", cliententity.ErrInvalidClientConfig)
	}
	for _, uri := range params.RedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return cliententity.Client{}, err
		}
	}
	for _, uri := range params.PostLogoutRedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return cliententity.Client{}, err
		}
	}
	if params.Settings != nil {
		if params.Settings.AccessTokenFormat == "" {
			params.Settings.AccessTokenFormat = cliententity.AccessTokenFormatJWT
		}
		if err := params.Settings.Validate(); err != nil {
			return cliententity.Client{}, err
		}
	}
	if params.AllowedScopes != nil {
		params.AllowedScopes = normalizeScopes(params.AllowedScopes, []string{"openid"})
	}
	if params.DefaultScopes != nil {
		params.DefaultScopes = normalizeScopes(params.DefaultScopes, []string{"openid"})
	}
	if err := validateRegularScopes(params.AllowedScopes, params.DefaultScopes); err != nil {
		return cliententity.Client{}, err
	}

	var updated cliententity.Client
	run := func(txCtx context.Context) error {
		if params.Settings != nil || params.AllowedScopes != nil || params.RedirectURIs != nil {
			cur, err := s.repo.GetByID(txCtx, realmID, params.ID)
			if err != nil {
				return err
			}
			settings, scopes, redirects := cur.Settings, cur.AllowedScopes, cur.RedirectURIs
			if params.Settings != nil {
				settings = *params.Settings
			}
			if params.AllowedScopes != nil {
				scopes = params.AllowedScopes
			}
			if params.RedirectURIs != nil {
				redirects = params.RedirectURIs
			}
			if err := validateClientShape(cur.ClientType, settings, redirects); err != nil {
				return err
			}
			if err := validateMappingScopes(settings, scopes); err != nil {
				return err
			}
		}
		var err error
		updated, err = s.repo.Update(txCtx, realmID, params)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "client.updated",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "client",
				ResourceID:   updated.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	var err error
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, realmID, run)
	} else {
		err = run(ctx)
	}
	return updated, err
}

func (s *Service) Disable(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (cliententity.Client, error) {
	var updated cliententity.Client
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.Disable(txCtx, realmID, id, expectedVersion)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "client.disabled",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "client",
				ResourceID:   updated.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	var err error
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, realmID, run)
	} else {
		err = run(ctx)
	}
	return updated, err
}

func (s *Service) Delete(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error {
	run := func(txCtx context.Context) error {
		cur, err := s.repo.GetByID(txCtx, realmID, id)
		if err != nil {
			return err
		}
		if err := s.repo.Delete(txCtx, realmID, id, expectedVersion); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "client.deleted",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "client",
				ResourceID:   id.String(),
				Outcome:      auditentity.OutcomeSuccess,
				Metadata:     map[string]any{"client_id": cur.ClientID, "name": cur.Name},
			})
		}
		return nil
	}
	if s.tx != nil {
		return s.tx.WithinRealm(ctx, realmID, run)
	}
	return run(ctx)
}

func (s *Service) RotateSecret(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, clientRefID uuid.UUID, gracePeriod time.Duration) (string, error) {
	c, err := s.repo.GetByID(ctx, realmID, clientRefID)
	if err != nil {
		return "", err
	}
	if c.ClientType != cliententity.TypeConfidential {
		return "", fmt.Errorf("%w: public clients do not have secrets", cliententity.ErrInvalidClientConfig)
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

	run := func(txCtx context.Context) error {
		if err := s.repo.RotateSecret(txCtx, realmID, clientRefID, hash, "rotated", prevExpires); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "client.secret.rotated",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "client",
				ResourceID:   clientRefID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, realmID, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Service) VerifySecret(ctx context.Context, realmID uuid.UUID, clientID, rawSecret string) error {
	if rawSecret == "" {
		return cliententity.ErrInvalidClientSecret
	}
	hashes, err := s.repo.ListActiveSecretHashes(ctx, realmID, clientID)
	if err != nil || len(hashes) == 0 {
		return cliententity.ErrInvalidClientSecret
	}
	candidate := hashClientSecret(rawSecret)
	matched := false
	for _, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(h)) == 1 {
			matched = true
		}
	}
	if !matched {
		return cliententity.ErrInvalidClientSecret
	}
	return nil
}

// ValidateClaimSources verifies that every custom claim mapping in settings references
// a non-sensitive attribute in the realm's published schema.
func ValidateClaimSources(ctx context.Context, schemas SchemaLookup, realmID uuid.UUID, settings *cliententity.Settings) error {
	if settings == nil || len(settings.ClaimMappings) == 0 || schemas == nil {
		return nil
	}
	sv, err := schemas.GetPublishedSchema(ctx, realmID)
	if err != nil {
		if errors.Is(err, identityentity.ErrSchemaNotPublished) || errors.Is(err, identityentity.ErrSchemaNotFound) {
			return fmt.Errorf("%w: publish a user schema before adding custom claim mappings", cliententity.ErrInvalidClientConfig)
		}
		return err
	}
	for _, m := range settings.ClaimMappings {
		if _, err := sv.Definition.ClaimSource(m.SourceAttribute, nil); err != nil {
			return fmt.Errorf("%w: claim %q: %v", cliententity.ErrInvalidClientConfig, m.TargetClaim, err)
		}
	}
	return nil
}

func validateMappingScopes(settings cliententity.Settings, allowedScopes []string) error {
	for _, m := range settings.ClaimMappings {
		if !slices.Contains(allowedScopes, m.RequiredScope) {
			return fmt.Errorf("%w: claim %q requires scope %q, which is not an allowed scope", cliententity.ErrInvalidClientConfig, m.TargetClaim, m.RequiredScope)
		}
	}
	return nil
}

// validateClientShape enforces the rules that depend on the client type: a service account only on
// a confidential client, and at least one redirect URI unless the client is a service account,
// which never uses the browser flows.
func validateClientShape(clientType cliententity.ClientType, settings cliententity.Settings, redirectURIs []string) error {
	if err := settings.ValidateServiceAccount(clientType); err != nil {
		return err
	}
	if len(redirectURIs) == 0 && !settings.ServiceAccountEnabled() {
		return fmt.Errorf("%w: at least one redirect_uri is required", cliententity.ErrInvalidClientConfig)
	}
	return nil
}

// validateRegularScopes refuses management permissions among the scopes users can grant: those are
// issued only to service accounts, through the client_credentials grant.
func validateRegularScopes(lists ...[]string) error {
	for _, list := range lists {
		for _, scope := range list {
			if cliententity.IsReservedScope(scope) {
				return fmt.Errorf("%w: scope %q is reserved for service account permissions", cliententity.ErrInvalidClientConfig, scope)
			}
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
