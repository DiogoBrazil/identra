package realm

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
)

// Service orchestrates realm validation, key initialization, and lifecycle operations.
type Service struct {
	repo   Repository
	cipher *crypto.EnvelopeCipher
}

// NewService constructs a realm Service.
func NewService(repo Repository, cipher *crypto.EnvelopeCipher) *Service {
	return &Service{repo: repo, cipher: cipher}
}

// Create validates inputs, generates an isolated ES256 signing key, and creates the realm.
func (s *Service) Create(ctx context.Context, actorID *uuid.UUID, params CreateParams) (Realm, error) {
	slug := strings.TrimSpace(params.Slug)
	if err := ValidateSlug(slug); err != nil {
		return Realm{}, err
	}
	displayName := strings.TrimSpace(params.DisplayName)
	if displayName == "" || len(displayName) > 120 {
		return Realm{}, errors.New("display_name must be between 1 and 120 characters")
	}

	settings := params.Settings
	if isZeroSettings(settings) {
		settings = DefaultSettings()
	} else {
		def := DefaultSettings()
		if settings.MFAPolicy == "" {
			settings.MFAPolicy = def.MFAPolicy
		}
		if settings.PasswordMinLength == 0 {
			settings.PasswordMinLength = def.PasswordMinLength
		}
		if settings.SessionTTLSeconds == 0 {
			settings.SessionTTLSeconds = def.SessionTTLSeconds
		}
		if settings.SessionIdleSeconds == 0 {
			settings.SessionIdleSeconds = def.SessionIdleSeconds
		}
	}
	if err := settings.Validate(); err != nil {
		return Realm{}, err
	}
	if err := params.Theme.Validate(); err != nil {
		return Realm{}, err
	}

	realmID, err := uuid.NewV7()
	if err != nil {
		return Realm{}, err
	}
	key, err := crypto.GenerateES256Key(s.cipher, realmID.String())
	if err != nil {
		return Realm{}, err
	}

	r := Realm{
		ID:          realmID,
		Slug:        slug,
		DisplayName: displayName,
		Status:      StatusActive,
		Settings:    settings,
		Theme:       params.Theme,
		Version:     1,
	}

	ev := audit.Event{
		EventType:    "realm.created",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "realm",
		Outcome:      audit.OutcomeSuccess,
		Metadata: map[string]any{
			"slug": slug,
			"kid":  key.KID,
		},
	}

	return s.repo.CreateWithKey(ctx, r, *key, ev)
}

// GetByID returns a realm by ID.
func (s *Service) GetByID(ctx context.Context, id uuid.UUID) (Realm, error) {
	return s.repo.GetByID(ctx, id)
}

// GetBySlug returns a realm by immutable slug.
func (s *Service) GetBySlug(ctx context.Context, slug string) (Realm, error) {
	return s.repo.GetBySlug(ctx, slug)
}

// List returns realms (all if allowedRealmIDs is nil, or scoped if non-nil).
func (s *Service) List(ctx context.Context, allowedRealmIDs []uuid.UUID, limit, offset int) ([]Realm, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if offset < 0 {
		offset = 0
	}
	if allowedRealmIDs != nil {
		return s.repo.ListByIDs(ctx, allowedRealmIDs, limit, offset)
	}
	return s.repo.List(ctx, limit, offset)
}

// Update validates and applies mutable realm changes with optimistic concurrency.
func (s *Service) Update(ctx context.Context, actorID *uuid.UUID, params UpdateParams) (Realm, error) {
	if params.DisplayName != nil {
		trimmed := strings.TrimSpace(*params.DisplayName)
		if trimmed == "" || len(trimmed) > 120 {
			return Realm{}, errors.New("display_name must be between 1 and 120 characters")
		}
		params.DisplayName = &trimmed
	}
	if params.Status != nil && *params.Status != StatusActive && *params.Status != StatusDisabled {
		return Realm{}, errors.New("invalid realm status")
	}
	if params.Settings != nil {
		if err := params.Settings.Validate(); err != nil {
			return Realm{}, err
		}
	}
	if params.Theme != nil {
		if err := params.Theme.Validate(); err != nil {
			return Realm{}, err
		}
	}

	ev := audit.Event{
		EventType:    "realm.updated",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "realm",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.Update(ctx, params, ev)
}

// Disable marks a realm as disabled without breaking audit history.
func (s *Service) Disable(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (Realm, error) {
	ev := audit.Event{
		EventType:    "realm.disabled",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "realm",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.Disable(ctx, id, expectedVersion, ev)
}

// Delete permanently removes a disabled realm that has no linked users or clients.
func (s *Service) Delete(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error {
	ev := audit.Event{
		EventType:    "realm.deleted",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "realm",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.Delete(ctx, id, expectedVersion, ev)
}

func isZeroSettings(s Settings) bool {
	return !s.SelfRegistrationEnabled && s.MFAPolicy == "" && s.PasswordMinLength == 0 &&
		s.SessionTTLSeconds == 0 && s.SessionIdleSeconds == 0 && s.StandardClaims == nil &&
		!s.PasswordResetEnabled && s.RecoveryEmailAttribute == ""
}
