// Package realm implements application use cases for realm lifecycle and settings validation.
package realm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var _ inbound.RealmUseCase = (*Service)(nil)

// SchemaLookup provides read-only access to a realm's published schema for claim settings validation.
type SchemaLookup interface {
	GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error)
}

// Service orchestrates realm validation, key initialization, and lifecycle operations.
type Service struct {
	repo   outbound.RealmRepository
	keyGen outbound.SigningKeyGenerator
	tx     outbound.TxManager
	audit  inbound.AuditUseCase
	// schemas validates claim and recovery attribute settings; nil skips that check.
	schemas SchemaLookup
	// logos sanitizes uploaded logos; nil refuses every upload.
	logos outbound.LogoSanitizer
}

// Option configures optional Service dependencies.
type Option func(*Service)

// WithLogoSanitizer enables logo uploads through sanitizer.
func WithLogoSanitizer(sanitizer outbound.LogoSanitizer) Option {
	return func(s *Service) { s.logos = sanitizer }
}

// NewService constructs a realm Service.
func NewService(
	repo outbound.RealmRepository,
	keyGen outbound.SigningKeyGenerator,
	tx outbound.TxManager,
	audit inbound.AuditUseCase,
	schemas SchemaLookup,
	opts ...Option,
) *Service {
	s := &Service{
		repo:    repo,
		keyGen:  keyGen,
		tx:      tx,
		audit:   audit,
		schemas: schemas,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Create validates inputs, generates an isolated ES256 signing key, and creates the realm.
func (s *Service) Create(ctx context.Context, actorID *uuid.UUID, params inbound.CreateRealmParams) (realmentity.Realm, error) {
	slug := strings.TrimSpace(params.Slug)
	if err := realmentity.ValidateSlug(slug); err != nil {
		return realmentity.Realm{}, err
	}
	displayName := strings.TrimSpace(params.DisplayName)
	if displayName == "" || len(displayName) > 120 {
		return realmentity.Realm{}, errors.New("display_name must be between 1 and 120 characters")
	}
	subtitle, err := realmentity.NormalizeSubtitle(params.Subtitle)
	if err != nil {
		return realmentity.Realm{}, err
	}

	settings := params.Settings
	if isZeroSettings(settings) {
		settings = realmentity.DefaultSettings()
	} else {
		def := realmentity.DefaultSettings()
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
		if settings.EmailChangeCurrentConfirmation == "" {
			settings.EmailChangeCurrentConfirmation = def.EmailChangeCurrentConfirmation
		}
	}
	if err := settings.Validate(); err != nil {
		return realmentity.Realm{}, err
	}
	if err := params.Theme.Validate(); err != nil {
		return realmentity.Realm{}, err
	}

	realmID := uuid.NewV7()
	key, err := s.keyGen.GenerateES256Key(realmID.String())
	if err != nil {
		return realmentity.Realm{}, err
	}

	r := realmentity.Realm{
		ID:          realmID,
		Slug:        slug,
		DisplayName: displayName,
		Subtitle:    subtitle,
		Status:      realmentity.StatusActive,
		Settings:    settings,
		Theme:       params.Theme,
		Version:     1,
	}

	ev, err := auditusecase.PrepareEvent(ctx, auditentity.Event{
		EventType:    "realm.created",
		ActorType:    auditentity.ActorAdministrator,
		ActorID:      actorID,
		ResourceType: "realm",
		Outcome:      auditentity.OutcomeSuccess,
		Metadata: map[string]any{
			"slug": slug,
			"kid":  key.KID,
		},
	})
	if err != nil {
		return realmentity.Realm{}, err
	}

	return s.repo.CreateWithKey(ctx, r, *key, ev)
}

func (s *Service) GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error) {
	return s.repo.GetByID(ctx, id)
}

func (s *Service) GetBySlug(ctx context.Context, slug string) (realmentity.Realm, error) {
	return s.repo.GetBySlug(ctx, slug)
}

func (s *Service) List(ctx context.Context, isGlobal bool, allowedRealmIDs []uuid.UUID, limit, offset int) ([]realmentity.Realm, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if offset < 0 {
		offset = 0
	}
	if !isGlobal {
		return s.repo.ListByIDs(ctx, allowedRealmIDs, limit, offset)
	}
	return s.repo.List(ctx, limit, offset)
}

func (s *Service) Update(ctx context.Context, actorType string, actorID *uuid.UUID, params outbound.RealmUpdateParams) (realmentity.Realm, error) {
	if params.DisplayName != nil {
		trimmed := strings.TrimSpace(*params.DisplayName)
		if trimmed == "" || len(trimmed) > 120 {
			return realmentity.Realm{}, errors.New("display_name must be between 1 and 120 characters")
		}
		params.DisplayName = &trimmed
	}
	if params.Subtitle != nil {
		normalized, err := realmentity.NormalizeSubtitle(*params.Subtitle)
		if err != nil {
			return realmentity.Realm{}, err
		}
		params.Subtitle = &normalized
	}
	if params.Status != nil && *params.Status != realmentity.StatusActive && *params.Status != realmentity.StatusDisabled {
		return realmentity.Realm{}, errors.New("invalid realm status")
	}
	if params.Settings != nil {
		if err := params.Settings.Validate(); err != nil {
			return realmentity.Realm{}, err
		}
		if err := s.validateClaimSettings(ctx, params.ID, *params.Settings); err != nil {
			return realmentity.Realm{}, err
		}
	}
	if params.Theme != nil {
		if err := params.Theme.Validate(); err != nil {
			return realmentity.Realm{}, err
		}
	}

	var updated realmentity.Realm
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.Update(txCtx, params)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &updated.ID,
			EventType:    "realm.updated",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "realm",
			ResourceID:   updated.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"changed": changedFields(params)},
		})
	}
	err := txaudit.InRealm(ctx, s.tx, params.ID, run)
	return updated, err
}

// changedFields lists the realm fields an update carried, for the audit trail.
func changedFields(p outbound.RealmUpdateParams) []string {
	fields := make([]string, 0, 5)
	if p.DisplayName != nil {
		fields = append(fields, "display_name")
	}
	if p.Subtitle != nil {
		fields = append(fields, "subtitle")
	}
	if p.Status != nil {
		fields = append(fields, "status")
	}
	if p.Settings != nil {
		fields = append(fields, "settings")
	}
	if p.Theme != nil {
		fields = append(fields, "theme")
	}
	return fields
}

// GetLogo returns the realm's logo bytes.
func (s *Service) GetLogo(ctx context.Context, realmID uuid.UUID) (realmentity.Logo, error) {
	return s.repo.GetLogo(ctx, realmID)
}

// SetLogo sanitizes raw (format from content, dimensions, full decode and PNG re-encode) and stores
// it as the realm logo with its audit event in one realm-scoped transaction.
func (s *Service) SetLogo(ctx context.Context, actorType string, actorID *uuid.UUID, realmID uuid.UUID, expectedVersion int, raw []byte) (realmentity.Realm, error) {
	if s.logos == nil {
		return realmentity.Realm{}, errors.Join(realmentity.ErrUnsupportedLogoFormat, errors.New("logo uploads are not enabled"))
	}
	logo, err := s.logos.Sanitize(raw)
	if err != nil {
		return realmentity.Realm{}, err
	}
	var updated realmentity.Realm
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.SetLogo(txCtx, realmID, expectedVersion, logo)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &updated.ID,
			EventType:    "realm.logo.updated",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "realm",
			ResourceID:   updated.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata: map[string]any{
				"sha256": logo.SHA256,
				"width":  logo.Width,
				"height": logo.Height,
				"bytes":  len(logo.Data),
			},
		})
	}
	err = txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

// RemoveLogo deletes the realm logo with its audit event in one realm-scoped transaction.
func (s *Service) RemoveLogo(ctx context.Context, actorType string, actorID *uuid.UUID, realmID uuid.UUID, expectedVersion int) (realmentity.Realm, error) {
	var updated realmentity.Realm
	run := func(txCtx context.Context) error {
		var previous string
		var err error
		updated, previous, err = s.repo.RemoveLogo(txCtx, realmID, expectedVersion)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &updated.ID,
			EventType:    "realm.logo.removed",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "realm",
			ResourceID:   updated.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"sha256": previous},
		})
	}
	err := txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

func (s *Service) Disable(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (realmentity.Realm, error) {
	var updated realmentity.Realm
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.Disable(txCtx, id, expectedVersion)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &updated.ID,
			EventType:    "realm.disabled",
			ActorType:    auditentity.ActorAdministrator,
			ActorID:      actorID,
			ResourceType: "realm",
			ResourceID:   updated.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, id, run)
	return updated, err
}

func (s *Service) Delete(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error {
	ev, err := auditusecase.PrepareEvent(ctx, auditentity.Event{
		EventType:    "realm.deleted",
		ActorType:    auditentity.ActorAdministrator,
		ActorID:      actorID,
		ResourceType: "realm",
		Outcome:      auditentity.OutcomeSuccess,
	})
	if err != nil {
		return err
	}
	return s.repo.Delete(ctx, id, expectedVersion, ev)
}

// validateClaimSettings ensures every standard claim and recovery_email_attribute in settings
// references a compatible, non-sensitive attribute in the realm's published schema.
func (s *Service) validateClaimSettings(ctx context.Context, realmID uuid.UUID, settings realmentity.Settings) error {
	if s.schemas == nil || len(settings.StandardClaims) == 0 && settings.RecoveryEmailAttribute == "" {
		return nil
	}
	sv, err := s.schemas.GetPublishedSchema(ctx, realmID)
	if err != nil {
		if errors.Is(err, identityentity.ErrSchemaNotPublished) || errors.Is(err, identityentity.ErrSchemaNotFound) {
			return fmt.Errorf("%w: publish a user schema before mapping claims or recovery attributes", realmentity.ErrInvalidSettings)
		}
		return err
	}
	for claimName, attrName := range settings.StandardClaims {
		std, ok := realmentity.LookupStandardClaim(claimName)
		if !ok {
			return fmt.Errorf("%w: unsupported standard claim %q", realmentity.ErrInvalidSettings, claimName)
		}
		if _, err := sv.Definition.ClaimSource(attrName, std.AttributeTypes); err != nil {
			return fmt.Errorf("%w: standard claim %q: %v", realmentity.ErrInvalidSettings, claimName, err)
		}
	}
	if settings.RecoveryEmailAttribute != "" {
		if _, err := sv.Definition.ClaimSource(settings.RecoveryEmailAttribute, []string{"email"}); err != nil {
			return fmt.Errorf("%w: recovery_email_attribute: %v", realmentity.ErrInvalidSettings, err)
		}
		// Schemas published before ADR-0016 may hold several e-mail attributes. The verification state
		// belongs to the one in use, so it cannot move to another that users never confirmed.
		if len(sv.Definition.EmailAttributes()) > 1 {
			current, err := s.repo.GetByID(ctx, realmID)
			if err != nil {
				return err
			}
			if current.Settings.RecoveryEmailAttribute != settings.RecoveryEmailAttribute {
				return fmt.Errorf("%w: recovery_email_attribute cannot change while the schema has more than one e-mail attribute; publish a schema with only one first", realmentity.ErrInvalidSettings)
			}
		}
	}
	return nil
}

func isZeroSettings(s realmentity.Settings) bool {
	return !s.SelfRegistrationEnabled && !s.SelfDeletionEnabled && s.MFAPolicy == "" && s.PasswordMinLength == 0 &&
		s.SessionTTLSeconds == 0 && s.SessionIdleSeconds == 0 && s.StandardClaims == nil &&
		!s.PasswordResetEnabled && s.RecoveryEmailAttribute == "" && s.EmailChangeCurrentConfirmation == ""
}
