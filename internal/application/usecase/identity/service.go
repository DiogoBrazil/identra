// Package identity implements application use cases for dynamic user schemas and realm user directories.
package identity

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var (
	_ inbound.IdentityUseCase   = (*Service)(nil)
	_ inbound.UserAvatarUseCase = (*Service)(nil)
)

// PublishGuard validates that a candidate schema does not break realm claims, recovery settings,
// or client claim mappings before publication.
type PublishGuard func(ctx context.Context, realmID uuid.UUID, next identityentity.SchemaDefinition) error

// RealmLookup loads the realm whose password policy applies to new users.
type RealmLookup interface {
	GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error)
}

type schemaCacheKey struct {
	realmID       uuid.UUID
	versionNumber int
}

// Service manages realm user schemas, user identities, dynamic uniqueness, and login lookup.
type Service struct {
	repo         outbound.IdentityRepository
	hasher       outbound.PasswordHasher
	indexHasher  outbound.SensitiveIndexHasher
	tx           outbound.TxManager
	audit        inbound.AuditUseCase
	publishGuard PublishGuard
	// realms enforces the realm password policy on created users; nil skips that check.
	realms RealmLookup
	// avatarSanitizer validates and normalizes uploaded profile photos; nil disables uploads.
	avatarSanitizer outbound.AvatarSanitizer
	// avatarRepo persists user profile photos in user_avatars.
	avatarRepo outbound.UserAvatarRepository

	mu    sync.RWMutex
	cache map[schemaCacheKey]*identityentity.CompiledSchema
}

// Option configures optional Service dependencies.
type Option func(*Service)

// WithAvatarSanitizer enables profile photo sanitization through sanitizer.
func WithAvatarSanitizer(sanitizer outbound.AvatarSanitizer) Option {
	return func(s *Service) { s.avatarSanitizer = sanitizer }
}

// WithAvatarRepository configures persistence for user profile photos.
func WithAvatarRepository(repo outbound.UserAvatarRepository) Option {
	return func(s *Service) { s.avatarRepo = repo }
}

// NewService constructs an identity Service with explicit dependencies (no raw masterKey, no setters).
func NewService(
	repo outbound.IdentityRepository,
	hasher outbound.PasswordHasher,
	indexHasher outbound.SensitiveIndexHasher,
	tx outbound.TxManager,
	audit inbound.AuditUseCase,
	publishGuard PublishGuard,
	realms RealmLookup,
	opts ...Option,
) *Service {
	s := &Service{
		repo:         repo,
		hasher:       hasher,
		indexHasher:  indexHasher,
		tx:           tx,
		audit:        audit,
		publishGuard: publishGuard,
		realms:       realms,
		cache:        make(map[schemaCacheKey]*identityentity.CompiledSchema),
	}
	if ar, ok := repo.(outbound.UserAvatarRepository); ok {
		s.avatarRepo = ar
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, def identityentity.SchemaDefinition) (identityentity.SchemaVersion, error) {
	compiled, err := identityentity.PrepareAndCompile(identityentity.NormalizeIdentityAttributes(def))
	if err != nil {
		return identityentity.SchemaVersion{}, err
	}
	if err := identityentity.CheckIdentityRules(compiled.Definition); err != nil {
		return identityentity.SchemaVersion{}, err
	}
	var published *identityentity.SchemaDefinition
	if current, err := s.repo.GetPublishedSchema(ctx, realmID); err == nil {
		published = &current.Definition
	} else if !errors.Is(err, identityentity.ErrSchemaNotPublished) {
		return identityentity.SchemaVersion{}, err
	}
	if err := identityentity.CheckNewAttributeNames(published, compiled.Definition); err != nil {
		return identityentity.SchemaVersion{}, err
	}
	var out identityentity.SchemaVersion
	run := func(txCtx context.Context) error {
		var err error
		out, err = s.repo.CreateSchemaDraft(txCtx, realmID, compiled.Definition, compiled.JSONSchemaRaw)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user_schema.draft_created",
			ActorType:    auditentity.ActorAdministrator,
			ActorID:      actorID,
			ResourceType: "user_schema_version",
			ResourceID:   out.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err = txaudit.InRealm(ctx, s.tx, realmID, run)
	return out, err
}

func (s *Service) PublishSchema(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, versionNumber int) (identityentity.SchemaVersion, identityentity.SchemaImpactReport, error) {
	draft, err := s.repo.GetSchemaVersion(ctx, realmID, versionNumber)
	if err != nil {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
	}
	if draft.Status != identityentity.SchemaStatusDraft {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, identityentity.ErrSchemaVersionConflict
	}

	compiled, err := identityentity.PrepareAndCompile(draft.Definition)
	if err != nil {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
	}

	var report identityentity.SchemaImpactReport
	var prevDef *identityentity.SchemaDefinition
	prev, err := s.repo.GetPublishedSchema(ctx, realmID)
	if err == nil {
		prevDef = &prev.Definition
		report, err = identityentity.ValidateSchemaTransition(prev.Definition, draft.Definition)
		if err != nil {
			return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
		}
	} else if !errors.Is(err, identityentity.ErrSchemaNotPublished) {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
	}
	// A draft may predate the rules.
	if err := identityentity.CheckIdentityRules(draft.Definition); err != nil {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
	}
	if err := identityentity.CheckNewAttributeNames(prevDef, draft.Definition); err != nil {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
	}
	if s.publishGuard != nil {
		if err := s.publishGuard(ctx, realmID, draft.Definition); err != nil {
			return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, fmt.Errorf("%w: %w", identityentity.ErrIncompatibleSchemaChange, err)
		}
	}

	reindexer := func(u identityentity.User) ([]identityentity.UniqueAttributeEntry, error) {
		if _, err := compiled.ValidateAttributes(u.Attributes); err != nil {
			return nil, fmt.Errorf("%w: an existing user profile requires migration", identityentity.ErrIncompatibleSchemaChange)
		}
		report.AffectedUsersCount++
		return s.buildUniqueEntries(realmID, compiled.Definition, u.Attributes)
	}

	var published identityentity.SchemaVersion
	run := func(txCtx context.Context) error {
		var err error
		published, err = s.repo.PublishSchema(txCtx, realmID, versionNumber, prev.VersionNumber, reindexer)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user_schema.published",
			ActorType:    auditentity.ActorAdministrator,
			ActorID:      actorID,
			ResourceType: "user_schema_version",
			ResourceID:   published.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"version_number": versionNumber},
		})
	}
	err = txaudit.InRealm(ctx, s.tx, realmID, run)
	if err != nil {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
	}

	s.mu.Lock()
	s.cache[schemaCacheKey{realmID: realmID, versionNumber: published.VersionNumber}] = compiled
	s.mu.Unlock()

	return published, report, nil
}

func (s *Service) GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error) {
	sv, _, err := s.loadCompiledPublishedSchema(ctx, realmID)
	return sv, err
}

func (s *Service) CreateUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string) (identityentity.User, error) {
	return s.CreateUserWithOptions(ctx, realmID, actorType, actorID, attrs, password, inbound.CreateUserOptions{})
}

func (s *Service) CreateUserWithOptions(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string, opts inbound.CreateUserOptions) (identityentity.User, error) {
	if password != "" && s.realms != nil {
		rl, err := s.realms.GetByID(ctx, realmID)
		if err != nil {
			return identityentity.User{}, err
		}
		if err := authentity.CheckPasswordLength(rl.Settings, password); err != nil {
			return identityentity.User{}, err
		}
	}
	schemaVer, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.User{}, err
	}

	var sanitizedAvatar *identityentity.Avatar
	if len(opts.RawAvatar) > 0 {
		avatarAttr, hasAvatar := compiled.Definition.AvatarAttribute()
		if !hasAvatar || (actorType == "self_registration" && !avatarAttr.OnRegistration()) {
			return identityentity.User{}, identityentity.ErrAvatarNotEnabled
		}
		if s.avatarSanitizer == nil || s.avatarRepo == nil {
			return identityentity.User{}, identityentity.ErrAvatarNotEnabled
		}
		sanitized, err := s.avatarSanitizer.Sanitize(opts.RawAvatar)
		if err != nil {
			return identityentity.User{}, err
		}
		tok, err := identityentity.NewAvatarPublicToken()
		if err != nil {
			return identityentity.User{}, err
		}
		sanitized.PublicToken = tok
		sanitizedAvatar = &sanitized
	}

	if _, err := compiled.ValidateAttributes(attrs); err != nil {
		return identityentity.User{}, err
	}

	uniqueEntries, err := s.buildUniqueEntries(realmID, compiled.Definition, attrs)
	if err != nil {
		return identityentity.User{}, err
	}

	var passwordHash string
	if password != "" {
		if s.hasher == nil {
			return identityentity.User{}, errors.New("password hasher not configured")
		}
		passwordHash, err = s.hasher.Hash(ctx, password)
		if err != nil {
			return identityentity.User{}, err
		}
	}

	userID := uuid.NewV7()

	clonedAttrs := maps.Clone(attrs)
	if clonedAttrs == nil {
		clonedAttrs = map[string]any{}
	}

	u := identityentity.User{
		ID:            userID,
		RealmID:       realmID,
		Enabled:       true,
		Attributes:    clonedAttrs,
		SchemaVersion: schemaVer.VersionNumber,
		Version:       1,
	}
	if opts.EmailVerified {
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}

	var created identityentity.User
	run := func(txCtx context.Context) error {
		var err error
		if sanitizedAvatar != nil {
			created, err = s.avatarRepo.CreateUserWithAvatar(txCtx, realmID, u, uniqueEntries, passwordHash, *sanitizedAvatar)
		} else {
			created, err = s.repo.CreateUser(txCtx, realmID, u, uniqueEntries, passwordHash)
		}
		if err != nil {
			return err
		}
		var meta map[string]any
		if sanitizedAvatar != nil {
			meta = map[string]any{"has_avatar": true}
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user.created",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "user",
			ResourceID:   created.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     meta,
		})
	}
	err = txaudit.InRealm(ctx, s.tx, realmID, run)
	return created, err
}

func (s *Service) GetUser(ctx context.Context, realmID, userID uuid.UUID) (identityentity.User, error) {
	return s.repo.GetUserByID(ctx, realmID, userID)
}

func (s *Service) ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int, maskSensitive bool) ([]identityentity.User, error) {
	if limit <= 0 || limit > 100 {
		return nil, errors.New("limit must be between 1 and 100")
	}
	if offset < 0 {
		offset = 0
	}
	users, err := s.repo.ListUsers(ctx, realmID, limit, offset)
	if err != nil {
		return nil, err
	}
	if !maskSensitive || len(users) == 0 {
		return users, nil
	}
	_, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return nil, err
	}
	for i := range users {
		users[i] = users[i].Masked(compiled.Definition)
	}
	return users, nil
}

func (s *Service) UpdateUserProfile(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, patchAttrs map[string]any, isSelfEdit bool) (identityentity.User, error) {
	// Without the realm e-mail attribute a changed address is never verified by link, only unverified.
	res, err := s.UpdateUser(ctx, realmentity.Realm{ID: realmID}, actorType, actorID, userID, expectedVersion,
		inbound.UserUpdate{Attributes: patchAttrs, SelfEdit: isSelfEdit})
	return res.User, err
}

// UpdateUser applies upd in one transaction. When the realm e-mail attribute changes, the address
// becomes unverified unless upd.EmailVerified says otherwise.
func (s *Service) UpdateUser(ctx context.Context, rl realmentity.Realm, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, upd inbound.UserUpdate) (inbound.UserUpdateResult, error) {
	realmID := rl.ID
	current, err := s.repo.GetUserByID(ctx, realmID, userID)
	if err != nil {
		return inbound.UserUpdateResult{}, err
	}
	if current.Version != expectedVersion {
		return inbound.UserUpdateResult{}, identityentity.ErrUserConflict
	}

	// A request that only sets the verification state leaves the profile alone.
	updateProfile := len(upd.Attributes) > 0 || upd.EmailVerified == nil
	after := current
	var schemaVersion int
	var uniqueEntries []identityentity.UniqueAttributeEntry
	// The address verified so far may live in an e-mail attribute the realm stopped managing; it must not
	// come back as verified after being edited in the meantime.
	verifiedAddressChanged := false
	if updateProfile {
		schemaVer, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
		if err != nil {
			return inbound.UserUpdateResult{}, err
		}
		merged, err := mergeAttributes(compiled, current.Attributes, upd.Attributes, upd.SelfEdit)
		if err != nil {
			return inbound.UserUpdateResult{}, err
		}
		if uniqueEntries, err = s.buildUniqueEntries(realmID, compiled.Definition, merged); err != nil {
			return inbound.UserUpdateResult{}, err
		}
		schemaVersion = schemaVer.VersionNumber
		after.Attributes = merged
		if rl.Settings.RecoveryEmailAttribute == "" {
			for _, name := range compiled.Definition.EmailAttributes() {
				verifiedAddressChanged = verifiedAddressChanged || EmailChanged(current, after, name)
			}
		}
	}

	emailChanged := EmailChanged(current, after, rl.Settings.RecoveryEmailAttribute)
	if upd.SelfEdit && rl.Settings.RecoveryEmailAttribute != "" && emailChanged {
		return inbound.UserUpdateResult{}, identityentity.ErrEmailChangeRequiresVerification
	}
	verified := current.EmailVerified() && !emailChanged && !verifiedAddressChanged
	if upd.EmailVerified != nil {
		verified = *upd.EmailVerified
	}

	var updated identityentity.User
	run := func(txCtx context.Context) error {
		updated = current
		if updateProfile {
			var err error
			if updated, err = s.repo.UpdateUser(txCtx, realmID, userID, expectedVersion, after.Attributes, schemaVersion, uniqueEntries); err != nil {
				return err
			}
			if err := s.recordUserEvent(txCtx, realmID, "user.updated", actorType, actorID, userID); err != nil {
				return err
			}
		}
		if verified == updated.EmailVerified() {
			return nil
		}
		var err error
		if updated, err = s.repo.SetEmailVerified(txCtx, realmID, userID, verified); err != nil {
			return err
		}
		return s.recordUserEvent(txCtx, realmID, emailVerificationEvent(verified), actorType, actorID, userID)
	}
	if err := txaudit.InRealm(ctx, s.tx, realmID, run); err != nil {
		return inbound.UserUpdateResult{}, err
	}
	return inbound.UserUpdateResult{User: updated, VerificationNeeded: emailChanged && !verified}, nil
}

// mergeAttributes applies patch to current, enforcing the schema and, for self edits, editability.
func mergeAttributes(compiled *identityentity.CompiledSchema, current, patch map[string]any, selfEdit bool) (map[string]any, error) {
	merged := maps.Clone(current)
	if merged == nil {
		merged = map[string]any{}
	}
	byName := make(map[string]identityentity.AttributeDefinition, len(compiled.Definition.Attributes))
	for _, attr := range compiled.Definition.Attributes {
		byName[attr.Name] = attr
	}
	for k, v := range patch {
		attr, exists := byName[k]
		if !exists {
			return nil, &identityentity.AttributeValidationError{
				AttributeName: k,
				Code:          identityentity.ValidationUnknownAttr,
				Detail:        fmt.Sprintf("unknown attribute %q", k),
			}
		}
		if attr.Type == identityentity.TypeAvatar {
			return nil, &identityentity.AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           identityentity.ValidationAvatarEndpoint,
				Detail:         fmt.Sprintf("avatar attribute %q must be updated through the avatar endpoint", k),
			}
		}
		if selfEdit && !attr.EditableByUser {
			return nil, fmt.Errorf("%w: %s", identityentity.ErrAttributeNotEditable, k)
		}
		if v == nil {
			delete(merged, k)
		} else {
			merged[k] = v
		}
	}
	if _, err := compiled.ValidateAttributes(merged); err != nil {
		return nil, err
	}
	return merged, nil
}

func emailVerificationEvent(verified bool) string {
	if verified {
		return "user.email_verification.verified"
	}
	return "user.email_verification.revoked"
}

func (s *Service) recordUserEvent(ctx context.Context, realmID uuid.UUID, eventType, actorType string, actorID *uuid.UUID, userID uuid.UUID) error {
	return txaudit.Record(ctx, s.audit, auditentity.Event{
		RealmID:      &realmID,
		EventType:    eventType,
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: "user",
		ResourceID:   userID.String(),
		Outcome:      auditentity.OutcomeSuccess,
	})
}

func (s *Service) SetEmailVerified(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, verified bool) (identityentity.User, error) {
	var updated identityentity.User
	run := func(txCtx context.Context) error {
		var err error
		if updated, err = s.repo.SetEmailVerified(txCtx, realmID, userID, verified); err != nil {
			return err
		}
		return s.recordUserEvent(txCtx, realmID, emailVerificationEvent(verified), actorType, actorID, userID)
	}
	err := txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

func (s *Service) DisableUser(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) (identityentity.User, error) {
	var updated identityentity.User
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.DisableUser(txCtx, realmID, userID, expectedVersion)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user.disabled",
			ActorType:    auditentity.ActorAdministrator,
			ActorID:      actorID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

func (s *Service) DeleteUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) error {
	run := func(txCtx context.Context) error {
		if err := s.repo.DeleteUser(txCtx, realmID, userID, expectedVersion); err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user.deleted",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	return txaudit.InRealm(ctx, s.tx, realmID, run)
}

func (s *Service) GetUserAvatar(ctx context.Context, realmID, userID uuid.UUID) (identityentity.Avatar, error) {
	if s.avatarRepo == nil {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	return s.avatarRepo.GetAvatar(ctx, realmID, userID)
}

func (s *Service) GetUserAvatarByPublicToken(ctx context.Context, realmID uuid.UUID, publicToken string) (identityentity.Avatar, error) {
	if s.avatarRepo == nil || !identityentity.ValidAvatarPublicToken(publicToken) {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	_, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		if errors.Is(err, identityentity.ErrSchemaNotPublished) {
			return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
		}
		return identityentity.Avatar{}, err
	}
	attr, ok := compiled.Definition.AvatarAttribute()
	if !ok || !attr.PublicURL {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	return s.avatarRepo.GetAvatarByPublicToken(ctx, realmID, publicToken)
}

func (s *Service) SetUserAvatar(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, raw []byte, selfEdit bool) (identityentity.User, error) {
	if s.avatarSanitizer == nil || s.avatarRepo == nil {
		return identityentity.User{}, identityentity.ErrAvatarNotEnabled
	}
	_, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.User{}, err
	}
	attr, ok := compiled.Definition.AvatarAttribute()
	if !ok {
		return identityentity.User{}, identityentity.ErrAvatarNotEnabled
	}
	if selfEdit && (!attr.VisibleToUser || !attr.EditableByUser) {
		return identityentity.User{}, identityentity.ErrAvatarNotEditable
	}
	avatar, err := s.avatarSanitizer.Sanitize(raw)
	if err != nil {
		return identityentity.User{}, err
	}
	tok, err := identityentity.NewAvatarPublicToken()
	if err != nil {
		return identityentity.User{}, err
	}
	avatar.PublicToken = tok
	var updated identityentity.User
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.avatarRepo.SetAvatar(txCtx, realmID, userID, expectedVersion, avatar)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user.avatar.updated",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata: map[string]any{
				"sha256": avatar.SHA256,
				"width":  avatar.Width,
				"height": avatar.Height,
				"bytes":  len(avatar.Data),
			},
		})
	}
	err = txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

func (s *Service) RemoveUserAvatar(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, selfEdit bool) (identityentity.User, error) {
	if s.avatarRepo == nil {
		return identityentity.User{}, identityentity.ErrAvatarNotFound
	}
	if selfEdit {
		_, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
		if err != nil {
			return identityentity.User{}, err
		}
		attr, ok := compiled.Definition.AvatarAttribute()
		if !ok {
			return identityentity.User{}, identityentity.ErrAvatarNotEnabled
		}
		if !attr.VisibleToUser || !attr.EditableByUser {
			return identityentity.User{}, identityentity.ErrAvatarNotEditable
		}
	}
	var updated identityentity.User
	run := func(txCtx context.Context) error {
		var previous string
		var err error
		updated, previous, err = s.avatarRepo.RemoveAvatar(txCtx, realmID, userID, expectedVersion)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user.avatar.removed",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"sha256": previous},
		})
	}
	err := txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

func (s *Service) LookupByLoginIdentifier(ctx context.Context, realmID uuid.UUID, rawIdentifier string) (identityentity.User, error) {
	version, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.User{}, err
	}

	candidates := make([]outbound.LoginCandidate, 0, 2)
	for _, attr := range compiled.Definition.Attributes {
		if !attr.LoginIdentifier {
			continue
		}
		candidate, err := s.normalizeUniqueValue(realmID, attr, rawIdentifier)
		if err != nil {
			continue
		}
		candidates = append(candidates, outbound.LoginCandidate{AttributeID: attr.ID, Value: candidate})
	}
	if len(candidates) == 0 {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	return s.repo.FindByLoginIdentifier(ctx, realmID, version.VersionNumber, candidates)
}

// EmailAddress returns the trimmed value of the e-mail attribute attr, or "" when absent.
func EmailAddress(u identityentity.User, attr string) string {
	if attr == "" {
		return ""
	}
	v, _ := u.Attributes[attr].(string)
	return strings.TrimSpace(v)
}

// EmailChanged reports whether the e-mail attribute attr differs between before and after.
func EmailChanged(before, after identityentity.User, attr string) bool {
	return !strings.EqualFold(EmailAddress(before, attr), EmailAddress(after, attr))
}

func (s *Service) loadCompiledPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, *identityentity.CompiledSchema, error) {
	sv, err := s.repo.GetPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.SchemaVersion{}, nil, err
	}
	key := schemaCacheKey{realmID: realmID, versionNumber: sv.VersionNumber}

	s.mu.RLock()
	cached := s.cache[key]
	s.mu.RUnlock()
	if cached != nil {
		return sv, cached, nil
	}

	compiled, err := identityentity.PrepareAndCompile(sv.Definition)
	if err != nil {
		return identityentity.SchemaVersion{}, nil, err
	}

	s.mu.Lock()
	s.cache[key] = compiled
	s.mu.Unlock()
	return sv, compiled, nil
}

func (s *Service) buildUniqueEntries(realmID uuid.UUID, def identityentity.SchemaDefinition, attrs map[string]any) ([]identityentity.UniqueAttributeEntry, error) {
	entries := make([]identityentity.UniqueAttributeEntry, 0)
	for _, attr := range def.Attributes {
		if !attr.Unique && !attr.LoginIdentifier {
			continue
		}
		val, present := attrs[attr.Name]
		if !present || val == nil {
			continue
		}
		normVal, err := s.normalizeUniqueValue(realmID, attr, val)
		if err != nil {
			return nil, err
		}
		entries = append(entries, identityentity.UniqueAttributeEntry{
			AttributeID:       attr.ID,
			AttributeName:     attr.Name,
			AttributeLabel:    attr.Label,
			NormalizedValue:   normVal,
			IsLoginIdentifier: attr.LoginIdentifier,
		})
	}
	return entries, nil
}

func (s *Service) normalizeUniqueValue(realmID uuid.UUID, attr identityentity.AttributeDefinition, rawVal any) (string, error) {
	var derive func(uuid.UUID, uuid.UUID, string) (string, error)
	if s.indexHasher != nil {
		derive = s.indexHasher.DeriveIndexValue
	}
	return identityentity.IndexValue(realmID, attr, rawVal, derive)
}
