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

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

var _ inbound.IdentityUseCase = (*Service)(nil)

// PublishGuard validates that a candidate schema does not break realm claims, recovery settings,
// or client claim mappings before publication.
type PublishGuard func(ctx context.Context, realmID uuid.UUID, next identityentity.SchemaDefinition) error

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

	mu    sync.RWMutex
	cache map[schemaCacheKey]*identityentity.CompiledSchema
}

// NewService constructs an identity Service with explicit dependencies (no raw masterKey, no setters).
func NewService(
	repo outbound.IdentityRepository,
	hasher outbound.PasswordHasher,
	indexHasher outbound.SensitiveIndexHasher,
	tx outbound.TxManager,
	audit inbound.AuditUseCase,
	publishGuard PublishGuard,
) *Service {
	return &Service{
		repo:         repo,
		hasher:       hasher,
		indexHasher:  indexHasher,
		tx:           tx,
		audit:        audit,
		publishGuard: publishGuard,
		cache:        make(map[schemaCacheKey]*identityentity.CompiledSchema),
	}
}

func (s *Service) CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, def identityentity.SchemaDefinition) (identityentity.SchemaVersion, error) {
	compiled, err := identityentity.PrepareAndCompile(def)
	if err != nil {
		return identityentity.SchemaVersion{}, err
	}
	var out identityentity.SchemaVersion
	run := func(txCtx context.Context) error {
		var err error
		out, err = s.repo.CreateSchemaDraft(txCtx, realmID, compiled.Definition, compiled.JSONSchemaRaw)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "user_schema.draft_created",
				ActorType:    "administrator",
				ActorID:      actorID,
				ResourceType: "user_schema_version",
				ResourceID:   out.ID.String(),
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
	prev, err := s.repo.GetPublishedSchema(ctx, realmID)
	if err == nil {
		report, err = identityentity.ValidateSchemaTransition(prev.Definition, draft.Definition)
		if err != nil {
			return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
		}
	} else if !errors.Is(err, identityentity.ErrSchemaNotPublished) {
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
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "user_schema.published",
				ActorType:    "administrator",
				ActorID:      actorID,
				ResourceType: "user_schema_version",
				ResourceID:   published.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
				Metadata:     map[string]any{"version_number": versionNumber},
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
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, err
	}

	s.mu.Lock()
	s.cache[schemaCacheKey{realmID: realmID, versionNumber: published.VersionNumber}] = compiled
	s.mu.Unlock()

	return published, report, nil
}

func (s *Service) GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error) {
	return s.repo.GetPublishedSchema(ctx, realmID)
}

func (s *Service) CreateUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string) (identityentity.User, error) {
	return s.CreateUserWithOptions(ctx, realmID, actorType, actorID, attrs, password, inbound.CreateUserOptions{})
}

func (s *Service) CreateUserWithOptions(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string, opts inbound.CreateUserOptions) (identityentity.User, error) {
	schemaVer, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.User{}, err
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

	userID, err := uuid.NewV7()
	if err != nil {
		return identityentity.User{}, err
	}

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
		created, err = s.repo.CreateUser(txCtx, realmID, u, uniqueEntries, passwordHash)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "user.created",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "user",
				ResourceID:   created.ID.String(),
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
	return created, err
}

func (s *Service) GetUser(ctx context.Context, realmID, userID uuid.UUID) (identityentity.User, error) {
	return s.repo.GetUserByID(ctx, realmID, userID)
}

func (s *Service) ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int, maskSensitive bool) ([]identityentity.User, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if offset < 0 {
		offset = 0
	}
	users, err := s.repo.ListUsers(ctx, realmID, limit, offset)
	if err != nil {
		return nil, err
	}
	if !maskSensitive {
		return users, nil
	}

	_, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return users, nil
	}
	sensitiveNames := make([]string, 0)
	for _, attr := range compiled.Definition.Attributes {
		if attr.Sensitive {
			sensitiveNames = append(sensitiveNames, attr.Name)
		}
	}
	if len(sensitiveNames) == 0 {
		return users, nil
	}

	for i := range users {
		if users[i].Attributes == nil {
			continue
		}
		masked := maps.Clone(users[i].Attributes)
		for _, name := range sensitiveNames {
			if _, present := masked[name]; present {
				masked[name] = "[SENSITIVE]"
			}
		}
		users[i].Attributes = masked
	}
	return users, nil
}

func (s *Service) UpdateUserProfile(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, patchAttrs map[string]any, isSelfEdit bool) (identityentity.User, error) {
	schemaVer, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.User{}, err
	}

	current, err := s.repo.GetUserByID(ctx, realmID, userID)
	if err != nil {
		return identityentity.User{}, err
	}
	if current.Version != expectedVersion {
		return identityentity.User{}, identityentity.ErrUserConflict
	}

	merged := maps.Clone(current.Attributes)
	if merged == nil {
		merged = map[string]any{}
	}

	byName := make(map[string]identityentity.AttributeDefinition, len(compiled.Definition.Attributes))
	for _, attr := range compiled.Definition.Attributes {
		byName[attr.Name] = attr
	}

	for k, v := range patchAttrs {
		attr, exists := byName[k]
		if !exists {
			return identityentity.User{}, fmt.Errorf("%w: unknown attribute %q", identityentity.ErrInvalidUserAttributes, k)
		}
		if isSelfEdit && !attr.EditableByUser {
			return identityentity.User{}, fmt.Errorf("%w: %s", identityentity.ErrAttributeNotEditable, k)
		}
		if v == nil {
			delete(merged, k)
		} else {
			merged[k] = v
		}
	}

	if _, err := compiled.ValidateAttributes(merged); err != nil {
		return identityentity.User{}, err
	}

	uniqueEntries, err := s.buildUniqueEntries(realmID, compiled.Definition, merged)
	if err != nil {
		return identityentity.User{}, err
	}

	var updated identityentity.User
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.UpdateUser(txCtx, realmID, userID, expectedVersion, merged, schemaVer.VersionNumber, uniqueEntries)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "user.updated",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "user",
				ResourceID:   userID.String(),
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
	return updated, err
}

func (s *Service) SetEmailVerified(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, verified bool) (identityentity.User, error) {
	eventType := "user.email_verification.revoked"
	if verified {
		eventType = "user.email_verification.verified"
	}
	var updated identityentity.User
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.SetEmailVerified(txCtx, realmID, userID, verified)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    eventType,
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "user",
				ResourceID:   userID.String(),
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

func (s *Service) DisableUser(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) (identityentity.User, error) {
	var updated identityentity.User
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.DisableUser(txCtx, realmID, userID, expectedVersion)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "user.disabled",
				ActorType:    "administrator",
				ActorID:      actorID,
				ResourceType: "user",
				ResourceID:   userID.String(),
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

func (s *Service) DeleteUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) error {
	run := func(txCtx context.Context) error {
		if err := s.repo.DeleteUser(txCtx, realmID, userID, expectedVersion); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &realmID,
				EventType:    "user.deleted",
				ActorType:    actorType,
				ActorID:      actorID,
				ResourceType: "user",
				ResourceID:   userID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	if s.tx != nil {
		return s.tx.WithinRealm(ctx, realmID, run)
	}
	return run(ctx)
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
			NormalizedValue:   normVal,
			IsLoginIdentifier: attr.LoginIdentifier,
		})
	}
	return entries, nil
}

func (s *Service) normalizeUniqueValue(realmID uuid.UUID, attr identityentity.AttributeDefinition, rawVal any) (string, error) {
	if !attr.Sensitive {
		return identityentity.NormalizeUniqueValue(nil, realmID, attr, rawVal)
	}
	str, ok := rawVal.(string)
	if !ok {
		return "", fmt.Errorf("%w: attribute %q must be a string", identityentity.ErrInvalidUserAttributes, attr.Name)
	}
	var norm string
	var err error
	switch attr.Type {
	case identityentity.TypeEmail:
		norm, err = identityentity.NormalizeEmail(str)
	case identityentity.TypeCPF:
		norm, err = identityentity.NormalizeCPF(str)
	case identityentity.TypePhone:
		norm, err = identityentity.NormalizePhone(str)
	case identityentity.TypeString:
		caseSensitive := attr.Validation.CaseSensitive != nil && *attr.Validation.CaseSensitive
		norm, err = identityentity.NormalizeStringIdentifier(str, caseSensitive)
	default:
		return "", fmt.Errorf("%w: type %q cannot be unique", identityentity.ErrInvalidSchemaDefinition, attr.Type)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", identityentity.ErrInvalidUserAttributes, attr.Name, err)
	}
	if s.indexHasher == nil {
		return "", errors.New("sensitive index hasher is required for sensitive unique attributes")
	}
	return s.indexHasher.DeriveIndexValue(realmID, attr.ID, norm)
}
