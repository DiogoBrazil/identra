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

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
)

type schemaCacheKey struct {
	realmID       uuid.UUID
	versionNumber int
}

// Service manages realm user schemas, user identities, dynamic uniqueness, and login lookup.
type Service struct {
	repo      Repository
	hasher    *crypto.PasswordHasher
	masterKey []byte

	mu    sync.RWMutex
	cache map[schemaCacheKey]*CompiledSchema

	// publishGuard rejects a schema that would break configuration referencing its attributes
	// (token claims, password recovery). Optional.
	publishGuard func(ctx context.Context, realmID uuid.UUID, next SchemaDefinition) error
}

// SetPublishGuard installs a check that runs before a schema version is published.
func (s *Service) SetPublishGuard(guard func(ctx context.Context, realmID uuid.UUID, next SchemaDefinition) error) {
	s.publishGuard = guard
}

// NewService constructs an identity Service.
func NewService(repo Repository, hasher *crypto.PasswordHasher, masterKey []byte) *Service {
	copied := make([]byte, len(masterKey))
	copy(copied, masterKey)
	return &Service{
		repo:      repo,
		hasher:    hasher,
		masterKey: copied,
		cache:     make(map[schemaCacheKey]*CompiledSchema),
	}
}

// CreateSchemaDraft validates and compiles def, storing a new draft schema version for realmID.
func (s *Service) CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, def SchemaDefinition) (SchemaVersion, error) {
	compiled, err := PrepareAndCompile(def)
	if err != nil {
		return SchemaVersion{}, err
	}
	ev := audit.Event{
		EventType:    "user_schema.draft_created",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "user_schema_version",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.CreateSchemaDraft(ctx, realmID, compiled.Definition, compiled.JSONSchemaRaw, ev)
}

// PublishSchema verifies transition compatibility against the active schema, previews impact,
// and atomically publishes versionNumber (reindexing unique attributes if existing users exist).
func (s *Service) PublishSchema(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, versionNumber int) (SchemaVersion, SchemaImpactReport, error) {
	draft, err := s.repo.GetSchemaVersion(ctx, realmID, versionNumber)
	if err != nil {
		return SchemaVersion{}, SchemaImpactReport{}, err
	}
	if draft.Status != SchemaStatusDraft {
		return SchemaVersion{}, SchemaImpactReport{}, ErrSchemaVersionConflict
	}

	compiled, err := PrepareAndCompile(draft.Definition)
	if err != nil {
		return SchemaVersion{}, SchemaImpactReport{}, err
	}

	var report SchemaImpactReport
	prev, err := s.repo.GetPublishedSchema(ctx, realmID)
	if err == nil {
		report, err = ValidateSchemaTransition(prev.Definition, draft.Definition)
		if err != nil {
			return SchemaVersion{}, SchemaImpactReport{}, err
		}
	} else if !errors.Is(err, ErrSchemaNotPublished) {
		return SchemaVersion{}, SchemaImpactReport{}, err
	}
	if s.publishGuard != nil {
		if err := s.publishGuard(ctx, realmID, draft.Definition); err != nil {
			return SchemaVersion{}, SchemaImpactReport{}, fmt.Errorf("%w: %w", ErrIncompatibleSchemaChange, err)
		}
	}

	reindexer := func(u User) ([]UniqueAttributeEntry, error) {
		if _, err := compiled.ValidateAttributes(u.Attributes); err != nil {
			return nil, fmt.Errorf("%w: an existing user profile requires migration", ErrIncompatibleSchemaChange)
		}
		report.AffectedUsersCount++
		return s.buildUniqueEntries(realmID, compiled.Definition, u.Attributes)
	}

	ev := audit.Event{
		EventType:    "user_schema.published",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "user_schema_version",
		Outcome:      audit.OutcomeSuccess,
		Metadata:     map[string]any{"version_number": versionNumber},
	}
	published, err := s.repo.PublishSchema(ctx, realmID, versionNumber, prev.VersionNumber, reindexer, ev)
	if err != nil {
		return SchemaVersion{}, SchemaImpactReport{}, err
	}

	s.mu.Lock()
	s.cache[schemaCacheKey{realmID: realmID, versionNumber: published.VersionNumber}] = compiled
	s.mu.Unlock()

	return published, report, nil
}

// GetPublishedSchema returns the currently published schema for realmID.
func (s *Service) GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (SchemaVersion, error) {
	return s.repo.GetPublishedSchema(ctx, realmID)
}

// CreateUser validates attrs against the realm's published schema, extracts unique index entries,
// hashes optional password via Argon2id, and creates the user atomically.
func (s *Service) CreateUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string) (User, error) {
	return s.CreateUserWithOptions(ctx, realmID, actorType, actorID, attrs, password, CreateUserOptions{})
}

// CreateUserOptions carries optional state for a new user.
type CreateUserOptions struct {
	// EmailVerified creates the user with the e-mail already verified (administrator decision).
	EmailVerified bool
}

// CreateUserWithOptions is CreateUser with explicit initial state.
func (s *Service) CreateUserWithOptions(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string, opts CreateUserOptions) (User, error) {
	schemaVer, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return User{}, err
	}

	if _, err := compiled.ValidateAttributes(attrs); err != nil {
		return User{}, err
	}

	uniqueEntries, err := s.buildUniqueEntries(realmID, compiled.Definition, attrs)
	if err != nil {
		return User{}, err
	}

	var passwordHash string
	if password != "" {
		if s.hasher == nil {
			return User{}, errors.New("password hasher not configured")
		}
		passwordHash, err = s.hasher.Hash(ctx, password)
		if err != nil {
			return User{}, err
		}
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return User{}, err
	}

	clonedAttrs := maps.Clone(attrs)
	if clonedAttrs == nil {
		clonedAttrs = map[string]any{}
	}

	u := User{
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

	ev := audit.Event{
		EventType:    "user.created",
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.CreateUser(ctx, realmID, u, uniqueEntries, passwordHash, ev)
}

// GetUser loads a user by ID within realmID.
func (s *Service) GetUser(ctx context.Context, realmID, userID uuid.UUID) (User, error) {
	return s.repo.GetUserByID(ctx, realmID, userID)
}

// ListUsers returns paginated users for realmID, optionally masking attributes marked sensitive=true.
func (s *Service) ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int, maskSensitive bool) ([]User, error) {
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

// UpdateUserProfile merges patchAttrs into the user's attributes, enforces editable_by_user
// when isSelfEdit is true, validates against the published schema, and updates unique indexes atomically.
func (s *Service) UpdateUserProfile(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, patchAttrs map[string]any, isSelfEdit bool) (User, error) {
	schemaVer, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return User{}, err
	}

	current, err := s.repo.GetUserByID(ctx, realmID, userID)
	if err != nil {
		return User{}, err
	}
	if current.Version != expectedVersion {
		return User{}, ErrUserConflict
	}

	merged := maps.Clone(current.Attributes)
	if merged == nil {
		merged = map[string]any{}
	}

	for k, v := range patchAttrs {
		attr, exists := compiled.byName[k]
		if !exists {
			return User{}, fmt.Errorf("%w: unknown attribute %q", ErrInvalidUserAttributes, k)
		}
		if isSelfEdit && !attr.EditableByUser {
			return User{}, fmt.Errorf("%w: %s", ErrAttributeNotEditable, k)
		}
		if v == nil {
			delete(merged, k)
		} else {
			merged[k] = v
		}
	}

	if _, err := compiled.ValidateAttributes(merged); err != nil {
		return User{}, err
	}

	uniqueEntries, err := s.buildUniqueEntries(realmID, compiled.Definition, merged)
	if err != nil {
		return User{}, err
	}

	ev := audit.Event{
		EventType:    "user.updated",
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.UpdateUser(ctx, realmID, userID, expectedVersion, merged, schemaVer.VersionNumber, uniqueEntries, ev)
}

// SetEmailVerified marks the user's e-mail as verified or unverified.
func (s *Service) SetEmailVerified(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, verified bool) (User, error) {
	eventType := "user.email_verification.revoked"
	if verified {
		eventType = "user.email_verification.verified"
	}
	return s.repo.SetEmailVerified(ctx, realmID, userID, verified, audit.Event{
		EventType:    eventType,
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	})
}

// EmailAddress returns the trimmed value of the e-mail attribute attr, or "" when absent.
func EmailAddress(u User, attr string) string {
	if attr == "" {
		return ""
	}
	v, _ := u.Attributes[attr].(string)
	return strings.TrimSpace(v)
}

// EmailChanged reports whether the e-mail attribute attr differs between before and after.
func EmailChanged(before, after User, attr string) bool {
	return !strings.EqualFold(EmailAddress(before, attr), EmailAddress(after, attr))
}

// DisableUser disables a user account within realmID.
func (s *Service) DisableUser(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) (User, error) {
	ev := audit.Event{
		EventType:    "user.disabled",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.DisableUser(ctx, realmID, userID, expectedVersion, ev)
}

// DeleteUser deletes a user account within realmID.
func (s *Service) DeleteUser(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) error {
	ev := audit.Event{
		EventType:    "user.deleted",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.DeleteUser(ctx, realmID, userID, expectedVersion, ev)
}

// LookupByLoginIdentifier normalizes rawIdentifier against all attributes marked login_identifier
// in the realm's published schema and queries user_unique_attributes.
func (s *Service) LookupByLoginIdentifier(ctx context.Context, realmID uuid.UUID, rawIdentifier string) (User, error) {
	version, compiled, err := s.loadCompiledPublishedSchema(ctx, realmID)
	if err != nil {
		return User{}, err
	}

	candidates := make([]LoginCandidate, 0, 2)
	for _, attr := range compiled.Definition.Attributes {
		if !attr.LoginIdentifier {
			continue
		}
		candidate, err := NormalizeUniqueValue(s.masterKey, realmID, attr, rawIdentifier)
		if err != nil {
			continue
		}
		candidates = append(candidates, LoginCandidate{AttributeID: attr.ID, Value: candidate})
	}
	if len(candidates) == 0 {
		return User{}, ErrUserNotFound
	}
	return s.repo.FindByLoginIdentifier(ctx, realmID, version.VersionNumber, candidates)
}

func (s *Service) loadCompiledPublishedSchema(ctx context.Context, realmID uuid.UUID) (SchemaVersion, *CompiledSchema, error) {
	sv, err := s.repo.GetPublishedSchema(ctx, realmID)
	if err != nil {
		return SchemaVersion{}, nil, err
	}
	key := schemaCacheKey{realmID: realmID, versionNumber: sv.VersionNumber}

	s.mu.RLock()
	cached := s.cache[key]
	s.mu.RUnlock()
	if cached != nil {
		return sv, cached, nil
	}

	compiled, err := PrepareAndCompile(sv.Definition)
	if err != nil {
		return SchemaVersion{}, nil, err
	}

	s.mu.Lock()
	s.cache[key] = compiled
	s.mu.Unlock()
	return sv, compiled, nil
}

func (s *Service) buildUniqueEntries(realmID uuid.UUID, def SchemaDefinition, attrs map[string]any) ([]UniqueAttributeEntry, error) {
	entries := make([]UniqueAttributeEntry, 0)
	for _, attr := range def.Attributes {
		if !attr.Unique && !attr.LoginIdentifier {
			continue
		}
		val, present := attrs[attr.Name]
		if !present || val == nil {
			continue
		}
		normVal, err := NormalizeUniqueValue(s.masterKey, realmID, attr, val)
		if err != nil {
			return nil, err
		}
		entries = append(entries, UniqueAttributeEntry{
			AttributeID:       attr.ID,
			NormalizedValue:   normVal,
			IsLoginIdentifier: attr.LoginIdentifier,
		})
	}
	return entries, nil
}
