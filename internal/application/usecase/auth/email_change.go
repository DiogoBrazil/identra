package auth

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var _ inbound.EmailChangeUseCase = (*EmailChangeService)(nil)

// EmailChangeDeps groups explicit dependencies for EmailChangeService.
type EmailChangeDeps struct {
	Repo        outbound.EmailChangeRepository
	Identity    inbound.IdentityUseCase
	Auth        inbound.AuthUseCase
	IndexHasher outbound.SensitiveIndexHasher
	Notifier    inbound.EmailChangeNotifier
	RateLimiter outbound.RateLimiter
	Logout      outbound.LogoutNotifier
	Tx          outbound.TxManager
	Audit       inbound.AuditUseCase
	PublicBase  string
}

// EmailChangeService orchestrates the verified, multi-step self-service e-mail change lifecycle.
type EmailChangeService struct {
	repo        outbound.EmailChangeRepository
	identity    inbound.IdentityUseCase
	auth        inbound.AuthUseCase
	indexHasher outbound.SensitiveIndexHasher
	notifier    inbound.EmailChangeNotifier
	rateLimiter outbound.RateLimiter
	logout      outbound.LogoutNotifier
	tx          outbound.TxManager
	audit       inbound.AuditUseCase
	publicBase  string
	now         func() time.Time
}

// NewEmailChangeService constructs an EmailChangeService with explicit dependencies.
func NewEmailChangeService(deps EmailChangeDeps) *EmailChangeService {
	return &EmailChangeService{
		repo:        deps.Repo,
		identity:    deps.Identity,
		auth:        deps.Auth,
		indexHasher: deps.IndexHasher,
		notifier:    deps.Notifier,
		rateLimiter: deps.RateLimiter,
		logout:      deps.Logout,
		tx:          deps.Tx,
		audit:       deps.Audit,
		publicBase:  strings.TrimRight(deps.PublicBase, "/"),
		now:         func() time.Time { return time.Now().UTC() },
	}
}

func (s *EmailChangeService) CanChange(rl realmentity.Realm) bool {
	return s != nil && s.notifier != nil && authentity.EmailVerificationRequired(rl)
}

func (s *EmailChangeService) GetPending(ctx context.Context, realmID, userID uuid.UUID) (*authentity.EmailChangeRequest, error) {
	if s == nil || s.repo == nil {
		return nil, nil
	}
	return s.repo.GetPendingEmailChange(ctx, realmID, userID)
}

func (s *EmailChangeService) RequestChange(
	ctx context.Context,
	rl realmentity.Realm,
	sess authentity.Session,
	user identityentity.User,
	newEmail, currentPassword, mfaCode, clientIP string,
) (authentity.EmailChangeRequest, error) {
	if !s.CanChange(rl) {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeUnavailable
	}

	sv, err := s.identity.GetPublishedSchema(ctx, rl.ID)
	if err != nil {
		return authentity.EmailChangeRequest{}, err
	}
	compiled, err := identityentity.PrepareAndCompile(sv.Definition)
	if err != nil {
		return authentity.EmailChangeRequest{}, err
	}

	attr, ok := findAttributeByName(compiled.Definition, rl.Settings.RecoveryEmailAttribute)
	if !ok || attr.Type != identityentity.TypeEmail || !attr.VisibleToUser || !attr.EditableByUser {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeNotEditable
	}

	trimmedNew := strings.TrimSpace(newEmail)
	normNew, err := identityentity.NormalizeEmail(trimmedNew)
	if err != nil {
		return authentity.EmailChangeRequest{}, fmt.Errorf("%w: %v", identityentity.ErrInvalidUserAttributes, err)
	}

	// Validate against the full published schema (length bounds, patterns, required fields).
	candidateAttrs := maps.Clone(user.Attributes)
	if candidateAttrs == nil {
		candidateAttrs = map[string]any{}
	}
	candidateAttrs[attr.Name] = trimmedNew
	if _, err := compiled.ValidateAttributes(candidateAttrs); err != nil {
		return authentity.EmailChangeRequest{}, err
	}

	oldEmail := identityusecase.EmailAddress(user, attr.Name)
	if oldEmail != "" {
		if normOld, err := identityentity.NormalizeEmail(oldEmail); err == nil && normOld == normNew {
			return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeSameAddress
		}
	}

	// Enforce global rate limit before step-up and mail queueing.
	subjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimUser, Key: user.ID.String()},
	}
	if clientIP != "" {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: clientIP})
	}
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthEmailChangeRequest, rl.ID, subjects...); err != nil {
		return authentity.EmailChangeRequest{}, err
	}

	// Step-up authentication: current password + active second factor when MFA is enabled.
	if err := s.auth.ReauthenticateForSensitiveChange(ctx, rl, user.ID, currentPassword, mfaCode); err != nil {
		return authentity.EmailChangeRequest{}, err
	}

	indexValue, err := s.normalizeUniqueValue(rl.ID, attr, trimmedNew)
	if err != nil {
		return authentity.EmailChangeRequest{}, fmt.Errorf("%w: %v", identityentity.ErrInvalidUserAttributes, err)
	}
	if attr.Unique || attr.LoginIdentifier {
		available, err := s.repo.IsUniqueAttributeAvailable(ctx, rl.ID, attr.ID, indexValue, user.ID)
		if err != nil {
			return authentity.EmailChangeRequest{}, err
		}
		if !available {
			return authentity.EmailChangeRequest{}, identityentity.ErrDuplicateAttribute
		}
	}

	confirmRaw, confirmHash := generateTokenPair()
	var cancelRaw string
	var cancelHash []byte
	if oldEmail != "" {
		cancelRaw, cancelHash = generateTokenPair()
	}

	sessID := sess.ID
	expiresAt := s.now().Add(authentity.EmailChangeTTL)
	locale := realmLocale(rl)
	confirmLink := s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/verify-email-change?token=" + url.QueryEscape(confirmRaw)
	cancelLink := ""
	if cancelRaw != "" {
		cancelLink = s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/cancel-email-change?token=" + url.QueryEscape(cancelRaw)
	}

	var created authentity.EmailChangeRequest
	run := func(txCtx context.Context) error {
		var err error
		created, err = s.repo.CreateEmailChangeRequest(txCtx, outbound.EmailChangeCreateParams{
			RealmID:            rl.ID,
			UserID:             user.ID,
			AttributeID:        attr.ID,
			AttributeName:      attr.Name,
			OldEmail:           oldEmail,
			NewEmail:           trimmedNew,
			NewEmailNormalized: indexValue,
			RequestedSessionID: &sessID,
			ConfirmTokenHash:   confirmHash,
			CancelTokenHash:    cancelHash,
			ExpiresAt:          expiresAt,
		})
		if err != nil {
			return err
		}
		if err := txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.email_change.requested",
			ActorType:    auditentity.ActorUser,
			ActorID:      &user.ID,
			ResourceType: "email_change_request",
			ResourceID:   created.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		}); err != nil {
			return err
		}
		if err := s.notifier.EnqueueEmailChangeConfirm(txCtx, rl.ID, trimmedNew, confirmLink, rl.DisplayName, locale); err != nil {
			return err
		}
		if oldEmail != "" {
			if err := s.notifier.EnqueueEmailChangeNotice(txCtx, rl.ID, oldEmail, trimmedNew, cancelLink, rl.DisplayName, locale); err != nil {
				return err
			}
		}
		return nil
	}
	if err := txaudit.InRealm(ctx, s.tx, rl.ID, run); err != nil {
		return authentity.EmailChangeRequest{}, err
	}
	return created, nil
}

func (s *EmailChangeService) ResendPending(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, clientIP string) (authentity.EmailChangeRequest, error) {
	if !s.CanChange(rl) {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeUnavailable
	}
	subjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimUser, Key: userID.String()},
	}
	if clientIP != "" {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: clientIP})
	}
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthEmailChangeResend, rl.ID, subjects...); err != nil {
		return authentity.EmailChangeRequest{}, err
	}

	confirmRaw, confirmHash := generateTokenPair()
	expiresAt := s.now().Add(authentity.EmailChangeTTL)
	locale := realmLocale(rl)
	confirmLink := s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/verify-email-change?token=" + url.QueryEscape(confirmRaw)

	var updated authentity.EmailChangeRequest
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.RotateEmailChangeConfirmToken(txCtx, rl.ID, userID, confirmHash, expiresAt, authentity.EmailChangeResendCooldown)
		if err != nil {
			return err
		}
		if err := txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.email_change.resent",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "email_change_request",
			ResourceID:   updated.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		}); err != nil {
			return err
		}
		return s.notifier.EnqueueEmailChangeConfirm(txCtx, rl.ID, updated.NewEmail, confirmLink, rl.DisplayName, locale)
	}
	if err := txaudit.InRealm(ctx, s.tx, rl.ID, run); err != nil {
		return authentity.EmailChangeRequest{}, err
	}
	return updated, nil
}

func (s *EmailChangeService) CancelPending(ctx context.Context, rl realmentity.Realm, userID uuid.UUID) error {
	run := func(txCtx context.Context) error {
		cancelled, err := s.repo.CancelPendingEmailChange(txCtx, rl.ID, userID)
		if err != nil {
			return err
		}
		if !cancelled {
			return authentity.ErrEmailChangeNoPending
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.email_change.cancelled",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	return txaudit.InRealm(ctx, s.tx, rl.ID, run)
}

func (s *EmailChangeService) InspectConfirmToken(ctx context.Context, rl realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error) {
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	return s.repo.PeekEmailChangeToken(ctx, rl.ID, authentity.PurposeEmailChange, authentity.HashSessionToken(rawToken))
}

func (s *EmailChangeService) InspectCancelToken(ctx context.Context, rl realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error) {
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	return s.repo.PeekEmailChangeToken(ctx, rl.ID, authentity.PurposeEmailChangeCancel, authentity.HashSessionToken(rawToken))
}

func (s *EmailChangeService) CancelByToken(ctx context.Context, rl realmentity.Realm, rawToken string) error {
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return authentity.ErrActionTokenInvalid
	}
	run := func(txCtx context.Context) error {
		userID, err := s.repo.CancelEmailChangeByToken(txCtx, rl.ID, authentity.HashSessionToken(rawToken))
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.email_change.cancelled_by_old_email",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	return txaudit.InRealm(ctx, s.tx, rl.ID, run)
}

func (s *EmailChangeService) CompleteChange(ctx context.Context, rl realmentity.Realm, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error) {
	if !authentity.EmailVerificationRequired(rl) {
		return authentity.EmailChangeResult{}, authentity.ErrEmailChangeUnavailable
	}
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}

	sv, err := s.identity.GetPublishedSchema(ctx, rl.ID)
	if err != nil {
		return authentity.EmailChangeResult{}, err
	}
	compiled, err := identityentity.PrepareAndCompile(sv.Definition)
	if err != nil {
		return authentity.EmailChangeResult{}, err
	}

	buildUpdated := func(currentAttrs map[string]any, attrName, newEmail string) (map[string]any, []identityentity.UniqueAttributeEntry, error) {
		merged := maps.Clone(currentAttrs)
		if merged == nil {
			merged = map[string]any{}
		}
		merged[attrName] = newEmail
		if _, err := compiled.ValidateAttributes(merged); err != nil {
			return nil, nil, err
		}
		entries, err := s.buildUniqueEntries(rl.ID, compiled.Definition, merged)
		if err != nil {
			return nil, nil, err
		}
		return merged, entries, nil
	}

	var result authentity.EmailChangeResult
	run := func(txCtx context.Context) error {
		var err error
		result, err = s.repo.CompleteEmailChange(txCtx, rl.ID, authentity.HashSessionToken(rawToken), sv.VersionNumber, callerSessionID, buildUpdated)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.email_change.completed",
			ActorType:    auditentity.ActorUser,
			ActorID:      &result.UserID,
			ResourceType: "user",
			ResourceID:   result.UserID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata: map[string]any{
				"preserved_session": result.PreservedSession,
				"revoked_sessions":  result.RevokedSessionCount,
			},
		})
	}
	if err := txaudit.InRealm(ctx, s.tx, rl.ID, run); err != nil {
		return authentity.EmailChangeResult{}, err
	}
	if s.logout != nil && len(result.LogoutTargets) > 0 {
		s.logout.NotifyLogout(ctx, rl.ID, rl.Slug, result.LogoutTargets)
	}
	return result, nil
}

func (s *EmailChangeService) buildUniqueEntries(realmID uuid.UUID, def identityentity.SchemaDefinition, attrs map[string]any) ([]identityentity.UniqueAttributeEntry, error) {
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

func (s *EmailChangeService) normalizeUniqueValue(realmID uuid.UUID, attr identityentity.AttributeDefinition, rawVal any) (string, error) {
	var derive func(uuid.UUID, uuid.UUID, string) (string, error)
	if s.indexHasher != nil {
		derive = s.indexHasher.DeriveIndexValue
	}
	return identityentity.IndexValue(realmID, attr, rawVal, derive)
}

func findAttributeByName(def identityentity.SchemaDefinition, name string) (identityentity.AttributeDefinition, bool) {
	for _, a := range def.Attributes {
		if a.Name == name {
			return a, true
		}
	}
	return identityentity.AttributeDefinition{}, false
}

func realmLocale(rl realmentity.Realm) string {
	if rl.Theme.DefaultLocale != "" {
		return rl.Theme.DefaultLocale
	}
	return "pt-BR"
}
