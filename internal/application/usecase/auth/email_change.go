package auth

import (
	"context"
	"errors"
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
	return s != nil && s.notifier != nil && authentity.HasAccountEmail(rl)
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

	_, compiled, attr, err := s.editableEmailAttribute(ctx, rl)
	if err != nil {
		return authentity.EmailChangeRequest{}, err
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
	proof, err := s.auth.ReauthenticateForSensitiveChange(ctx, rl, user.ID, currentPassword, mfaCode)
	if err != nil {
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

	// An address that was never verified may belong to someone else: it gets neither a say nor a notice.
	noticeEmail := oldEmail
	if !user.EmailVerified() {
		noticeEmail = ""
	}
	requiresCurrent := authentity.CurrentEmailConfirmationRequired(rl.Settings, proof.TOTP, noticeEmail != "", s.now())
	confirmLink, confirmHash := s.newEmailChangeLink(rl, "verify-email-change")
	var approveLink, cancelLink string
	var approveHash, cancelHash []byte
	if requiresCurrent {
		approveLink, approveHash = s.newEmailChangeLink(rl, "approve-email-change")
	}
	if noticeEmail != "" {
		cancelLink, cancelHash = s.newEmailChangeLink(rl, "cancel-email-change")
	}
	expiresAt := s.now().Add(authentity.EmailChangeTTL)
	locale := realmLocale(rl)

	var created authentity.EmailChangeRequest
	run := func(txCtx context.Context) error {
		var err error
		created, err = s.repo.CreateEmailChangeRequest(txCtx, outbound.EmailChangeCreateParams{
			RealmID:                     rl.ID,
			UserID:                      user.ID,
			AttributeID:                 attr.ID,
			AttributeName:               attr.Name,
			OldEmail:                    oldEmail,
			NewEmail:                    trimmedNew,
			NewEmailNormalized:          indexValue,
			RequestedSessionID:          sess.ID,
			VerifiedPasswordHash:        proof.PasswordHash,
			RequiresCurrentConfirmation: requiresCurrent,
			ConfirmTokenHash:            confirmHash,
			ApproveTokenHash:            approveHash,
			CancelTokenHash:             cancelHash,
			ExpiresAt:                   expiresAt,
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
			Metadata:     map[string]any{"requires_current_confirmation": requiresCurrent},
		}); err != nil {
			return err
		}
		if err := s.notifier.EnqueueEmailChangeConfirm(txCtx, rl.ID, trimmedNew, confirmLink, rl.DisplayName, locale); err != nil {
			return err
		}
		if noticeEmail != "" {
			if err := s.notifier.EnqueueEmailChangeNotice(txCtx, rl.ID, noticeEmail, trimmedNew, approveLink, cancelLink, rl.DisplayName, locale); err != nil {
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

	_, _, attr, err := s.editableEmailAttribute(ctx, rl)
	if err != nil {
		return authentity.EmailChangeRequest{}, err
	}

	confirmLink, confirmHash := s.newEmailChangeLink(rl, "verify-email-change")
	approveLink, approveHash := s.newEmailChangeLink(rl, "approve-email-change")
	cancelLink, cancelHash := s.newEmailChangeLink(rl, "cancel-email-change")
	locale := realmLocale(rl)

	var updated authentity.EmailChangeRequest
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.RotateEmailChangeTokens(txCtx, outbound.EmailChangeRotateParams{
			RealmID:          rl.ID,
			UserID:           userID,
			AttributeID:      attr.ID,
			AttributeName:    attr.Name,
			ConfirmTokenHash: confirmHash,
			ApproveTokenHash: approveHash,
			CancelTokenHash:  cancelHash,
			ExpiresAt:        s.now().Add(authentity.EmailChangeTTL),
			Cooldown:         authentity.EmailChangeResendCooldown,
		})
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
		if updated.AwaitingNew() {
			if err := s.notifier.EnqueueEmailChangeConfirm(txCtx, rl.ID, updated.NewEmail, confirmLink, rl.DisplayName, locale); err != nil {
				return err
			}
		}
		if updated.AwaitingCurrent() {
			return s.notifier.EnqueueEmailChangeNotice(txCtx, rl.ID, updated.OldEmail, updated.NewEmail, approveLink, cancelLink, rl.DisplayName, locale)
		}
		return nil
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
	return s.inspectConfirmation(ctx, rl, authentity.PurposeEmailChange, rawToken)
}

func (s *EmailChangeService) InspectApproveToken(ctx context.Context, rl realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error) {
	return s.inspectConfirmation(ctx, rl, authentity.PurposeEmailChangeApprove, rawToken)
}

func (s *EmailChangeService) inspectConfirmation(ctx context.Context, rl realmentity.Realm, purpose, rawToken string) (authentity.EmailChangePreview, error) {
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	preview, err := s.repo.PeekEmailChangeToken(ctx, rl.ID, purpose, authentity.HashSessionToken(rawToken))
	if err != nil {
		return authentity.EmailChangePreview{}, err
	}
	if _, _, _, err := s.editableEmailAttribute(ctx, rl); err != nil {
		return authentity.EmailChangePreview{}, err
	}
	return preview, nil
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
	return s.confirm(ctx, rl, authentity.PurposeEmailChange, rawToken, callerSessionID)
}

func (s *EmailChangeService) ApproveChange(ctx context.Context, rl realmentity.Realm, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error) {
	return s.confirm(ctx, rl, authentity.PurposeEmailChangeApprove, rawToken, callerSessionID)
}

// confirm records the confirmation of one address and applies the change when none is missing.
func (s *EmailChangeService) confirm(ctx context.Context, rl realmentity.Realm, purpose, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error) {
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}
	result, err := s.confirmOnce(ctx, rl, purpose, rawToken, callerSessionID)
	if errors.Is(err, identityentity.ErrSchemaVersionConflict) {
		// A schema version was published between reading it and locking it: read the new one, once.
		result, err = s.confirmOnce(ctx, rl, purpose, rawToken, callerSessionID)
	}
	if err != nil {
		return authentity.EmailChangeResult{}, err
	}
	if s.logout != nil && len(result.LogoutTargets) > 0 {
		s.logout.NotifyLogout(ctx, rl.ID, rl.Slug, result.LogoutTargets)
	}
	return result, nil
}

func (s *EmailChangeService) confirmOnce(ctx context.Context, rl realmentity.Realm, purpose, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error) {
	sv, compiled, attr, err := s.editableEmailAttribute(ctx, rl)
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
		result, err = s.repo.ConfirmEmailChange(txCtx, outbound.EmailChangeConfirmParams{
			RealmID:               rl.ID,
			Purpose:               purpose,
			TokenHash:             authentity.HashSessionToken(rawToken),
			ExpectedSchemaVersion: sv.VersionNumber,
			AttributeID:           attr.ID,
			AttributeName:         attr.Name,
			CallerSessionID:       callerSessionID,
			BuildUpdated:          buildUpdated,
		})
		if err != nil {
			return err
		}
		eventType := "auth.email_change.new_address_confirmed"
		if purpose == authentity.PurposeEmailChangeApprove {
			eventType = "auth.email_change.current_address_confirmed"
		}
		if err := txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    eventType,
			ActorType:    auditentity.ActorUser,
			ActorID:      &result.UserID,
			ResourceType: "email_change_request",
			ResourceID:   result.RequestID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		}); err != nil || !result.Completed {
			return err
		}
		if err := txaudit.Record(txCtx, s.audit, auditentity.Event{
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
		}); err != nil {
			return err
		}
		if s.notifier == nil || result.OldEmail == "" {
			return nil
		}
		return s.notifier.EnqueueEmailChangeCompleted(txCtx, rl.ID, result.OldEmail, result.NewEmail, rl.DisplayName, realmLocale(rl))
	}
	if err := txaudit.InRealm(ctx, s.tx, rl.ID, run); err != nil {
		return authentity.EmailChangeResult{}, err
	}
	return result, nil
}

// editableEmailAttribute returns the realm's e-mail attribute as currently published. It fails with
// ErrEmailChangeNotEditable when the realm no longer lets users change it.
func (s *EmailChangeService) editableEmailAttribute(ctx context.Context, rl realmentity.Realm) (identityentity.SchemaVersion, *identityentity.CompiledSchema, identityentity.AttributeDefinition, error) {
	sv, err := s.identity.GetPublishedSchema(ctx, rl.ID)
	if err != nil {
		return identityentity.SchemaVersion{}, nil, identityentity.AttributeDefinition{}, err
	}
	compiled, err := identityentity.PrepareAndCompile(sv.Definition)
	if err != nil {
		return identityentity.SchemaVersion{}, nil, identityentity.AttributeDefinition{}, err
	}
	attr, ok := findAttributeByName(compiled.Definition, rl.Settings.RecoveryEmailAttribute)
	if !ok || attr.Type != identityentity.TypeEmail || !attr.VisibleToUser || !attr.EditableByUser {
		return identityentity.SchemaVersion{}, nil, identityentity.AttributeDefinition{}, authentity.ErrEmailChangeNotEditable
	}
	return sv, compiled, attr, nil
}

// newEmailChangeLink mints a single-use token and returns its link and stored hash.
func (s *EmailChangeService) newEmailChangeLink(rl realmentity.Realm, page string) (string, []byte) {
	raw, hash := generateTokenPair()
	return s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/" + page + "?token=" + url.QueryEscape(raw), hash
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
