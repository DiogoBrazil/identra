package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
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

var _ inbound.VerificationUseCase = (*VerificationService)(nil)

// VerificationDeps groups explicit dependencies for VerificationService.
type VerificationDeps struct {
	Tokens      outbound.VerificationTokenRepository
	Identity    inbound.IdentityUseCase
	Hasher      outbound.PasswordHasher
	Notifier    inbound.VerificationNotifier
	RateLimiter outbound.RateLimiter
	Tx          outbound.TxManager
	Audit       inbound.AuditUseCase
	PublicBase  string
}

// VerificationService sends single-use e-mail verification links and completes them,
// setting the first password when the user does not have one yet.
type VerificationService struct {
	tokens      outbound.VerificationTokenRepository
	identity    inbound.IdentityUseCase
	hasher      outbound.PasswordHasher
	notifier    inbound.VerificationNotifier
	rateLimiter outbound.RateLimiter
	tx          outbound.TxManager
	audit       inbound.AuditUseCase
	publicBase  string
	now         func() time.Time
	inflight    sync.WaitGroup
}

// Wait blocks until any asynchronous public resend deliveries have finished (used in tests).
func (s *VerificationService) Wait() { s.inflight.Wait() }

// NewVerificationService constructs a VerificationService with explicit dependencies.
func NewVerificationService(deps VerificationDeps) *VerificationService {
	return &VerificationService{
		tokens:      deps.Tokens,
		identity:    deps.Identity,
		hasher:      deps.Hasher,
		notifier:    deps.Notifier,
		rateLimiter: deps.RateLimiter,
		tx:          deps.Tx,
		audit:       deps.Audit,
		publicBase:  strings.TrimRight(deps.PublicBase, "/"),
		now:         func() time.Time { return time.Now().UTC() },
	}
}

func (s *VerificationService) CanSend(rl realmentity.Realm) bool {
	return s != nil && s.notifier != nil && authentity.EmailVerificationRequired(rl)
}

func (s *VerificationService) SendVerification(ctx context.Context, rl realmentity.Realm, user identityentity.User, actorType string, actorID *uuid.UUID, authRequestID string) error {
	if !s.CanSend(rl) {
		return authentity.ErrVerificationUnavailable
	}
	recipient := identityusecase.EmailAddress(user, rl.Settings.RecoveryEmailAttribute)
	if recipient == "" {
		return authentity.ErrNoEmailAddress
	}
	hasPassword, err := s.tokens.HasPasswordCredential(ctx, rl.ID, user.ID)
	if err != nil {
		return err
	}
	raw, hash := generateTokenPair()
	run := func(txCtx context.Context) error {
		if err := s.tokens.IssueVerificationToken(txCtx, rl.ID, user.ID, strings.ToLower(recipient), hash, s.now().Add(authentity.EmailVerificationTTL)); err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.email_verification.issued",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "action_token",
			ResourceID:   user.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err = txaudit.InRealm(ctx, s.tx, rl.ID, run)
	if err != nil {
		return err
	}
	link := s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/verify-email?token=" + url.QueryEscape(raw)
	if authRequestID != "" {
		link += "&authRequestID=" + url.QueryEscape(authRequestID)
	}
	locale := rl.Theme.DefaultLocale
	if locale == "" {
		locale = "pt-BR"
	}
	return s.notifier.EnqueueEmailVerification(ctx, rl.ID, recipient, link, rl.DisplayName, locale, !hasPassword)
}

func (s *VerificationService) SendIfDeliverable(ctx context.Context, rl realmentity.Realm, user identityentity.User, actorType string, actorID *uuid.UUID) (bool, error) {
	err := s.SendVerification(ctx, rl, user, actorType, actorID, "")
	if errors.Is(err, authentity.ErrVerificationUnavailable) || errors.Is(err, authentity.ErrNoEmailAddress) {
		return false, nil
	}
	return err == nil, err
}

func (s *VerificationService) ResendForUser(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, clientIP, authRequestID string) error {
	subjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimUser, Key: userID.String()},
	}
	if clientIP != "" {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: clientIP})
	}
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthVerifyResend, rl.ID, subjects...); err != nil {
		return err
	}
	user, err := s.identity.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return err
	}
	if user.EmailVerified() || !user.Enabled {
		return nil
	}
	return s.SendVerification(ctx, rl, user, auditentity.ActorUser, &user.ID, authRequestID)
}

// verifyResendDeliveryTimeout bounds the background work of a public verification resend request.
const verifyResendDeliveryTimeout = 10 * time.Second

// RequestPublicResend accepts an unauthenticated resend request from the sign-in flow and performs
// account lookup + mail queueing asynchronously so response latency never reveals account existence.
func (s *VerificationService) RequestPublicResend(ctx context.Context, rl realmentity.Realm, identifier, clientIP, authRequestID string) error {
	if !s.CanSend(rl) {
		return authentity.ErrVerificationUnavailable
	}
	subjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimIPPrefix, Key: clientIP},
	}
	if normID := rateLimitKey(identifier); normID != "" {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimID, Key: normID})
	}
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthVerifyResendPublic, rl.ID, subjects...); err != nil {
		return err
	}
	s.inflight.Add(1)
	go func() {
		defer s.inflight.Done()
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), verifyResendDeliveryTimeout)
		defer cancel()
		if err := s.deliverPublicResend(bg, rl, identifier, authRequestID); err != nil {
			slog.ErrorContext(bg, "public verification resend failed", "realm", rl.Slug, "error", err)
		}
	}()
	return nil
}

func (s *VerificationService) deliverPublicResend(ctx context.Context, rl realmentity.Realm, identifier, authRequestID string) error {
	user, err := s.identity.LookupByLoginIdentifier(ctx, rl.ID, identifier)
	if err != nil || !user.Enabled || user.EmailVerified() {
		return nil
	}
	// Canonical per-user cap prevents multi-identifier mail bombing silently.
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthVerifyResend, rl.ID,
		outbound.RateLimitSubject{Dimension: outbound.DimUser, Key: user.ID.String()},
	); err != nil {
		return nil
	}
	return s.SendVerification(ctx, rl, user, auditentity.ActorUser, &user.ID, authRequestID)
}

func (s *VerificationService) InspectToken(ctx context.Context, rl realmentity.Realm, rawToken string) (needsPassword bool, err error) {
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return false, authentity.ErrActionTokenInvalid
	}
	tok, err := s.tokens.PeekVerificationToken(ctx, rl.ID, authentity.HashSessionToken(rawToken))
	if err != nil {
		return false, err
	}
	return !tok.HasPassword, nil
}

func (s *VerificationService) CompleteVerification(ctx context.Context, rl realmentity.Realm, rawToken, newPassword string) error {
	if !authentity.EmailVerificationRequired(rl) {
		return authentity.ErrVerificationUnavailable
	}
	needsPassword, err := s.InspectToken(ctx, rl, rawToken)
	if err != nil {
		return err
	}
	var newHash string
	if needsPassword {
		if err := authentity.CheckPasswordLength(rl.Settings, newPassword); err != nil {
			return err
		}
		if newHash, err = s.hasher.Hash(ctx, newPassword); err != nil {
			return err
		}
	}
	run := func(txCtx context.Context) error {
		userID, err := s.tokens.CompleteVerification(txCtx, rl.ID, authentity.HashSessionToken(rawToken), rl.Settings.RecoveryEmailAttribute, newHash)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.email_verification.completed",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	return txaudit.InRealm(ctx, s.tx, rl.ID, run)
}
