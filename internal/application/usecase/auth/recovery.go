package auth

import (
	"context"
	"log/slog"
	"net/url"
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

const maxActionTokenLen = 256

var (
	_ inbound.RecoveryUseCase     = (*RecoveryService)(nil)
	_ inbound.PasswordResetIssuer = (*RecoveryService)(nil)
)

// RecoveryDeps groups explicit dependencies for RecoveryService.
type RecoveryDeps struct {
	Tokens      outbound.ActionTokenRepository
	Identity    inbound.IdentityUseCase
	Hasher      outbound.PasswordHasher
	Notifier    inbound.RecoveryNotifier
	RateLimiter outbound.RateLimiter
	Logout      outbound.LogoutNotifier
	Tx          outbound.TxManager
	Audit       inbound.AuditUseCase
	PublicBase  string
}

// RecoveryService implements self-service password reset by e-mail.
type RecoveryService struct {
	tokens      outbound.ActionTokenRepository
	identity    inbound.IdentityUseCase
	hasher      outbound.PasswordHasher
	notifier    inbound.RecoveryNotifier
	rateLimiter outbound.RateLimiter
	logout      outbound.LogoutNotifier
	tx          outbound.TxManager
	audit       inbound.AuditUseCase
	publicBase  string
	now         func() time.Time
	// inflight tracks reset deliveries running after the request was answered.
	inflight sync.WaitGroup
}

// waitIdle blocks until background reset deliveries finish. Tests use it for determinism.
func (s *RecoveryService) waitIdle() { s.inflight.Wait() }

// NewRecoveryService constructs a RecoveryService with explicit dependencies.
func NewRecoveryService(deps RecoveryDeps) *RecoveryService {
	return &RecoveryService{
		tokens:      deps.Tokens,
		identity:    deps.Identity,
		hasher:      deps.Hasher,
		notifier:    deps.Notifier,
		rateLimiter: deps.RateLimiter,
		logout:      deps.Logout,
		tx:          deps.Tx,
		audit:       deps.Audit,
		publicBase:  strings.TrimRight(deps.PublicBase, "/"),
		now:         func() time.Time { return time.Now().UTC() },
	}
}

func (s *RecoveryService) Available(rl realmentity.Realm) bool {
	return s != nil && s.notifier != nil && rl.Settings.PasswordResetEnabled && rl.Settings.RecoveryEmailAttribute != ""
}

// resetDeliveryTimeout bounds the background work of one reset request.
const resetDeliveryTimeout = 10 * time.Second

// RequestPasswordReset answers once the request is accepted and does the account work afterwards:
// looking the account up, issuing the token and queueing the e-mail take measurably longer when
// the account exists, so doing them before answering would let response times enumerate accounts.
func (s *RecoveryService) RequestPasswordReset(ctx context.Context, rl realmentity.Realm, identifier, clientIP, authRequestID string) error {
	if !s.Available(rl) {
		return authentity.ErrRecoveryUnavailable
	}
	subjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimIPPrefix, Key: clientIP},
	}
	if normID := rateLimitKey(identifier); normID != "" {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimID, Key: normID})
	}
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthRecoveryRequest, rl.ID, subjects...); err != nil {
		return err
	}
	s.inflight.Add(1)
	go func() {
		defer s.inflight.Done()
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), resetDeliveryTimeout)
		defer cancel()
		if err := s.deliverPasswordReset(bg, rl, identifier, authRequestID); err != nil {
			slog.ErrorContext(bg, "password reset delivery failed", "realm", rl.Slug, "error", err)
		}
	}()
	return nil
}

// deliverPasswordReset issues a reset token for the account behind identifier, if there is an
// enabled one with a recovery address, and queues the e-mail.
func (s *RecoveryService) deliverPasswordReset(ctx context.Context, rl realmentity.Realm, identifier, authRequestID string) error {
	user, err := s.identity.LookupByLoginIdentifier(ctx, rl.ID, identifier)
	if err != nil || !user.Enabled {
		return nil
	}
	recipient, _ := user.Attributes[rl.Settings.RecoveryEmailAttribute].(string)
	if strings.TrimSpace(recipient) == "" {
		return nil
	}
	// Never deliver a reset to an unverified recovery address (V-2): otherwise an attacker who
	// changed the recovery e-mail could receive the link at an address they never proved they own.
	// The model tracks verification for the realm e-mail attribute (EmailVerifiedAt).
	if !user.EmailVerified() {
		return nil
	}
	// Canonical user_id cap defeats multi-identifier (email + CPF + phone) mail bombing silently,
	// preserving anti-enumeration on the HTTP response already returned to the caller.
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthRecoveryUser, rl.ID,
		outbound.RateLimitSubject{Dimension: outbound.DimUser, Key: user.ID.String()},
	); err != nil {
		return nil
	}
	return s.issuePasswordReset(ctx, rl, user.ID, recipient, auditentity.ActorUser, &user.ID, authRequestID)
}

// SendPasswordReset issues a reset link for user on behalf of a caller that already knows the
// account, such as a service account of the realm. Unlike RequestPasswordReset it answers once the
// e-mail is queued and says why nothing was sent. It keeps the rule of never sending a reset to an
// unverified address. The caller checks that the account is enabled and applies per-user limits.
func (s *RecoveryService) SendPasswordReset(ctx context.Context, rl realmentity.Realm, user identityentity.User, actorType string, actorID *uuid.UUID) error {
	if !s.Available(rl) {
		return authentity.ErrRecoveryUnavailable
	}
	recipient, _ := user.Attributes[rl.Settings.RecoveryEmailAttribute].(string)
	if strings.TrimSpace(recipient) == "" {
		return authentity.ErrNoEmailAddress
	}
	if !user.EmailVerified() {
		return authentity.ErrEmailNotVerified
	}
	return s.issuePasswordReset(ctx, rl, user.ID, recipient, actorType, actorID, "")
}

// issuePasswordReset stores a reset token for userID, audits it as issued by the actor and queues
// the e-mail with the link.
func (s *RecoveryService) issuePasswordReset(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, recipient, actorType string, actorID *uuid.UUID, authRequestID string) error {
	raw, hash := generateTokenPair()
	run := func(txCtx context.Context) error {
		if err := s.tokens.CreateActionToken(txCtx, rl.ID, userID, authentity.PurposePasswordReset, nil, strings.ToLower(strings.TrimSpace(recipient)), hash, s.now().Add(authentity.PasswordResetTTL)); err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.recovery.password_reset.issued",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "action_token",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	if err := txaudit.InRealm(ctx, s.tx, rl.ID, run); err != nil {
		return err
	}
	link := s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/reset-password?token=" + url.QueryEscape(raw)
	if authRequestID != "" {
		link += "&authRequestID=" + url.QueryEscape(authRequestID)
	}
	locale := rl.Theme.DefaultLocale
	if locale == "" {
		locale = "pt-BR"
	}
	return s.notifier.EnqueuePasswordReset(ctx, rl.ID, recipient, link, rl.DisplayName, locale)
}

func (s *RecoveryService) ResetTokenValid(ctx context.Context, rl realmentity.Realm, rawToken string) bool {
	if rawToken == "" || len(rawToken) > maxActionTokenLen {
		return false
	}
	ok, err := s.tokens.ActionTokenValid(ctx, rl.ID, authentity.PurposePasswordReset, authentity.HashSessionToken(rawToken))
	return err == nil && ok
}

func (s *RecoveryService) CompletePasswordReset(ctx context.Context, rl realmentity.Realm, rawToken, newPassword string) error {
	if err := authentity.CheckPasswordLength(rl.Settings, newPassword); err != nil {
		return err
	}
	if !s.ResetTokenValid(ctx, rl, rawToken) {
		return authentity.ErrActionTokenInvalid
	}
	newHash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}

	var targets []authentity.LogoutTarget
	run := func(txCtx context.Context) error {
		var userID uuid.UUID
		var err error
		userID, targets, err = s.tokens.ResetPassword(txCtx, rl.ID, authentity.HashSessionToken(rawToken), newHash, rl.Settings.RecoveryEmailAttribute)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.recovery.password_reset.completed",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err = txaudit.InRealm(ctx, s.tx, rl.ID, run)
	if err != nil {
		return err
	}
	if s.logout != nil && len(targets) > 0 {
		s.logout.NotifyLogout(ctx, rl.ID, rl.Slug, targets)
	}
	return nil
}
