package auth

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

const maxActionTokenLen = 256

var _ inbound.RecoveryUseCase = (*RecoveryService)(nil)

// RecoveryDeps groups explicit dependencies for RecoveryService.
type RecoveryDeps struct {
	Tokens      outbound.ActionTokenRepository
	Identity    inbound.IdentityUseCase
	Hasher      outbound.PasswordHasher
	Notifier    inbound.RecoveryNotifier
	RateLimiter outbound.AuthRateLimiter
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
	rateLimiter outbound.AuthRateLimiter
	logout      outbound.LogoutNotifier
	tx          outbound.TxManager
	audit       inbound.AuditUseCase
	publicBase  string
	now         func() time.Time
}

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

func (s *RecoveryService) RequestPasswordReset(ctx context.Context, rl realmentity.Realm, identifier, clientIP, authRequestID string) error {
	if !s.Available(rl) {
		return authentity.ErrRecoveryUnavailable
	}
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(rl.ID, clientIP, "reset:"+rateLimitKey(identifier)) {
		return authentity.ErrRateLimited
	}
	user, err := s.identity.LookupByLoginIdentifier(ctx, rl.ID, identifier)
	if err != nil || !user.Enabled {
		return nil
	}
	recipient, _ := user.Attributes[rl.Settings.RecoveryEmailAttribute].(string)
	if strings.TrimSpace(recipient) == "" {
		return nil
	}

	raw, hash, err := generateTokenPair()
	if err != nil {
		return err
	}
	run := func(txCtx context.Context) error {
		if err := s.tokens.CreateActionToken(txCtx, rl.ID, user.ID, authentity.PurposePasswordReset, nil, strings.ToLower(strings.TrimSpace(recipient)), hash, s.now().Add(authentity.PasswordResetTTL)); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &rl.ID,
				EventType:    "auth.recovery.password_reset.issued",
				ActorType:    "user",
				ActorID:      &user.ID,
				ResourceType: "action_token",
				ResourceID:   user.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, rl.ID, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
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
	minLen := effectiveMinPasswordLength(rl)
	if len([]rune(newPassword)) < minLen {
		return fmt.Errorf("%w: minimum length is %d", authentity.ErrWeakPassword, minLen)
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
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &rl.ID,
				EventType:    "auth.recovery.password_reset.completed",
				ActorType:    "user",
				ActorID:      &userID,
				ResourceType: "user",
				ResourceID:   userID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, rl.ID, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return err
	}
	if s.logout != nil && len(targets) > 0 {
		s.logout.NotifyLogout(ctx, rl.ID, rl.Slug, targets)
	}
	return nil
}
