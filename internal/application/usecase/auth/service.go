// Package auth implements end-user authentication, SSO sessions, TOTP MFA,
// password recovery, and e-mail verification use cases.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var _ inbound.AuthUseCase = (*Service)(nil)

// ServiceDeps groups explicit dependencies for constructing an auth Service without setters.
type ServiceDeps struct {
	Repo        outbound.AuthRepository
	Identity    inbound.IdentityUseCase
	Hasher      outbound.PasswordHasher
	Tx          outbound.TxManager
	Audit       inbound.AuditUseCase
	RateLimiter outbound.AuthRateLimiter
	Logout      outbound.LogoutNotifier
	MFA         inbound.MFAUseCase
	Verify      inbound.VerificationUseCase
}

// Service orchestrates realm-isolated password authentication, SSO sessions,
// self-registration, and account security operations.
type Service struct {
	repo        outbound.AuthRepository
	identity    inbound.IdentityUseCase
	hasher      outbound.PasswordHasher
	tx          outbound.TxManager
	audit       inbound.AuditUseCase
	rateLimiter outbound.AuthRateLimiter
	notifier    outbound.LogoutNotifier
	mfa         inbound.MFAUseCase
	verify      inbound.VerificationUseCase
	now         func() time.Time
}

// NewService constructs an auth Service with explicit dependencies.
func NewService(deps ServiceDeps) *Service {
	return &Service{
		repo:        deps.Repo,
		identity:    deps.Identity,
		hasher:      deps.Hasher,
		tx:          deps.Tx,
		audit:       deps.Audit,
		rateLimiter: deps.RateLimiter,
		notifier:    deps.Logout,
		mfa:         deps.MFA,
		verify:      deps.Verify,
		now:         func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) notifyLogout(ctx context.Context, rl realmentity.Realm, targets []authentity.LogoutTarget) {
	if s.notifier != nil && len(targets) > 0 {
		s.notifier.NotifyLogout(ctx, rl.ID, rl.Slug, targets)
	}
}

func (s *Service) AuthenticatePassword(ctx context.Context, rl realmentity.Realm, rawIdentifier, password, clientIP, userAgent string) (authentity.AuthResult, error) {
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(rl.ID, clientIP, rateLimitKey(rawIdentifier)) {
		s.recordFailure(ctx, rl.ID, nil, "rate_limited")
		return authentity.AuthResult{}, authentity.ErrRateLimited
	}

	user, err := s.identity.LookupByLoginIdentifier(ctx, rl.ID, rawIdentifier)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		s.recordFailure(ctx, rl.ID, nil, "user_not_found")
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}

	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, user.ID)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		s.recordFailure(ctx, rl.ID, &user.ID, "missing_password_credential")
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}

	ok, err := s.hasher.Verify(ctx, password, storedHash)
	if err != nil || !ok {
		s.recordFailure(ctx, rl.ID, &user.ID, "invalid_password")
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}

	now := s.now()
	if !user.Enabled || (user.LockedUntil != nil && now.Before(*user.LockedUntil)) {
		s.recordFailure(ctx, rl.ID, &user.ID, "account_disabled_or_locked")
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	if authentity.EmailVerificationRequired(rl) && !user.EmailVerified() {
		s.recordFailure(ctx, rl.ID, &user.ID, "email_not_verified")
		return authentity.AuthResult{User: user}, authentity.ErrEmailNotVerified
	}

	var newHash string
	if s.hasher.NeedsRehash(storedHash) {
		newHash, _ = s.hasher.Hash(ctx, password)
	}

	if s.mfa != nil {
		st, err := s.mfa.Status(ctx, rl.ID, user.ID)
		if err != nil {
			return authentity.AuthResult{}, err
		}
		if st.Enabled {
			if newHash != "" {
				_ = s.repo.UpdatePasswordCredential(ctx, rl.ID, user.ID, newHash)
			}
			return authentity.AuthResult{User: user}, authentity.ErrMFARequired
		}
		if rl.Settings.MFAPolicy == "required" {
			if newHash != "" {
				_ = s.repo.UpdatePasswordCredential(ctx, rl.ID, user.ID, newHash)
			}
			return authentity.AuthResult{User: user}, authentity.ErrMFASetupRequired
		}
	} else if rl.Settings.MFAPolicy == "required" {
		return authentity.AuthResult{}, authentity.ErrMFARequired
	}

	return s.issueSessionWithAMR(ctx, rl, user, userAgent, storedHash, newHash, []string{"pwd"}, "1")
}

func (s *Service) RegisterSelf(ctx context.Context, rl realmentity.Realm, attrs map[string]any, clientIP, authRequestID string) (identityentity.User, error) {
	if !rl.Settings.SelfRegistrationEnabled || s.verify == nil || !s.verify.CanSend(rl) {
		return identityentity.User{}, authentity.ErrRegistrationDisabled
	}
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(rl.ID, clientIP, "") {
		return identityentity.User{}, authentity.ErrRateLimited
	}
	if email, _ := attrs[rl.Settings.RecoveryEmailAttribute].(string); strings.TrimSpace(email) == "" {
		return identityentity.User{}, authentity.ErrNoEmailAddress
	}

	user, err := s.identity.CreateUser(ctx, rl.ID, "self_registration", nil, attrs, "")
	if err != nil {
		return identityentity.User{}, err
	}
	if err := s.verify.SendVerification(ctx, rl, user, "user", &user.ID, authRequestID); err != nil {
		return user, fmt.Errorf("send verification e-mail: %w", err)
	}
	return user, nil
}

func (s *Service) CompleteMFALogin(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, userAgent string) (authentity.AuthResult, error) {
	user, err := s.identity.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	now := s.now()
	if !user.Enabled || (user.LockedUntil != nil && now.Before(*user.LockedUntil)) {
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	return s.issueSessionWithAMR(ctx, rl, user, userAgent, "", "", []string{"pwd", "otp"}, "urn:identra:acr:mfa")
}

// allowPasswordCheck spends one attempt of the user's budget for re-proving the current password, so a
// hijacked session cannot guess the password through the account portal.
func (s *Service) allowPasswordCheck(realmID, userID uuid.UUID) error {
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(realmID, "", "pwd-check:"+userID.String()) {
		return authentity.ErrRateLimited
	}
	return nil
}

// ChallengeBinding returns a digest of the user's current password credential. A sign-in challenge
// carries it, so a password change or reset invalidates every challenge issued before it.
func (s *Service) ChallengeBinding(ctx context.Context, realmID, userID uuid.UUID) (string, error) {
	storedHash, err := s.repo.GetPasswordCredential(ctx, realmID, userID)
	if err != nil {
		return "", authentity.ErrInvalidCredentials
	}
	sum := sha256.Sum256([]byte("identra-mfa-challenge:" + storedHash))
	return hex.EncodeToString(sum[:16]), nil
}

func (s *Service) VerifyCurrentPassword(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, password string) error {
	if err := s.allowPasswordCheck(rl.ID, userID); err != nil {
		return err
	}
	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, userID)
	if err != nil {
		return authentity.ErrInvalidCredentials
	}
	ok, err := s.hasher.Verify(ctx, password, storedHash)
	if err != nil || !ok {
		return authentity.ErrInvalidCredentials
	}
	return nil
}

func (s *Service) ValidateSession(ctx context.Context, rl realmentity.Realm, rawSessionToken string) (authentity.Session, identityentity.User, error) {
	if rawSessionToken == "" {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	sess, user, err := s.repo.GetSessionByTokenHash(ctx, rl.ID, authentity.HashSessionToken(rawSessionToken))
	if err != nil {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	now := s.now()
	if sess.RevokedAt != nil || now.After(sess.ExpiresAt) || now.After(sess.IdleExpiresAt) || !user.Enabled {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	if user.LockedUntil != nil && now.Before(*user.LockedUntil) {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	if rl.Settings.MFAPolicy == "required" && !slices.Contains(sess.AMR, "otp") {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}

	idleTTL := effectiveIdleTTL(rl)
	newIdle := now.Add(idleTTL)
	if newIdle.After(sess.ExpiresAt) {
		newIdle = sess.ExpiresAt
	}
	_ = s.repo.TouchSession(ctx, rl.ID, sess.ID, newIdle)
	return sess, user, nil
}

func (s *Service) ChangePassword(ctx context.Context, rl realmentity.Realm, sess authentity.Session, currentPassword, newPassword string) error {
	if err := s.allowPasswordCheck(rl.ID, sess.UserID); err != nil {
		return err
	}
	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, sess.UserID)
	if err != nil {
		return authentity.ErrInvalidCredentials
	}
	ok, err := s.hasher.Verify(ctx, currentPassword, storedHash)
	if err != nil || !ok {
		s.recordFailure(ctx, rl.ID, &sess.UserID, "change_password_invalid_current")
		return authentity.ErrInvalidCredentials
	}

	minLen := effectiveMinPasswordLength(rl)
	if len([]rune(newPassword)) < minLen {
		return fmt.Errorf("%w: minimum length is %d", authentity.ErrWeakPassword, minLen)
	}

	newHash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}

	var targets []authentity.LogoutTarget
	run := func(txCtx context.Context) error {
		var err error
		targets, err = s.repo.ChangePassword(txCtx, rl.ID, sess.UserID, sess.ID, storedHash, newHash)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &rl.ID,
				EventType:    "auth.password.changed",
				ActorType:    "user",
				ActorID:      &sess.UserID,
				ResourceType: "user",
				ResourceID:   sess.UserID.String(),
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
	s.notifyLogout(ctx, rl, targets)
	return nil
}

func (s *Service) ListUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]authentity.Session, error) {
	return s.repo.ListUserSessions(ctx, realmID, userID)
}

func (s *Service) RevokeUserSession(ctx context.Context, rl realmentity.Realm, userID, sessionID uuid.UUID) error {
	var targets []authentity.LogoutTarget
	run := func(txCtx context.Context) error {
		var err error
		targets, err = s.repo.RevokeSession(txCtx, rl.ID, sessionID, userID)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &rl.ID,
				EventType:    "auth.session.revoked",
				ActorType:    "user",
				ActorID:      &userID,
				ResourceType: "user_session",
				ResourceID:   sessionID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	var err error
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, rl.ID, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

func (s *Service) LogoutSession(ctx context.Context, rl realmentity.Realm, sess authentity.Session) error {
	var targets []authentity.LogoutTarget
	run := func(txCtx context.Context) error {
		var err error
		targets, err = s.repo.RevokeSession(txCtx, rl.ID, sess.ID, sess.UserID)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &rl.ID,
				EventType:    "auth.logout",
				ActorType:    "user",
				ActorID:      &sess.UserID,
				ResourceType: "user_session",
				ResourceID:   sess.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	var err error
	if s.tx != nil {
		err = s.tx.WithinRealm(ctx, rl.ID, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

func (s *Service) RevokeAllSessions(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, actorType string, actorID *uuid.UUID) error {
	var targets []authentity.LogoutTarget
	run := func(txCtx context.Context) error {
		var err error
		targets, err = s.repo.RevokeAllUserSessions(txCtx, rl.ID, userID)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &rl.ID,
				EventType:    "auth.sessions.revoked_all",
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
		err = s.tx.WithinRealm(ctx, rl.ID, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

func (s *Service) issueSessionWithAMR(ctx context.Context, rl realmentity.Realm, user identityentity.User, userAgent, verifiedHash, rehash string, amr []string, acr string) (authentity.AuthResult, error) {
	rawSess, sessHash, err := generateTokenPair()
	if err != nil {
		return authentity.AuthResult{}, err
	}
	rawCSRF, csrfHash, err := generateTokenPair()
	if err != nil {
		return authentity.AuthResult{}, err
	}
	sessID, err := uuid.NewV7()
	if err != nil {
		return authentity.AuthResult{}, err
	}

	now := s.now()
	absTTL := effectiveSessionTTL(rl)
	idleTTL := effectiveIdleTTL(rl)
	if idleTTL > absTTL {
		idleTTL = absTTL
	}

	sess := authentity.Session{
		ID:               sessID,
		RealmID:          rl.ID,
		UserID:           user.ID,
		SessionTokenHash: sessHash,
		CSRFTokenHash:    csrfHash,
		AuthTime:         now,
		AMR:              amr,
		ACR:              acr,
		UserAgentHash:    hashHex(userAgent),
		ExpiresAt:        now.Add(absTTL),
		IdleExpiresAt:    now.Add(idleTTL),
		CreatedAt:        now,
	}

	run := func(txCtx context.Context) error {
		if err := s.repo.CreateSession(txCtx, rl.ID, sess, verifiedHash, rehash); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				RealmID:      &rl.ID,
				EventType:    "auth.login.succeeded",
				ActorType:    "user",
				ActorID:      &user.ID,
				ResourceType: "user_session",
				ResourceID:   sess.ID.String(),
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
		return authentity.AuthResult{}, err
	}
	return authentity.AuthResult{
		RawSessionToken: rawSess,
		RawCSRFToken:    rawCSRF,
		Session:         sess,
		User:            user,
	}, nil
}

func (s *Service) recordFailure(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, reason string) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, auditentity.Event{
		RealmID:      &realmID,
		EventType:    "auth.login.failed",
		ActorType:    "user",
		ActorID:      actorID,
		ResourceType: "user_session",
		Outcome:      auditentity.OutcomeFailure,
		Metadata:     map[string]any{"reason": reason},
	})
}

func effectiveMinPasswordLength(rl realmentity.Realm) int {
	if rl.Settings.PasswordMinLength > 0 {
		return rl.Settings.PasswordMinLength
	}
	return realmentity.DefaultSettings().PasswordMinLength
}

func effectiveSessionTTL(rl realmentity.Realm) time.Duration {
	if rl.Settings.SessionTTLSeconds > 0 {
		return time.Duration(rl.Settings.SessionTTLSeconds) * time.Second
	}
	return time.Duration(realmentity.DefaultSettings().SessionTTLSeconds) * time.Second
}

func effectiveIdleTTL(rl realmentity.Realm) time.Duration {
	if rl.Settings.SessionIdleSeconds > 0 {
		return time.Duration(rl.Settings.SessionIdleSeconds) * time.Second
	}
	return time.Duration(realmentity.DefaultSettings().SessionIdleSeconds) * time.Second
}

func generateTokenPair() (raw string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, authentity.HashSessionToken(raw), nil
}

func hashHex(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
