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

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

// Service orchestrates realm-isolated password authentication, SSO sessions,
// self-registration, and account security operations.
type Service struct {
	repo        Repository
	identitySvc *identity.Service
	hasher      *crypto.PasswordHasher
	auditSvc    *audit.Service
	rateLimiter *MultiDimRateLimiter
	notifier    LogoutNotifier
	mfaSvc      *MFAService
	verify      *VerificationService
	now         func() time.Time
}

// SetVerificationService attaches e-mail verification, used by self-registration.
func (s *Service) SetVerificationService(svc *VerificationService) {
	s.verify = svc
}

// SetMFAService attaches TOTP MFA verification and enrollment checks during login.
func (s *Service) SetMFAService(svc *MFAService) {
	s.mfaSvc = svc
}

// SetLogoutNotifier attaches the back-channel logout dispatcher used after sessions end.
func (s *Service) SetLogoutNotifier(n LogoutNotifier) {
	s.notifier = n
}

func (s *Service) notifyLogout(ctx context.Context, rl realm.Realm, targets []LogoutTarget) {
	if s.notifier != nil && len(targets) > 0 {
		s.notifier.NotifyLogout(ctx, rl.ID, rl.Slug, targets)
	}
}

// NewService constructs an auth Service.
func NewService(
	repo Repository,
	identitySvc *identity.Service,
	hasher *crypto.PasswordHasher,
	auditSvc *audit.Service,
	rateLimiter *MultiDimRateLimiter,
) *Service {
	return &Service{
		repo:        repo,
		identitySvc: identitySvc,
		hasher:      hasher,
		auditSvc:    auditSvc,
		rateLimiter: rateLimiter,
		now:         func() time.Time { return time.Now().UTC() },
	}
}

// AuthenticatePassword verifies credentials against the realm's dynamic login identifiers
// and Argon2id password credential, enforcing rate limiting, anti-enumeration, and session rotation.
func (s *Service) AuthenticatePassword(ctx context.Context, rl realm.Realm, rawIdentifier, password, clientIP, userAgent string) (AuthResult, error) {
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(rl.ID, clientIP, rawIdentifier) {
		s.recordFailure(ctx, rl.ID, nil, "rate_limited")
		return AuthResult{}, ErrRateLimited
	}

	user, err := s.identitySvc.LookupByLoginIdentifier(ctx, rl.ID, rawIdentifier)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		s.recordFailure(ctx, rl.ID, nil, "user_not_found")
		return AuthResult{}, ErrInvalidCredentials
	}

	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, user.ID)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		s.recordFailure(ctx, rl.ID, &user.ID, "missing_password_credential")
		return AuthResult{}, ErrInvalidCredentials
	}

	ok, err := s.hasher.Verify(ctx, password, storedHash)
	if err != nil || !ok {
		s.recordFailure(ctx, rl.ID, &user.ID, "invalid_password")
		return AuthResult{}, ErrInvalidCredentials
	}

	now := s.now()
	if !user.Enabled || (user.LockedUntil != nil && now.Before(*user.LockedUntil)) {
		s.recordFailure(ctx, rl.ID, &user.ID, "account_disabled_or_locked")
		return AuthResult{}, ErrInvalidCredentials
	}
	// Reported only after the password was proven, so it does not reveal which accounts exist.
	if EmailVerificationRequired(rl) && !user.EmailVerified() {
		s.recordFailure(ctx, rl.ID, &user.ID, "email_not_verified")
		return AuthResult{User: user}, ErrEmailNotVerified
	}

	var newHash string
	if s.hasher.NeedsRehash(storedHash) {
		newHash, _ = s.hasher.Hash(ctx, password)
	}

	if s.mfaSvc != nil {
		st, err := s.mfaSvc.Status(ctx, rl.ID, user.ID)
		if err != nil {
			return AuthResult{}, err
		}
		if st.Enabled {
			if newHash != "" {
				_ = s.repo.UpdatePasswordCredential(ctx, rl.ID, user.ID, newHash)
			}
			return AuthResult{User: user}, ErrMFARequired
		}
		if rl.Settings.MFAPolicy == "required" {
			if newHash != "" {
				_ = s.repo.UpdatePasswordCredential(ctx, rl.ID, user.ID, newHash)
			}
			return AuthResult{User: user}, ErrMFASetupRequired
		}
	} else if rl.Settings.MFAPolicy == "required" {
		return AuthResult{}, ErrMFARequired
	}

	return s.issueSessionWithAMR(ctx, rl, user, userAgent, storedHash, newHash, []string{"pwd"}, "1")
}

// RegisterSelf registers a new user when self_registration_enabled is true for rl. The user has no
// password and no session yet: a verification link is e-mailed, and opening it sets the password
// and verifies the e-mail. Registration needs the realm e-mail attribute and SMTP delivery.
func (s *Service) RegisterSelf(ctx context.Context, rl realm.Realm, attrs map[string]any, clientIP, authRequestID string) (identity.User, error) {
	if !rl.Settings.SelfRegistrationEnabled || !s.verify.CanSend(rl) {
		return identity.User{}, ErrRegistrationDisabled
	}
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(rl.ID, clientIP, "") {
		return identity.User{}, ErrRateLimited
	}
	if email, _ := attrs[rl.Settings.RecoveryEmailAttribute].(string); strings.TrimSpace(email) == "" {
		return identity.User{}, ErrNoEmailAddress
	}

	user, err := s.identitySvc.CreateUser(ctx, rl.ID, "self_registration", nil, attrs, "")
	if err != nil {
		return identity.User{}, err
	}
	if err := s.verify.SendVerification(ctx, rl, user, "user", &user.ID, authRequestID); err != nil {
		return user, fmt.Errorf("send verification e-mail: %w", err)
	}
	return user, nil
}

// CompleteMFALogin mints an SSO session after successful MFA verification or setup.
func (s *Service) CompleteMFALogin(ctx context.Context, rl realm.Realm, userID uuid.UUID, userAgent string) (AuthResult, error) {
	user, err := s.identitySvc.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return AuthResult{}, ErrInvalidCredentials
	}
	now := s.now()
	if !user.Enabled || (user.LockedUntil != nil && now.Before(*user.LockedUntil)) {
		return AuthResult{}, ErrInvalidCredentials
	}
	return s.issueSessionWithAMR(ctx, rl, user, userAgent, "", "", []string{"pwd", "otp"}, "urn:identra:acr:mfa")
}

// VerifyCurrentPassword confirms password matches userID's current password credential without mutating state.
func (s *Service) VerifyCurrentPassword(ctx context.Context, rl realm.Realm, userID uuid.UUID, password string) error {
	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, userID)
	if err != nil {
		return ErrInvalidCredentials
	}
	ok, err := s.hasher.Verify(ctx, password, storedHash)
	if err != nil || !ok {
		return ErrInvalidCredentials
	}
	return nil
}

// ValidateSession verifies rawSessionToken within realmID, checks expiration/revocation/user status,
// and refreshes idle expiration.
func (s *Service) ValidateSession(ctx context.Context, rl realm.Realm, rawSessionToken string) (Session, identity.User, error) {
	if rawSessionToken == "" {
		return Session{}, identity.User{}, ErrSessionInvalid
	}
	sess, user, err := s.repo.GetSessionByTokenHash(ctx, rl.ID, hashBytes(rawSessionToken))
	if err != nil {
		return Session{}, identity.User{}, ErrSessionInvalid
	}
	now := s.now()
	if sess.RevokedAt != nil || now.After(sess.ExpiresAt) || now.After(sess.IdleExpiresAt) || !user.Enabled {
		return Session{}, identity.User{}, ErrSessionInvalid
	}
	if user.LockedUntil != nil && now.Before(*user.LockedUntil) {
		return Session{}, identity.User{}, ErrSessionInvalid
	}
	if rl.Settings.MFAPolicy == "required" && !slices.Contains(sess.AMR, "otp") {
		return Session{}, identity.User{}, ErrSessionInvalid
	}

	idleTTL := effectiveIdleTTL(rl)
	newIdle := now.Add(idleTTL)
	if newIdle.After(sess.ExpiresAt) {
		newIdle = sess.ExpiresAt
	}
	_ = s.repo.TouchSession(ctx, rl.ID, sess.ID, newIdle)
	return sess, user, nil
}

// ChangePassword validates currentPassword, enforces realm minimum length, updates Argon2id hash,
// and revokes all other active sessions for the user.
func (s *Service) ChangePassword(ctx context.Context, rl realm.Realm, sess Session, currentPassword, newPassword string) error {
	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, sess.UserID)
	if err != nil {
		return ErrInvalidCredentials
	}
	ok, err := s.hasher.Verify(ctx, currentPassword, storedHash)
	if err != nil || !ok {
		s.recordFailure(ctx, rl.ID, &sess.UserID, "change_password_invalid_current")
		return ErrInvalidCredentials
	}

	minLen := effectiveMinPasswordLength(rl)
	if len([]rune(newPassword)) < minLen {
		return fmt.Errorf("%w: minimum length is %d", ErrWeakPassword, minLen)
	}

	newHash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	ev := audit.Event{
		EventType:    "auth.password.changed",
		ActorType:    "user",
		ActorID:      &sess.UserID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	targets, err := s.repo.ChangePassword(ctx, rl.ID, sess.UserID, sess.ID, storedHash, newHash, ev)
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

// ListUserSessions lists active sessions for userID in realmID.
func (s *Service) ListUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]Session, error) {
	return s.repo.ListUserSessions(ctx, realmID, userID)
}

// RevokeUserSession revokes a single session owned by userID, with every token bound to it.
func (s *Service) RevokeUserSession(ctx context.Context, rl realm.Realm, userID, sessionID uuid.UUID) error {
	ev := audit.Event{
		EventType:    "auth.session.revoked",
		ActorType:    "user",
		ActorID:      &userID,
		ResourceType: "user_session",
		Outcome:      audit.OutcomeSuccess,
	}
	targets, err := s.repo.RevokeSession(ctx, rl.ID, sessionID, userID, ev)
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

// LogoutSession ends the caller's own session, with every token bound to it.
func (s *Service) LogoutSession(ctx context.Context, rl realm.Realm, sess Session) error {
	ev := audit.Event{
		EventType:    "auth.logout",
		ActorType:    "user",
		ActorID:      &sess.UserID,
		ResourceType: "user_session",
		Outcome:      audit.OutcomeSuccess,
	}
	targets, err := s.repo.RevokeSession(ctx, rl.ID, sess.ID, sess.UserID, ev)
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

// RevokeAllSessions ends every session of userID in the realm ("sair de todos os dispositivos").
// actorType is "user" for self-service or "administrator" for the admin API.
func (s *Service) RevokeAllSessions(ctx context.Context, rl realm.Realm, userID uuid.UUID, actorType string, actorID *uuid.UUID) error {
	ev := audit.Event{
		EventType:    "auth.sessions.revoked_all",
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	targets, err := s.repo.RevokeAllUserSessions(ctx, rl.ID, userID, ev)
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

func (s *Service) issueSessionWithAMR(ctx context.Context, rl realm.Realm, user identity.User, userAgent, verifiedHash, rehash string, amr []string, acr string) (AuthResult, error) {
	rawSess, sessHash, err := generateTokenPair()
	if err != nil {
		return AuthResult{}, err
	}
	rawCSRF, csrfHash, err := generateTokenPair()
	if err != nil {
		return AuthResult{}, err
	}
	sessID, err := uuid.NewV7()
	if err != nil {
		return AuthResult{}, err
	}

	now := s.now()
	absTTL := effectiveSessionTTL(rl)
	idleTTL := effectiveIdleTTL(rl)
	if idleTTL > absTTL {
		idleTTL = absTTL
	}

	sess := Session{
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

	ev := audit.Event{
		EventType:    "auth.login.succeeded",
		ActorType:    "user",
		ActorID:      &user.ID,
		ResourceType: "user_session",
		Outcome:      audit.OutcomeSuccess,
	}
	if err := s.repo.CreateSession(ctx, rl.ID, sess, verifiedHash, rehash, ev); err != nil {
		return AuthResult{}, err
	}
	return AuthResult{
		RawSessionToken: rawSess,
		RawCSRFToken:    rawCSRF,
		Session:         sess,
		User:            user,
	}, nil
}

func (s *Service) recordFailure(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, reason string) {
	if s.auditSvc == nil {
		return
	}
	_ = s.auditSvc.Record(ctx, audit.Event{
		RealmID:      &realmID,
		EventType:    "auth.login.failed",
		ActorType:    "user",
		ActorID:      actorID,
		ResourceType: "user_session",
		Outcome:      audit.OutcomeFailure,
		Metadata:     map[string]any{"reason": reason},
	})
}

func effectiveMinPasswordLength(rl realm.Realm) int {
	if rl.Settings.PasswordMinLength > 0 {
		return rl.Settings.PasswordMinLength
	}
	return realm.DefaultSettings().PasswordMinLength
}

func effectiveSessionTTL(rl realm.Realm) time.Duration {
	if rl.Settings.SessionTTLSeconds > 0 {
		return time.Duration(rl.Settings.SessionTTLSeconds) * time.Second
	}
	return time.Duration(realm.DefaultSettings().SessionTTLSeconds) * time.Second
}

func effectiveIdleTTL(rl realm.Realm) time.Duration {
	if rl.Settings.SessionIdleSeconds > 0 {
		return time.Duration(rl.Settings.SessionIdleSeconds) * time.Second
	}
	return time.Duration(realm.DefaultSettings().SessionIdleSeconds) * time.Second
}

func generateTokenPair() (raw string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashBytes(raw), nil
}

func hashBytes(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

func hashHex(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
