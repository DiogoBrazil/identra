// Package auth implements end-user authentication, SSO sessions, TOTP MFA,
// password recovery, and e-mail verification use cases.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

var (
	_ inbound.AuthUseCase                = (*Service)(nil)
	_ inbound.SelfRegistrationWithAvatar = (*Service)(nil)
)

// ServiceDeps groups explicit dependencies for constructing an auth Service without setters.
type ServiceDeps struct {
	Repo        outbound.AuthRepository
	Identity    inbound.IdentityUseCase
	Hasher      outbound.PasswordHasher
	Tx          outbound.TxManager
	Audit       inbound.AuditUseCase
	RateLimiter outbound.RateLimiter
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
	rateLimiter outbound.RateLimiter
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
	// 1. Generous per-IP volume safety net (local memory, NAT/CGNAT-friendly).
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthLoginVolume, rl.ID,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: clientIP},
	); err != nil {
		if errors.Is(err, authentity.ErrRateLimited) {
			s.recordFailure(ctx, rl.ID, nil, "rate_limited")
		}
		return authentity.AuthResult{}, err
	}

	// 2. Atomic pre-reservation on failure budgets (ip+id and distributed id) BEFORE Argon2id.
	// Prevents concurrent Peek->Verify->Consume races; refunded immediately on valid password.
	normID := rateLimitKey(rawIdentifier)
	var failSubjects []outbound.RateLimitSubject
	if normID != "" {
		if ipID := ipIdentifierKey(clientIP, normID); ipID != "" {
			failSubjects = append(failSubjects, outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: ipID})
		}
		failSubjects = append(failSubjects, outbound.RateLimitSubject{Dimension: outbound.DimID, Key: normID})
	}
	var failLease *outbound.RateLimitLease
	if len(failSubjects) > 0 {
		var err error
		failLease, err = acquireRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthLoginFail, rl.ID, failSubjects...)
		if err != nil {
			if errors.Is(err, authentity.ErrRateLimited) {
				s.recordFailure(ctx, rl.ID, nil, "rate_limited")
			}
			return authentity.AuthResult{}, err
		}
	}

	user, err := s.identity.LookupByLoginIdentifier(ctx, rl.ID, rawIdentifier)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		s.recordFailure(ctx, rl.ID, nil, "user_not_found")
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}

	// 3. Canonical user_id budget prevents multi-identifier rotation (email + CPF + phone).
	// On denial, still execute VerifyDummy so timing stays indistinguishable from unknown users.
	userSubject := outbound.RateLimitSubject{Dimension: outbound.DimUser, Key: user.ID.String()}
	userLease, err := acquireRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthLoginFailUser, rl.ID, userSubject)
	if err != nil {
		_ = failLease.Refund(ctx)
		if errors.Is(err, authentity.ErrRateLimited) {
			s.hasher.VerifyDummy(ctx, password)
			s.recordFailure(ctx, rl.ID, &user.ID, "rate_limited")
		}
		return authentity.AuthResult{}, err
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

	if !user.CanSignInAt(s.now()) {
		s.recordFailure(ctx, rl.ID, &user.ID, "account_disabled_or_locked")
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}

	// Password verified and account eligible to sign in: refund failure leases at most once
	// so legitimate logins incur zero net failure penalty.
	_ = failLease.Refund(ctx)
	_ = userLease.Refund(ctx)
	if authentity.EmailVerificationRequired(rl) && !user.EmailVerified() {
		s.recordFailure(ctx, rl.ID, &user.ID, "email_not_verified")
		return authentity.AuthResult{User: user}, authentity.ErrEmailNotVerified
	}

	var newHash string
	if s.hasher.NeedsRehash(storedHash) {
		newHash, err = s.hasher.Hash(ctx, password)
		if err != nil {
			return authentity.AuthResult{}, err
		}
	}

	if s.mfa != nil {
		st, err := s.mfa.Status(ctx, rl.ID, user.ID)
		if err != nil {
			return authentity.AuthResult{}, err
		}
		var mfaErr error
		switch {
		case st.Enabled:
			mfaErr = authentity.ErrMFARequired
		case rl.Settings.MFARequired():
			mfaErr = authentity.ErrMFASetupRequired
		}
		if mfaErr != nil {
			// The session is issued after the second factor; persist the upgraded hash now.
			if newHash != "" {
				if err := s.repo.UpdatePasswordCredential(ctx, rl.ID, user.ID, storedHash, newHash); err != nil {
					return authentity.AuthResult{}, err
				}
			}
			return authentity.AuthResult{User: user}, mfaErr
		}
	} else if rl.Settings.MFARequired() {
		return authentity.AuthResult{}, authentity.ErrMFARequired
	}

	return s.issueSessionWithAMR(ctx, rl, user, userAgent, storedHash, newHash, []string{"pwd"}, "1")
}

func (s *Service) RegisterSelf(ctx context.Context, rl realmentity.Realm, attrs map[string]any, clientIP, authRequestID string) (identityentity.User, error) {
	return s.RegisterSelfWithAvatar(ctx, rl, attrs, nil, clientIP, authRequestID)
}

func (s *Service) RegisterSelfWithAvatar(ctx context.Context, rl realmentity.Realm, attrs map[string]any, rawAvatar []byte, clientIP, authRequestID string) (identityentity.User, error) {
	if !rl.Settings.SelfRegistrationEnabled || s.verify == nil || !s.verify.CanSend(rl) {
		return identityentity.User{}, authentity.ErrRegistrationDisabled
	}
	rawEmail, _ := attrs[rl.Settings.RecoveryEmailAttribute].(string)
	regSubjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimIPPrefix, Key: clientIP},
	}
	if normEmail := rateLimitKey(rawEmail); normEmail != "" {
		regSubjects = append(regSubjects, outbound.RateLimitSubject{Dimension: outbound.DimEmail, Key: normEmail})
	}
	if err := allowRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthRegister, rl.ID, regSubjects...); err != nil {
		return identityentity.User{}, err
	}
	if strings.TrimSpace(rawEmail) == "" {
		return identityentity.User{}, authentity.ErrNoEmailAddress
	}

	user, err := s.identity.CreateUserWithOptions(ctx, rl.ID, "self_registration", nil, attrs, "", inbound.CreateUserOptions{RawAvatar: rawAvatar})
	if err != nil {
		return identityentity.User{}, err
	}
	if err := s.verify.SendVerification(ctx, rl, user, auditentity.ActorUser, &user.ID, authRequestID); err != nil {
		return user, fmt.Errorf("send verification e-mail: %w", err)
	}
	return user, nil
}

func (s *Service) CompleteMFALogin(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, userAgent string) (authentity.AuthResult, error) {
	user, err := s.identity.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	if !user.CanSignInAt(s.now()) {
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	if authentity.EmailVerificationRequired(rl) && !user.EmailVerified() {
		return authentity.AuthResult{User: user}, authentity.ErrEmailNotVerified
	}
	return s.issueSessionWithAMR(ctx, rl, user, userAgent, "", "", []string{"pwd", "otp"}, "urn:identra:acr:mfa")
}

// reauthSubjects builds contextual rate-limit subjects for re-proving the current password.
func reauthSubjects(ctx context.Context, userID uuid.UUID, sessionID *uuid.UUID) []outbound.RateLimitSubject {
	subjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimUser, Key: userID.String()},
	}
	if sessionID != nil && *sessionID != uuid.Nil() {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sessionID.String()})
	}
	if ip := correlation.ClientIP(ctx); ip != "" {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: ip})
	}
	return subjects
}

// allowPasswordCheck reserves one attempt of the user's reauthentication budget so a hijacked
// session cannot brute-force the password through the account portal. Valid checks are refunded
// via the returned single-use RateLimitLease.
func (s *Service) allowPasswordCheck(ctx context.Context, realmID, userID uuid.UUID, sessionID *uuid.UUID) (*outbound.RateLimitLease, error) {
	subjects := reauthSubjects(ctx, userID, sessionID)
	return acquireRateLimit(ctx, s.rateLimiter, outbound.PolicyAuthAccountReauth, realmID, subjects...)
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
	_, err := s.verifiedPasswordHash(ctx, rl, userID, password)
	return err
}

// verifiedPasswordHash checks the current password and returns the stored hash it matched.
func (s *Service) verifiedPasswordHash(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, password string) (string, error) {
	lease, err := s.allowPasswordCheck(ctx, rl.ID, userID, nil)
	if err != nil {
		return "", err
	}
	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, userID)
	if err != nil {
		return "", authentity.ErrInvalidCredentials
	}
	ok, err := s.hasher.Verify(ctx, password, storedHash)
	if err != nil || !ok {
		return "", authentity.ErrInvalidCredentials
	}
	_ = lease.Refund(ctx)
	return storedHash, nil
}

func (s *Service) EnrollAccountTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, accountName, currentPassword, code string) error {
	if s.mfa == nil {
		return authentity.ErrMFANotConfigured
	}
	st, err := s.mfa.Status(ctx, rl.ID, userID)
	if err != nil {
		return err
	}
	// A session alone must not enroll or take over a second factor: enrolling binds a new
	// authenticator to the account, so it requires the account password (step-up). Rotating an
	// already-active factor additionally requires a current code, as sensitive as disabling it.
	if st.Enabled {
		if err := s.proveFactorOwner(ctx, rl, userID, currentPassword, code); err != nil {
			return err
		}
	} else if err := s.VerifyCurrentPassword(ctx, rl, userID, currentPassword); err != nil {
		return err
	}
	_, err = s.mfa.EnrollTOTP(ctx, rl, userID, accountName)
	return err
}

func (s *Service) DisableAccountTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword, code string) error {
	if rl.Settings.MFARequired() {
		return authentity.ErrMFAPolicyRequired
	}
	if s.mfa == nil {
		return authentity.ErrMFANotConfigured
	}
	if err := s.proveFactorOwner(ctx, rl, userID, currentPassword, code); err != nil {
		return err
	}
	return s.mfa.DisableTOTP(ctx, rl, userID)
}

// proveFactorOwner checks the user's current password and a code of their active factor.
func (s *Service) proveFactorOwner(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword, code string) error {
	if err := s.VerifyCurrentPassword(ctx, rl, userID, currentPassword); err != nil {
		return err
	}
	return s.mfa.VerifySecondFactor(ctx, rl.ID, userID, code)
}

// ReauthenticateForSensitiveChange enforces step-up before a self-service change that could let a
// stolen session permanently take over the account (V-2): changing the login identifier / recovery
// e-mail. It requires the account password, plus a current TOTP code when a second factor is active.
//
// It fails when the second-factor state cannot be read: falling back to the password alone would drop
// the factor exactly when it cannot be checked.
func (s *Service) ReauthenticateForSensitiveChange(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword, code string) (authentity.ReauthProof, error) {
	var totp authentity.TOTPStatus
	if s.mfa != nil {
		var err error
		if totp, err = s.mfa.Status(ctx, rl.ID, userID); err != nil {
			return authentity.ReauthProof{}, fmt.Errorf("read second factor status: %w", err)
		}
	}
	hash, err := s.verifiedPasswordHash(ctx, rl, userID, currentPassword)
	if err != nil {
		return authentity.ReauthProof{}, err
	}
	if totp.Enabled {
		if err := s.mfa.VerifySecondFactor(ctx, rl.ID, userID, code); err != nil {
			return authentity.ReauthProof{}, err
		}
	}
	return authentity.ReauthProof{PasswordHash: hash, TOTP: totp}, nil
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
	if sess.RevokedAt != nil || now.After(sess.ExpiresAt) || now.After(sess.IdleExpiresAt) || !user.CanSignInAt(now) {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	if authentity.EmailVerificationRequired(rl) && !user.EmailVerified() {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	if rl.Settings.MFARequired() && !slices.Contains(sess.AMR, "otp") {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}

	idleTTL := rl.Settings.EffectiveSessionIdle()
	newIdle := now.Add(idleTTL)
	if newIdle.After(sess.ExpiresAt) {
		newIdle = sess.ExpiresAt
	}
	_ = s.repo.TouchSession(ctx, rl.ID, sess.ID, newIdle)
	return sess, user, nil
}

func (s *Service) ChangePassword(ctx context.Context, rl realmentity.Realm, sess authentity.Session, currentPassword, newPassword string) error {
	lease, err := s.allowPasswordCheck(ctx, rl.ID, sess.UserID, &sess.ID)
	if err != nil {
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
	_ = lease.Refund(ctx)

	if err := authentity.CheckPasswordLength(rl.Settings, newPassword); err != nil {
		return err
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
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.password.changed",
			ActorType:    auditentity.ActorUser,
			ActorID:      &sess.UserID,
			ResourceType: "user",
			ResourceID:   sess.UserID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err = txaudit.InRealm(ctx, s.tx, rl.ID, run)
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
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.session.revoked",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user_session",
			ResourceID:   sessionID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, rl.ID, run)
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
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.logout",
			ActorType:    auditentity.ActorUser,
			ActorID:      &sess.UserID,
			ResourceType: "user_session",
			ResourceID:   sess.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, rl.ID, run)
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
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.sessions.revoked_all",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "user",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, rl.ID, run)
	if err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

func (s *Service) DeleteOwnAccount(ctx context.Context, rl realmentity.Realm, sess authentity.Session, currentPassword, mfaCode string) error {
	if !rl.Settings.SelfDeletionEnabled {
		return authentity.ErrSelfDeletionDisabled
	}
	lease, err := s.allowPasswordCheck(ctx, rl.ID, sess.UserID, &sess.ID)
	if err != nil {
		return err
	}
	storedHash, err := s.repo.GetPasswordCredential(ctx, rl.ID, sess.UserID)
	if err != nil {
		return authentity.ErrInvalidCredentials
	}
	ok, err := s.hasher.Verify(ctx, currentPassword, storedHash)
	if err != nil || !ok {
		s.recordFailure(ctx, rl.ID, &sess.UserID, "delete_account_invalid_password")
		return authentity.ErrInvalidCredentials
	}
	_ = lease.Refund(ctx)

	if s.mfa != nil {
		st, err := s.mfa.Status(ctx, rl.ID, sess.UserID)
		if err != nil {
			return err
		}
		if st.Enabled {
			if err := s.mfa.VerifySecondFactor(ctx, rl.ID, sess.UserID, mfaCode); err != nil {
				return err
			}
		}
	} else if rl.Settings.MFARequired() {
		return authentity.ErrMFARequired
	}

	var targets []authentity.LogoutTarget
	run := func(txCtx context.Context) error {
		var err error
		targets, err = s.repo.DeleteUserAccount(txCtx, rl.ID, sess.UserID, sess.ID, storedHash)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "user.self_deleted",
			ActorType:    auditentity.ActorUser,
			ActorID:      &sess.UserID,
			ResourceType: "user",
			ResourceID:   sess.UserID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	if err := txaudit.InRealm(ctx, s.tx, rl.ID, run); err != nil {
		return err
	}
	s.notifyLogout(ctx, rl, targets)
	return nil
}

func (s *Service) issueSessionWithAMR(ctx context.Context, rl realmentity.Realm, user identityentity.User, userAgent, verifiedHash, rehash string, amr []string, acr string) (authentity.AuthResult, error) {
	rawSess, sessHash := generateTokenPair()
	rawCSRF, csrfHash := generateTokenPair()
	sessID := uuid.NewV7()

	now := s.now()
	absTTL := rl.Settings.EffectiveSessionTTL()
	idleTTL := rl.Settings.EffectiveSessionIdle()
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
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.login.succeeded",
			ActorType:    auditentity.ActorUser,
			ActorID:      &user.ID,
			ResourceType: "user_session",
			ResourceID:   sess.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, rl.ID, run)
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
		ActorType:    auditentity.ActorUser,
		ActorID:      actorID,
		ResourceType: "user_session",
		Outcome:      auditentity.OutcomeFailure,
		Metadata:     map[string]any{"reason": reason},
	})
}

func generateTokenPair() (raw string, hash []byte) {
	buf := make([]byte, 32)
	rand.Read(buf)
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, authentity.HashSessionToken(raw)
}

func hashHex(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
