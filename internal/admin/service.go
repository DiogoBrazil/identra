package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
)

const totpSecretPurpose = "admin_totp_secret"

// Service implements administrative bootstrap, authentication, session validation, and authorization.
type Service struct {
	repo     Repository
	hasher   *crypto.PasswordHasher
	cipher   *crypto.EnvelopeCipher
	auditSvc *audit.Service
	now      func() time.Time
}

// NewService creates an admin Service.
func NewService(repo Repository, hasher *crypto.PasswordHasher, cipher *crypto.EnvelopeCipher, auditSvc *audit.Service) *Service {
	return &Service{
		repo:     repo,
		hasher:   hasher,
		cipher:   cipher,
		auditSvc: auditSvc,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// BootstrapGlobalAdmin creates the initial global administrator when none exists yet.
// It refuses to run if a global administrator already exists and rejects weak passwords.
func (s *Service) BootstrapGlobalAdmin(ctx context.Context, email, password string) (Administrator, error) {
	exists, err := s.repo.HasAnyGlobalAdmin(ctx)
	if err != nil {
		return Administrator{}, err
	}
	if exists {
		return Administrator{}, ErrBootstrapAlreadyDone
	}

	normalizedEmail, err := normalizeAdminEmail(email)
	if err != nil {
		return Administrator{}, err
	}
	if len([]rune(password)) < AdminMinPasswordLength {
		return Administrator{}, ErrWeakPassword
	}

	hash, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return Administrator{}, err
	}

	id, err := uuid.NewV7()
	if err != nil {
		return Administrator{}, err
	}

	adm := Administrator{
		ID:            id,
		Email:         normalizedEmail,
		PasswordHash:  hash,
		IsGlobalAdmin: true,
		Enabled:       true,
		Version:       1,
	}
	ev := audit.Event{
		EventType:    "admin.bootstrapped",
		ActorType:    "cli",
		ActorID:      &id,
		ResourceType: "administrator",
		Outcome:      audit.OutcomeSuccess,
		Metadata:     map[string]any{"email": normalizedEmail},
	}
	return s.repo.CreateInitialGlobalAdmin(ctx, adm, ev)
}

// LoginResult returns the raw session and CSRF tokens (sent once to the client) alongside the actor.
type LoginResult struct {
	RawSessionToken string
	RawCSRFToken    string
	Actor           SessionActor
}

// Authenticate validates email, password, and TOTP (when enabled) and opens a new AdminSession.
func (s *Service) Authenticate(ctx context.Context, email, password, totpCode string) (LoginResult, error) {
	normalizedEmail, err := normalizeAdminEmail(email)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		return LoginResult{}, ErrInvalidCredentials
	}

	adm, err := s.repo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		s.recordAuthFailure(ctx, nil, normalizedEmail, "not_found")
		return LoginResult{}, ErrInvalidCredentials
	}

	ok, err := s.hasher.Verify(ctx, password, adm.PasswordHash)
	if err != nil || !ok || !adm.Enabled {
		s.recordAuthFailure(ctx, &adm.ID, normalizedEmail, "invalid_password_or_disabled")
		return LoginResult{}, ErrInvalidCredentials
	}

	var mfaVerifiedAt *time.Time
	if adm.MFAEnabled {
		if strings.TrimSpace(totpCode) == "" {
			return LoginResult{}, ErrMFARequired
		}
		if s.cipher == nil {
			return LoginResult{}, errors.New("envelope cipher not configured for MFA")
		}
		secretBytes, err := s.cipher.Decrypt(totpSecretPurpose, []byte("admin:"+adm.ID.String()), adm.TOTPSecretEnc)
		if err != nil {
			return LoginResult{}, fmt.Errorf("decrypt admin totp secret: %w", err)
		}
		if !totp.Validate(strings.TrimSpace(totpCode), string(secretBytes)) {
			s.recordAuthFailure(ctx, &adm.ID, normalizedEmail, "invalid_totp")
			return LoginResult{}, ErrInvalidMFACode
		}
		now := s.now()
		mfaVerifiedAt = &now
	}

	rawSess, sessHash, err := generateOpaqueToken()
	if err != nil {
		return LoginResult{}, err
	}
	rawCSRF, csrfHash, err := generateOpaqueToken()
	if err != nil {
		return LoginResult{}, err
	}

	sessID, err := uuid.NewV7()
	if err != nil {
		return LoginResult{}, err
	}
	now := s.now()
	session := AdminSession{
		ID:              sessID,
		AdministratorID: adm.ID,
		TokenHash:       sessHash,
		CSRFTokenHash:   csrfHash,
		MFAVerifiedAt:   mfaVerifiedAt,
		ExpiresAt:       now.Add(AdminSessionTTL),
		IdleExpiresAt:   now.Add(AdminSessionIdleTTL),
	}

	ev := audit.Event{
		EventType:    "admin.login",
		ActorType:    "administrator",
		ActorID:      &adm.ID,
		ResourceType: "admin_session",
		Outcome:      audit.OutcomeSuccess,
	}
	if err := s.repo.CreateSession(ctx, session, ev); err != nil {
		return LoginResult{}, err
	}

	var realmIDs []uuid.UUID
	if !adm.IsGlobalAdmin {
		realmIDs, err = s.repo.ListRealmMemberships(ctx, adm.ID)
		if err != nil {
			return LoginResult{}, err
		}
	}

	return LoginResult{
		RawSessionToken: rawSess,
		RawCSRFToken:    rawCSRF,
		Actor: SessionActor{
			SessionID:     sessID,
			AdminID:       adm.ID,
			Email:         adm.Email,
			IsGlobalAdmin: adm.IsGlobalAdmin,
			RealmIDs:      realmIDs,
			MFAVerified:   mfaVerifiedAt != nil,
			CSRFTokenHash: csrfHash,
		},
	}, nil
}

// ValidateSession checks session validity, expiration, and admin status.
func (s *Service) ValidateSession(ctx context.Context, rawToken string) (SessionActor, error) {
	if rawToken == "" {
		return SessionActor{}, ErrUnauthorized
	}
	tokenHash := hashToken(rawToken)
	sess, adm, realmIDs, err := s.repo.GetSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		return SessionActor{}, ErrUnauthorized
	}
	now := s.now()
	if sess.RevokedAt != nil || now.After(sess.ExpiresAt) || now.After(sess.IdleExpiresAt) || !adm.Enabled {
		return SessionActor{}, ErrUnauthorized
	}
	_ = s.repo.TouchSession(ctx, sess.ID, now.Add(AdminSessionIdleTTL))

	return SessionActor{
		SessionID:     sess.ID,
		AdminID:       adm.ID,
		Email:         adm.Email,
		IsGlobalAdmin: adm.IsGlobalAdmin,
		RealmIDs:      realmIDs,
		MFAVerified:   sess.MFAVerifiedAt != nil,
		CSRFTokenHash: sess.CSRFTokenHash,
	}, nil
}

// VerifyCSRF checks rawCSRFToken against the session's stored SHA-256 CSRF hash in constant time.
func VerifyCSRF(actor SessionActor, rawCSRFToken string) bool {
	if rawCSRFToken == "" || len(actor.CSRFTokenHash) == 0 {
		return false
	}
	candidate := hashToken(rawCSRFToken)
	return subtle.ConstantTimeCompare(candidate, actor.CSRFTokenHash) == 1
}

// Logout revokes the active admin session.
func (s *Service) Logout(ctx context.Context, actor SessionActor) error {
	ev := audit.Event{
		EventType:    "admin.logout",
		ActorType:    "administrator",
		ActorID:      &actor.AdminID,
		ResourceType: "admin_session",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.RevokeSession(ctx, actor.SessionID, ev)
}

// DisableOrDemoteAdmin disables or removes global privilege from targetID, requiring global_admin
// and atomically protecting against removing the last active global administrator.
func (s *Service) DisableOrDemoteAdmin(ctx context.Context, actor SessionActor, targetID uuid.UUID, disable, demoteGlobal bool) (Administrator, error) {
	if !actor.IsGlobalAdmin {
		return Administrator{}, ErrForbidden
	}
	ev := audit.Event{
		EventType:    "admin.updated",
		ActorType:    "administrator",
		ActorID:      &actor.AdminID,
		ResourceType: "administrator",
		Outcome:      audit.OutcomeSuccess,
		Metadata: map[string]any{
			"disable":       disable,
			"demote_global": demoteGlobal,
		},
	}
	return s.repo.DisableOrDemoteAdmin(ctx, targetID, disable, demoteGlobal, ev)
}

// AuthorizeGlobal enforces instance-wide global_admin privilege.
func AuthorizeGlobal(actor SessionActor) error {
	if !actor.IsGlobalAdmin {
		return ErrForbidden
	}
	return nil
}

// AuthorizeRealm enforces that actor is either global_admin or assigned realm_admin for realmID.
func AuthorizeRealm(actor SessionActor, realmID uuid.UUID) error {
	if actor.IsGlobalAdmin {
		return nil
	}
	if slices.Contains(actor.RealmIDs, realmID) {
		return nil
	}
	return ErrForbidden
}

func (s *Service) recordAuthFailure(ctx context.Context, actorID *uuid.UUID, email, reason string) {
	if s.auditSvc == nil {
		return
	}
	_ = s.auditSvc.Record(ctx, audit.Event{
		EventType:    "admin.login.failed",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "admin_session",
		Outcome:      audit.OutcomeFailure,
		Metadata: map[string]any{
			"email":  email,
			"reason": reason,
		},
	})
}

func normalizeAdminEmail(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", ErrInvalidEmail
	}
	return trimmed, nil
}

func generateOpaqueToken() (raw string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate random token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashToken(raw), nil
}

func hashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
