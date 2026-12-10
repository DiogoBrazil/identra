// Package admin implements administrative bootstrap, authentication, session, and RBAC use cases.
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

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

const totpSecretPurpose = "admin_totp_secret"

var _ inbound.AdminUseCase = (*Service)(nil)

// Service implements administrative bootstrap, authentication, session validation, and authorization.
type Service struct {
	repo   outbound.AdminRepository
	hasher outbound.PasswordHasher
	cipher outbound.EnvelopeCipher
	totp   outbound.TOTPProvider
	tx     outbound.TxManager
	audit  inbound.AuditUseCase
	// limiter caps sign-in attempts per client IP and per administrator e-mail.
	limiter outbound.AuthRateLimiter
	now     func() time.Time
}

// NewService creates an admin Service with explicit dependencies.
func NewService(
	repo outbound.AdminRepository,
	hasher outbound.PasswordHasher,
	cipher outbound.EnvelopeCipher,
	totp outbound.TOTPProvider,
	tx outbound.TxManager,
	audit inbound.AuditUseCase,
	limiter outbound.AuthRateLimiter,
) *Service {
	return &Service{
		repo:    repo,
		hasher:  hasher,
		cipher:  cipher,
		totp:    totp,
		tx:      tx,
		audit:   audit,
		limiter: limiter,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) BootstrapGlobalAdmin(ctx context.Context, email, password string) (adminentity.Administrator, error) {
	exists, err := s.repo.HasAnyGlobalAdmin(ctx)
	if err != nil {
		return adminentity.Administrator{}, err
	}
	if exists {
		return adminentity.Administrator{}, adminentity.ErrBootstrapAlreadyDone
	}

	normalizedEmail, err := normalizeAdminEmail(email)
	if err != nil {
		return adminentity.Administrator{}, err
	}
	if len([]rune(password)) < adminentity.MinPasswordLength {
		return adminentity.Administrator{}, adminentity.ErrWeakPassword
	}

	hash, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return adminentity.Administrator{}, err
	}

	id, err := uuid.NewV7()
	if err != nil {
		return adminentity.Administrator{}, err
	}

	adm := adminentity.Administrator{
		ID:            id,
		Email:         normalizedEmail,
		PasswordHash:  hash,
		IsGlobalAdmin: true,
		Enabled:       true,
		Version:       1,
	}

	var created adminentity.Administrator
	run := func(txCtx context.Context) error {
		var err error
		created, err = s.repo.CreateInitialGlobalAdmin(txCtx, adm)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				EventType:    "admin.bootstrapped",
				ActorType:    "cli",
				ActorID:      &id,
				ResourceType: "administrator",
				ResourceID:   created.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
				Metadata:     map[string]any{"email": normalizedEmail},
			})
		}
		return nil
	}
	if s.tx != nil {
		err = s.tx.WithinGlobalAudit(ctx, run)
	} else {
		err = run(ctx)
	}
	return created, err
}

func (s *Service) Authenticate(ctx context.Context, email, password, totpCode, clientIP string) (inbound.AdminLoginResult, error) {
	// Administrators are global, so the budget is keyed by the nil realm. Every attempt counts,
	// including the second step that carries the TOTP code.
	if s.limiter != nil && !s.limiter.AllowAttempt(uuid.Nil, clientIP, "admin:"+strings.ToLower(strings.TrimSpace(email))) {
		s.recordAuthFailure(ctx, nil, strings.ToLower(strings.TrimSpace(email)), "rate_limited")
		return inbound.AdminLoginResult{}, adminentity.ErrRateLimited
	}
	normalizedEmail, err := normalizeAdminEmail(email)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		return inbound.AdminLoginResult{}, adminentity.ErrInvalidCredentials
	}

	adm, err := s.repo.GetByEmail(ctx, normalizedEmail)
	if err != nil {
		s.hasher.VerifyDummy(ctx, password)
		s.recordAuthFailure(ctx, nil, normalizedEmail, "not_found")
		return inbound.AdminLoginResult{}, adminentity.ErrInvalidCredentials
	}

	ok, err := s.hasher.Verify(ctx, password, adm.PasswordHash)
	if err != nil || !ok || !adm.Enabled {
		s.recordAuthFailure(ctx, &adm.ID, normalizedEmail, "invalid_password_or_disabled")
		return inbound.AdminLoginResult{}, adminentity.ErrInvalidCredentials
	}

	var mfaVerifiedAt *time.Time
	if adm.MFAEnabled {
		if strings.TrimSpace(totpCode) == "" {
			return inbound.AdminLoginResult{}, adminentity.ErrMFARequired
		}
		if s.cipher == nil || s.totp == nil {
			return inbound.AdminLoginResult{}, errors.New("MFA provider not configured for administrator login")
		}
		secretBytes, err := s.cipher.Decrypt(totpSecretPurpose, []byte("admin:"+adm.ID.String()), adm.TOTPSecretEnc)
		if err != nil {
			return inbound.AdminLoginResult{}, fmt.Errorf("decrypt admin totp secret: %w", err)
		}
		step, valid := s.totp.ValidateAt(strings.TrimSpace(totpCode), string(secretBytes), s.now())
		if !valid {
			s.recordAuthFailure(ctx, &adm.ID, normalizedEmail, "invalid_totp")
			return inbound.AdminLoginResult{}, adminentity.ErrInvalidMFACode
		}
		if err := s.repo.ConsumeTOTPStep(ctx, adm.ID, step); err != nil {
			s.recordAuthFailure(ctx, &adm.ID, normalizedEmail, "totp_reused")
			return inbound.AdminLoginResult{}, err
		}
		now := s.now()
		mfaVerifiedAt = &now
	}

	rawSess, sessHash, err := generateOpaqueToken()
	if err != nil {
		return inbound.AdminLoginResult{}, err
	}
	rawCSRF, csrfHash, err := generateOpaqueToken()
	if err != nil {
		return inbound.AdminLoginResult{}, err
	}

	sessID, err := uuid.NewV7()
	if err != nil {
		return inbound.AdminLoginResult{}, err
	}
	now := s.now()
	session := adminentity.Session{
		ID:              sessID,
		AdministratorID: adm.ID,
		TokenHash:       sessHash,
		CSRFTokenHash:   csrfHash,
		MFAVerifiedAt:   mfaVerifiedAt,
		ExpiresAt:       now.Add(adminentity.SessionTTL),
		IdleExpiresAt:   now.Add(adminentity.SessionIdleTTL),
	}

	run := func(txCtx context.Context) error {
		if err := s.repo.CreateSession(txCtx, session); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				EventType:    "admin.login",
				ActorType:    "administrator",
				ActorID:      &adm.ID,
				ResourceType: "admin_session",
				ResourceID:   session.ID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	if s.tx != nil {
		err = s.tx.WithinGlobalAudit(ctx, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return inbound.AdminLoginResult{}, err
	}

	var realmIDs []uuid.UUID
	if !adm.IsGlobalAdmin {
		realmIDs, err = s.repo.ListRealmMemberships(ctx, adm.ID)
		if err != nil {
			return inbound.AdminLoginResult{}, err
		}
	}

	return inbound.AdminLoginResult{
		RawSessionToken: rawSess,
		RawCSRFToken:    rawCSRF,
		Actor: adminentity.SessionActor{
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

func (s *Service) ValidateSession(ctx context.Context, rawToken string) (adminentity.SessionActor, error) {
	if rawToken == "" {
		return adminentity.SessionActor{}, adminentity.ErrUnauthorized
	}
	tokenHash := hashToken(rawToken)
	sess, adm, realmIDs, err := s.repo.GetSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		return adminentity.SessionActor{}, adminentity.ErrUnauthorized
	}
	now := s.now()
	if sess.RevokedAt != nil || now.After(sess.ExpiresAt) || now.After(sess.IdleExpiresAt) || !adm.Enabled {
		return adminentity.SessionActor{}, adminentity.ErrUnauthorized
	}
	// A session that never proved the second factor ends once the administrator has one.
	if adm.MFAEnabled && sess.MFAVerifiedAt == nil {
		return adminentity.SessionActor{}, adminentity.ErrUnauthorized
	}
	_ = s.repo.TouchSession(ctx, sess.ID, now.Add(adminentity.SessionIdleTTL))

	return adminentity.SessionActor{
		SessionID:     sess.ID,
		AdminID:       adm.ID,
		Email:         adm.Email,
		IsGlobalAdmin: adm.IsGlobalAdmin,
		RealmIDs:      realmIDs,
		MFAVerified:   sess.MFAVerifiedAt != nil,
		CSRFTokenHash: sess.CSRFTokenHash,
	}, nil
}

func (s *Service) VerifyCSRF(actor adminentity.SessionActor, presentedToken string) bool {
	return VerifyCSRF(actor, presentedToken)
}

// VerifyCSRF checks rawCSRFToken against the session's stored SHA-256 CSRF hash in constant time.
func VerifyCSRF(actor adminentity.SessionActor, rawCSRFToken string) bool {
	if rawCSRFToken == "" || len(actor.CSRFTokenHash) == 0 {
		return false
	}
	candidate := hashToken(rawCSRFToken)
	return subtle.ConstantTimeCompare(candidate, actor.CSRFTokenHash) == 1
}

func (s *Service) Logout(ctx context.Context, actor adminentity.SessionActor) error {
	run := func(txCtx context.Context) error {
		if err := s.repo.RevokeSession(txCtx, actor.SessionID); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				EventType:    "admin.logout",
				ActorType:    "administrator",
				ActorID:      &actor.AdminID,
				ResourceType: "admin_session",
				ResourceID:   actor.SessionID.String(),
				Outcome:      auditentity.OutcomeSuccess,
			})
		}
		return nil
	}
	if s.tx != nil {
		return s.tx.WithinGlobalAudit(ctx, run)
	}
	return run(ctx)
}

func (s *Service) DisableOrDemoteAdmin(ctx context.Context, actor adminentity.SessionActor, targetID uuid.UUID, disable, demoteGlobal bool) (adminentity.Administrator, error) {
	if !actor.IsGlobalAdmin {
		return adminentity.Administrator{}, adminentity.ErrForbidden
	}
	var updated adminentity.Administrator
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.DisableOrDemoteAdmin(txCtx, targetID, disable, demoteGlobal)
		if err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, auditentity.Event{
				EventType:    "admin.updated",
				ActorType:    "administrator",
				ActorID:      &actor.AdminID,
				ResourceType: "administrator",
				ResourceID:   targetID.String(),
				Outcome:      auditentity.OutcomeSuccess,
				Metadata: map[string]any{
					"disable":       disable,
					"demote_global": demoteGlobal,
				},
			})
		}
		return nil
	}
	var err error
	if s.tx != nil {
		err = s.tx.WithinGlobalAudit(ctx, run)
	} else {
		err = run(ctx)
	}
	return updated, err
}

func (s *Service) AuthorizeGlobal(actor adminentity.SessionActor) error {
	if !actor.IsGlobalAdmin {
		return adminentity.ErrForbidden
	}
	return nil
}

func (s *Service) AuthorizeRealm(actor adminentity.SessionActor, realmID uuid.UUID) error {
	if actor.IsGlobalAdmin {
		return nil
	}
	if slices.Contains(actor.RealmIDs, realmID) {
		return nil
	}
	return adminentity.ErrForbidden
}

func (s *Service) recordAuthFailure(ctx context.Context, actorID *uuid.UUID, email, reason string) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, auditentity.Event{
		EventType:    "admin.login.failed",
		ActorType:    "administrator",
		ActorID:      actorID,
		ResourceType: "admin_session",
		Outcome:      auditentity.OutcomeFailure,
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
		return "", adminentity.ErrInvalidEmail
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
