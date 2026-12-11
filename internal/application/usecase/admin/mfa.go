package admin

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

const adminTOTPIssuer = "Identra Admin"

func adminTOTPAAD(id uuid.UUID) []byte { return []byte("admin:" + id.String()) }

// MFAStatus reports the administrator's TOTP state.
func (s *Service) MFAStatus(ctx context.Context, actor adminentity.SessionActor) (inbound.AdminMFAStatus, error) {
	adm, err := s.repo.GetByID(ctx, actor.AdminID)
	if err != nil {
		return inbound.AdminMFAStatus{}, err
	}
	return inbound.AdminMFAStatus{Enabled: adm.MFAEnabled, Pending: adm.TOTPPendingEnc != nil}, nil
}

// EnrollMFA verifies the password and stores a new candidate secret. An already active factor keeps
// working until the candidate is confirmed, so restarting an enrollment never weakens the account.
// Replacing an active factor also takes a current code from it (its timestep is consumed): a session
// and the password alone cannot move the second factor to another device.
func (s *Service) EnrollMFA(ctx context.Context, actor adminentity.SessionActor, password, code string) (inbound.AdminMFAEnrollment, error) {
	if err := s.allowMFAAttempt(actor.AdminID); err != nil {
		return inbound.AdminMFAEnrollment{}, err
	}
	adm, err := s.adminWithPassword(ctx, actor, password)
	if err != nil {
		return inbound.AdminMFAEnrollment{}, err
	}
	if s.cipher == nil || s.totp == nil {
		return inbound.AdminMFAEnrollment{}, errors.New("MFA provider not configured for administrators")
	}
	if adm.MFAEnabled {
		if err := s.verifyActiveCode(ctx, adm, code); err != nil {
			return inbound.AdminMFAEnrollment{}, err
		}
	}
	secret, uri, err := s.totp.Generate(adminTOTPIssuer, adm.Email)
	if err != nil {
		return inbound.AdminMFAEnrollment{}, fmt.Errorf("generate admin totp key: %w", err)
	}
	enc, err := s.cipher.Encrypt(totpSecretPurpose, adminTOTPAAD(adm.ID), []byte(secret))
	if err != nil {
		return inbound.AdminMFAEnrollment{}, err
	}
	if err := s.withAudit(ctx, adm.ID, "admin.mfa.enrolled", func(txCtx context.Context) error {
		return s.repo.SavePendingTOTP(txCtx, adm.ID, enc)
	}); err != nil {
		return inbound.AdminMFAEnrollment{}, err
	}
	return inbound.AdminMFAEnrollment{Secret: secret, ProvisioningURI: uri}, nil
}

// MFAEnrollmentQR renders the pending secret as a QR code for authenticator apps.
func (s *Service) MFAEnrollmentQR(ctx context.Context, actor adminentity.SessionActor) ([]byte, error) {
	adm, err := s.repo.GetByID(ctx, actor.AdminID)
	if err != nil {
		return nil, err
	}
	if adm.TOTPPendingEnc == nil || s.cipher == nil || s.totp == nil {
		return nil, adminentity.ErrMFANotPending
	}
	secret, err := s.cipher.Decrypt(totpSecretPurpose, adminTOTPAAD(adm.ID), adm.TOTPPendingEnc)
	if err != nil {
		return nil, fmt.Errorf("decrypt pending admin totp secret: %w", err)
	}
	return s.totp.RenderQRPNG(provisioningURI(adm.Email, string(secret)), 240, 240)
}

// provisioningURI rebuilds the otpauth URI of a stored secret with the TOTP provider's parameters
// (SHA-1, 6 digits, 30 seconds), as the realm user flow does.
func provisioningURI(account, secret string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", adminTOTPIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s:%s?%s", url.PathEscape(adminTOTPIssuer), url.PathEscape(account), q.Encode())
}

// ConfirmMFA activates the pending secret with a code it generated; that code is consumed. The
// confirming session is marked MFA-verified and every other session of the administrator is revoked,
// since none of them proved this factor.
func (s *Service) ConfirmMFA(ctx context.Context, actor adminentity.SessionActor, code string) error {
	if err := s.allowMFAAttempt(actor.AdminID); err != nil {
		return err
	}
	adm, err := s.repo.GetByID(ctx, actor.AdminID)
	if err != nil {
		return err
	}
	if adm.TOTPPendingEnc == nil || s.cipher == nil || s.totp == nil {
		return adminentity.ErrMFANotPending
	}
	secret, err := s.cipher.Decrypt(totpSecretPurpose, adminTOTPAAD(adm.ID), adm.TOTPPendingEnc)
	if err != nil {
		return fmt.Errorf("decrypt pending admin totp secret: %w", err)
	}
	step, ok := s.totp.ValidateAt(strings.TrimSpace(code), string(secret), s.now())
	if !ok {
		return adminentity.ErrInvalidMFACode
	}
	return s.withAudit(ctx, adm.ID, "admin.mfa.activated", func(txCtx context.Context) error {
		return s.repo.ActivateTOTP(txCtx, adm.ID, actor.SessionID, adm.TOTPPendingEnc, step)
	})
}

// DisableMFA requires the password and a current code from the active factor.
func (s *Service) DisableMFA(ctx context.Context, actor adminentity.SessionActor, password, code string) error {
	if err := s.allowMFAAttempt(actor.AdminID); err != nil {
		return err
	}
	adm, err := s.adminWithPassword(ctx, actor, password)
	if err != nil {
		return err
	}
	if !adm.MFAEnabled || s.cipher == nil || s.totp == nil {
		return adminentity.ErrMFANotPending
	}
	if err := s.verifyActiveCode(ctx, adm, code); err != nil {
		return err
	}
	return s.withAudit(ctx, adm.ID, "admin.mfa.disabled", func(txCtx context.Context) error {
		return s.repo.DisableTOTP(txCtx, adm.ID)
	})
}

// verifyActiveCode checks code against the administrator's active factor and consumes its timestep.
func (s *Service) verifyActiveCode(ctx context.Context, adm adminentity.Administrator, code string) error {
	secret, err := s.cipher.Decrypt(totpSecretPurpose, adminTOTPAAD(adm.ID), adm.TOTPSecretEnc)
	if err != nil {
		return fmt.Errorf("decrypt admin totp secret: %w", err)
	}
	step, ok := s.totp.ValidateAt(strings.TrimSpace(code), string(secret), s.now())
	if !ok {
		return adminentity.ErrInvalidMFACode
	}
	return s.repo.ConsumeTOTPStep(ctx, adm.ID, step)
}

func (s *Service) adminWithPassword(ctx context.Context, actor adminentity.SessionActor, password string) (adminentity.Administrator, error) {
	adm, err := s.repo.GetByID(ctx, actor.AdminID)
	if err != nil {
		return adminentity.Administrator{}, err
	}
	ok, err := s.hasher.Verify(ctx, password, adm.PasswordHash)
	if err != nil || !ok || !adm.Enabled {
		return adminentity.Administrator{}, adminentity.ErrInvalidCredentials
	}
	return adm, nil
}

// allowMFAAttempt shares the sign-in limiter, keyed by administrator, for code-guessing endpoints.
func (s *Service) allowMFAAttempt(adminID uuid.UUID) error {
	if s.limiter != nil && !s.limiter.AllowAttempt(uuid.Nil(), "", "admin-mfa:"+adminID.String()) {
		return adminentity.ErrRateLimited
	}
	return nil
}

func (s *Service) withAudit(ctx context.Context, adminID uuid.UUID, event string, fn func(context.Context) error) error {
	run := func(txCtx context.Context) error {
		if err := fn(txCtx); err != nil {
			return err
		}
		if s.audit == nil {
			return nil
		}
		return s.audit.Record(txCtx, auditentity.Event{
			EventType:    event,
			ActorType:    auditentity.ActorAdministrator,
			ActorID:      &adminID,
			ResourceType: "administrator",
			ResourceID:   adminID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	return txaudit.InGlobalAudit(ctx, s.tx, run)
}
