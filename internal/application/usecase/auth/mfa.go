package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

var _ inbound.MFAUseCase = (*MFAService)(nil)

// MFAService handles TOTP enrollment, activation, anti-replay verification, and recovery codes.
type MFAService struct {
	repo   outbound.MFARepository
	cipher outbound.EnvelopeCipher
	totp   outbound.TOTPProvider
	tx     outbound.TxManager
	audit  inbound.AuditUseCase
	// limiter caps code attempts per user and per client IP prefix.
	limiter outbound.RateLimiter
	// notifier tells clients about the sessions ended when a factor is activated.
	notifier outbound.LogoutNotifier
	now      func() time.Time
}

// NewMFAService constructs an MFAService with explicit dependencies.
func NewMFAService(
	repo outbound.MFARepository,
	cipher outbound.EnvelopeCipher,
	totp outbound.TOTPProvider,
	tx outbound.TxManager,
	audit inbound.AuditUseCase,
	limiter outbound.RateLimiter,
	notifier outbound.LogoutNotifier,
) *MFAService {
	return &MFAService{
		repo:     repo,
		cipher:   cipher,
		totp:     totp,
		tx:       tx,
		audit:    audit,
		limiter:  limiter,
		notifier: notifier,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// allowAttempt spends one code attempt from the user's and IP prefix's MFA budgets.
func (s *MFAService) allowAttempt(ctx context.Context, realmID, userID uuid.UUID) error {
	subjects := []outbound.RateLimitSubject{
		{Dimension: outbound.DimUser, Key: userID.String()},
	}
	if ip := correlation.ClientIP(ctx); ip != "" {
		subjects = append(subjects, outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: ip})
	}
	return allowRateLimit(ctx, s.limiter, outbound.PolicyAuthMFAVerify, realmID, subjects...)
}

func (s *MFAService) EnrollTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, accountName string) (authentity.TOTPEnrollment, error) {
	if s.cipher == nil || s.totp == nil {
		return authentity.TOTPEnrollment{}, errors.New("envelope cipher and TOTP provider required")
	}
	if accountName == "" {
		accountName = userID.String()
	}
	secret, uri, err := s.totp.Generate(rl.DisplayName, accountName)
	if err != nil {
		return authentity.TOTPEnrollment{}, fmt.Errorf("generate totp key: %w", err)
	}

	enc, err := s.cipher.Encrypt(authentity.UserTOTPPurpose, totpAAD(rl.ID, userID), []byte(secret))
	if err != nil {
		return authentity.TOTPEnrollment{}, err
	}
	encB64 := base64.StdEncoding.EncodeToString(enc)

	run := func(txCtx context.Context) error {
		if err := s.repo.SavePendingTOTP(txCtx, rl.ID, userID, encB64); err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.mfa.totp.enrolled",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user_credential",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err = txaudit.InRealm(ctx, s.tx, rl.ID, run)
	if err != nil {
		return authentity.TOTPEnrollment{}, err
	}
	return authentity.TOTPEnrollment{
		Secret:          secret,
		ProvisioningURI: uri,
	}, nil
}

func (s *MFAService) ConfirmTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, code string, keepSessionID *uuid.UUID) ([]string, error) {
	if err := s.allowAttempt(ctx, rl.ID, userID); err != nil {
		return nil, err
	}
	var matchedStep int64
	var confirmedSecret string
	err := s.repo.GetPendingTOTPForUpdate(ctx, rl.ID, userID, func(secretEncB64 string) error {
		secret, err := s.decryptSecret(rl.ID, userID, secretEncB64)
		if err != nil {
			return err
		}
		step, ok := s.totp.ValidateAt(strings.TrimSpace(code), secret, s.now())
		if !ok {
			return authentity.ErrInvalidMFACode
		}
		matchedStep = step
		confirmedSecret = secretEncB64
		return nil
	})
	if err != nil {
		return nil, err
	}
	rawCodes := make([]string, authentity.RecoveryCodeCount)
	hashes := make([]string, authentity.RecoveryCodeCount)
	for i := range authentity.RecoveryCodeCount {
		raw := generateRecoveryCode()
		rawCodes[i] = raw
		hashes[i] = hashRecoveryCode(raw)
	}

	meta := authentity.TOTPMetadata{Enabled: true, LastTimestep: matchedStep}
	var targets []authentity.LogoutTarget
	run := func(txCtx context.Context) error {
		var err error
		targets, err = s.repo.ActivateTOTPAndSaveRecoveryCodes(txCtx, rl.ID, userID, confirmedSecret, meta, hashes, keepSessionID)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.mfa.totp.enabled",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user_credential",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err = txaudit.InRealm(ctx, s.tx, rl.ID, run)
	if err != nil {
		return nil, err
	}
	if s.notifier != nil && len(targets) > 0 {
		s.notifier.NotifyLogout(ctx, rl.ID, rl.Slug, targets)
	}
	return rawCodes, nil
}

func (s *MFAService) VerifyTOTP(ctx context.Context, realmID, userID uuid.UUID, code string) error {
	if err := s.allowAttempt(ctx, realmID, userID); err != nil {
		return err
	}
	return s.repo.GetTOTPForUpdate(ctx, realmID, userID, func(secretEncB64 string, meta authentity.TOTPMetadata) (*authentity.TOTPMetadata, error) {
		if !meta.Enabled {
			return nil, authentity.ErrMFANotConfigured
		}
		secret, err := s.decryptSecret(realmID, userID, secretEncB64)
		if err != nil {
			return nil, err
		}
		step, ok := s.totp.ValidateAt(strings.TrimSpace(code), secret, s.now())
		if !ok {
			return nil, authentity.ErrInvalidMFACode
		}
		if step <= meta.LastTimestep {
			return nil, authentity.ErrMFACodeReused
		}
		updated := authentity.TOTPMetadata{Enabled: true, LastTimestep: step}
		return &updated, nil
	})
}

func (s *MFAService) ConsumeRecoveryCode(ctx context.Context, realmID, userID uuid.UUID, rawCode string) error {
	if err := s.allowAttempt(ctx, realmID, userID); err != nil {
		return err
	}
	run := func(txCtx context.Context) error {
		if err := s.repo.ConsumeRecoveryCode(txCtx, realmID, userID, hashRecoveryCode(rawCode)); err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "auth.mfa.recovery_code.used",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "mfa_recovery_code",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	return txaudit.InRealm(ctx, s.tx, realmID, run)
}

func (s *MFAService) VerifySecondFactor(ctx context.Context, realmID, userID uuid.UUID, code string) error {
	code = strings.TrimSpace(code)
	switch {
	case code == "":
		return authentity.ErrInvalidMFACode
	case isSixDigits(code):
		return s.VerifyTOTP(ctx, realmID, userID, code)
	default:
		return s.ConsumeRecoveryCode(ctx, realmID, userID, code)
	}
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := range 6 {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (s *MFAService) Status(ctx context.Context, realmID, userID uuid.UUID) (authentity.TOTPStatus, error) {
	return s.repo.GetTOTPStatus(ctx, realmID, userID)
}

func (s *MFAService) PendingEnrollment(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, accountName string) (authentity.TOTPEnrollment, error) {
	if s.cipher == nil {
		return authentity.TOTPEnrollment{}, errors.New("envelope cipher required")
	}
	encB64, err := s.repo.GetPendingTOTPSecret(ctx, rl.ID, userID)
	if err != nil {
		return authentity.TOTPEnrollment{}, err
	}
	secret, err := s.decryptSecret(rl.ID, userID, encB64)
	if err != nil {
		return authentity.TOTPEnrollment{}, err
	}
	if accountName == "" {
		accountName = userID.String()
	}
	issuer := rl.DisplayName
	if issuer == "" {
		issuer = rl.Slug
	}
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	uri := fmt.Sprintf("otpauth://totp/%s:%s?%s",
		url.PathEscape(issuer),
		url.PathEscape(accountName),
		q.Encode(),
	)
	return authentity.TOTPEnrollment{
		Secret:          secret,
		ProvisioningURI: uri,
	}, nil
}

func (s *MFAService) DisableTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID) error {
	run := func(txCtx context.Context) error {
		if err := s.repo.DisableTOTP(txCtx, rl.ID, userID); err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &rl.ID,
			EventType:    "auth.mfa.totp.disabled",
			ActorType:    auditentity.ActorUser,
			ActorID:      &userID,
			ResourceType: "user_credential",
			ResourceID:   userID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	return txaudit.InRealm(ctx, s.tx, rl.ID, run)
}

func (s *MFAService) RenderQRPNG(provisioningURI string, size int) ([]byte, error) {
	if size <= 0 || size > 512 {
		size = 200
	}
	return s.totp.RenderQRPNG(provisioningURI, size, size)
}

func (s *MFAService) decryptSecret(realmID, userID uuid.UUID, encB64 string) (string, error) {
	rawEnc, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}
	plain, err := s.cipher.Decrypt(authentity.UserTOTPPurpose, totpAAD(realmID, userID), rawEnc)
	if err != nil {
		return "", fmt.Errorf("decrypt totp secret: %w", err)
	}
	return string(plain), nil
}

func totpAAD(realmID, userID uuid.UUID) []byte {
	return []byte("realm:" + realmID.String() + ":user:" + userID.String())
}

func generateRecoveryCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	buf := make([]byte, 12)
	rand.Read(buf)
	var out [14]byte
	pos := 0
	for i, b := range buf {
		if i > 0 && i%4 == 0 {
			out[pos] = '-'
			pos++
		}
		out[pos] = alphabet[int(b)%len(alphabet)]
		pos++
	}
	return string(out[:])
}

func hashRecoveryCode(raw string) string {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(raw), "-", ""), " ", ""))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}
