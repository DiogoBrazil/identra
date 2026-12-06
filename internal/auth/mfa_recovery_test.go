package auth

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
)

type memMFARepo struct {
	mu       sync.Mutex
	secrets  map[string]string
	metas    map[string]totpMetadata
	recovery map[string][]string
}

func newMemMFARepo() *memMFARepo {
	return &memMFARepo{
		secrets:  make(map[string]string),
		metas:    make(map[string]totpMetadata),
		recovery: make(map[string][]string),
	}
}

func keyRU(realmID, userID uuid.UUID) string {
	return realmID.String() + ":" + userID.String()
}

func (m *memMFARepo) SavePendingTOTP(_ context.Context, realmID, userID uuid.UUID, secretEncB64 string, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	m.secrets[k] = secretEncB64
	m.metas[k] = totpMetadata{}
	return nil
}

func (m *memMFARepo) GetTOTPForUpdate(_ context.Context, realmID, userID uuid.UUID, fn func(string, totpMetadata) (*totpMetadata, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	sec, ok := m.secrets[k]
	if !ok {
		return ErrMFANotConfigured
	}
	next, err := fn(sec, m.metas[k])
	if err != nil {
		return err
	}
	if next != nil {
		m.metas[k] = *next
	}
	return nil
}

func (m *memMFARepo) ActivateTOTPAndSaveRecoveryCodes(_ context.Context, realmID, userID uuid.UUID, meta totpMetadata, codeHashes []string, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	m.metas[k] = meta
	m.recovery[k] = slices.Clone(codeHashes)
	return nil
}

func (m *memMFARepo) ConsumeRecoveryCode(_ context.Context, realmID, userID uuid.UUID, codeHash string, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	list := m.recovery[k]
	for i, h := range list {
		if h == codeHash {
			m.recovery[k] = append(list[:i], list[i+1:]...)
			return nil
		}
	}
	return ErrInvalidRecovery
}

type memActionToken struct {
	userID     uuid.UUID
	purpose    string
	expiresAt  time.Time
	consumedAt *time.Time
}

type memActionTokenRepo struct {
	mu     sync.Mutex
	tokens map[string]memActionToken
}

func newMemActionTokenRepo() *memActionTokenRepo {
	return &memActionTokenRepo{tokens: make(map[string]memActionToken)}
}

func (m *memActionTokenRepo) CreateActionToken(_ context.Context, realmID, userID uuid.UUID, purpose string, _ *uuid.UUID, _ string, tokenHash []byte, expiresAt time.Time, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[realmID.String()+":"+string(tokenHash)] = memActionToken{
		userID:    userID,
		purpose:   purpose,
		expiresAt: expiresAt,
	}
	return nil
}

func (m *memActionTokenRepo) ConsumeActionToken(_ context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (uuid.UUID, *uuid.UUID, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := realmID.String() + ":" + string(tokenHash)
	tok, ok := m.tokens[k]
	if !ok || tok.purpose != purpose || tok.consumedAt != nil || time.Now().UTC().After(tok.expiresAt) {
		return uuid.Nil, nil, "", ErrActionTokenInvalid
	}
	now := time.Now().UTC()
	tok.consumedAt = &now
	m.tokens[k] = tok
	return tok.userID, nil, "", nil
}

func TestMFATOTPAntiReplayRecoveryCodesAndPasswordReset(t *testing.T) {
	ctx := context.Background()
	authSvc, _, _, _, rl := setupAuthTestService(t, true)
	cipher, _ := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	auditSvc := audit.NewService(noopAudit{})

	mfaRepo := newMemMFARepo()
	mfaSvc := NewMFAService(mfaRepo, cipher, auditSvc)
	fixedNow := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	mfaSvc.now = func() time.Time { return fixedNow }

	reg, err := authSvc.RegisterSelf(ctx, rl, map[string]any{"name": "MFA User", "email": "mfa@example.com"}, "mfa-strong-password-15", "10.0.0.1", "ua")
	if err != nil {
		t.Fatalf("RegisterSelf: %v", err)
	}

	// 1. Enroll & Confirm TOTP
	enrollment, err := mfaSvc.EnrollTOTP(ctx, rl, reg.User.ID, "mfa@example.com")
	if err != nil || enrollment.Secret == "" {
		t.Fatalf("EnrollTOTP: %v", err)
	}
	code1, err := totp.GenerateCode(enrollment.Secret, fixedNow)
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	recoveryCodes, err := mfaSvc.ConfirmTOTP(ctx, rl, reg.User.ID, code1)
	if err != nil || len(recoveryCodes) != 10 {
		t.Fatalf("ConfirmTOTP: len=%d err=%v", len(recoveryCodes), err)
	}

	// Same timestep replay rejected immediately
	if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, code1); !errors.Is(err, ErrMFACodeReused) {
		t.Fatalf("expected ErrMFACodeReused on same-timestep replay, got %v", err)
	}

	// Next timestep succeeds once and rejects replay
	fixedNow = fixedNow.Add(30 * time.Second)
	code2, _ := totp.GenerateCode(enrollment.Secret, fixedNow)
	if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, code2); err != nil {
		t.Fatalf("expected VerifyTOTP on next step to succeed, got %v", err)
	}
	if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, code2); !errors.Is(err, ErrMFACodeReused) {
		t.Fatalf("expected ErrMFACodeReused on replay, got %v", err)
	}

	// 2. Single-use recovery code
	if err := mfaSvc.ConsumeRecoveryCode(ctx, rl.ID, reg.User.ID, recoveryCodes[0]); err != nil {
		t.Fatalf("ConsumeRecoveryCode: %v", err)
	}
	if err := mfaSvc.ConsumeRecoveryCode(ctx, rl.ID, reg.User.ID, recoveryCodes[0]); !errors.Is(err, ErrInvalidRecovery) {
		t.Fatalf("expected ErrInvalidRecovery on recovery code reuse, got %v", err)
	}

	// 3. Password reset (admin-issued for email-less or out-of-band) revokes sessions and rejects token reuse
	tokRepo := newMemActionTokenRepo()
	recSvc := NewRecoveryService(tokRepo, authSvc.repo, authSvc.hasher, nil, auditSvc)
	rawReset, err := recSvc.IssuePasswordResetToken(ctx, rl, reg.User.ID, "", "administrator", nil)
	if err != nil || rawReset == "" {
		t.Fatalf("IssuePasswordResetToken: %v", err)
	}

	if err := recSvc.CompletePasswordReset(ctx, rl, rawReset, "brand-new-strong-password-15"); err != nil {
		t.Fatalf("CompletePasswordReset: %v", err)
	}
	if err := recSvc.CompletePasswordReset(ctx, rl, rawReset, "another-strong-password-15"); !errors.Is(err, ErrActionTokenInvalid) {
		t.Fatalf("expected ErrActionTokenInvalid on reset token reuse, got %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, reg.RawSessionToken); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected SSO session revoked after password reset, got %v", err)
	}
}
