package auth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/pquerna/otp/totp"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type memMFARepo struct {
	mu       sync.Mutex
	secrets  map[string]string
	pending  map[string]string
	metas    map[string]authentity.TOTPMetadata
	recovery map[string][]string

	confirmed map[string]time.Time
	now       func() time.Time
}

func newMemMFARepo() *memMFARepo {
	return &memMFARepo{
		secrets:  make(map[string]string),
		pending:  make(map[string]string),
		metas:    make(map[string]authentity.TOTPMetadata),
		recovery: make(map[string][]string),

		confirmed: make(map[string]time.Time),
		now:       time.Now,
	}
}

func keyRU(realmID, userID uuid.UUID) string {
	return realmID.String() + ":" + userID.String()
}

func (m *memMFARepo) SavePendingTOTP(_ context.Context, realmID, userID uuid.UUID, secretEncB64 string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	if m.metas[k].Enabled {
		m.pending[k] = secretEncB64
		return nil
	}
	m.secrets[k] = secretEncB64
	m.metas[k] = authentity.TOTPMetadata{}
	return nil
}

func (m *memMFARepo) candidateLocked(k string) (string, bool) {
	if m.metas[k].Enabled {
		sec, ok := m.pending[k]
		return sec, ok
	}
	sec, ok := m.secrets[k]
	return sec, ok
}

func (m *memMFARepo) GetPendingTOTPForUpdate(_ context.Context, realmID, userID uuid.UUID, fn func(string) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sec, ok := m.candidateLocked(keyRU(realmID, userID))
	if !ok {
		return authentity.ErrMFANotConfigured
	}
	return fn(sec)
}

func (m *memMFARepo) GetTOTPForUpdate(_ context.Context, realmID, userID uuid.UUID, fn func(string, authentity.TOTPMetadata) (*authentity.TOTPMetadata, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	sec, ok := m.secrets[k]
	if !ok {
		return authentity.ErrMFANotConfigured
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

func (m *memMFARepo) ActivateTOTPAndSaveRecoveryCodes(_ context.Context, realmID, userID uuid.UUID, confirmed string, meta authentity.TOTPMetadata, codeHashes []string, _ *uuid.UUID) ([]authentity.LogoutTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	if sec, ok := m.candidateLocked(k); !ok || sec != confirmed {
		return nil, authentity.ErrMFANotConfigured
	}
	m.secrets[k] = confirmed
	delete(m.pending, k)
	m.metas[k] = meta
	m.confirmed[k] = m.now()
	m.recovery[k] = slices.Clone(codeHashes)
	return nil, nil
}

func (m *memMFARepo) ConsumeRecoveryCode(_ context.Context, realmID, userID uuid.UUID, codeHash string) error {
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
	return authentity.ErrInvalidRecovery
}

func (m *memMFARepo) GetTOTPStatus(_ context.Context, realmID, userID uuid.UUID) (authentity.TOTPStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	if _, ok := m.secrets[k]; !ok {
		return authentity.TOTPStatus{}, nil
	}
	meta := m.metas[k]
	_, rotating := m.pending[k]
	st := authentity.TOTPStatus{
		Enabled:                meta.Enabled,
		Pending:                !meta.Enabled || rotating,
		RemainingRecoveryCodes: len(m.recovery[k]),
	}
	if at, ok := m.confirmed[k]; ok {
		st.ConfirmedAt = &at
	}
	return st, nil
}

func (m *memMFARepo) GetPendingTOTPSecret(_ context.Context, realmID, userID uuid.UUID) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	sec, ok := m.candidateLocked(k)
	if !ok {
		return "", authentity.ErrMFANotConfigured
	}
	return sec, nil
}

func (m *memMFARepo) DisableTOTP(_ context.Context, realmID, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyRU(realmID, userID)
	delete(m.secrets, k)
	delete(m.pending, k)
	delete(m.metas, k)
	delete(m.recovery, k)
	return nil
}

type memActionToken struct {
	userID     uuid.UUID
	purpose    string
	expiresAt  time.Time
	consumedAt *time.Time
}

type memActionTokenRepo struct {
	mu      sync.Mutex
	tokens  map[string]memActionToken
	onReset func(realmID, userID uuid.UUID, newHash string)
}

func newMemActionTokenRepo() *memActionTokenRepo {
	return &memActionTokenRepo{tokens: make(map[string]memActionToken)}
}

func (m *memActionTokenRepo) CreateActionToken(_ context.Context, realmID, userID uuid.UUID, purpose string, _ *uuid.UUID, _ string, tokenHash []byte, expiresAt time.Time) error {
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
		return uuid.Nil(), nil, "", authentity.ErrActionTokenInvalid
	}
	now := time.Now().UTC()
	tok.consumedAt = &now
	m.tokens[k] = tok
	return tok.userID, nil, "", nil
}

func (m *memActionTokenRepo) ActionTokenValid(_ context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokens[realmID.String()+":"+string(tokenHash)]
	return ok && tok.purpose == purpose && tok.consumedAt == nil && time.Now().UTC().Before(tok.expiresAt), nil
}

func (m *memActionTokenRepo) ResetPassword(ctx context.Context, realmID uuid.UUID, tokenHash []byte, newHash, _ string) (uuid.UUID, []authentity.LogoutTarget, error) {
	userID, _, _, err := m.ConsumeActionToken(ctx, realmID, authentity.PurposePasswordReset, tokenHash)
	if err != nil {
		return uuid.Nil(), nil, err
	}
	m.mu.Lock()
	for k, tok := range m.tokens {
		if tok.userID == userID && tok.purpose == authentity.PurposePasswordReset && tok.consumedAt == nil {
			now := time.Now().UTC()
			tok.consumedAt = &now
			m.tokens[k] = tok
		}
	}
	m.mu.Unlock()
	if m.onReset != nil {
		m.onReset(realmID, userID, newHash)
	}
	return userID, nil, nil
}

type captureNotifier struct {
	mu    sync.Mutex
	sent  []string
	links []string
}

func (c *captureNotifier) EnqueuePasswordReset(_ context.Context, _ uuid.UUID, recipient, link, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, recipient)
	c.links = append(c.links, link)
	return nil
}

func TestMFATOTPAntiReplayRecoveryCodesAndPasswordReset(t *testing.T) {
	ctx := context.Background()
	authSvc, _, _, _, rl := setupAuthTestService(t, true)
	cipher, _ := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	totpProvider := cryptoadapter.NewOTPProvider()
	auditSvc := auditusecase.NewService(&fakes.AuditRepository{})

	mfaRepo := newMemMFARepo()
	mfaSvc := NewMFAService(mfaRepo, cipher, totpProvider, nil, auditSvc, nil, nil)
	fixedNow := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	mfaSvc.now = func() time.Time { return fixedNow }

	reg := seedUserSession(t, authSvc, rl, map[string]any{"name": "MFA User", "email": "mfa@example.com"}, "mfa-strong-password-15")

	// 1. Enroll & Confirm TOTP
	enrollment, err := mfaSvc.EnrollTOTP(ctx, rl, reg.User.ID, "mfa@example.com")
	if err != nil || enrollment.Secret == "" {
		t.Fatalf("EnrollTOTP: %v", err)
	}
	code1, err := totp.GenerateCode(enrollment.Secret, fixedNow)
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	recoveryCodes, err := mfaSvc.ConfirmTOTP(ctx, rl, reg.User.ID, code1, nil)
	if err != nil || len(recoveryCodes) != 10 {
		t.Fatalf("ConfirmTOTP: len=%d err=%v", len(recoveryCodes), err)
	}

	// Same timestep replay rejected immediately
	if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, code1); !errors.Is(err, authentity.ErrMFACodeReused) {
		t.Fatalf("expected ErrMFACodeReused on same-timestep replay, got %v", err)
	}

	// Next timestep succeeds once and rejects replay
	fixedNow = fixedNow.Add(30 * time.Second)
	code2, _ := totp.GenerateCode(enrollment.Secret, fixedNow)
	if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, code2); err != nil {
		t.Fatalf("expected VerifyTOTP on next step to succeed, got %v", err)
	}
	if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, code2); !errors.Is(err, authentity.ErrMFACodeReused) {
		t.Fatalf("expected ErrMFACodeReused on replay, got %v", err)
	}

	// 2. Single-use recovery code
	if err := mfaSvc.ConsumeRecoveryCode(ctx, rl.ID, reg.User.ID, recoveryCodes[0]); err != nil {
		t.Fatalf("ConsumeRecoveryCode: %v", err)
	}
	if err := mfaSvc.ConsumeRecoveryCode(ctx, rl.ID, reg.User.ID, recoveryCodes[0]); !errors.Is(err, authentity.ErrInvalidRecovery) {
		t.Fatalf("expected ErrInvalidRecovery on recovery code reuse, got %v", err)
	}

	// 3. Self-service password reset by e-mail: anti-enumeration, single use, sessions revoked.
	tokRepo := newMemActionTokenRepo()
	memRepo := authSvc.repo.(*memAuthRepo)
	tokRepo.onReset = func(realmID, userID uuid.UUID, newHash string) {
		old, _ := memRepo.GetPasswordCredential(ctx, realmID, userID)
		_ = memRepo.UpdatePasswordCredential(ctx, realmID, userID, old, newHash)
		_, _ = memRepo.RevokeAllUserSessions(ctx, realmID, userID)
	}
	notifier := &captureNotifier{}
	recSvc := NewRecoveryService(RecoveryDeps{
		Tokens:     tokRepo,
		Identity:   authSvc.identity,
		Hasher:     authSvc.hasher,
		Notifier:   notifier,
		PublicBase: "https://id.example.test/",
	})

	if err := recSvc.RequestPasswordReset(ctx, rl, "mfa@example.com", "10.0.0.1", ""); !errors.Is(err, authentity.ErrRecoveryUnavailable) {
		t.Fatalf("expected ErrRecoveryUnavailable while the realm has not enabled reset, got %v", err)
	}
	rl.Settings.PasswordResetEnabled = true
	rl.Settings.RecoveryEmailAttribute = "email"

	err = recSvc.RequestPasswordReset(ctx, rl, "nobody@example.com", "10.0.0.1", "")
	recSvc.waitIdle()
	if err != nil || len(notifier.sent) != 0 {
		t.Fatalf("unknown identifiers must succeed silently without e-mail: err=%v sent=%d", err, len(notifier.sent))
	}
	err = recSvc.RequestPasswordReset(ctx, rl, "mfa@example.com", "10.0.0.1", "auth-req-1")
	recSvc.waitIdle()
	if err != nil || len(notifier.sent) != 1 {
		t.Fatalf("RequestPasswordReset: err=%v sent=%d", err, len(notifier.sent))
	}
	link, err := url.Parse(notifier.links[0])
	if err != nil || link.Host != "id.example.test" || link.Path != "/realms/acme/reset-password" || link.Query().Get("authRequestID") != "auth-req-1" {
		t.Fatalf("unexpected reset link %q", notifier.links[0])
	}
	rawReset := link.Query().Get("token")

	if err := recSvc.CompletePasswordReset(ctx, rl, rawReset, "short"); !errors.Is(err, authentity.ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
	if err := recSvc.CompletePasswordReset(ctx, rl, rawReset, "brand-new-strong-password-15"); err != nil {
		t.Fatalf("CompletePasswordReset: %v", err)
	}
	if err := recSvc.CompletePasswordReset(ctx, rl, rawReset, "another-strong-password-15"); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("expected ErrActionTokenInvalid on reset token reuse, got %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, reg.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
		t.Fatalf("expected SSO session revoked after password reset, got %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "mfa@example.com", "brand-new-strong-password-15", "10.0.0.2", "ua"); err != nil {
		t.Fatalf("expected login with the new password, got %v", err)
	}
}

func TestMFAVerificationAttemptsAreRateLimitedPerUser(t *testing.T) {
	ctx := context.Background()
	authSvc, _, _, _, rl := setupAuthTestService(t, true)
	cipher, _ := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	totpProvider := cryptoadapter.NewOTPProvider()
	limiter, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mfaSvc := NewMFAService(newMemMFARepo(), cipher, totpProvider, nil, nil, limiter, nil)
	fixedNow := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	mfaSvc.now = func() time.Time { return fixedNow }

	reg := seedUserSession(t, authSvc, rl, map[string]any{"name": "Brute", "email": "brute@example.com"}, "brute-strong-password-15")
	enrollment, err := mfaSvc.EnrollTOTP(ctx, rl, reg.User.ID, "brute@example.com")
	if err != nil {
		t.Fatalf("EnrollTOTP: %v", err)
	}
	code, _ := totp.GenerateCode(enrollment.Secret, fixedNow)
	if _, err := mfaSvc.ConfirmTOTP(ctx, rl, reg.User.ID, code, nil); err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}

	fixedNow = fixedNow.Add(30 * time.Second)
	for i := 0; i < 4; i++ {
		if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, "000000"); !errors.Is(err, authentity.ErrInvalidMFACode) {
			t.Fatalf("attempt %d: expected ErrInvalidMFACode, got %v", i+1, err)
		}
	}
	valid, _ := totp.GenerateCode(enrollment.Secret, fixedNow)
	if err := mfaSvc.VerifyTOTP(ctx, rl.ID, reg.User.ID, valid); !errors.Is(err, authentity.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited after the attempt budget is spent, got %v", err)
	}
	if err := mfaSvc.ConsumeRecoveryCode(ctx, rl.ID, reg.User.ID, "AAAA-BBBB-CCCC"); !errors.Is(err, authentity.ErrRateLimited) {
		t.Fatalf("expected recovery codes to share the per-user budget, got %v", err)
	}
}

// blockingNotifier holds every delivery until release is closed.
type blockingNotifier struct {
	captureNotifier
	release chan struct{}
}

func (b *blockingNotifier) EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipient, link, name, locale string) error {
	<-b.release
	return b.captureNotifier.EnqueuePasswordReset(ctx, realmID, recipient, link, name, locale)
}

func TestPasswordResetRequestAnswersBeforeTheAccountWorkIsDone(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, false)
	rita, err := idSvc.CreateUser(ctx, rl.ID, "admin", nil, map[string]any{"name": "Rita", "email": "rita@example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	// A reset is only delivered to a verified recovery address (V-2), so verify Rita's e-mail.
	if _, err := idSvc.SetEmailVerified(ctx, rl.ID, "admin", nil, rita.ID, true); err != nil {
		t.Fatal(err)
	}
	rl.Settings.PasswordResetEnabled = true
	rl.Settings.RecoveryEmailAttribute = "email"
	notifier := &blockingNotifier{release: make(chan struct{})}
	recSvc := NewRecoveryService(RecoveryDeps{
		Tokens: newMemActionTokenRepo(), Identity: authSvc.identity, Hasher: authSvc.hasher,
		Notifier: notifier, PublicBase: "https://id.example.test",
	})

	done := make(chan error, 1)
	go func() { done <- recSvc.RequestPasswordReset(ctx, rl, "rita@example.com", "10.0.0.1", "") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the request waited for the e-mail to be queued: response time reveals that the account exists")
	}
	close(notifier.release)
	recSvc.waitIdle()
	if len(notifier.sent) != 1 || notifier.sent[0] != "rita@example.com" {
		t.Fatalf("the reset e-mail must still be queued in the background, sent=%v", notifier.sent)
	}
}

// TestPasswordResetNotDeliveredToUnverifiedAddress proves the V-2 defense-in-depth layer: a reset
// link is never delivered to an unverified recovery address, so changing the recovery e-mail does
// not let an attacker receive the link at an address they never proved they own.
func TestPasswordResetNotDeliveredToUnverifiedAddress(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, false)
	if _, err := idSvc.CreateUser(ctx, rl.ID, "admin", nil, map[string]any{"name": "Mallory", "email": "victim@example.com"}, ""); err != nil {
		t.Fatal(err)
	}
	rl.Settings.PasswordResetEnabled = true
	rl.Settings.RecoveryEmailAttribute = "email"
	notifier := &captureNotifier{}
	recSvc := NewRecoveryService(RecoveryDeps{
		Tokens: newMemActionTokenRepo(), Identity: authSvc.identity, Hasher: authSvc.hasher,
		Notifier: notifier, PublicBase: "https://id.example.test",
	})

	// Signing in with another attribute allows an unverified e-mail, but never a reset sent to it.
	for _, rl.LoginWithoutEmail = range []bool{false, true} {
		if err := recSvc.RequestPasswordReset(ctx, rl, "victim@example.com", "10.0.0.1", ""); err != nil {
			t.Fatal(err)
		}
	}
	recSvc.waitIdle()
	if len(notifier.sent) != 0 {
		t.Fatalf("no reset may be delivered to an unverified recovery address, sent=%v", notifier.sent)
	}
}

// TestSendPasswordResetForServiceAccount covers the reset a service account requests for a known
// account: it answers once the e-mail is queued, says why nothing was sent, keeps V-2 and audits
// the client as the actor.
func TestSendPasswordResetForServiceAccount(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, false)
	rita, err := idSvc.CreateUser(ctx, rl.ID, "admin", nil, map[string]any{"name": "Rita", "email": "rita@example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	notifier := &captureNotifier{}
	auditRepo := &fakes.AuditRepository{}
	tokens := newMemActionTokenRepo()
	recSvc := NewRecoveryService(RecoveryDeps{
		Tokens: tokens, Identity: authSvc.identity, Hasher: authSvc.hasher,
		Notifier: notifier, Audit: auditusecase.NewService(auditRepo), PublicBase: "https://id.example.test",
	})
	clientRef := uuid.NewV7()

	if err := recSvc.SendPasswordReset(ctx, rl, rita, auditentity.ActorClient, &clientRef); !errors.Is(err, authentity.ErrRecoveryUnavailable) {
		t.Fatalf("realm without password reset: err = %v", err)
	}
	rl.Settings.PasswordResetEnabled = true
	rl.Settings.RecoveryEmailAttribute = "email"
	if err := recSvc.SendPasswordReset(ctx, rl, rita, auditentity.ActorClient, &clientRef); !errors.Is(err, authentity.ErrEmailNotVerified) {
		t.Fatalf("unverified address: err = %v", err)
	}
	noAddress := rita
	noAddress.Attributes = map[string]any{"name": "Rita"}
	if err := recSvc.SendPasswordReset(ctx, rl, noAddress, auditentity.ActorClient, &clientRef); !errors.Is(err, authentity.ErrNoEmailAddress) {
		t.Fatalf("no address: err = %v", err)
	}
	if len(notifier.sent) != 0 {
		t.Fatalf("nothing may be sent before the address is verified, sent=%v", notifier.sent)
	}

	rita, err = idSvc.SetEmailVerified(ctx, rl.ID, "admin", nil, rita.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := recSvc.SendPasswordReset(ctx, rl, rita, auditentity.ActorClient, &clientRef); err != nil {
		t.Fatal(err)
	}
	if len(notifier.sent) != 1 || notifier.sent[0] != "rita@example.com" {
		t.Fatalf("sent = %v", notifier.sent)
	}
	link, err := url.Parse(notifier.links[0])
	if err != nil || !recSvc.ResetTokenValid(ctx, rl, link.Query().Get("token")) {
		t.Fatalf("the e-mailed link must carry a valid reset token: %s", notifier.links[0])
	}
	var issued *auditentity.Event
	for i := range auditRepo.Events {
		if auditRepo.Events[i].EventType == "auth.recovery.password_reset.issued" {
			issued = &auditRepo.Events[i]
		}
	}
	if issued == nil || issued.ActorType != auditentity.ActorClient || issued.ActorID == nil || *issued.ActorID != clientRef || issued.ResourceID != rita.ID.String() {
		t.Fatalf("issued event = %+v", issued)
	}
}
