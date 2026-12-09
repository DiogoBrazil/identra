package auth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type memVerificationToken struct {
	realmID, userID uuid.UUID
	target          string
	expiresAt       time.Time
	consumed        bool
}

// memVerificationRepo implements outbound.VerificationTokenRepository over the in-memory identity fakes.
type memVerificationRepo struct {
	mu     sync.Mutex
	idRepo *memIdentityRepo
	tokens map[string]*memVerificationToken
}

func newMemVerificationRepo(idRepo *memIdentityRepo) *memVerificationRepo {
	return &memVerificationRepo{idRepo: idRepo, tokens: map[string]*memVerificationToken{}}
}

func (m *memVerificationRepo) IssueVerificationToken(_ context.Context, realmID, userID uuid.UUID, target string, hash []byte, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.realmID == realmID && t.userID == userID {
			t.consumed = true
		}
	}
	m.tokens[string(hash)] = &memVerificationToken{realmID: realmID, userID: userID, target: target, expiresAt: expiresAt}
	return nil
}

func (m *memVerificationRepo) pending(realmID uuid.UUID, hash []byte) (*memVerificationToken, error) {
	t, ok := m.tokens[string(hash)]
	if !ok || t.realmID != realmID || t.consumed || time.Now().After(t.expiresAt) {
		return nil, authentity.ErrActionTokenInvalid
	}
	return t, nil
}

func (m *memVerificationRepo) PeekVerificationToken(_ context.Context, realmID uuid.UUID, hash []byte) (authentity.VerificationToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, err := m.pending(realmID, hash)
	if err != nil {
		return authentity.VerificationToken{}, err
	}
	_, hasPassword := m.idRepo.creds[realmID][t.userID]
	return authentity.VerificationToken{UserID: t.userID, TargetValue: t.target, HasPassword: hasPassword}, nil
}

func (m *memVerificationRepo) CompleteVerification(ctx context.Context, realmID uuid.UUID, hash []byte, emailAttr, newHash string) (uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, err := m.pending(realmID, hash)
	if err != nil {
		return uuid.Nil, err
	}
	t.consumed = true
	u, err := m.idRepo.GetUserByID(ctx, realmID, t.userID)
	if err != nil {
		return uuid.Nil, authentity.ErrActionTokenInvalid
	}
	if !strings.EqualFold(identityusecase.EmailAddress(u, emailAttr), t.target) {
		return uuid.Nil, authentity.ErrActionTokenInvalid
	}
	if newHash != "" {
		m.idRepo.mu.Lock()
		m.idRepo.creds[realmID][t.userID] = newHash
		m.idRepo.mu.Unlock()
	} else if _, ok := m.idRepo.creds[realmID][t.userID]; !ok {
		return uuid.Nil, authentity.ErrPasswordRequired
	}
	if _, err := m.idRepo.SetEmailVerified(ctx, realmID, t.userID, true); err != nil {
		return uuid.Nil, err
	}
	return t.userID, nil
}

func (m *memVerificationRepo) HasPasswordCredential(_ context.Context, realmID, userID uuid.UUID) (bool, error) {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	_, ok := m.idRepo.creds[realmID][userID]
	return ok, nil
}

type captureVerifyNotifier struct {
	mu          sync.Mutex
	recipients  []string
	links       []string
	setPassword []bool
}

func (c *captureVerifyNotifier) EnqueueEmailVerification(_ context.Context, _ uuid.UUID, recipient, link, _, _ string, setPassword bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recipients = append(c.recipients, recipient)
	c.links = append(c.links, link)
	c.setPassword = append(c.setPassword, setPassword)
	return nil
}

func (c *captureVerifyNotifier) lastToken(t *testing.T) string {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.links) == 0 {
		t.Fatal("no verification e-mail was sent")
	}
	u, err := url.Parse(c.links[len(c.links)-1])
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("token")
}

// enableVerification turns on e-mail verification for rl (e-mail attribute "email") and wires a
// VerificationService into authSvc, returning the service and the captured e-mails.
func enableVerification(authSvc *Service, rl *realmentity.Realm) (*VerificationService, *captureVerifyNotifier) {
	rl.Settings.RecoveryEmailAttribute = "email"
	idRepo := authSvc.repo.(*memAuthRepo).idRepo
	notifier := &captureVerifyNotifier{}
	svc := NewVerificationService(VerificationDeps{
		Tokens:     newMemVerificationRepo(idRepo),
		Identity:   authSvc.identity,
		Hasher:     authSvc.hasher,
		Notifier:   notifier,
		PublicBase: "https://id.example.test",
	})
	authSvc.verify = svc
	return svc, notifier
}

func TestSelfRegistrationVerifiesEmailAndSetsPassword(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, true)
	verify, notifier := enableVerification(authSvc, &rl)

	user, err := authSvc.RegisterSelf(ctx, rl, map[string]any{"name": "Eva", "email": "Eva@Example.com"}, "10.0.0.1", "req-1")
	if err != nil {
		t.Fatalf("RegisterSelf: %v", err)
	}
	if user.EmailVerified() {
		t.Fatal("self-registered user must start unverified")
	}
	if len(notifier.links) != 1 || !notifier.setPassword[0] || !strings.Contains(notifier.links[0], "authRequestID=req-1") {
		t.Fatalf("expected one set-password link keeping the auth request, got %+v", notifier)
	}

	// Without a password there is nothing to sign in with yet.
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "eva@example.com", "anything-long-enough", "10.0.0.2", "ua"); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials before verification, got %v", err)
	}

	token := notifier.lastToken(t)
	needsPassword, err := verify.InspectToken(ctx, rl, token)
	if err != nil || !needsPassword {
		t.Fatalf("expected a pending token that needs a password, got %v %v", needsPassword, err)
	}
	if err := verify.CompleteVerification(ctx, rl, token, "short"); !errors.Is(err, authentity.ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
	if err := verify.CompleteVerification(ctx, rl, token, "eva-strong-password-15"); err != nil {
		t.Fatalf("CompleteVerification: %v", err)
	}
	if err := verify.CompleteVerification(ctx, rl, token, "eva-strong-password-15"); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("expected a used link to be rejected, got %v", err)
	}

	got, _ := idSvc.GetUser(ctx, rl.ID, user.ID)
	if !got.EmailVerified() {
		t.Fatal("expected e-mail verified after completing the link")
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "eva@example.com", "eva-strong-password-15", "10.0.0.3", "ua"); err != nil {
		t.Fatalf("login after verification: %v", err)
	}
}

func TestUnverifiedUserCannotSignInAndConfirmOnlyLink(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, false)
	verify, notifier := enableVerification(authSvc, &rl)

	// Created by an administrator with a password but without marking the e-mail verified.
	user, err := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "Rui", "email": "rui@example.com"}, "rui-strong-password-15")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "rui@example.com", "wrong-password-15", "10.0.0.1", "ua"); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("wrong password must stay ErrInvalidCredentials, got %v", err)
	}
	res, err := authSvc.AuthenticatePassword(ctx, rl, "rui@example.com", "rui-strong-password-15", "10.0.0.1", "ua")
	if !errors.Is(err, authentity.ErrEmailNotVerified) || res.User.ID != user.ID {
		t.Fatalf("expected ErrEmailNotVerified with the user, got %v", err)
	}

	if err := verify.ResendForUser(ctx, rl, user.ID, "10.0.0.1", ""); err != nil {
		t.Fatal(err)
	}
	if notifier.setPassword[0] {
		t.Fatal("a user with a password gets a confirm-only link")
	}
	token := notifier.lastToken(t)
	if needsPassword, err := verify.InspectToken(ctx, rl, token); err != nil || needsPassword {
		t.Fatalf("expected confirm-only token, got %v %v", needsPassword, err)
	}
	if err := verify.CompleteVerification(ctx, rl, token, ""); err != nil {
		t.Fatalf("CompleteVerification: %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "rui@example.com", "rui-strong-password-15", "10.0.0.2", "ua"); err != nil {
		t.Fatalf("login after confirmation: %v", err)
	}
}

func TestVerificationLinkStopsWorkingAfterEmailChangeAndResendRetiresOldLinks(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, false)
	verify, notifier := enableVerification(authSvc, &rl)

	user, err := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "Lia", "email": "lia@example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify.SendVerification(ctx, rl, user, "administrator", nil, ""); err != nil {
		t.Fatal(err)
	}
	first := notifier.lastToken(t)
	if err := verify.SendVerification(ctx, rl, user, "administrator", nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := verify.InspectToken(ctx, rl, first); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("a new link must retire the previous one, got %v", err)
	}

	second := notifier.lastToken(t)
	if _, err := idSvc.UpdateUserProfile(ctx, rl.ID, "administrator", nil, user.ID, user.Version, map[string]any{"email": "lia.new@example.com"}, false); err != nil {
		t.Fatal(err)
	}
	if err := verify.CompleteVerification(ctx, rl, second, "lia-strong-password-15"); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("a link for the old address must not verify the new one, got %v", err)
	}
}

func TestEmailVerificationNotRequiredWithoutEmailAttribute(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, false)
	if _, err := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "Ivo", "email": "ivo@example.com"}, "ivo-strong-password-15"); err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "ivo@example.com", "ivo-strong-password-15", "10.0.0.1", "ua"); err != nil {
		t.Fatalf("realm without e-mail attribute must not require verification, got %v", err)
	}
}
