package auth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/pquerna/otp/totp"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	ratelimitadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type memEmailChangeToken struct {
	realmID   uuid.UUID
	userID    uuid.UUID
	requestID uuid.UUID
	purpose   string
	attrID    uuid.UUID
	target    string
	expiresAt time.Time
	consumed  bool
}

type memEmailChangeRepo struct {
	mu       sync.Mutex
	idRepo   *memIdentityRepo
	authRepo *memAuthRepo
	now      func() time.Time
	requests map[uuid.UUID]*authentity.EmailChangeRequest
	tokens   map[string]*memEmailChangeToken
	// realmAttr mirrors the realm's recovery_email_attribute column as read inside the transaction.
	realmAttr string
	// confirmErr, when set, is returned by the next ConfirmEmailChange calls, one per call.
	confirmErrs []error
}

func newMemEmailChangeRepo(idRepo *memIdentityRepo, authRepo *memAuthRepo, now func() time.Time) *memEmailChangeRepo {
	return &memEmailChangeRepo{
		idRepo:   idRepo,
		authRepo: authRepo,
		now:      now,
		requests: map[uuid.UUID]*authentity.EmailChangeRequest{},
		tokens:   map[string]*memEmailChangeToken{},

		realmAttr: "email",
	}
}

func (m *memEmailChangeRepo) GetPendingEmailChange(_ context.Context, realmID, userID uuid.UUID) (*authentity.EmailChangeRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, r := range m.requests {
		if r.RealmID == realmID && r.UserID == userID && r.Status == "pending" && now.Before(r.ExpiresAt) {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memEmailChangeRepo) IsUniqueAttributeAvailable(_ context.Context, realmID, attributeID uuid.UUID, normalizedValue string, excludeUserID uuid.UUID) (bool, error) {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	for uid, entries := range m.idRepo.uniques[realmID] {
		if uid == excludeUserID {
			continue
		}
		for _, e := range entries {
			if e.AttributeID == attributeID && e.NormalizedValue == normalizedValue {
				return false, nil
			}
		}
	}
	return true, nil
}

func (m *memEmailChangeRepo) CreateEmailChangeRequest(_ context.Context, p outbound.EmailChangeCreateParams) (authentity.EmailChangeRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if h, err := m.authRepo.GetPasswordCredential(context.Background(), p.RealmID, p.UserID); err != nil || h != p.VerifiedPasswordHash {
		return authentity.EmailChangeRequest{}, authentity.ErrInvalidCredentials
	}
	for _, r := range m.requests {
		if r.RealmID == p.RealmID && r.UserID == p.UserID && r.Status == "pending" {
			r.Status = "superseded"
		}
	}
	for _, t := range m.tokens {
		if t.realmID == p.RealmID && t.userID == p.UserID && !t.consumed {
			t.consumed = true
		}
	}
	req := &authentity.EmailChangeRequest{
		ID:                 uuid.NewV7(),
		RealmID:            p.RealmID,
		UserID:             p.UserID,
		AttributeID:        p.AttributeID,
		AttributeName:      p.AttributeName,
		OldEmail:           p.OldEmail,
		NewEmail:           p.NewEmail,
		NewEmailNormalized: p.NewEmailNormalized,
		RequestedSessionID: &p.RequestedSessionID,
		Status:             "pending",
		ExpiresAt:          p.ExpiresAt,
		LastSentAt:         now,
		CreatedAt:          now,

		RequiresCurrentConfirmation: p.RequiresCurrentConfirmation,
	}
	m.requests[req.ID] = req
	m.addToken(req, authentity.PurposeEmailChange, p.ConfirmTokenHash, p.ExpiresAt)
	if p.RequiresCurrentConfirmation {
		m.addToken(req, authentity.PurposeEmailChangeApprove, p.ApproveTokenHash, p.ExpiresAt)
	}
	if len(p.CancelTokenHash) > 0 {
		m.addToken(req, authentity.PurposeEmailChangeCancel, p.CancelTokenHash, p.ExpiresAt)
	}
	return *req, nil
}

func (m *memEmailChangeRepo) addToken(req *authentity.EmailChangeRequest, purpose string, hash []byte, expiresAt time.Time) {
	target := req.NewEmailNormalized
	if purpose != authentity.PurposeEmailChange {
		target = strings.ToLower(strings.TrimSpace(req.OldEmail))
	}
	m.tokens[string(hash)] = &memEmailChangeToken{
		realmID:   req.RealmID,
		userID:    req.UserID,
		requestID: req.ID,
		purpose:   purpose,
		attrID:    req.AttributeID,
		target:    target,
		expiresAt: expiresAt,
	}
}

func (m *memEmailChangeRepo) RotateEmailChangeTokens(_ context.Context, p outbound.EmailChangeRotateParams) (authentity.EmailChangeRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var active *authentity.EmailChangeRequest
	for _, r := range m.requests {
		if r.RealmID == p.RealmID && r.UserID == p.UserID && r.Status == "pending" && now.Before(r.ExpiresAt) {
			active = r
			break
		}
	}
	if active == nil {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeNoPending
	}
	if m.realmAttr != active.AttributeName || p.AttributeID != active.AttributeID {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeNotEditable
	}
	if p.Cooldown > 0 && active.LastSentAt.Add(p.Cooldown).After(now) {
		return authentity.EmailChangeRequest{}, authentity.ErrEmailChangeCooldown
	}
	for _, t := range m.tokens {
		if t.requestID != active.ID || t.consumed {
			continue
		}
		if t.purpose == authentity.PurposeEmailChangeCancel {
			t.expiresAt = p.ExpiresAt
		} else {
			t.consumed = true
		}
	}
	if active.AwaitingNew() {
		m.addToken(active, authentity.PurposeEmailChange, p.ConfirmTokenHash, p.ExpiresAt)
	}
	if active.AwaitingCurrent() {
		m.addToken(active, authentity.PurposeEmailChangeApprove, p.ApproveTokenHash, p.ExpiresAt)
		m.addToken(active, authentity.PurposeEmailChangeCancel, p.CancelTokenHash, p.ExpiresAt)
	}
	active.LastSentAt = now
	active.ExpiresAt = p.ExpiresAt
	return *active, nil
}

func (m *memEmailChangeRepo) CancelPendingEmailChange(_ context.Context, realmID, userID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cancelled := false
	for _, r := range m.requests {
		if r.RealmID == realmID && r.UserID == userID && r.Status == "pending" {
			r.Status = "cancelled"
			cancelled = true
		}
	}
	if cancelled {
		for _, t := range m.tokens {
			if t.realmID == realmID && t.userID == userID && !t.consumed {
				t.consumed = true
			}
		}
	}
	return cancelled, nil
}

func (m *memEmailChangeRepo) PeekEmailChangeToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (authentity.EmailChangePreview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	t, ok := m.tokens[string(tokenHash)]
	if !ok || t.realmID != realmID || t.purpose != purpose || t.consumed || now.After(t.expiresAt) {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	req, ok := m.requests[t.requestID]
	if !ok || req.RealmID != realmID || req.Status != "pending" || now.After(req.ExpiresAt) {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	u, err := m.idRepo.GetUserByID(ctx, realmID, req.UserID)
	if err != nil || !u.Enabled {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	cur, _ := u.Attributes[req.AttributeName].(string)
	if !strings.EqualFold(strings.TrimSpace(cur), strings.TrimSpace(req.OldEmail)) {
		return authentity.EmailChangePreview{}, authentity.ErrActionTokenInvalid
	}
	return authentity.EmailChangePreview{
		RequestID: req.ID,
		UserID:    req.UserID,
		OldEmail:  req.OldEmail,
		NewEmail:  req.NewEmail,
		ExpiresAt: req.ExpiresAt,
	}, nil
}

func (m *memEmailChangeRepo) CancelEmailChangeByToken(_ context.Context, realmID uuid.UUID, tokenHash []byte) (uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	t, ok := m.tokens[string(tokenHash)]
	if !ok || t.realmID != realmID || t.purpose != authentity.PurposeEmailChangeCancel || t.consumed || now.After(t.expiresAt) {
		return uuid.Nil(), authentity.ErrActionTokenInvalid
	}
	req, ok := m.requests[t.requestID]
	if !ok || req.RealmID != realmID || req.Status != "pending" || now.After(req.ExpiresAt) {
		return uuid.Nil(), authentity.ErrActionTokenInvalid
	}
	t.consumed = true
	req.Status = "cancelled"
	for _, other := range m.tokens {
		if other.realmID == realmID && other.requestID == req.ID {
			other.consumed = true
		}
	}
	return req.UserID, nil
}

func (m *memEmailChangeRepo) ConfirmEmailChange(ctx context.Context, p outbound.EmailChangeConfirmParams) (authentity.EmailChangeResult, error) {
	realmID, callerSessionID := p.RealmID, p.CallerSessionID
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if len(m.confirmErrs) > 0 {
		err := m.confirmErrs[0]
		m.confirmErrs = m.confirmErrs[1:]
		return authentity.EmailChangeResult{}, err
	}
	t, ok := m.tokens[string(p.TokenHash)]
	if !ok || t.realmID != realmID || t.purpose != p.Purpose || t.consumed || now.After(t.expiresAt) {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}
	req, ok := m.requests[t.requestID]
	if !ok || req.RealmID != realmID || req.Status != "pending" || now.After(req.ExpiresAt) {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}
	u, err := m.idRepo.GetUserByID(ctx, realmID, req.UserID)
	if err != nil || !u.Enabled {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}
	cur, _ := u.Attributes[req.AttributeName].(string)
	if !strings.EqualFold(strings.TrimSpace(cur), strings.TrimSpace(req.OldEmail)) {
		return authentity.EmailChangeResult{}, authentity.ErrActionTokenInvalid
	}

	if m.realmAttr != req.AttributeName || p.AttributeID != req.AttributeID {
		return authentity.EmailChangeResult{}, authentity.ErrEmailChangeNotEditable
	}
	next := *req
	if p.Purpose == authentity.PurposeEmailChange {
		next.NewConfirmedAt = &now
	} else {
		next.CurrentConfirmedAt = &now
	}
	if next.AwaitingNew() || next.AwaitingCurrent() {
		*req = next
		t.consumed = true
		return authentity.EmailChangeResult{RequestID: req.ID, UserID: req.UserID, OldEmail: req.OldEmail, NewEmail: req.NewEmail}, nil
	}

	merged, entries, err := p.BuildUpdated(u.Attributes, req.AttributeName, req.NewEmail)
	if err != nil {
		return authentity.EmailChangeResult{}, err
	}
	// Mirror PostgreSQL's UNIQUE (realm_id, attribute_id, normalized_value) constraint atomically.
	m.idRepo.mu.Lock()
	for uid, existing := range m.idRepo.uniques[realmID] {
		if uid == req.UserID {
			continue
		}
		for _, ex := range existing {
			for _, cand := range entries {
				if ex.AttributeID == cand.AttributeID && ex.NormalizedValue == cand.NormalizedValue {
					m.idRepo.mu.Unlock()
					return authentity.EmailChangeResult{}, identityentity.ErrDuplicateAttribute
				}
			}
		}
	}
	m.idRepo.mu.Unlock()
	if _, err := m.idRepo.UpdateUser(ctx, realmID, req.UserID, u.Version, merged, p.ExpectedSchemaVersion, entries); err != nil {
		return authentity.EmailChangeResult{}, err
	}
	if _, err := m.idRepo.SetEmailVerified(ctx, realmID, req.UserID, true); err != nil {
		return authentity.EmailChangeResult{}, err
	}

	t.consumed = true
	req.Status = "completed"
	for _, other := range m.tokens {
		if other.realmID == realmID && other.userID == req.UserID {
			other.consumed = true
		}
	}

	preserved := callerSessionID != nil && req.RequestedSessionID != nil && *callerSessionID == *req.RequestedSessionID
	revokedCount := 0
	var targets []authentity.LogoutTarget
	m.authRepo.mu.Lock()
	for sid, sess := range m.authRepo.sessions[realmID] {
		if sess.UserID != req.UserID || sess.RevokedAt != nil {
			continue
		}
		if preserved && sess.ID == *callerSessionID {
			continue
		}
		ts := now
		sess.RevokedAt = &ts
		m.authRepo.sessions[realmID][sid] = sess
		revokedCount++
		targets = append(targets, authentity.LogoutTarget{
			ClientID:  "app-1",
			URI:       "https://app.example.test/backchannel-logout",
			SessionID: sess.ID,
			UserID:    req.UserID,
		})
	}
	m.authRepo.mu.Unlock()

	return authentity.EmailChangeResult{
		RequestID:           req.ID,
		Completed:           true,
		OldEmail:            req.OldEmail,
		UserID:              req.UserID,
		NewEmail:            req.NewEmail,
		PreservedSession:    preserved,
		RevokedSessionCount: revokedCount,
		LogoutTargets:       targets,
	}, nil
}

type captureEmailChangeNotifier struct {
	mu           sync.Mutex
	failConfirm  error
	failNotice   error
	confirmLinks []string
	confirmTo    []string
	noticeLinks  []string
	noticeTo     []string
	approveLinks []string
	completedTo  []string
	mfaTo        []string
}

func (c *captureEmailChangeNotifier) EnqueueEmailChangeCompleted(_ context.Context, _ uuid.UUID, oldEmail, _, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.completedTo = append(c.completedTo, oldEmail)
	return nil
}

func (c *captureEmailChangeNotifier) EnqueueMFAActivated(_ context.Context, _ uuid.UUID, email, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mfaTo = append(c.mfaTo, email)
	return nil
}

func (c *captureEmailChangeNotifier) EnqueueEmailChangeConfirm(_ context.Context, _ uuid.UUID, newEmail, confirmLink, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failConfirm != nil {
		return c.failConfirm
	}
	c.confirmTo = append(c.confirmTo, newEmail)
	c.confirmLinks = append(c.confirmLinks, confirmLink)
	return nil
}

func (c *captureEmailChangeNotifier) EnqueueEmailChangeNotice(_ context.Context, _ uuid.UUID, oldEmail, _, approveLink, cancelLink, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failNotice != nil {
		return c.failNotice
	}
	c.noticeTo = append(c.noticeTo, oldEmail)
	c.noticeLinks = append(c.noticeLinks, cancelLink)
	c.approveLinks = append(c.approveLinks, approveLink)
	return nil
}

func extractToken(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url %q: %v", rawURL, err)
	}
	return u.Query().Get("token")
}

type captureLogoutNotifier struct {
	mu      sync.Mutex
	targets []authentity.LogoutTarget
}

func (c *captureLogoutNotifier) NotifyLogout(_ context.Context, _ uuid.UUID, _ string, targets []authentity.LogoutTarget) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.targets = append(c.targets, targets...)
}

func setupEmailChangeTestEnv(t *testing.T) (
	*EmailChangeService,
	*Service,
	*identityusecase.Service,
	*MFAService,
	*RecoveryService,
	*memEmailChangeRepo,
	*captureEmailChangeNotifier,
	*captureLogoutNotifier,
	realmentity.Realm,
	*time.Time,
) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	idRepo := newMemIdentityRepo()
	authRepo := newMemAuthRepo(idRepo)
	mfaRepo := newMemMFARepo()
	actionRepo := newMemActionTokenRepo()
	ecRepo := newMemEmailChangeRepo(idRepo, authRepo, nowFn)

	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	cipher, err := cryptoadapter.NewEnvelopeCipher(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	totpProv := cryptoadapter.NewOTPProvider()
	auditSvc := auditusecase.NewService(&fakes.AuditRepository{})
	limiter, err := ratelimitadapter.NewMemoryLimiter(ratelimitadapter.MemoryOptions{
		Catalog:    ratelimitadapter.DefaultCatalog(),
		Hasher:     ratelimitadapter.NewKeyHasher(masterKey),
		MaxBuckets: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	logout := &captureLogoutNotifier{}
	ecNotifier := &captureEmailChangeNotifier{}

	idSvc := identityusecase.NewService(idRepo, hasher, indexHasher, nil, auditSvc, nil, nil)
	mfaRepo.now = nowFn
	mfaSvc := NewMFAService(mfaRepo, cipher, totpProv, nil, auditSvc, limiter, logout, WithMFANotices(ecNotifier, idSvc))
	authSvc := NewService(ServiceDeps{
		Repo:        authRepo,
		Identity:    idSvc,
		Hasher:      hasher,
		Audit:       auditSvc,
		RateLimiter: limiter,
		Logout:      logout,
		MFA:         mfaSvc,
	})
	authSvc.now = nowFn

	recNotifier := &captureRecoveryNotifier{}
	recoverySvc := NewRecoveryService(RecoveryDeps{
		Tokens:      actionRepo,
		Identity:    idSvc,
		Hasher:      hasher,
		Notifier:    recNotifier,
		RateLimiter: limiter,
		Logout:      logout,
		Audit:       auditSvc,
		PublicBase:  "https://id.example.test",
	})
	recoverySvc.now = nowFn

	ecSvc := NewEmailChangeService(EmailChangeDeps{
		Repo:        ecRepo,
		Identity:    idSvc,
		Auth:        authSvc,
		IndexHasher: indexHasher,
		Notifier:    ecNotifier,
		RateLimiter: limiter,
		Logout:      logout,
		Audit:       auditSvc,
		PublicBase:  "https://id.example.test",
	})
	ecSvc.now = nowFn

	settings := realmentity.DefaultSettings()
	settings.RecoveryEmailAttribute = "email"
	settings.PasswordResetEnabled = true
	settings.SelfRegistrationEnabled = true
	// Most tests cover the one-sided flow; the two-sided one has its own tests.
	settings.EmailChangeCurrentConfirmation = realmentity.EmailChangeConfirmationNever
	rl := realmentity.Realm{
		ID:          uuid.NewV7(),
		Slug:        "acme",
		DisplayName: "Acme Corp",
		Status:      realmentity.StatusActive,
		Settings:    settings,
	}

	draft, err := idSvc.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: true, VisibleToUser: true},
			{Name: "department", Label: "Departamento", Type: identityentity.TypeString, Required: false, EditableByUser: false, VisibleToUser: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := idSvc.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}

	return ecSvc, authSvc, idSvc, mfaSvc, recoverySvc, ecRepo, ecNotifier, logout, rl, &now
}

type captureRecoveryNotifier struct {
	mu    sync.Mutex
	to    []string
	links []string
}

func (c *captureRecoveryNotifier) EnqueuePasswordReset(_ context.Context, _ uuid.UUID, recipientEmail, resetLink, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.to = append(c.to, recipientEmail)
	c.links = append(c.links, resetLink)
	return nil
}

func TestEmailChangeFullLifecycleAuthRecoverySessionsAndSecurity(t *testing.T) {
	ctx := context.Background()
	ecSvc, authSvc, idSvc, _, recoverySvc, _, notifier, logout, rl, now := setupEmailChangeTestEnv(t)

	// Seed Alice (verified) and Bob (verified)
	alice, err := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "Alice", "email": "alice@example.com", "department": "eng"}, "alice-strong-password-15")
	if err != nil {
		t.Fatal(err)
	}
	alice, _ = idSvc.SetEmailVerified(ctx, rl.ID, "administrator", nil, alice.ID, true)
	bob, err := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "Bob", "email": "bob@example.com"}, "bob-strong-password-15")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = idSvc.SetEmailVerified(ctx, rl.ID, "administrator", nil, bob.ID, true)

	// Create two active sessions for Alice
	s1, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "alice-strong-password-15", "10.0.0.1", "browser-1")
	if err != nil {
		t.Fatalf("login s1: %v", err)
	}
	s2, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "alice-strong-password-15", "10.0.0.2", "browser-2")
	if err != nil {
		t.Fatalf("login s2: %v", err)
	}

	// 1. Direct self-edit of recovery e-mail via UpdateUser must be refused
	if _, err := idSvc.UpdateUser(ctx, rl, "user", &alice.ID, alice.ID, alice.Version, inbound.UserUpdate{
		Attributes: map[string]any{"email": "bypass@example.com"},
		SelfEdit:   true,
	}); !errors.Is(err, identityentity.ErrEmailChangeRequiresVerification) {
		t.Fatalf("expected ErrEmailChangeRequiresVerification on direct self-edit, got %v", err)
	}

	// 2. Same address, duplicate address, and wrong password rejected (test duplicate & wrong password on Bob so Alice keeps burst budget for supersede test)
	if _, err := ecSvc.RequestChange(ctx, rl, s1.Session, alice, "ALICE@example.com", "alice-strong-password-15", "", "10.0.0.1"); !errors.Is(err, authentity.ErrEmailChangeSameAddress) {
		t.Fatalf("same address: got %v", err)
	}
	sBob, err := authSvc.AuthenticatePassword(ctx, rl, "bob@example.com", "bob-strong-password-15", "10.0.0.9", "ua-bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ecSvc.RequestChange(ctx, rl, sBob.Session, bob, "alice@example.com", "bob-strong-password-15", "", "10.0.0.9"); !errors.Is(err, identityentity.ErrDuplicateAttribute) {
		t.Fatalf("duplicate address: got %v", err)
	}
	if _, err := ecSvc.RequestChange(ctx, rl, sBob.Session, bob, "bob.new@example.com", "wrong-password-15", "", "10.0.0.9"); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("wrong password: got %v", err)
	}

	// 3. Valid request: sends confirm to new address + security notice with veto link to old address
	req1, err := ecSvc.RequestChange(ctx, rl, s1.Session, alice, "alice.mid@example.com", "alice-strong-password-15", "", "10.0.0.1")
	if err != nil {
		t.Fatalf("RequestChange 1: %v", err)
	}
	if req1.Status != "pending" || req1.NewEmail != "alice.mid@example.com" {
		t.Fatalf("unexpected pending request: %+v", req1)
	}
	if len(notifier.confirmTo) != 1 || notifier.confirmTo[0] != "alice.mid@example.com" {
		t.Fatalf("expected confirm to new email, got %v", notifier.confirmTo)
	}
	if len(notifier.noticeTo) != 1 || notifier.noticeTo[0] != "alice@example.com" {
		t.Fatalf("expected notice to old email, got %v", notifier.noticeTo)
	}
	tokMid := extractToken(t, notifier.confirmLinks[0])

	// 4. Before confirmation: old email still logs in; pending email CANNOT log in or trigger password reset
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "alice-strong-password-15", "10.0.0.3", "ua"); err != nil {
		t.Fatalf("old email must keep working while pending: %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice.mid@example.com", "alice-strong-password-15", "10.0.0.3", "ua"); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("pending email must not authenticate: %v", err)
	}
	recNotif := recoverySvc.notifier.(*captureRecoveryNotifier)
	_ = recoverySvc.RequestPasswordReset(ctx, rl, "alice.mid@example.com", "10.0.0.3", "")
	recoverySvc.inflight.Wait()
	if len(recNotif.to) != 0 {
		t.Fatalf("pending email must not receive password reset, got %v", recNotif.to)
	}
	_ = recoverySvc.RequestPasswordReset(ctx, rl, "alice@example.com", "10.0.0.3", "")
	recoverySvc.inflight.Wait()
	if len(recNotif.to) != 1 || recNotif.to[0] != "alice@example.com" {
		t.Fatalf("old verified email must still receive password reset, got %v", recNotif.to)
	}

	// 5. Requesting another address supersedes the prior pending request and invalidates its token
	_, err = ecSvc.RequestChange(ctx, rl, s1.Session, alice, "alice.final@example.com", "alice-strong-password-15", "", "10.0.0.1")
	if err != nil {
		t.Fatalf("RequestChange 2 (supersede): %v", err)
	}
	if _, err := ecSvc.InspectConfirmToken(ctx, rl, tokMid); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("superseded token must be invalid, got %v", err)
	}

	// 6. Resend enforces cooldown, then rotates token and invalidates prior token
	if _, err := ecSvc.ResendPending(ctx, rl, alice.ID, "10.0.0.1"); !errors.Is(err, authentity.ErrEmailChangeCooldown) {
		t.Fatalf("immediate resend must hit cooldown, got %v", err)
	}
	tokBeforeResend := extractToken(t, notifier.confirmLinks[len(notifier.confirmLinks)-1])
	*now = now.Add(authentity.EmailChangeResendCooldown + time.Second)
	if _, err := ecSvc.ResendPending(ctx, rl, alice.ID, "10.0.0.1"); err != nil {
		t.Fatalf("ResendPending after cooldown: %v", err)
	}
	if _, err := ecSvc.InspectConfirmToken(ctx, rl, tokBeforeResend); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("token before resend must be invalidated, got %v", err)
	}
	tokFinal := extractToken(t, notifier.confirmLinks[len(notifier.confirmLinks)-1])

	// 7. Read-only GET inspect does not consume the token
	preview, err := ecSvc.InspectConfirmToken(ctx, rl, tokFinal)
	if err != nil || preview.NewEmail != "alice.final@example.com" {
		t.Fatalf("InspectConfirmToken: %+v err=%v", preview, err)
	}
	if _, err := ecSvc.InspectConfirmToken(ctx, rl, tokFinal); err != nil {
		t.Fatalf("second InspectConfirmToken must still succeed: %v", err)
	}

	// 8. Complete from the SAME reauthenticated session (s1): preserves s1, revokes s2+, dispatches Back-Channel Logout
	s1ID := s1.Session.ID
	res, err := ecSvc.CompleteChange(ctx, rl, tokFinal, &s1ID)
	if err != nil {
		t.Fatalf("CompleteChange: %v", err)
	}
	if !res.PreservedSession || res.RevokedSessionCount < 1 || len(logout.targets) == 0 {
		t.Fatalf("expected preserved s1 + revoked other sessions + logout targets, got %+v targets=%d", res, len(logout.targets))
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, s1.RawSessionToken); err != nil {
		t.Fatalf("reauthenticated session s1 must remain valid: %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, s2.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
		t.Fatalf("other session s2 must be revoked: %v", err)
	}

	// 9. Replaying the consumed confirmation token fails
	if _, err := ecSvc.CompleteChange(ctx, rl, tokFinal, &s1ID); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("replayed token must fail, got %v", err)
	}

	// 10. After confirmation: sub (ID) is unchanged, new email verified & authenticates, old email rejected
	after, err := idSvc.GetUser(ctx, rl.ID, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != alice.ID || !after.EmailVerified() || after.Attributes["email"] != "alice.final@example.com" {
		t.Fatalf("unexpected updated user: %+v", after)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "alice-strong-password-15", "10.0.0.4", "ua"); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("old email must no longer authenticate: %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice.final@example.com", "alice-strong-password-15", "10.0.0.4", "ua"); err != nil {
		t.Fatalf("new verified email must authenticate: %v", err)
	}
}

func TestEmailChangeWithMFACancelVetoDifferentBrowserAndConcurrency(t *testing.T) {
	ctx := context.Background()
	ecSvc, authSvc, idSvc, mfaSvc, _, _, notifier, _, rl, now := setupEmailChangeTestEnv(t)

	// Seed Alice with active TOTP MFA + Carol without MFA
	alice, _ := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "Alice", "email": "alice@example.com"}, "alice-strong-password-15")
	alice, _ = idSvc.SetEmailVerified(ctx, rl.ID, "administrator", nil, alice.ID, true)
	enroll, err := mfaSvc.EnrollTOTP(ctx, rl, alice.ID, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	code1, err := totp.GenerateCode(enroll.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mfaSvc.ConfirmTOTP(ctx, rl, alice.ID, code1, nil); err != nil {
		t.Fatal(err)
	}
	sAlice, err := authSvc.CompleteMFALogin(ctx, rl, alice.ID, "browser-a")
	if err != nil {
		t.Fatal(err)
	}

	// 1. With MFA enabled, requesting without TOTP code fails
	if _, err := ecSvc.RequestChange(ctx, rl, sAlice.Session, alice, "contested@example.com", "alice-strong-password-15", "", "10.0.0.1"); !errors.Is(err, authentity.ErrInvalidMFACode) {
		t.Fatalf("expected ErrInvalidMFACode when MFA code missing, got %v", err)
	}
	// Recovery code works as second factor
	code2, _ := totp.GenerateCode(enroll.Secret, time.Now().UTC().Add(30*time.Second))
	// Use a fresh timestep by verifying with a recovery code if timestep already consumed
	codes, _ := func() ([]string, error) {
		// Re-enroll would rotate; instead test invalid code then valid recovery or next step.
		return nil, nil
	}()
	_ = codes
	_ = code2
	// Disable? No, generate a valid recovery code by confirming once more cleanly on a second user OR directly pass a recovery code from ConfirmTOTP!
	// Let's re-run ConfirmTOTP cleanly on a fresh user Bob for MFA + recovery code test, and test veto & concurrency below.
	bob, _ := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "Bob", "email": "bob@example.com"}, "bob-strong-password-15")
	bob, _ = idSvc.SetEmailVerified(ctx, rl.ID, "administrator", nil, bob.ID, true)
	enrollB, _ := mfaSvc.EnrollTOTP(ctx, rl, bob.ID, "bob@example.com")
	codeB, _ := totp.GenerateCode(enrollB.Secret, time.Now().UTC())
	recCodesB, err := mfaSvc.ConfirmTOTP(ctx, rl, bob.ID, codeB, nil)
	if err != nil {
		t.Fatal(err)
	}
	sBob, err := authSvc.CompleteMFALogin(ctx, rl, bob.ID, "browser-b")
	if err != nil {
		t.Fatal(err)
	}

	// Request change using valid password + recovery code (proves MFA step-up works)
	if _, err := ecSvc.RequestChange(ctx, rl, sBob.Session, bob, "bob.veto@example.com", "bob-strong-password-15", recCodesB[0], "10.0.0.2"); err != nil {
		t.Fatalf("RequestChange with MFA: %v", err)
	}
	confirmVetoTok := extractToken(t, notifier.confirmLinks[len(notifier.confirmLinks)-1])
	cancelVetoTok := extractToken(t, notifier.noticeLinks[len(notifier.noticeLinks)-1])

	// 2. Old-email veto link cancels the pending request and invalidates the confirmation token
	if _, err := ecSvc.InspectCancelToken(ctx, rl, cancelVetoTok); err != nil {
		t.Fatalf("InspectCancelToken: %v", err)
	}
	if err := ecSvc.CancelByToken(ctx, rl, cancelVetoTok); err != nil {
		t.Fatalf("CancelByToken: %v", err)
	}
	if _, err := ecSvc.CompleteChange(ctx, rl, confirmVetoTok, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("confirmation token must fail after veto cancellation, got %v", err)
	}

	// 3. Concurrency race: two users request the same unclaimed address and confirm simultaneously
	u1, _ := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "U1", "email": "u1@example.com"}, "user1-strong-password-15")
	u1, _ = idSvc.SetEmailVerified(ctx, rl.ID, "administrator", nil, u1.ID, true)
	u2, _ := idSvc.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"name": "U2", "email": "u2@example.com"}, "user2-strong-password-15")
	u2, _ = idSvc.SetEmailVerified(ctx, rl.ID, "administrator", nil, u2.ID, true)
	sU1, _ := authSvc.AuthenticatePassword(ctx, rl, "u1@example.com", "user1-strong-password-15", "10.0.0.5", "ua1")
	sU2, _ := authSvc.AuthenticatePassword(ctx, rl, "u2@example.com", "user2-strong-password-15", "10.0.0.6", "ua2")

	if _, err := ecSvc.RequestChange(ctx, rl, sU1.Session, u1, "shared@example.com", "user1-strong-password-15", "", "10.0.0.5"); err != nil {
		t.Fatalf("u1 RequestChange: %v", err)
	}
	tokU1 := extractToken(t, notifier.confirmLinks[len(notifier.confirmLinks)-1])
	if _, err := ecSvc.RequestChange(ctx, rl, sU2.Session, u2, "shared@example.com", "user2-strong-password-15", "", "10.0.0.6"); err != nil {
		t.Fatalf("u2 RequestChange: %v", err)
	}
	tokU2 := extractToken(t, notifier.confirmLinks[len(notifier.confirmLinks)-1])

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Confirm from another browser (callerSessionID == nil) -> must revoke all sessions
		_, errs[0] = ecSvc.CompleteChange(ctx, rl, tokU1, nil)
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = ecSvc.CompleteChange(ctx, rl, tokU2, nil)
	}()
	wg.Wait()

	successes, dupes := 0, 0
	for _, err := range errs {
		if err == nil {
			successes++
		} else if errors.Is(err, identityentity.ErrDuplicateAttribute) {
			dupes++
		} else {
			t.Fatalf("unexpected concurrent error: %v", err)
		}
	}
	if successes != 1 || dupes != 1 {
		t.Fatalf("expected 1 success and 1 ErrDuplicateAttribute under race, got successes=%d dupes=%d errs=%v", successes, dupes, errs)
	}

	// Winner confirmed from another browser (nil callerSessionID) must have their session revoked
	if errs[0] == nil {
		if _, _, err := authSvc.ValidateSession(ctx, rl, sU1.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
			t.Fatalf("session must be revoked when confirmed from another browser: %v", err)
		}
	} else {
		if _, _, err := authSvc.ValidateSession(ctx, rl, sU2.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
			t.Fatalf("session must be revoked when confirmed from another browser: %v", err)
		}
	}

	// 4. Expiry test & mailer failure test
	if _, err := ecSvc.RequestChange(ctx, rl, sBob.Session, bob, "bob.exp@example.com", "bob-strong-password-15", recCodesB[1], "10.0.0.2"); err != nil {
		t.Fatalf("RequestChange expiry setup: %v", err)
	}
	expTok := extractToken(t, notifier.confirmLinks[len(notifier.confirmLinks)-1])
	*now = now.Add(authentity.EmailChangeTTL + time.Minute)
	if _, err := ecSvc.CompleteChange(ctx, rl, expTok, nil); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("expired token must be rejected, got %v", err)
	}

	notifier.failConfirm = errors.New("smtp outbox failure")
	if _, err := ecSvc.RequestChange(ctx, rl, sBob.Session, bob, "bob.fail@example.com", "bob-strong-password-15", recCodesB[2], "10.0.0.2"); err == nil {
		t.Fatal("expected error when mailer fails")
	}
}

func TestPublicVerificationResendAndUnverifiedSessionEnforcement(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, true)
	verifySvc, notifier := enableVerification(authSvc, &rl)

	// Self-registered passwordless user starts unverified
	user, err := authSvc.RegisterSelf(ctx, rl, map[string]any{"name": "Clara", "email": "clara@example.com"}, "10.0.0.1", "")
	if err != nil {
		t.Fatalf("RegisterSelf: %v", err)
	}
	firstTok := notifier.lastToken(t)

	// Public resend for unknown account returns nil (anti-enumeration) and sends no mail
	beforeCount := len(notifier.links)
	if err := verifySvc.RequestPublicResend(ctx, rl, "ghost@example.com", "10.0.0.2", ""); err != nil {
		t.Fatalf("RequestPublicResend unknown: %v", err)
	}
	verifySvc.Wait()
	if len(notifier.links) != beforeCount {
		t.Fatalf("unknown account must not trigger e-mail")
	}

	// Public resend for unverified passwordless user sends a new link and invalidates the old one
	if err := verifySvc.RequestPublicResend(ctx, rl, "clara@example.com", "10.0.0.2", ""); err != nil {
		t.Fatalf("RequestPublicResend existing unverified: %v", err)
	}
	verifySvc.Wait()
	if len(notifier.links) != beforeCount+1 {
		t.Fatalf("expected new verification e-mail for unverified self-registered user")
	}
	if _, err := verifySvc.InspectToken(ctx, rl, firstTok); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("old verification token must be invalidated after public resend, got %v", err)
	}

	// CompleteMFALogin must reject unverified user
	if _, err := authSvc.CompleteMFALogin(ctx, rl, user.ID, "ua"); !errors.Is(err, authentity.ErrEmailNotVerified) {
		t.Fatalf("CompleteMFALogin must reject unverified account, got %v", err)
	}
	// ... unless the realm signs in with another attribute.
	withoutEmail := rl
	withoutEmail.LoginWithoutEmail = true
	if _, err := authSvc.CompleteMFALogin(ctx, withoutEmail, user.ID, "ua"); err != nil {
		t.Fatalf("CompleteMFALogin with another login attribute: %v", err)
	}

	// Complete verification -> sign in -> revoke verification -> ValidateSession must reject
	secondTok := notifier.lastToken(t)
	if err := verifySvc.CompleteVerification(ctx, rl, secondTok, "clara-strong-password-15"); err != nil {
		t.Fatalf("CompleteVerification: %v", err)
	}
	res, err := authSvc.AuthenticatePassword(ctx, rl, "clara@example.com", "clara-strong-password-15", "10.0.0.3", "ua")
	if err != nil {
		t.Fatalf("AuthenticatePassword after verify: %v", err)
	}
	if _, err := idSvc.SetEmailVerified(ctx, rl.ID, "administrator", nil, user.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, res.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
		t.Fatalf("ValidateSession must reject session once e-mail is unverified, got %v", err)
	}
}
