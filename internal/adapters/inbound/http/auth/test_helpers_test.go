package authhttp

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// minimalValidPNG is a valid 1x1 transparent PNG used by fakeMFAUseCase.RenderQRPNG and theme tests.
var minimalValidPNG = []byte{
	0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
	0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
	0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
	0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
	0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
	0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
	0x42, 0x60, 0x82,
}

type mapRealmReader map[string]realmentity.Realm

var _ inbound.RealmReader = mapRealmReader(nil)

func (m mapRealmReader) GetByID(_ context.Context, id uuid.UUID) (realmentity.Realm, error) {
	for _, rl := range m {
		if rl.ID == id {
			return rl, nil
		}
	}
	return realmentity.Realm{}, realmentity.ErrRealmNotFound
}

func (m mapRealmReader) GetBySlug(_ context.Context, slug string) (realmentity.Realm, error) {
	rl, ok := m[slug]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	return rl, nil
}

type testEnv struct {
	mu        sync.Mutex
	realm     realmentity.Realm
	schema    identityentity.SchemaVersion
	users     map[uuid.UUID]identityentity.User
	passwords map[uuid.UUID]string
	sessions  map[string]authentity.Session // keyed by raw session token

	// MFA state
	mfaEnabled  map[uuid.UUID]bool
	mfaSecrets  map[uuid.UUID]string
	mfaPending  map[uuid.UUID]string
	mfaCodes    map[uuid.UUID][]string
	mfaLastStep map[uuid.UUID]int64
	// mfaRateLimited makes every code attempt fail as the real per-user limiter does once exhausted.
	mfaRateLimited bool
	now            func() time.Time

	// Verification state
	verifyCanSend bool
	verifyTokens  map[string]fakeVerifyToken
	verifyLinks   []string
	verifyRecips  []string

	// Recovery state
	recoveryTokens map[string]fakeRecoveryToken
	recoveryLinks  []string

	// Last observed clientIP for assertions
	lastClientIP string
}

type fakeVerifyToken struct {
	realmID       uuid.UUID
	userID        uuid.UUID
	needsPassword bool
	used          bool
}

type fakeRecoveryToken struct {
	realmID uuid.UUID
	userID  uuid.UUID
	used    bool
}

func newTestEnv(selfReg bool) *testEnv {
	rlID := uuid.NewV7()
	settings := realmentity.DefaultSettings()
	settings.SelfRegistrationEnabled = selfReg
	rl := realmentity.Realm{
		ID:          rlID,
		Slug:        "acme",
		DisplayName: "Acme Corp",
		Status:      realmentity.StatusActive,
		Settings:    settings,
	}
	def := identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{
				ID:             uuid.NewV7(),
				Name:           "name",
				Label:          "Full Name",
				Type:           identityentity.TypeString,
				Required:       true,
				VisibleToUser:  true,
				EditableByUser: true,
			},
			{
				ID:              uuid.NewV7(),
				Name:            "email",
				Label:           "Email",
				Type:            identityentity.TypeEmail,
				Required:        true,
				Unique:          true,
				LoginIdentifier: true,
				VisibleToUser:   true,
				EditableByUser:  false,
			},
		},
	}
	return &testEnv{
		realm: rl,
		schema: identityentity.SchemaVersion{
			ID:            uuid.NewV7(),
			RealmID:       rlID,
			VersionNumber: 1,
			Status:        identityentity.SchemaStatusPublished,
			Definition:    def,
		},
		users:          make(map[uuid.UUID]identityentity.User),
		passwords:      make(map[uuid.UUID]string),
		sessions:       make(map[string]authentity.Session),
		mfaEnabled:     make(map[uuid.UUID]bool),
		mfaSecrets:     make(map[uuid.UUID]string),
		mfaPending:     make(map[uuid.UUID]string),
		mfaCodes:       make(map[uuid.UUID][]string),
		mfaLastStep:    make(map[uuid.UUID]int64),
		now:            func() time.Time { return time.Now().UTC() },
		verifyTokens:   make(map[string]fakeVerifyToken),
		recoveryTokens: make(map[string]fakeRecoveryToken),
	}
}

func (e *testEnv) enableVerification(rl *realmentity.Realm) {
	rl.Settings.RecoveryEmailAttribute = "email"
	e.verifyCanSend = true
}

func (e *testEnv) lastVerifyToken(t *testing.T) string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.verifyLinks) == 0 {
		t.Fatal("expected at least one verification link")
	}
	u, err := url.Parse(e.verifyLinks[len(e.verifyLinks)-1])
	if err != nil {
		t.Fatalf("parse link: %v", err)
	}
	return u.Query().Get("token")
}

func (e *testEnv) seedUserSession(t *testing.T, rl realmentity.Realm, attrs map[string]any, password string) authentity.AuthResult {
	t.Helper()
	_, err := e.CreateUserWithOptions(context.Background(), rl.ID, "administrator", nil, attrs, password, inbound.CreateUserOptions{EmailVerified: true})
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	res, err := e.AuthenticatePassword(context.Background(), rl, attrs["email"].(string), password, "127.0.0.1", "test-ua")
	if err != nil {
		t.Fatalf("seed login: %v", err)
	}
	return res
}

func randomTok() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (e *testEnv) issueSessionLocked(rl realmentity.Realm, u identityentity.User, amr []string) authentity.AuthResult {
	rawSess := randomTok()
	rawCSRF := randomTok()
	now := e.now()
	sess := authentity.Session{
		ID:               uuid.NewV7(),
		RealmID:          rl.ID,
		UserID:           u.ID,
		SessionTokenHash: authentity.HashSessionToken(rawSess),
		CSRFTokenHash:    authentity.HashSessionToken(rawCSRF),
		AuthTime:         now,
		AMR:              amr,
		ExpiresAt:        now.Add(24 * time.Hour),
		IdleExpiresAt:    now.Add(2 * time.Hour),
		CreatedAt:        now,
	}
	e.sessions[rawSess] = sess
	return authentity.AuthResult{
		RawSessionToken: rawSess,
		RawCSRFToken:    rawCSRF,
		Session:         sess,
		User:            u,
	}
}

// --- inbound.IdentityUseCase ---

var _ inbound.IdentityUseCase = (*testEnv)(nil)

func (e *testEnv) CreateSchemaDraft(context.Context, uuid.UUID, *uuid.UUID, identityentity.SchemaDefinition) (identityentity.SchemaVersion, error) {
	return identityentity.SchemaVersion{}, errors.New("not implemented")
}

func (e *testEnv) PublishSchema(context.Context, uuid.UUID, *uuid.UUID, int) (identityentity.SchemaVersion, identityentity.SchemaImpactReport, error) {
	return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, errors.New("not implemented")
}

func (e *testEnv) GetPublishedSchema(_ context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.schema.RealmID != realmID {
		return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotPublished
	}
	return e.schema, nil
}

func (e *testEnv) CreateUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string) (identityentity.User, error) {
	return e.CreateUserWithOptions(ctx, realmID, actorType, actorID, attrs, password, inbound.CreateUserOptions{})
}

func (e *testEnv) CreateUserWithOptions(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, attrs map[string]any, password string, opts inbound.CreateUserOptions) (identityentity.User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	email, _ := attrs["email"].(string)
	for _, existing := range e.users {
		if existing.RealmID == realmID {
			if existingEmail, _ := existing.Attributes["email"].(string); strings.EqualFold(existingEmail, email) && email != "" {
				return identityentity.User{}, identityentity.ErrDuplicateAttribute
			}
		}
	}
	copied := make(map[string]any, len(attrs))
	for k, v := range attrs {
		copied[k] = v
	}
	now := e.now()
	var verifiedAt *time.Time
	if opts.EmailVerified {
		verifiedAt = &now
	}
	u := identityentity.User{
		ID:              uuid.NewV7(),
		RealmID:         realmID,
		Enabled:         true,
		Attributes:      copied,
		SchemaVersion:   1,
		Version:         1,
		CreatedAt:       now,
		UpdatedAt:       now,
		EmailVerifiedAt: verifiedAt,
	}
	e.users[u.ID] = u
	if password != "" {
		e.passwords[u.ID] = password
	}
	return u, nil
}

func (e *testEnv) GetUser(_ context.Context, realmID, userID uuid.UUID) (identityentity.User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok || u.RealmID != realmID {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	return u, nil
}

func (e *testEnv) ListUsers(context.Context, uuid.UUID, int, int, bool) ([]identityentity.User, error) {
	return nil, nil
}

func (e *testEnv) UpdateUserProfile(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, _ int, patchAttrs map[string]any, isSelfEdit bool) (identityentity.User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok || u.RealmID != realmID {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	editable := map[string]bool{}
	for _, a := range e.schema.Definition.Attributes {
		editable[a.Name] = a.EditableByUser
	}
	for k, v := range patchAttrs {
		if isSelfEdit && !editable[k] {
			return identityentity.User{}, identityentity.ErrAttributeNotEditable
		}
		u.Attributes[k] = v
	}
	u.Version++
	e.users[userID] = u
	return u, nil
}

func (e *testEnv) UpdateUser(ctx context.Context, rl realmentity.Realm, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, upd inbound.UserUpdate) (inbound.UserUpdateResult, error) {
	before, err := e.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return inbound.UserUpdateResult{}, err
	}
	after := before
	if len(upd.Attributes) > 0 || upd.EmailVerified == nil {
		if after, err = e.UpdateUserProfile(ctx, rl.ID, actorType, actorID, userID, expectedVersion, upd.Attributes, upd.SelfEdit); err != nil {
			return inbound.UserUpdateResult{}, err
		}
	} else if before.Version != expectedVersion {
		return inbound.UserUpdateResult{}, identityentity.ErrUserConflict
	}
	changed := identityusecase.EmailChanged(before, after, rl.Settings.RecoveryEmailAttribute)
	verified := before.EmailVerified() && !changed
	if upd.EmailVerified != nil {
		verified = *upd.EmailVerified
	}
	if verified != after.EmailVerified() {
		if after, err = e.SetEmailVerified(ctx, rl.ID, actorType, actorID, userID, verified); err != nil {
			return inbound.UserUpdateResult{}, err
		}
	}
	return inbound.UserUpdateResult{User: after, VerificationNeeded: changed && !verified}, nil
}

func (e *testEnv) SetEmailVerified(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, verified bool) (identityentity.User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok || u.RealmID != realmID {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	if verified {
		now := e.now()
		u.EmailVerifiedAt = &now
	} else {
		u.EmailVerifiedAt = nil
	}
	e.users[userID] = u
	return u, nil
}

func (e *testEnv) DisableUser(context.Context, uuid.UUID, *uuid.UUID, uuid.UUID, int) (identityentity.User, error) {
	return identityentity.User{}, errors.New("not implemented")
}

func (e *testEnv) DeleteUser(context.Context, uuid.UUID, string, *uuid.UUID, uuid.UUID, int) error {
	return errors.New("not implemented")
}

func (e *testEnv) LookupByLoginIdentifier(_ context.Context, realmID uuid.UUID, rawIdentifier string) (identityentity.User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, u := range e.users {
		if u.RealmID != realmID {
			continue
		}
		if email, _ := u.Attributes["email"].(string); strings.EqualFold(email, strings.TrimSpace(rawIdentifier)) {
			return u, nil
		}
	}
	return identityentity.User{}, identityentity.ErrUserNotFound
}

// --- inbound.AuthUseCase ---

var _ inbound.AuthUseCase = (*testEnv)(nil)

func (e *testEnv) AuthenticatePassword(_ context.Context, rl realmentity.Realm, identifier, password, clientIP, _ string) (authentity.AuthResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastClientIP = clientIP

	var found *identityentity.User
	for _, u := range e.users {
		if u.RealmID != rl.ID {
			continue
		}
		if email, _ := u.Attributes["email"].(string); strings.EqualFold(email, strings.TrimSpace(identifier)) {
			cp := u
			found = &cp
			break
		}
	}
	if found == nil || !found.Enabled {
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	storedPW, ok := e.passwords[found.ID]
	if !ok || storedPW != password {
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	if authentity.EmailVerificationRequired(rl) && !found.EmailVerified() {
		return authentity.AuthResult{User: *found}, authentity.ErrEmailNotVerified
	}
	if e.mfaEnabled[found.ID] {
		return authentity.AuthResult{User: *found}, authentity.ErrMFARequired
	}
	if rl.Settings.MFAPolicy == "required" {
		return authentity.AuthResult{User: *found}, authentity.ErrMFASetupRequired
	}
	return e.issueSessionLocked(rl, *found, []string{"pwd"}), nil
}

func (e *testEnv) RegisterSelf(ctx context.Context, rl realmentity.Realm, attrs map[string]any, clientIP, authRequestID string) (identityentity.User, error) {
	e.mu.Lock()
	e.lastClientIP = clientIP
	e.mu.Unlock()
	if !rl.Settings.SelfRegistrationEnabled {
		return identityentity.User{}, authentity.ErrRegistrationDisabled
	}
	u, err := e.CreateUserWithOptions(ctx, rl.ID, "user", nil, attrs, "", inbound.CreateUserOptions{EmailVerified: false})
	if err != nil {
		return identityentity.User{}, err
	}
	if err := e.SendVerification(ctx, rl, u, "user", &u.ID, authRequestID); err != nil {
		return u, err
	}
	return u, nil
}

func (e *testEnv) CompleteMFALogin(_ context.Context, rl realmentity.Realm, userID uuid.UUID, _ string) (authentity.AuthResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok || u.RealmID != rl.ID {
		return authentity.AuthResult{}, authentity.ErrInvalidCredentials
	}
	return e.issueSessionLocked(rl, u, []string{"pwd", "otp"}), nil
}

func (e *testEnv) VerifyCurrentPassword(_ context.Context, _ realmentity.Realm, userID uuid.UUID, currentPassword string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.passwords[userID] != currentPassword {
		return authentity.ErrInvalidCredentials
	}
	return nil
}

func (e *testEnv) ReauthenticateForSensitiveChange(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword, code string) (authentity.ReauthProof, error) {
	if err := e.VerifyCurrentPassword(ctx, rl, userID, currentPassword); err != nil {
		return authentity.ReauthProof{}, err
	}
	if e.mfaEnabledFor(userID) {
		return authentity.ReauthProof{}, e.VerifySecondFactor(ctx, rl.ID, userID, code)
	}
	return authentity.ReauthProof{}, nil
}

func (e *testEnv) mfaEnabledFor(userID uuid.UUID) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.mfaEnabled[userID]
}

func (e *testEnv) ChallengeBinding(_ context.Context, _, userID uuid.UUID) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return "pwd:" + e.passwords[userID], nil
}

func (e *testEnv) ValidateSession(_ context.Context, rl realmentity.Realm, rawSessionToken string) (authentity.Session, identityentity.User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	sess, ok := e.sessions[rawSessionToken]
	if !ok || sess.RealmID != rl.ID || sess.RevokedAt != nil {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	u, ok := e.users[sess.UserID]
	if !ok {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	return sess, u, nil
}

func (e *testEnv) ChangePassword(_ context.Context, rl realmentity.Realm, sess authentity.Session, currentPassword, newPassword string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.passwords[sess.UserID] != currentPassword {
		return authentity.ErrInvalidCredentials
	}
	if len(newPassword) < rl.Settings.EffectivePasswordMinLength() {
		return authentity.ErrWeakPassword
	}
	e.passwords[sess.UserID] = newPassword
	return nil
}

func (e *testEnv) ListUserSessions(_ context.Context, realmID, userID uuid.UUID) ([]authentity.Session, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []authentity.Session
	for _, s := range e.sessions {
		if s.RealmID == realmID && s.UserID == userID && s.RevokedAt == nil {
			out = append(out, s)
		}
	}
	return out, nil
}

func (e *testEnv) RevokeUserSession(_ context.Context, rl realmentity.Realm, userID, sessionID uuid.UUID) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, s := range e.sessions {
		if s.RealmID == rl.ID && s.UserID == userID && s.ID == sessionID {
			now := e.now()
			s.RevokedAt = &now
			e.sessions[k] = s
		}
	}
	return nil
}

func (e *testEnv) LogoutSession(_ context.Context, rl realmentity.Realm, sess authentity.Session) error {
	return e.RevokeUserSession(context.Background(), rl, sess.UserID, sess.ID)
}

func (e *testEnv) RevokeAllSessions(_ context.Context, rl realmentity.Realm, userID uuid.UUID, _ string, _ *uuid.UUID) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for k, s := range e.sessions {
		if s.RealmID == rl.ID && s.UserID == userID {
			s.RevokedAt = &now
			e.sessions[k] = s
		}
	}
	return nil
}

// --- inbound.MFAUseCase ---

var _ inbound.MFAUseCase = (*testEnv)(nil)

func (e *testEnv) EnrollTOTP(_ context.Context, rl realmentity.Realm, userID uuid.UUID, accountName string) (authentity.TOTPEnrollment, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	raw := make([]byte, 20)
	_, _ = rand.Read(raw)
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	e.mfaPending[userID] = secret
	return authentity.TOTPEnrollment{
		Secret:          secret,
		ProvisioningURI: "otpauth://totp/" + url.PathEscape(rl.DisplayName) + ":" + url.PathEscape(accountName) + "?secret=" + secret,
	}, nil
}

func (e *testEnv) PendingEnrollment(_ context.Context, rl realmentity.Realm, userID uuid.UUID, accountName string) (authentity.TOTPEnrollment, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	secret, ok := e.mfaPending[userID]
	if !ok {
		return authentity.TOTPEnrollment{}, authentity.ErrMFANotConfigured
	}
	return authentity.TOTPEnrollment{
		Secret:          secret,
		ProvisioningURI: "otpauth://totp/" + url.PathEscape(rl.DisplayName) + ":" + url.PathEscape(accountName) + "?secret=" + secret,
	}, nil
}

func (e *testEnv) ConfirmTOTP(_ context.Context, _ realmentity.Realm, userID uuid.UUID, code string, _ *uuid.UUID) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	secret, ok := e.mfaPending[userID]
	if !ok {
		return nil, authentity.ErrMFANotConfigured
	}
	now := e.now()
	valid, err := totp.ValidateCustom(code, secret, now, totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil || !valid {
		return nil, authentity.ErrInvalidMFACode
	}
	e.mfaEnabled[userID] = true
	e.mfaSecrets[userID] = secret
	delete(e.mfaPending, userID)
	e.mfaLastStep[userID] = now.Unix() / 30
	codes := []string{
		"AAAA-BBBB", "CCCC-DDDD", "EEEE-FFFF", "GGGG-HHHH", "IIII-JJJJ",
		"KKKK-LLLL", "MMMM-NNNN", "OOOO-PPPP", "QQQQ-RRRR", "SSSS-TTTT",
	}
	e.mfaCodes[userID] = codes
	return codes, nil
}

func (e *testEnv) VerifyTOTP(_ context.Context, _, userID uuid.UUID, code string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.mfaRateLimited {
		return authentity.ErrRateLimited
	}
	secret, ok := e.mfaSecrets[userID]
	if !ok || !e.mfaEnabled[userID] {
		return authentity.ErrMFANotConfigured
	}
	now := e.now()
	step := now.Unix() / 30
	if step <= e.mfaLastStep[userID] {
		return authentity.ErrMFACodeReused
	}
	valid, err := totp.ValidateCustom(code, secret, now, totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil || !valid {
		return authentity.ErrInvalidMFACode
	}
	e.mfaLastStep[userID] = step
	return nil
}

func (e *testEnv) ConsumeRecoveryCode(_ context.Context, _, userID uuid.UUID, rawCode string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	codes := e.mfaCodes[userID]
	idx := slices.Index(codes, strings.ToUpper(strings.TrimSpace(rawCode)))
	if idx < 0 {
		return authentity.ErrInvalidRecovery
	}
	e.mfaCodes[userID] = append(codes[:idx], codes[idx+1:]...)
	return nil
}

func (e *testEnv) VerifySecondFactor(ctx context.Context, realmID, userID uuid.UUID, code string) error {
	code = strings.TrimSpace(code)
	switch {
	case code == "":
		return authentity.ErrInvalidMFACode
	case len(code) == 6 && strings.Trim(code, "0123456789") == "":
		return e.VerifyTOTP(ctx, realmID, userID, code)
	default:
		return e.ConsumeRecoveryCode(ctx, realmID, userID, code)
	}
}

func (e *testEnv) EnrollAccountTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, accountName, currentPassword, code string) error {
	st, err := e.Status(ctx, rl.ID, userID)
	if err != nil {
		return err
	}
	if st.Enabled {
		if err := e.VerifyCurrentPassword(ctx, rl, userID, currentPassword); err != nil {
			return err
		}
		if err := e.VerifySecondFactor(ctx, rl.ID, userID, code); err != nil {
			return err
		}
	} else if err := e.VerifyCurrentPassword(ctx, rl, userID, currentPassword); err != nil {
		return err
	}
	_, err = e.EnrollTOTP(ctx, rl, userID, accountName)
	return err
}

func (e *testEnv) DisableAccountTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword, code string) error {
	if rl.Settings.MFARequired() {
		return authentity.ErrMFAPolicyRequired
	}
	if err := e.VerifyCurrentPassword(ctx, rl, userID, currentPassword); err != nil {
		return err
	}
	if err := e.VerifySecondFactor(ctx, rl.ID, userID, code); err != nil {
		return err
	}
	return e.DisableTOTP(ctx, rl, userID)
}

func (e *testEnv) DeleteOwnAccount(ctx context.Context, rl realmentity.Realm, sess authentity.Session, currentPassword, mfaCode string) error {
	if !rl.Settings.SelfDeletionEnabled {
		return authentity.ErrSelfDeletionDisabled
	}
	if err := e.VerifyCurrentPassword(ctx, rl, sess.UserID, currentPassword); err != nil {
		return err
	}
	e.mu.Lock()
	hasMFA := e.mfaEnabled[sess.UserID]
	e.mu.Unlock()
	if hasMFA {
		if err := e.VerifySecondFactor(ctx, rl.ID, sess.UserID, mfaCode); err != nil {
			return err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.users, sess.UserID)
	delete(e.passwords, sess.UserID)
	delete(e.mfaEnabled, sess.UserID)
	delete(e.mfaSecrets, sess.UserID)
	delete(e.mfaPending, sess.UserID)
	delete(e.mfaCodes, sess.UserID)
	for tok, s := range e.sessions {
		if s.UserID == sess.UserID {
			delete(e.sessions, tok)
		}
	}
	return nil
}

func (e *testEnv) Status(_ context.Context, _, userID uuid.UUID) (authentity.TOTPStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, pending := e.mfaPending[userID]
	return authentity.TOTPStatus{
		Enabled:                e.mfaEnabled[userID],
		Pending:                pending,
		RemainingRecoveryCodes: len(e.mfaCodes[userID]),
	}, nil
}

func (e *testEnv) DisableTOTP(_ context.Context, _ realmentity.Realm, userID uuid.UUID) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.mfaEnabled, userID)
	delete(e.mfaSecrets, userID)
	delete(e.mfaPending, userID)
	delete(e.mfaCodes, userID)
	return nil
}

func (e *testEnv) RenderQRPNG(_ string, _ int) ([]byte, error) {
	return minimalValidPNG, nil
}

// --- inbound.VerificationUseCase ---

var _ inbound.VerificationUseCase = (*testEnv)(nil)

func (e *testEnv) CanSend(rl realmentity.Realm) bool {
	return e.verifyCanSend && authentity.HasAccountEmail(rl)
}

func (e *testEnv) RequestPublicResend(ctx context.Context, rl realmentity.Realm, identifier, clientIP, authRequestID string) error {
	if !e.CanSend(rl) {
		return authentity.ErrVerificationUnavailable
	}
	u, err := e.LookupByLoginIdentifier(ctx, rl.ID, identifier)
	if err != nil || !u.Enabled || u.EmailVerified() {
		return nil
	}
	return e.ResendForUser(ctx, rl, u.ID, clientIP, authRequestID)
}

func (e *testEnv) SendVerification(_ context.Context, rl realmentity.Realm, user identityentity.User, _ string, _ *uuid.UUID, authRequestID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.verifyCanSend {
		return authentity.ErrVerificationUnavailable
	}
	tok := randomTok()
	_, hasPW := e.passwords[user.ID]
	e.verifyTokens[tok] = fakeVerifyToken{
		realmID:       rl.ID,
		userID:        user.ID,
		needsPassword: !hasPW,
	}
	link := "https://id.example.test/realms/" + rl.Slug + "/verify-email?token=" + url.QueryEscape(tok)
	if authRequestID != "" {
		link += "&authRequestID=" + url.QueryEscape(authRequestID)
	}
	e.verifyLinks = append(e.verifyLinks, link)
	if email, _ := user.Attributes["email"].(string); email != "" {
		e.verifyRecips = append(e.verifyRecips, email)
	}
	return nil
}

func (e *testEnv) SendIfDeliverable(ctx context.Context, rl realmentity.Realm, user identityentity.User, actorType string, actorID *uuid.UUID) (bool, error) {
	if !e.CanSend(rl) || identityusecase.EmailAddress(user, rl.Settings.RecoveryEmailAttribute) == "" {
		return false, nil
	}
	return true, e.SendVerification(ctx, rl, user, actorType, actorID, "")
}

func (e *testEnv) ResendForUser(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, _ string, authRequestID string) error {
	u, err := e.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return err
	}
	return e.SendVerification(ctx, rl, u, "user", &userID, authRequestID)
}

func (e *testEnv) InspectToken(_ context.Context, rl realmentity.Realm, rawToken string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.verifyTokens[rawToken]
	if !ok || t.used || t.realmID != rl.ID {
		return false, authentity.ErrActionTokenInvalid
	}
	return t.needsPassword, nil
}

func (e *testEnv) CompleteVerification(_ context.Context, rl realmentity.Realm, rawToken, newPassword string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.verifyTokens[rawToken]
	if !ok || t.used || t.realmID != rl.ID {
		return authentity.ErrActionTokenInvalid
	}
	if t.needsPassword {
		if len(newPassword) < rl.Settings.EffectivePasswordMinLength() {
			return authentity.ErrWeakPassword
		}
		e.passwords[t.userID] = newPassword
	}
	u := e.users[t.userID]
	now := e.now()
	u.EmailVerifiedAt = &now
	e.users[t.userID] = u
	t.used = true
	e.verifyTokens[rawToken] = t
	return nil
}

// --- inbound.RecoveryUseCase ---

var _ inbound.RecoveryUseCase = (*testEnv)(nil)

func (e *testEnv) Available(rl realmentity.Realm) bool {
	return rl.Settings.PasswordResetEnabled && rl.Settings.RecoveryEmailAttribute != ""
}

func (e *testEnv) RequestPasswordReset(_ context.Context, rl realmentity.Realm, identifier, _, authRequestID string) error {
	if !e.Available(rl) {
		return authentity.ErrRecoveryUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, u := range e.users {
		if u.RealmID != rl.ID {
			continue
		}
		if email, _ := u.Attributes["email"].(string); strings.EqualFold(email, strings.TrimSpace(identifier)) {
			tok := randomTok()
			e.recoveryTokens[tok] = fakeRecoveryToken{
				realmID: rl.ID,
				userID:  u.ID,
			}
			link := "https://id.example.test/realms/" + rl.Slug + "/reset-password?token=" + url.QueryEscape(tok)
			if authRequestID != "" {
				link += "&authRequestID=" + url.QueryEscape(authRequestID)
			}
			e.recoveryLinks = append(e.recoveryLinks, link)
			return nil
		}
	}
	return nil
}

func (e *testEnv) ResetTokenValid(_ context.Context, rl realmentity.Realm, rawToken string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.recoveryTokens[rawToken]
	return ok && !t.used && t.realmID == rl.ID
}

func (e *testEnv) CompletePasswordReset(_ context.Context, rl realmentity.Realm, rawToken, newPassword string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.recoveryTokens[rawToken]
	if !ok || t.used || t.realmID != rl.ID {
		return authentity.ErrActionTokenInvalid
	}
	if len(newPassword) < rl.Settings.EffectivePasswordMinLength() {
		return authentity.ErrWeakPassword
	}
	e.passwords[t.userID] = newPassword
	t.used = true
	e.recoveryTokens[rawToken] = t
	now := e.now()
	for k, s := range e.sessions {
		if s.RealmID == rl.ID && s.UserID == t.userID {
			s.RevokedAt = &now
			e.sessions[k] = s
		}
	}
	return nil
}

// --- outbound.AuthFlowStore ---

type fakeAuthFlowStore struct {
	mu          sync.Mutex
	requests    map[string]oidcentity.PendingAuthRequest
	consented   bool
	completedID string
	savedCons   bool
	cancelledID string
}

var _ outbound.AuthFlowStore = (*fakeAuthFlowStore)(nil)

func (f *fakeAuthFlowStore) GetPendingAuthRequest(_ context.Context, _ uuid.UUID, requestID string) (oidcentity.PendingAuthRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	req, ok := f.requests[requestID]
	if !ok {
		return oidcentity.PendingAuthRequest{}, errors.New("auth request not found")
	}
	return req, nil
}

func (f *fakeAuthFlowStore) HasConsentedScopes(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, []string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.consented, nil
}

func (f *fakeAuthFlowStore) CompleteAuthRequest(_ context.Context, _ uuid.UUID, requestID string, _ authentity.Session, saveConsent bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completedID = requestID
	f.savedCons = saveConsent
	return nil
}

func (f *fakeAuthFlowStore) CancelAuthRequest(_ context.Context, _ uuid.UUID, requestID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancelledID = requestID
	return nil
}
