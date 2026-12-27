package adminhttp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// --- fakeAdminUseCase ---

var _ inbound.AdminUseCase = (*fakeAdminUseCase)(nil)

type fakeAdminRecord struct {
	admin    adminentity.Administrator
	password string
	realmIDs []uuid.UUID
}

type fakeAdminUseCase struct {
	mu       sync.Mutex
	admins   map[string]*fakeAdminRecord
	sessions map[string]adminentity.SessionActor
	// lastLoginIP records the client address the handler passed to Authenticate.
	lastLoginIP string
	// loginRateLimited makes Authenticate answer as an exhausted limiter does.
	loginRateLimited bool
	mfa              map[uuid.UUID]*inbound.AdminMFAStatus
}

func newFakeAdminUseCase() *fakeAdminUseCase {
	return &fakeAdminUseCase{
		admins:   make(map[string]*fakeAdminRecord),
		sessions: make(map[string]adminentity.SessionActor),
		mfa:      make(map[uuid.UUID]*inbound.AdminMFAStatus),
	}
}

func (f *fakeAdminUseCase) passwordOf(adminID uuid.UUID) string {
	for _, rec := range f.admins {
		if rec.admin.ID == adminID {
			return rec.password
		}
	}
	return ""
}

func (f *fakeAdminUseCase) statusOf(adminID uuid.UUID) *inbound.AdminMFAStatus {
	if f.mfa[adminID] == nil {
		f.mfa[adminID] = &inbound.AdminMFAStatus{}
	}
	return f.mfa[adminID]
}

func (f *fakeAdminUseCase) MFAStatus(_ context.Context, actor adminentity.SessionActor) (inbound.AdminMFAStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *f.statusOf(actor.AdminID), nil
}

func (f *fakeAdminUseCase) EnrollMFA(_ context.Context, actor adminentity.SessionActor, password, _ string) (inbound.AdminMFAEnrollment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if password != f.passwordOf(actor.AdminID) {
		return inbound.AdminMFAEnrollment{}, adminentity.ErrInvalidCredentials
	}
	f.statusOf(actor.AdminID).Pending = true
	return inbound.AdminMFAEnrollment{Secret: "JBSWY3DPEHPK3PXP", ProvisioningURI: "otpauth://totp/Identra%20Admin:x?secret=JBSWY3DPEHPK3PXP"}, nil
}

func (f *fakeAdminUseCase) MFAEnrollmentQR(_ context.Context, actor adminentity.SessionActor) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.statusOf(actor.AdminID).Pending {
		return nil, adminentity.ErrMFANotPending
	}
	return []byte("\x89PNG fake"), nil
}

func (f *fakeAdminUseCase) ConfirmMFA(_ context.Context, actor adminentity.SessionActor, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.statusOf(actor.AdminID)
	if !st.Pending {
		return adminentity.ErrMFANotPending
	}
	if code != "123456" {
		return adminentity.ErrInvalidMFACode
	}
	st.Pending, st.Enabled = false, true
	return nil
}

func (f *fakeAdminUseCase) DisableMFA(_ context.Context, actor adminentity.SessionActor, password, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if password != f.passwordOf(actor.AdminID) {
		return adminentity.ErrInvalidCredentials
	}
	if code != "123456" {
		return adminentity.ErrInvalidMFACode
	}
	*f.statusOf(actor.AdminID) = inbound.AdminMFAStatus{}
	return nil
}

func (f *fakeAdminUseCase) BootstrapGlobalAdmin(_ context.Context, email, password string) (adminentity.Administrator, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	norm := strings.ToLower(strings.TrimSpace(email))
	adm := adminentity.Administrator{
		ID:            uuid.NewV7(),
		Email:         norm,
		IsGlobalAdmin: true,
		Enabled:       true,
		Version:       1,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	f.admins[norm] = &fakeAdminRecord{admin: adm, password: password}
	return adm, nil
}

func (f *fakeAdminUseCase) AddRealmAdmin(email, password string, realmIDs ...uuid.UUID) adminentity.Administrator {
	f.mu.Lock()
	defer f.mu.Unlock()
	norm := strings.ToLower(strings.TrimSpace(email))
	adm := adminentity.Administrator{
		ID:            uuid.NewV7(),
		Email:         norm,
		IsGlobalAdmin: false,
		Enabled:       true,
		Version:       1,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	f.admins[norm] = &fakeAdminRecord{
		admin:    adm,
		password: password,
		realmIDs: slices.Clone(realmIDs),
	}
	return adm
}

func (f *fakeAdminUseCase) Authenticate(_ context.Context, email, password, _, clientIP string) (inbound.AdminLoginResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastLoginIP = clientIP
	if f.loginRateLimited {
		return inbound.AdminLoginResult{}, adminentity.ErrRateLimited
	}
	norm := strings.ToLower(strings.TrimSpace(email))
	rec, ok := f.admins[norm]
	if !ok || rec.password != password || !rec.admin.Enabled {
		return inbound.AdminLoginResult{}, adminentity.ErrInvalidCredentials
	}
	rawSess := "sess-" + uuid.NewV7().String()
	rawCSRF := "csrf-" + uuid.NewV7().String()
	csrfSum := sha256.Sum256([]byte(rawCSRF))
	actor := adminentity.SessionActor{
		SessionID:     uuid.NewV7(),
		AdminID:       rec.admin.ID,
		Email:         rec.admin.Email,
		IsGlobalAdmin: rec.admin.IsGlobalAdmin,
		RealmIDs:      slices.Clone(rec.realmIDs),
		CSRFTokenHash: csrfSum[:],
	}
	f.sessions[rawSess] = actor
	return inbound.AdminLoginResult{
		RawSessionToken: rawSess,
		RawCSRFToken:    rawCSRF,
		Actor:           actor,
	}, nil
}

func (f *fakeAdminUseCase) ValidateSession(_ context.Context, rawToken string) (adminentity.SessionActor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	actor, ok := f.sessions[rawToken]
	if !ok {
		return adminentity.SessionActor{}, adminentity.ErrUnauthorized
	}
	return actor, nil
}

func (f *fakeAdminUseCase) VerifyCSRF(actor adminentity.SessionActor, presentedToken string) bool {
	if presentedToken == "" || len(actor.CSRFTokenHash) == 0 {
		return false
	}
	sum := sha256.Sum256([]byte(presentedToken))
	return subtle.ConstantTimeCompare(sum[:], actor.CSRFTokenHash) == 1
}

func (f *fakeAdminUseCase) Logout(_ context.Context, actor adminentity.SessionActor) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, v := range f.sessions {
		if v.SessionID == actor.SessionID {
			delete(f.sessions, k)
		}
	}
	return nil
}

func (f *fakeAdminUseCase) DisableOrDemoteAdmin(_ context.Context, _ adminentity.SessionActor, _ uuid.UUID, _, _ bool) (adminentity.Administrator, error) {
	return adminentity.Administrator{}, nil
}

func (f *fakeAdminUseCase) AuthorizeGlobal(actor adminentity.SessionActor) error {
	if !actor.IsGlobalAdmin {
		return adminentity.ErrForbidden
	}
	return nil
}

func (f *fakeAdminUseCase) AuthorizeRealm(actor adminentity.SessionActor, realmID uuid.UUID) error {
	if actor.IsGlobalAdmin || slices.Contains(actor.RealmIDs, realmID) {
		return nil
	}
	return adminentity.ErrForbidden
}

// --- fakeRealmUseCase ---

var _ inbound.RealmUseCase = (*fakeRealmUseCase)(nil)

type fakeRealmUseCase struct {
	mu           sync.Mutex
	realms       map[uuid.UUID]realmentity.Realm
	bySlug       map[string]uuid.UUID
	usersCount   map[uuid.UUID]int
	clientsCount map[uuid.UUID]int
	logos        map[uuid.UUID]realmentity.Logo
	// sanitize stands in for the image sanitizer; uploads go through the real domain errors.
	sanitize func([]byte) (realmentity.Logo, error)
}

func newFakeRealmUseCase() *fakeRealmUseCase {
	return &fakeRealmUseCase{
		logos:        make(map[uuid.UUID]realmentity.Logo),
		realms:       make(map[uuid.UUID]realmentity.Realm),
		bySlug:       make(map[string]uuid.UUID),
		usersCount:   make(map[uuid.UUID]int),
		clientsCount: make(map[uuid.UUID]int),
	}
}

func (f *fakeRealmUseCase) Create(_ context.Context, _ *uuid.UUID, params inbound.CreateRealmParams) (realmentity.Realm, error) {
	if err := realmentity.ValidateSlug(params.Slug); err != nil {
		return realmentity.Realm{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.bySlug[params.Slug]; exists {
		return realmentity.Realm{}, realmentity.ErrRealmConflict
	}
	settings := params.Settings
	if settings.PasswordMinLength == 0 && settings.MFAPolicy == "" {
		settings = realmentity.DefaultSettings()
	}
	now := time.Now().UTC()
	rl := realmentity.Realm{
		ID:          uuid.NewV7(),
		Slug:        params.Slug,
		DisplayName: params.DisplayName,
		Subtitle:    params.Subtitle,
		Status:      realmentity.StatusActive,
		Settings:    settings,
		Theme:       params.Theme,
		Version:     1,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	f.realms[rl.ID] = rl
	f.bySlug[rl.Slug] = rl.ID
	return rl, nil
}

func (f *fakeRealmUseCase) GetByID(_ context.Context, id uuid.UUID) (realmentity.Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rl, ok := f.realms[id]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	return rl, nil
}

func (f *fakeRealmUseCase) GetBySlug(_ context.Context, slug string) (realmentity.Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.bySlug[slug]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	return f.realms[id], nil
}

func (f *fakeRealmUseCase) List(_ context.Context, isGlobal bool, allowedRealmIDs []uuid.UUID, _, _ int) ([]realmentity.Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]realmentity.Realm, 0, len(f.realms))
	for _, rl := range f.realms {
		if !isGlobal && !slices.Contains(allowedRealmIDs, rl.ID) {
			continue
		}
		out = append(out, rl)
	}
	return out, nil
}

func (f *fakeRealmUseCase) Update(_ context.Context, _ string, _ *uuid.UUID, params outbound.RealmUpdateParams) (realmentity.Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rl, ok := f.realms[params.ID]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	if rl.Version != params.ExpectedVersion {
		return realmentity.Realm{}, realmentity.ErrRealmConflict
	}
	if params.DisplayName != nil {
		rl.DisplayName = *params.DisplayName
	}
	if params.Subtitle != nil {
		normalized, err := realmentity.NormalizeSubtitle(*params.Subtitle)
		if err != nil {
			return realmentity.Realm{}, err
		}
		rl.Subtitle = normalized
	}
	if params.Status != nil {
		rl.Status = *params.Status
	}
	if params.Settings != nil {
		rl.Settings = *params.Settings
	}
	if params.Theme != nil {
		rl.Theme = *params.Theme
	}
	rl.Version++
	rl.UpdatedAt = time.Now().UTC()
	f.realms[rl.ID] = rl
	return rl, nil
}

func (f *fakeRealmUseCase) Disable(_ context.Context, _ *uuid.UUID, id uuid.UUID, expectedVersion int) (realmentity.Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rl, ok := f.realms[id]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	if rl.Version != expectedVersion {
		return realmentity.Realm{}, realmentity.ErrRealmConflict
	}
	rl.Status = realmentity.StatusDisabled
	rl.Version++
	rl.UpdatedAt = time.Now().UTC()
	f.realms[id] = rl
	return rl, nil
}

func (f *fakeRealmUseCase) Delete(_ context.Context, _ *uuid.UUID, id uuid.UUID, expectedVersion int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rl, ok := f.realms[id]
	if !ok {
		return realmentity.ErrRealmNotFound
	}
	if rl.Version != expectedVersion {
		return realmentity.ErrRealmConflict
	}
	if rl.Status != realmentity.StatusDisabled {
		return realmentity.ErrRealmMustBeDisabled
	}
	uc := f.usersCount[id]
	cc := f.clientsCount[id]
	if uc > 0 || cc > 0 {
		return &realmentity.DependencyError{UsersCount: uc, ClientsCount: cc}
	}
	delete(f.bySlug, rl.Slug)
	delete(f.realms, id)
	return nil
}

func (f *fakeRealmUseCase) GetLogo(_ context.Context, realmID uuid.UUID) (realmentity.Logo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	logo, ok := f.logos[realmID]
	if !ok {
		return realmentity.Logo{}, realmentity.ErrLogoNotFound
	}
	return logo, nil
}

func (f *fakeRealmUseCase) SetLogo(_ context.Context, _ string, _ *uuid.UUID, realmID uuid.UUID, expectedVersion int, raw []byte) (realmentity.Realm, error) {
	logo, err := f.sanitize(raw)
	if err != nil {
		return realmentity.Realm{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	rl, ok := f.realms[realmID]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	if rl.Version != expectedVersion {
		return realmentity.Realm{}, realmentity.ErrRealmConflict
	}
	f.logos[realmID] = logo
	rl.Logo = &realmentity.LogoRef{SHA256: logo.SHA256}
	rl.Version++
	f.realms[realmID] = rl
	return rl, nil
}

func (f *fakeRealmUseCase) RemoveLogo(_ context.Context, _ string, _ *uuid.UUID, realmID uuid.UUID, expectedVersion int) (realmentity.Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rl, ok := f.realms[realmID]
	if !ok {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	if rl.Version != expectedVersion {
		return realmentity.Realm{}, realmentity.ErrRealmConflict
	}
	if _, ok := f.logos[realmID]; !ok {
		return realmentity.Realm{}, realmentity.ErrLogoNotFound
	}
	delete(f.logos, realmID)
	rl.Logo = nil
	rl.Version++
	f.realms[realmID] = rl
	return rl, nil
}

// --- fakeAuditUseCase ---

var _ inbound.AuditUseCase = (*fakeAuditUseCase)(nil)

type fakeAuditUseCase struct {
	mu     sync.Mutex
	events []auditentity.Event
}

func newFakeAuditUseCase() *fakeAuditUseCase {
	return &fakeAuditUseCase{}
}

func (f *fakeAuditUseCase) Record(_ context.Context, event auditentity.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if event.ID == uuid.Nil() {
		event.ID = uuid.NewV7()
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	f.events = append(f.events, event)
	return nil
}

func (f *fakeAuditUseCase) Prepare(_ context.Context, event auditentity.Event) (auditentity.Event, error) {
	if event.ID == uuid.Nil() {
		event.ID = uuid.NewV7()
	}
	return event, nil
}

func (f *fakeAuditUseCase) List(_ context.Context, filter auditentity.ListFilter) ([]auditentity.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]auditentity.Event, 0)
	for i := len(f.events) - 1; i >= 0; i-- {
		ev := f.events[i]
		if filter.RealmID == nil && ev.RealmID != nil {
			continue
		}
		if filter.RealmID != nil && (ev.RealmID == nil || *ev.RealmID != *filter.RealmID) {
			continue
		}
		if filter.EventType != "" && ev.EventType != filter.EventType {
			continue
		}
		if filter.Outcome != "" && ev.Outcome != filter.Outcome {
			continue
		}
		out = append(out, ev)
	}
	if filter.Offset >= len(out) {
		return []auditentity.Event{}, nil
	}
	end := filter.Offset + filter.Limit
	if end > len(out) {
		end = len(out)
	}
	return out[filter.Offset:end], nil
}

// --- fakeClientUseCase ---

var _ inbound.ClientUseCase = (*fakeClientUseCase)(nil)

type fakeClientUseCase struct {
	inbound.ClientUseCase
	mu      sync.Mutex
	clients map[uuid.UUID]map[uuid.UUID]cliententity.Client
}

func newFakeClientUseCase() *fakeClientUseCase {
	return &fakeClientUseCase{
		clients: make(map[uuid.UUID]map[uuid.UUID]cliententity.Client),
	}
}

func (f *fakeClientUseCase) Create(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, params inbound.CreateClientParams) (inbound.CreateClientResult, error) {
	if err := cliententity.ValidateClientID(params.ClientID); err != nil {
		return inbound.CreateClientResult{}, err
	}
	settings := cliententity.DefaultSettings()
	if params.Settings != nil {
		settings = *params.Settings
	}
	if err := settings.Validate(); err != nil {
		return inbound.CreateClientResult{}, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clients[realmID] == nil {
		f.clients[realmID] = make(map[uuid.UUID]cliententity.Client)
	}
	for _, ex := range f.clients[realmID] {
		if ex.ClientID == params.ClientID {
			return inbound.CreateClientResult{}, cliententity.ErrClientConflict
		}
	}
	now := time.Now().UTC()
	c := cliententity.Client{
		ID:                     uuid.NewV7(),
		RealmID:                realmID,
		ClientID:               params.ClientID,
		Name:                   params.Name,
		Description:            params.Description,
		ClientType:             params.ClientType,
		Status:                 cliententity.StatusActive,
		RedirectURIs:           params.RedirectURIs,
		PostLogoutRedirectURIs: params.PostLogoutRedirectURIs,
		AllowedOrigins:         params.AllowedOrigins,
		Audiences:              params.Audiences,
		AllowedScopes:          params.AllowedScopes,
		DefaultScopes:          params.DefaultScopes,
		BackChannelLogoutURI:   params.BackChannelLogoutURI,
		Settings:               settings,
		Version:                1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	f.clients[realmID][c.ID] = c
	return inbound.CreateClientResult{Client: c}, nil
}

func (f *fakeClientUseCase) GetByID(_ context.Context, realmID, id uuid.UUID) (cliententity.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clients[realmID][id]
	if !ok {
		return cliententity.Client{}, cliententity.ErrClientNotFound
	}
	return c, nil
}

func (f *fakeClientUseCase) GetByClientID(_ context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.clients[realmID] {
		if c.ClientID == clientID {
			return c, nil
		}
	}
	return cliententity.Client{}, cliententity.ErrClientNotFound
}

func (f *fakeClientUseCase) List(_ context.Context, realmID uuid.UUID, _, _ int) ([]cliententity.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]cliententity.Client, 0, len(f.clients[realmID]))
	for _, c := range f.clients[realmID] {
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeClientUseCase) Update(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clients[realmID][params.ID]
	if !ok {
		return cliententity.Client{}, cliententity.ErrClientNotFound
	}
	if c.Version != params.ExpectedVersion {
		return cliententity.Client{}, cliententity.ErrClientConflict
	}
	if params.Name != nil {
		c.Name = *params.Name
	}
	if params.Status != nil {
		c.Status = *params.Status
	}
	c.Version++
	c.UpdatedAt = time.Now().UTC()
	f.clients[realmID][params.ID] = c
	return c, nil
}

func (f *fakeClientUseCase) Disable(ctx context.Context, realmID uuid.UUID, _ string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (cliententity.Client, error) {
	d := cliententity.StatusDisabled
	return f.Update(ctx, realmID, "administrator", actorID, outbound.ClientUpdateParams{ID: id, ExpectedVersion: expectedVersion, Status: &d})
}

func (f *fakeClientUseCase) Delete(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, id uuid.UUID, expectedVersion int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clients[realmID][id]
	if !ok {
		return cliententity.ErrClientNotFound
	}
	if c.Version != expectedVersion {
		return cliententity.ErrClientConflict
	}
	delete(f.clients[realmID], id)
	return nil
}

func (f *fakeClientUseCase) RegisterPublicKey(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, params inbound.RegisterClientKeyParams) (cliententity.ClientPublicKey, error) {
	return cliententity.ClientPublicKey{
		ID:          uuid.NewV7(),
		RealmID:     realmID,
		ClientRefID: params.ClientRefID,
		Purpose:     params.Purpose,
		KID:         params.KID,
		PublicJWK:   params.PublicJWK,
		Status:      cliententity.PublicKeyActive,
	}, nil
}

func (f *fakeClientUseCase) ListPublicKeys(_ context.Context, _ uuid.UUID, _ string, _ *uuid.UUID, _ uuid.UUID) ([]cliententity.ClientPublicKey, error) {
	return nil, nil
}

func (f *fakeClientUseCase) RevokePublicKey(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, clientRefID, keyID uuid.UUID) (cliententity.ClientPublicKey, error) {
	return cliententity.ClientPublicKey{
		ID:          keyID,
		RealmID:     realmID,
		ClientRefID: clientRefID,
		Status:      cliententity.PublicKeyRevoked,
	}, nil
}

// --- fakeIdentityUseCase ---

var _ inbound.IdentityUseCase = (*fakeIdentityUseCase)(nil)

type fakeIdentityUseCase struct {
	publishErr error
	mu         sync.Mutex
	masterKey  []byte
	schemas    map[uuid.UUID][]identityentity.SchemaVersion
	users      map[uuid.UUID]map[uuid.UUID]identityentity.User
	uniques    map[uuid.UUID]map[uuid.UUID][]identityentity.UniqueAttributeEntry
}

func newFakeIdentityUseCase() *fakeIdentityUseCase {
	return &fakeIdentityUseCase{
		masterKey: []byte("0123456789abcdef0123456789abcdef"),
		schemas:   make(map[uuid.UUID][]identityentity.SchemaVersion),
		users:     make(map[uuid.UUID]map[uuid.UUID]identityentity.User),
		uniques:   make(map[uuid.UUID]map[uuid.UUID][]identityentity.UniqueAttributeEntry),
	}
}

func (f *fakeIdentityUseCase) CreateSchemaDraft(_ context.Context, realmID uuid.UUID, _ *uuid.UUID, def identityentity.SchemaDefinition) (identityentity.SchemaVersion, error) {
	compiled, err := identityentity.PrepareAndCompile(def)
	if err != nil {
		return identityentity.SchemaVersion{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	sv := identityentity.SchemaVersion{
		ID:            uuid.NewV7(),
		RealmID:       realmID,
		VersionNumber: len(f.schemas[realmID]) + 1,
		Status:        identityentity.SchemaStatusDraft,
		Definition:    compiled.Definition,
		JSONSchema:    compiled.JSONSchemaRaw,
		CreatedAt:     time.Now().UTC(),
	}
	f.schemas[realmID] = append(f.schemas[realmID], sv)
	return sv, nil
}

func (f *fakeIdentityUseCase) PublishSchema(_ context.Context, realmID uuid.UUID, _ *uuid.UUID, versionNumber int) (identityentity.SchemaVersion, identityentity.SchemaImpactReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.publishErr != nil {
		return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, f.publishErr
	}
	list := f.schemas[realmID]
	for i := range list {
		if list[i].VersionNumber == versionNumber {
			for j := range list {
				if list[j].Status == identityentity.SchemaStatusPublished {
					list[j].Status = identityentity.SchemaStatusArchived
				}
			}
			now := time.Now().UTC()
			list[i].Status = identityentity.SchemaStatusPublished
			list[i].PublishedAt = &now
			return list[i], identityentity.SchemaImpactReport{}, nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.SchemaImpactReport{}, identityentity.ErrSchemaNotFound
}

func (f *fakeIdentityUseCase) GetPublishedSchema(_ context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, sv := range f.schemas[realmID] {
		if sv.Status == identityentity.SchemaStatusPublished {
			return sv, nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotPublished
}

func (f *fakeIdentityUseCase) CreateUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string) (identityentity.User, error) {
	return f.CreateUserWithOptions(ctx, realmID, actorType, actorID, attrs, password, inbound.CreateUserOptions{})
}

func (f *fakeIdentityUseCase) CreateUserWithOptions(ctx context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, attrs map[string]any, _ string, opts inbound.CreateUserOptions) (identityentity.User, error) {
	sv, err := f.GetPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.User{}, err
	}
	compiled, err := identityentity.PrepareAndCompile(sv.Definition)
	if err != nil {
		return identityentity.User{}, err
	}
	if _, err := compiled.ValidateAttributes(attrs); err != nil {
		return identityentity.User{}, err
	}
	var uniqueEntries []identityentity.UniqueAttributeEntry
	for _, attr := range sv.Definition.Attributes {
		if !attr.Unique {
			continue
		}
		if v, ok := attrs[attr.Name]; ok && v != nil {
			norm, err := identityentity.NormalizeUniqueValue(f.masterKey, realmID, attr, v)
			if err != nil {
				return identityentity.User{}, err
			}
			uniqueEntries = append(uniqueEntries, identityentity.UniqueAttributeEntry{
				AttributeID:     attr.ID,
				NormalizedValue: norm,
			})
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.users[realmID] == nil {
		f.users[realmID] = make(map[uuid.UUID]identityentity.User)
		f.uniques[realmID] = make(map[uuid.UUID][]identityentity.UniqueAttributeEntry)
	}
	for _, entry := range uniqueEntries {
		for _, existing := range f.uniques[realmID] {
			for _, ex := range existing {
				if ex.AttributeID == entry.AttributeID && ex.NormalizedValue == entry.NormalizedValue {
					return identityentity.User{}, identityentity.ErrDuplicateAttribute
				}
			}
		}
	}
	now := time.Now().UTC()
	var verifiedAt *time.Time
	if opts.EmailVerified {
		verifiedAt = &now
	}
	u := identityentity.User{
		ID:              uuid.NewV7(),
		RealmID:         realmID,
		Enabled:         true,
		SchemaVersion:   sv.VersionNumber,
		Attributes:      maps.Clone(attrs),
		EmailVerifiedAt: verifiedAt,
		Version:         1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	f.users[realmID][u.ID] = u
	f.uniques[realmID][u.ID] = slices.Clone(uniqueEntries)
	return u, nil
}

func (f *fakeIdentityUseCase) GetUser(_ context.Context, realmID, userID uuid.UUID) (identityentity.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	u.Attributes = maps.Clone(u.Attributes)
	return u, nil
}

func (f *fakeIdentityUseCase) ListUsers(ctx context.Context, realmID uuid.UUID, _, _ int, maskSensitive bool) ([]identityentity.User, error) {
	sv, _ := f.GetPublishedSchema(ctx, realmID)
	sensitive := make(map[string]bool)
	for _, attr := range sv.Definition.Attributes {
		if attr.Sensitive {
			sensitive[attr.Name] = true
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]identityentity.User, 0, len(f.users[realmID]))
	for _, u := range f.users[realmID] {
		u.Attributes = maps.Clone(u.Attributes)
		if maskSensitive {
			for k := range u.Attributes {
				if sensitive[k] {
					u.Attributes[k] = "[SENSITIVE]"
				}
			}
		}
		out = append(out, u)
	}
	return out, nil
}

func (f *fakeIdentityUseCase) UpdateUserProfile(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, expectedVersion int, patchAttrs map[string]any, _ bool) (identityentity.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identityentity.User{}, identityentity.ErrUserConflict
	}
	merged := maps.Clone(u.Attributes)
	if merged == nil {
		merged = make(map[string]any)
	}
	maps.Copy(merged, patchAttrs)
	u.Attributes = merged
	u.Version++
	u.UpdatedAt = time.Now().UTC()
	f.users[realmID][userID] = u
	return u, nil
}

func (f *fakeIdentityUseCase) UpdateUser(ctx context.Context, rl realmentity.Realm, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, upd inbound.UserUpdate) (inbound.UserUpdateResult, error) {
	before, err := f.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return inbound.UserUpdateResult{}, err
	}
	after := before
	if len(upd.Attributes) > 0 || upd.EmailVerified == nil {
		if after, err = f.UpdateUserProfile(ctx, rl.ID, actorType, actorID, userID, expectedVersion, upd.Attributes, upd.SelfEdit); err != nil {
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
		if after, err = f.SetEmailVerified(ctx, rl.ID, actorType, actorID, userID, verified); err != nil {
			return inbound.UserUpdateResult{}, err
		}
	}
	return inbound.UserUpdateResult{User: after, VerificationNeeded: changed && !verified}, nil
}

func (f *fakeIdentityUseCase) SetEmailVerified(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, verified bool) (identityentity.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	u.EmailVerifiedAt = nil
	if verified {
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}
	f.users[realmID][userID] = u
	return u, nil
}

func (f *fakeIdentityUseCase) DisableUser(_ context.Context, realmID uuid.UUID, _ *uuid.UUID, userID uuid.UUID, expectedVersion int) (identityentity.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identityentity.User{}, identityentity.ErrUserConflict
	}
	u.Enabled = false
	u.Version++
	f.users[realmID][userID] = u
	return u, nil
}

func (f *fakeIdentityUseCase) DeleteUser(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, expectedVersion int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[realmID][userID]
	if !ok {
		return identityentity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identityentity.ErrUserConflict
	}
	delete(f.users[realmID], userID)
	delete(f.uniques[realmID], userID)
	return nil
}

func (f *fakeIdentityUseCase) LookupByLoginIdentifier(_ context.Context, _ uuid.UUID, _ string) (identityentity.User, error) {
	return identityentity.User{}, identityentity.ErrUserNotFound
}

// --- fakeKeyUseCase ---

var _ inbound.KeyUseCase = (*fakeKeyUseCase)(nil)

type fakeKeyUseCase struct {
	mu   sync.Mutex
	keys map[uuid.UUID][]keyentity.RealmKeyMetadata
}

func newFakeKeyUseCase() *fakeKeyUseCase {
	return &fakeKeyUseCase{keys: make(map[uuid.UUID][]keyentity.RealmKeyMetadata)}
}

func (f *fakeKeyUseCase) ListRealmKeys(_ context.Context, realmID uuid.UUID) ([]keyentity.RealmKeyMetadata, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]keyentity.RealmKeyMetadata, len(f.keys[realmID]))
	copy(out, f.keys[realmID])
	return out, nil
}

func (f *fakeKeyUseCase) RotateRealmKey(_ context.Context, realmID uuid.UUID, _ *uuid.UUID, mode keyentity.RotationMode, grace time.Duration) (keyentity.RealmKeyMetadata, error) {
	if mode != keyentity.RotationPeriodic && mode != keyentity.RotationEmergency {
		return keyentity.RealmKeyMetadata{}, errors.New("mode must be periodic or emergency")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now().UTC()
	list := f.keys[realmID]
	for i := range list {
		if mode == keyentity.RotationPeriodic && list[i].Status == keyentity.StatusActive {
			list[i].Status = keyentity.StatusVerifyOnly
			exp := now.Add(grace)
			list[i].ExpiresAt = &exp
		} else if mode == keyentity.RotationEmergency && (list[i].Status == keyentity.StatusActive || list[i].Status == keyentity.StatusVerifyOnly) {
			list[i].Status = keyentity.StatusRevoked
			list[i].ExpiresAt = &now
		}
	}
	kid := "kid-" + uuid.NewV7().String()
	pubJWK, _ := json.Marshal(keyentity.PublicECJWK{
		Kty: "EC",
		Crv: "P-256",
		Use: "sig",
		Alg: "ES256",
		Kid: kid,
		X:   "test-x-coord",
		Y:   "test-y-coord",
	})
	created := keyentity.RealmKeyMetadata{
		ID:         uuid.NewV7(),
		RealmID:    realmID,
		KID:        kid,
		Algorithm:  "ES256",
		Status:     keyentity.StatusActive,
		PublicJWK:  pubJWK,
		KeyVersion: 1,
		CreatedAt:  now,
	}
	f.keys[realmID] = append([]keyentity.RealmKeyMetadata{created}, list...)
	return created, nil
}

func (f *fakeKeyUseCase) RotateMasterKey(_ context.Context, _, _ outbound.EnvelopeCipher, _ outbound.SensitiveIndexHasher) error {
	return nil
}
