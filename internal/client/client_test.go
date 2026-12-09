package client

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
)

type memClientRepo struct {
	mu      sync.Mutex
	clients map[uuid.UUID]map[uuid.UUID]Client
	secrets map[uuid.UUID]map[uuid.UUID][]ClientSecret
}

func newMemClientRepo() *memClientRepo {
	return &memClientRepo{
		clients: make(map[uuid.UUID]map[uuid.UUID]Client),
		secrets: make(map[uuid.UUID]map[uuid.UUID][]ClientSecret),
	}
}

func (m *memClientRepo) Create(_ context.Context, c Client, initialSecretHash string, _ audit.Event) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clients[c.RealmID] == nil {
		m.clients[c.RealmID] = make(map[uuid.UUID]Client)
		m.secrets[c.RealmID] = make(map[uuid.UUID][]ClientSecret)
	}
	for _, ex := range m.clients[c.RealmID] {
		if ex.ClientID == c.ClientID {
			return Client{}, ErrClientConflict
		}
	}
	now := time.Now().UTC()
	c.CreatedAt = now
	c.UpdatedAt = now
	m.clients[c.RealmID][c.ID] = c
	if initialSecretHash != "" {
		m.secrets[c.RealmID][c.ID] = []ClientSecret{{
			ID:          uuid.New(),
			RealmID:     c.RealmID,
			ClientRefID: c.ID,
			SecretHash:  initialSecretHash,
			CreatedAt:   now,
		}}
	}
	return c, nil
}

func (m *memClientRepo) GetByID(_ context.Context, realmID, id uuid.UUID) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][id]
	if !ok {
		return Client{}, ErrClientNotFound
	}
	return c, nil
}

func (m *memClientRepo) GetByClientID(_ context.Context, realmID uuid.UUID, clientID string) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.clients[realmID] {
		if c.ClientID == clientID {
			return c, nil
		}
	}
	return Client{}, ErrClientNotFound
}

func (m *memClientRepo) List(_ context.Context, realmID uuid.UUID, _, _ int) ([]Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Client, 0, len(m.clients[realmID]))
	for _, c := range m.clients[realmID] {
		out = append(out, c)
	}
	return out, nil
}

func (m *memClientRepo) Update(_ context.Context, realmID uuid.UUID, params UpdateParams, _ audit.Event) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][params.ID]
	if !ok {
		return Client{}, ErrClientNotFound
	}
	if c.Version != params.ExpectedVersion {
		return Client{}, ErrClientConflict
	}
	if params.Name != nil {
		c.Name = *params.Name
	}
	if params.Status != nil {
		c.Status = *params.Status
	}
	c.Version++
	m.clients[realmID][params.ID] = c
	return c, nil
}

func (m *memClientRepo) Disable(ctx context.Context, realmID, id uuid.UUID, expectedVersion int, ev audit.Event) (Client, error) {
	d := StatusDisabled
	return m.Update(ctx, realmID, UpdateParams{ID: id, ExpectedVersion: expectedVersion, Status: &d}, ev)
}

func (m *memClientRepo) Delete(_ context.Context, realmID, id uuid.UUID, expectedVersion int, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][id]
	if !ok {
		return ErrClientNotFound
	}
	if c.Version != expectedVersion {
		return ErrClientConflict
	}
	delete(m.clients[realmID], id)
	delete(m.secrets[realmID], id)
	return nil
}

func (m *memClientRepo) RotateSecret(_ context.Context, realmID, clientRefID uuid.UUID, newSecretHash, _ string, prevExpiresAt *time.Time, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	list := m.secrets[realmID][clientRefID]
	for i := range list {
		if list[i].RevokedAt == nil {
			if prevExpiresAt == nil {
				list[i].RevokedAt = &now
			} else {
				list[i].ExpiresAt = prevExpiresAt
			}
		}
	}
	list = append(list, ClientSecret{
		ID:          uuid.New(),
		RealmID:     realmID,
		ClientRefID: clientRefID,
		SecretHash:  newSecretHash,
		CreatedAt:   now,
	})
	m.secrets[realmID][clientRefID] = list
	return nil
}

func (m *memClientRepo) ListActiveSecretHashes(_ context.Context, realmID uuid.UUID, clientID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var refID uuid.UUID
	for _, c := range m.clients[realmID] {
		if c.ClientID == clientID && c.Status == StatusActive {
			refID = c.ID
		}
	}
	if refID == uuid.Nil {
		return nil, nil
	}
	now := time.Now().UTC()
	var hashes []string
	for _, s := range m.secrets[realmID][refID] {
		if s.RevokedAt == nil && (s.ExpiresAt == nil || now.Before(*s.ExpiresAt)) {
			hashes = append(hashes, s.SecretHash)
		}
	}
	return hashes, nil
}

func TestRedirectURIValidationAndReservedClaims(t *testing.T) {
	validURIs := []string{
		"https://app.example.com/callback",
		"http://localhost:3000/callback",
		"http://127.0.0.1:8080/cb",
		"http://[::1]:9000/cb",
	}
	for _, u := range validURIs {
		if err := ValidateRedirectURI(u); err != nil {
			t.Errorf("expected redirect URI %q valid, got %v", u, err)
		}
	}

	invalidURIs := []string{
		"",
		"https://app.example.com/*",
		"https://*.example.com/cb",
		"https://app.example.com/cb#frag",
		"http://app.example.com/cb",
		"javascript:alert(1)",
	}
	for _, u := range invalidURIs {
		if err := ValidateRedirectURI(u); err == nil {
			t.Errorf("expected redirect URI %q rejected", u)
		}
	}

	badSettings := DefaultSettings()
	badSettings.ClaimMappings = []ClaimMapping{{SourceAttribute: "role", TargetClaim: "sub", RequiredScope: "profile"}}
	if err := badSettings.Validate(); !errors.Is(err, ErrReservedClaim) {
		t.Fatalf("expected ErrReservedClaim, got %v", err)
	}
}

func TestClientSecretGenerationAndRotation(t *testing.T) {
	ctx := context.Background()
	svc := NewService(newMemClientRepo())
	realmID := uuid.New()

	res, err := svc.Create(ctx, realmID, nil, CreateParams{
		ClientID:     "my-web-app",
		Name:         "My Web App",
		ClientType:   TypeConfidential,
		RedirectURIs: []string{"https://app.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res.ClientSecret == "" {
		t.Fatal("expected generated secret for confidential client")
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", res.ClientSecret); err != nil {
		t.Fatalf("VerifySecret failed for valid secret: %v", err)
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", "wrong-secret"); err == nil {
		t.Fatal("expected VerifySecret failure for wrong secret")
	}

	// Rotate with grace period -> both old and new valid
	newSecret, err := svc.RotateSecret(ctx, realmID, nil, res.Client.ID, time.Hour)
	if err != nil {
		t.Fatalf("RotateSecret with grace: %v", err)
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", res.ClientSecret); err != nil {
		t.Fatalf("expected old secret still valid during grace period: %v", err)
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", newSecret); err != nil {
		t.Fatalf("expected new secret valid: %v", err)
	}

	// Immediate rotation (grace=0) revokes prior secrets
	newestSecret, err := svc.RotateSecret(ctx, realmID, nil, res.Client.ID, 0)
	if err != nil {
		t.Fatalf("RotateSecret immediate: %v", err)
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", newSecret); err == nil {
		t.Fatal("expected old secret revoked on immediate rotation")
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", newestSecret); err != nil {
		t.Fatalf("expected newest secret valid: %v", err)
	}
}
