package client

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type memClientRepo struct {
	mu      sync.Mutex
	clients map[uuid.UUID]map[uuid.UUID]cliententity.Client
	secrets map[uuid.UUID]map[uuid.UUID][]cliententity.ClientSecret
}

func newMemClientRepo() *memClientRepo {
	return &memClientRepo{
		clients: make(map[uuid.UUID]map[uuid.UUID]cliententity.Client),
		secrets: make(map[uuid.UUID]map[uuid.UUID][]cliententity.ClientSecret),
	}
}

func (m *memClientRepo) Create(_ context.Context, c cliententity.Client, initialSecretHash string) (cliententity.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clients[c.RealmID] == nil {
		m.clients[c.RealmID] = make(map[uuid.UUID]cliententity.Client)
		m.secrets[c.RealmID] = make(map[uuid.UUID][]cliententity.ClientSecret)
	}
	for _, ex := range m.clients[c.RealmID] {
		if ex.ClientID == c.ClientID {
			return cliententity.Client{}, cliententity.ErrClientConflict
		}
	}
	now := time.Now().UTC()
	c.CreatedAt = now
	c.UpdatedAt = now
	m.clients[c.RealmID][c.ID] = c
	if initialSecretHash != "" {
		m.secrets[c.RealmID][c.ID] = []cliententity.ClientSecret{{
			ID:          uuid.New(),
			RealmID:     c.RealmID,
			ClientRefID: c.ID,
			SecretHash:  initialSecretHash,
			CreatedAt:   now,
		}}
	}
	return c, nil
}

func (m *memClientRepo) GetByID(_ context.Context, realmID, id uuid.UUID) (cliententity.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][id]
	if !ok {
		return cliententity.Client{}, cliententity.ErrClientNotFound
	}
	return c, nil
}

func (m *memClientRepo) GetByClientID(_ context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.clients[realmID] {
		if c.ClientID == clientID {
			return c, nil
		}
	}
	return cliententity.Client{}, cliententity.ErrClientNotFound
}

func (m *memClientRepo) List(_ context.Context, realmID uuid.UUID, _, _ int) ([]cliententity.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]cliententity.Client, 0, len(m.clients[realmID]))
	for _, c := range m.clients[realmID] {
		out = append(out, c)
	}
	return out, nil
}

func (m *memClientRepo) Update(_ context.Context, realmID uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][params.ID]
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
	m.clients[realmID][params.ID] = c
	return c, nil
}

func (m *memClientRepo) Disable(ctx context.Context, realmID, id uuid.UUID, expectedVersion int) (cliententity.Client, error) {
	d := cliententity.StatusDisabled
	return m.Update(ctx, realmID, outbound.ClientUpdateParams{ID: id, ExpectedVersion: expectedVersion, Status: &d})
}

func (m *memClientRepo) Delete(_ context.Context, realmID, id uuid.UUID, expectedVersion int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][id]
	if !ok {
		return cliententity.ErrClientNotFound
	}
	if c.Version != expectedVersion {
		return cliententity.ErrClientConflict
	}
	delete(m.clients[realmID], id)
	delete(m.secrets[realmID], id)
	return nil
}

func (m *memClientRepo) RotateSecret(_ context.Context, realmID, clientRefID uuid.UUID, newSecretHash, _ string, prevExpiresAt *time.Time) error {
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
	list = append(list, cliententity.ClientSecret{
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
		if c.ClientID == clientID && c.Status == cliententity.StatusActive {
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

func TestClientSecretGenerationAndRotation(t *testing.T) {
	ctx := context.Background()
	svc := NewService(newMemClientRepo(), &fakes.TxManager{}, nil)
	realmID := uuid.New()

	res, err := svc.Create(ctx, realmID, nil, inbound.CreateClientParams{
		ClientID:     "my-web-app",
		Name:         "My Web App",
		ClientType:   cliententity.TypeConfidential,
		RedirectURIs: []string{"https://app.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res.PlainSecret == "" {
		t.Fatal("expected generated secret for confidential client")
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", res.PlainSecret); err != nil {
		t.Fatalf("VerifySecret failed for valid secret: %v", err)
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", "wrong-secret"); err == nil {
		t.Fatal("expected VerifySecret failure for wrong secret")
	}

	newSecret, err := svc.RotateSecret(ctx, realmID, nil, res.Client.ID, time.Hour)
	if err != nil {
		t.Fatalf("RotateSecret with grace: %v", err)
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", res.PlainSecret); err != nil {
		t.Fatalf("expected old secret still valid during grace period: %v", err)
	}
	if err := svc.VerifySecret(ctx, realmID, "my-web-app", newSecret); err != nil {
		t.Fatalf("expected new secret valid: %v", err)
	}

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

func TestClaimMappingScopesMustBeAllowedByClient(t *testing.T) {
	svc := NewService(newMemClientRepo(), &fakes.TxManager{}, nil)
	ctx := context.Background()
	realmID := uuid.New()
	settings := cliententity.DefaultSettings()
	settings.ClaimMappings = []cliententity.ClaimMapping{{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org"}}
	_, err := svc.Create(ctx, realmID, nil, inbound.CreateClientParams{
		ClientID: "scoped-app", Name: "Scoped", ClientType: cliententity.TypePublic,
		RedirectURIs: []string{"https://app.example.test/cb"}, AllowedScopes: []string{"openid", "profile"}, Settings: &settings,
	})
	if !errors.Is(err, cliententity.ErrInvalidClientConfig) {
		t.Fatalf("expected mapping scope outside allowed scopes to be rejected, got %v", err)
	}
	res, err := svc.Create(ctx, realmID, nil, inbound.CreateClientParams{
		ClientID: "scoped-app", Name: "Scoped", ClientType: cliententity.TypePublic,
		RedirectURIs: []string{"https://app.example.test/cb"}, AllowedScopes: []string{"openid", "org"}, Settings: &settings,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Update(ctx, realmID, nil, outbound.ClientUpdateParams{ID: res.Client.ID, ExpectedVersion: res.Client.Version, AllowedScopes: []string{"openid"}}); !errors.Is(err, cliententity.ErrInvalidClientConfig) {
		t.Fatalf("removing a scope still required by a mapping must fail, got %v", err)
	}
}
