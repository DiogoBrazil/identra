package realm

import (
	"context"
	"errors"
	"slices"
	"testing"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type memRepo struct {
	outbound.RealmRepository
	realm   realmentity.Realm
	logo    *realmentity.Logo
	updates []outbound.RealmUpdateParams
}

func (m *memRepo) CreateWithKey(_ context.Context, r realmentity.Realm, _ keyentity.GeneratedSigningKey, _ auditentity.Event) (realmentity.Realm, error) {
	m.realm = r
	return r, nil
}

func (m *memRepo) Update(_ context.Context, p outbound.RealmUpdateParams) (realmentity.Realm, error) {
	if p.ExpectedVersion != m.realm.Version {
		return realmentity.Realm{}, realmentity.ErrRealmConflict
	}
	m.updates = append(m.updates, p)
	if p.Subtitle != nil {
		m.realm.Subtitle = *p.Subtitle
	}
	m.realm.Version++
	return m.realm, nil
}

func (m *memRepo) SetLogo(_ context.Context, id uuid.UUID, v int, logo realmentity.Logo) (realmentity.Realm, error) {
	if id != m.realm.ID {
		return realmentity.Realm{}, realmentity.ErrRealmNotFound
	}
	if v != m.realm.Version {
		return realmentity.Realm{}, realmentity.ErrRealmConflict
	}
	m.logo = &logo
	m.realm.Logo = &realmentity.LogoRef{SHA256: logo.SHA256}
	m.realm.Version++
	return m.realm, nil
}

func (m *memRepo) RemoveLogo(_ context.Context, _ uuid.UUID, v int) (realmentity.Realm, string, error) {
	if v != m.realm.Version {
		return realmentity.Realm{}, "", realmentity.ErrRealmConflict
	}
	if m.logo == nil {
		return realmentity.Realm{}, "", realmentity.ErrLogoNotFound
	}
	prev := m.logo.SHA256
	m.logo, m.realm.Logo = nil, nil
	m.realm.Version++
	return m.realm, prev, nil
}

type fakeKeys struct{ outbound.SigningKeyGenerator }

func (fakeKeys) GenerateES256Key(string) (*keyentity.GeneratedSigningKey, error) {
	return &keyentity.GeneratedSigningKey{KID: "kid-1", Algorithm: "ES256"}, nil
}

type recordingAudit struct {
	inbound.AuditUseCase
	events []auditentity.Event
}

func (a *recordingAudit) Record(_ context.Context, ev auditentity.Event) error {
	a.events = append(a.events, ev)
	return nil
}

type stubSanitizer struct {
	logo  realmentity.Logo
	err   error
	calls int
}

func (s *stubSanitizer) Sanitize([]byte) (realmentity.Logo, error) {
	s.calls++
	return s.logo, s.err
}

func newTestService(san *stubSanitizer) (*Service, *memRepo, *recordingAudit) {
	repo := &memRepo{realm: realmentity.Realm{ID: uuid.NewV7(), Slug: "acme", DisplayName: "Acme", Version: 1}}
	audit := &recordingAudit{}
	var opts []Option
	if san != nil {
		opts = append(opts, WithLogoSanitizer(san))
	}
	return NewService(repo, fakeKeys{}, nil, audit, nil, opts...), repo, audit
}

func TestCreateNormalizesSubtitle(t *testing.T) {
	svc, _, _ := newTestService(nil)
	rl, err := svc.Create(context.Background(), nil, inbound.CreateRealmParams{Slug: "acme", DisplayName: "Acme", Subtitle: "  Área   do cliente "})
	if err != nil || rl.Subtitle != "Área do cliente" {
		t.Fatalf("got %q, %v", rl.Subtitle, err)
	}
	if _, err := svc.Create(context.Background(), nil, inbound.CreateRealmParams{Slug: "acme2", DisplayName: "Acme", Subtitle: "a‮b"}); !errors.Is(err, realmentity.ErrInvalidSubtitle) {
		t.Fatalf("expected ErrInvalidSubtitle, got %v", err)
	}
}

func TestUpdateSubtitleNormalizesAndAuditsChangedFields(t *testing.T) {
	svc, repo, audit := newTestService(nil)
	sub := "  Portal\n do cliente "
	rl, err := svc.Update(context.Background(), auditentity.ActorAdministrator, nil, outbound.RealmUpdateParams{ID: repo.realm.ID, ExpectedVersion: 1, Subtitle: &sub})
	if err != nil || rl.Subtitle != "Portal do cliente" {
		t.Fatalf("got %q, %v", rl.Subtitle, err)
	}
	if len(audit.events) != 1 || audit.events[0].EventType != "realm.updated" {
		t.Fatalf("expected one realm.updated event, got %+v", audit.events)
	}
	if changed, _ := audit.events[0].Metadata["changed"].([]string); !slices.Equal(changed, []string{"subtitle"}) {
		t.Fatalf("changed = %v", audit.events[0].Metadata["changed"])
	}

	long := "123456789012345678901234567890123456789012345678901234567890X"
	if _, err := svc.Update(context.Background(), auditentity.ActorAdministrator, nil, outbound.RealmUpdateParams{ID: repo.realm.ID, ExpectedVersion: 2, Subtitle: &long}); !errors.Is(err, realmentity.ErrInvalidSubtitle) {
		t.Fatalf("expected ErrInvalidSubtitle, got %v", err)
	}
	if len(repo.updates) != 1 {
		t.Fatal("an invalid subtitle must not reach the repository")
	}
}

func TestSetLogoStoresSanitizedImageAndAudits(t *testing.T) {
	san := &stubSanitizer{logo: realmentity.Logo{ContentType: "image/png", Data: []byte("png"), SHA256: "abc", Width: 96, Height: 48}}
	svc, repo, audit := newTestService(san)
	actor := uuid.NewV7()

	rl, err := svc.SetLogo(context.Background(), auditentity.ActorAdministrator, &actor, repo.realm.ID, 1, []byte("raw upload"))
	if err != nil {
		t.Fatalf("SetLogo: %v", err)
	}
	if rl.Logo == nil || rl.Logo.SHA256 != "abc" || rl.Version != 2 || string(repo.logo.Data) != "png" {
		t.Fatalf("expected the sanitized logo to be stored, got %+v", rl)
	}
	ev := audit.events[len(audit.events)-1]
	if ev.EventType != "realm.logo.updated" || ev.Metadata["sha256"] != "abc" || ev.Metadata["width"] != 96 || *ev.ActorID != actor {
		t.Fatalf("unexpected audit event %+v", ev)
	}

	rl, err = svc.RemoveLogo(context.Background(), auditentity.ActorAdministrator, &actor, repo.realm.ID, rl.Version)
	if err != nil || rl.Logo != nil {
		t.Fatalf("RemoveLogo: %+v, %v", rl, err)
	}
	ev = audit.events[len(audit.events)-1]
	if ev.EventType != "realm.logo.removed" || ev.Metadata["sha256"] != "abc" {
		t.Fatalf("unexpected audit event %+v", ev)
	}
	if _, err := svc.RemoveLogo(context.Background(), auditentity.ActorAdministrator, &actor, repo.realm.ID, rl.Version); !errors.Is(err, realmentity.ErrLogoNotFound) {
		t.Fatalf("expected ErrLogoNotFound, got %v", err)
	}
}

func TestSetLogoRejectionsLeaveRealmUnchanged(t *testing.T) {
	san := &stubSanitizer{err: realmentity.ErrUnsupportedLogoFormat}
	svc, repo, audit := newTestService(san)
	if _, err := svc.SetLogo(context.Background(), auditentity.ActorAdministrator, nil, repo.realm.ID, 1, []byte("<svg/>")); !errors.Is(err, realmentity.ErrUnsupportedLogoFormat) {
		t.Fatalf("expected ErrUnsupportedLogoFormat, got %v", err)
	}
	if repo.logo != nil || repo.realm.Version != 1 || len(audit.events) != 0 {
		t.Fatal("a rejected logo must not be stored or audited as an update")
	}

	san.err = nil
	san.logo = realmentity.Logo{SHA256: "abc"}
	if _, err := svc.SetLogo(context.Background(), auditentity.ActorAdministrator, nil, repo.realm.ID, 9, []byte("x")); !errors.Is(err, realmentity.ErrRealmConflict) {
		t.Fatalf("expected ErrRealmConflict, got %v", err)
	}

	noSanitizer, _, _ := newTestService(nil)
	if _, err := noSanitizer.SetLogo(context.Background(), auditentity.ActorAdministrator, nil, repo.realm.ID, 1, []byte("x")); err == nil {
		t.Fatal("uploads must be refused without a sanitizer")
	}
}

func TestIsZeroSettingsRecognizesSelfDeletionEnabled(t *testing.T) {
	if !isZeroSettings(realmentity.Settings{}) {
		t.Fatal("zero Settings must be recognized as zero")
	}
	if isZeroSettings(realmentity.Settings{SelfDeletionEnabled: true}) {
		t.Fatal("Settings with SelfDeletionEnabled=true must not be treated as zero")
	}
}
