package maintenance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

type recordingRepo struct {
	realms  []uuid.UUID
	failOn  uuid.UUID
	purged  []uuid.UUID
	cutoffs outbound.RetentionCutoffs
	global  bool
}

func (r *recordingRepo) RealmIDs(context.Context) ([]uuid.UUID, error) { return r.realms, nil }

func (r *recordingRepo) PurgeRealm(_ context.Context, id uuid.UUID, c outbound.RetentionCutoffs, batch int) (int64, error) {
	if batch != 1000 {
		return 0, errors.New("unexpected batch size")
	}
	r.cutoffs = c
	if id == r.failOn {
		return 0, errors.New("boom")
	}
	r.purged = append(r.purged, id)
	return 2, nil
}

func (r *recordingRepo) PurgeGlobal(_ context.Context, _ outbound.RetentionCutoffs, _ int) (int64, error) {
	r.global = true
	return 1, nil
}

func TestRunOncePurgesEveryRealmAndKeepsGoingAfterAFailure(t *testing.T) {
	bad, good := uuid.New(), uuid.New()
	repo := &recordingRepo{realms: []uuid.UUID{bad, good}, failOn: bad}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	svc := NewService(repo)
	svc.now = func() time.Time { return now }

	deleted, err := svc.RunOnce(context.Background())
	if err == nil {
		t.Fatal("a realm failure must be reported")
	}
	if deleted != 3 || len(repo.purged) != 1 || repo.purged[0] != good || !repo.global {
		t.Fatalf("other realms and global data must still be purged: deleted=%d purged=%v global=%v", deleted, repo.purged, repo.global)
	}
	c := repo.cutoffs
	if !c.AccessTokens.Equal(now.Add(-time.Hour)) || !c.RefreshTokens.Equal(now.Add(-7*24*time.Hour)) || !c.UserSessions.Equal(now.Add(-7*24*time.Hour)) {
		t.Fatalf("unexpected retention cutoffs: %+v", c)
	}
}
