// Package maintenance removes data that has outlived every purpose: expired or revoked grants,
// sessions, action tokens and delivered notifications.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

const batchSize = 1000

// Retention windows. Each keeps a dead row for a while after it stopped working, so audits and
// support can still see recent history and no in-flight request races the delete.
const (
	authRequestRetention  = time.Hour
	accessTokenRetention  = time.Hour
	refreshTokenRetention = 7 * 24 * time.Hour
	actionTokenRetention  = 24 * time.Hour
	userSessionRetention  = 7 * 24 * time.Hour
	adminSessionRetention = 24 * time.Hour
	notificationRetention = 7 * 24 * time.Hour
	replayNonceRetention  = 5 * time.Minute
	dpopNonceRetention    = 5 * time.Minute
	idempotencyRetention  = 24 * time.Hour
	rateLimitRetention    = 5 * time.Minute
)

// Logger is the subset of *slog.Logger the janitor uses.
type Logger interface {
	Info(msg string, args ...any)
	Error(msg string, args ...any)
}

// Service is the retention janitor.
type Service struct {
	repo outbound.MaintenanceRepository
	now  func() time.Time
}

// NewService creates the janitor.
func NewService(repo outbound.MaintenanceRepository) *Service {
	return &Service{repo: repo, now: func() time.Time { return time.Now().UTC() }}
}

func (s *Service) cutoffs() outbound.RetentionCutoffs {
	now := s.now()
	return outbound.RetentionCutoffs{
		AuthRequests:         now.Add(-authRequestRetention),
		AccessTokens:         now.Add(-accessTokenRetention),
		RefreshTokens:        now.Add(-refreshTokenRetention),
		ActionTokens:         now.Add(-actionTokenRetention),
		UserSessions:         now.Add(-userSessionRetention),
		AdminSessions:        now.Add(-adminSessionRetention),
		Notifications:        now.Add(-notificationRetention),
		ReplayNonces:         now.Add(-replayNonceRetention),
		DPoPNonces:           now.Add(-dpopNonceRetention),
		IdempotentOperations: now.Add(-idempotencyRetention),
		RateLimitBuckets:     now.Add(-rateLimitRetention),
	}
}

// RunOnce makes one pass over every realm and the global tables. A failing realm does not stop the
// others; all failures are returned together.
func (s *Service) RunOnce(ctx context.Context) (int64, error) {
	cutoffs := s.cutoffs()
	realmIDs, err := s.repo.RealmIDs(ctx)
	if err != nil {
		return 0, fmt.Errorf("list realms: %w", err)
	}
	var total int64
	var errs []error
	for _, id := range realmIDs {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		n, err := s.repo.PurgeRealm(ctx, id, cutoffs, batchSize)
		total += n
		if err != nil {
			errs = append(errs, fmt.Errorf("realm %s: %w", id, err))
		}
	}
	n, err := s.repo.PurgeGlobal(ctx, cutoffs, batchSize)
	total += n
	if err != nil {
		errs = append(errs, fmt.Errorf("global: %w", err))
	}
	return total, errors.Join(errs...)
}

// Run purges once at start and then every interval until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration, logger Logger) {
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	pass := func() {
		n, err := s.RunOnce(ctx)
		if logger == nil || ctx.Err() != nil {
			return
		}
		if err != nil {
			logger.Error("retention cleanup failed", "deleted", n, "error", err)
		} else if n > 0 {
			logger.Info("retention cleanup removed expired rows", "deleted", n)
		}
	}
	pass()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass()
		}
	}
}
