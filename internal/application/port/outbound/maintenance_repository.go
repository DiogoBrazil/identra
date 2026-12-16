package outbound

import (
	"context"
	"time"
	"uuid"
)

// RetentionCutoffs are the instants before which dead rows are removed. A row qualifies when it
// expired, was revoked or was consumed before the cutoff of its kind.
type RetentionCutoffs struct {
	AuthRequests         time.Time // auth requests and their authorization codes
	AccessTokens         time.Time
	RefreshTokens        time.Time
	ActionTokens         time.Time
	UserSessions         time.Time
	AdminSessions        time.Time
	Notifications        time.Time // delivered or permanently failed outbox jobs
	ReplayNonces         time.Time
	DPoPNonces           time.Time
	IdempotentOperations time.Time
	RateLimitBuckets     time.Time
}

// MaintenanceRepository deletes rows that no longer serve any purpose, in bounded batches.
type MaintenanceRepository interface {
	// RealmIDs lists every realm, active or not: expired rows accumulate in disabled realms too.
	RealmIDs(ctx context.Context) ([]uuid.UUID, error)
	// PurgeRealm removes dead rows of one realm and returns how many were deleted.
	PurgeRealm(ctx context.Context, realmID uuid.UUID, cutoffs RetentionCutoffs, batchSize int) (int64, error)
	// PurgeGlobal removes dead rows that are not realm-scoped (admin sessions, outbox jobs).
	PurgeGlobal(ctx context.Context, cutoffs RetentionCutoffs, batchSize int) (int64, error)
}
