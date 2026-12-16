package ratelimit

import (
	"context"
	"log/slog"
	"math"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

var _ outbound.RateLimiter = (*HybridLimiter)(nil)

// HybridOptions configures HybridLimiter construction.
type HybridOptions struct {
	Enabled  bool
	Catalog  Catalog
	Memory   *MemoryLimiter
	Postgres *PostgresLimiter // optional; when nil, ScopeGlobal policies fall back to Memory (dev/single-instance)
	Observer Observer
	Logger   *slog.Logger
}

// HybridLimiter routes each policy to either MemoryLimiter (ScopeLocal) or PostgresLimiter
// (ScopeGlobal, fail-closed on DB outage), emitting structured logs and low-cardinality telemetry.
type HybridLimiter struct {
	enabled  bool
	catalog  Catalog
	memory   *MemoryLimiter
	postgres *PostgresLimiter
	observer Observer
	logger   *slog.Logger
}

// NewHybridLimiter creates a HybridLimiter coordinating local and shared stores.
func NewHybridLimiter(opts HybridOptions) (*HybridLimiter, error) {
	cat := opts.Catalog
	if len(cat.Policies) == 0 {
		cat = DefaultCatalog()
	}
	if err := cat.Validate(); err != nil {
		return nil, err
	}
	mem := opts.Memory
	if mem == nil {
		var err error
		mem, err = NewMemoryLimiter(MemoryOptions{Catalog: cat, Observer: opts.Observer})
		if err != nil {
			return nil, err
		}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &HybridLimiter{
		enabled:  opts.Enabled,
		catalog:  cat.Clone(),
		memory:   mem,
		postgres: opts.Postgres,
		observer: opts.Observer,
		logger:   logger,
	}, nil
}

// StartJanitor starts the background idle-bucket janitor for the in-memory limiter.
func (h *HybridLimiter) StartJanitor(ctx context.Context, interval time.Duration) {
	if h == nil || h.memory == nil {
		return
	}
	h.memory.StartJanitor(ctx, interval)
}

func (h *HybridLimiter) storeFor(policy outbound.RateLimitPolicy) (outbound.RateLimiter, string) {
	spec, ok := h.catalog.Policies[policy]
	if ok && spec.Scope == ScopeGlobal && h.postgres != nil {
		return h.postgres, "postgres"
	}
	return h.memory, "memory"
}

// Allow evaluates and consumes 1 token across subjects for policy.
func (h *HybridLimiter) Allow(ctx context.Context, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	if h == nil || !h.enabled {
		return outbound.RateLimitDecision{Allowed: true}, nil
	}
	store, storeName := h.storeFor(policy)
	start := time.Now()
	dec, err := store.Allow(ctx, policy, realmID, subjects...)
	dur := time.Since(start)

	if err != nil {
		if h.logger != nil {
			h.logger.ErrorContext(ctx, "rate_limit_store_unavailable",
				"policy", string(policy),
				"store", storeName,
				"realm_id", realmID.String(),
				"client_ip", correlation.ClientIP(ctx),
				"error", err,
			)
		}
		return outbound.RateLimitDecision{}, err
	}

	if h.observer != nil {
		h.observer.ObserveDecision(policy, dec.Allowed, dec.Dimension, storeName, dur)
	}
	if !dec.Allowed && h.logger != nil {
		retrySec := max(int(math.Ceil(dec.RetryAfter.Seconds())), 1)
		h.logger.WarnContext(ctx, "rate_limit_exceeded",
			"policy", string(policy),
			"dimension", dec.Dimension,
			"store", storeName,
			"realm_id", realmID.String(),
			"client_ip", correlation.ClientIP(ctx),
			"retry_after_s", retrySec,
		)
	}
	return dec, nil
}

// Refund restores up to 1 token to each subject. Errors are logged and returned to the caller.
func (h *HybridLimiter) Refund(ctx context.Context, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) error {
	if h == nil || !h.enabled {
		return nil
	}
	store, storeName := h.storeFor(policy)
	if err := store.Refund(ctx, policy, realmID, subjects...); err != nil {
		if h.logger != nil {
			h.logger.WarnContext(ctx, "rate_limit_refund_failed",
				"policy", string(policy),
				"store", storeName,
				"realm_id", realmID.String(),
				"error", err,
			)
		}
		return err
	}
	return nil
}
