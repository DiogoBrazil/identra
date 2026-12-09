package ratelimit

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMultiDimRateLimiterIsolationAndWindowReset(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rl := NewMultiDimRateLimiter(
		RateLimitRule{MaxAttempts: 10, Window: time.Minute},
		RateLimitRule{MaxAttempts: 5, Window: time.Minute},
		RateLimitRule{MaxAttempts: 2, Window: time.Minute},
	)
	rl.now = func() time.Time { return now }

	realmA := uuid.New()
	realmB := uuid.New()

	// Account limit (2) triggers for alice@example.com on realmA
	if !rl.AllowAttempt(realmA, "10.0.0.1", "alice@example.com") {
		t.Fatal("attempt 1 should be allowed")
	}
	if !rl.AllowAttempt(realmA, "10.0.0.2", "alice@example.com") {
		t.Fatal("attempt 2 should be allowed")
	}
	if rl.AllowAttempt(realmA, "10.0.0.3", "alice@example.com") {
		t.Fatal("attempt 3 for same account in realmA should be rate limited")
	}

	// Unrelated account and separate realm remain unaffected
	if !rl.AllowAttempt(realmA, "10.0.0.3", "bob@example.com") {
		t.Fatal("unrelated account bob should not be blocked")
	}
	if !rl.AllowAttempt(realmB, "10.0.0.3", "alice@example.com") {
		t.Fatal("same account identifier in realmB should be isolated")
	}

	// Advancing past window restores allowance
	now = now.Add(61 * time.Second)
	if !rl.AllowAttempt(realmA, "10.0.0.3", "alice@example.com") {
		t.Fatal("expected allowance restored after sliding window expiration")
	}
}
