package ratelimit

import (
	"strconv"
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

func TestMultiDimRateLimiterStaysBoundedUnderAFloodOfLiveBuckets(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rl := NewMultiDimRateLimiter(RateLimitRule{}, RateLimitRule{}, RateLimitRule{})
	rl.now = func() time.Time { return now }
	rl.maxBuckets = 100
	realm := uuid.New()

	// Every identifier is new and every bucket is still inside its window, so none is expired.
	for i := range 1000 {
		now = now.Add(time.Millisecond)
		rl.AllowAttempt(realm, "", "user-"+strconv.Itoa(i))
	}
	if n := len(rl.buckets); n > rl.maxBuckets+1 {
		t.Fatalf("live buckets must stay near the cap of %d, got %d", rl.maxBuckets, n)
	}
	// The most recent identifier keeps its budget state.
	for range 7 {
		rl.AllowAttempt(realm, "", "user-999")
	}
	if rl.AllowAttempt(realm, "", "user-999") {
		t.Fatal("the most recently seen bucket must not be evicted")
	}
}
