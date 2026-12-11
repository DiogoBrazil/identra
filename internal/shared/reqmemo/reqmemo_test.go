package reqmemo

import (
	"context"
	"errors"
	"testing"
)

func TestDoMemoizesOnlyWithinOptedInContext(t *testing.T) {
	calls := 0
	load := func() (int, error) { calls++; return calls, nil }

	plain := context.Background()
	_, _ = Do(plain, "k", load)
	_, _ = Do(plain, "k", load)
	if calls != 2 {
		t.Fatalf("without With every lookup must run, got %d calls", calls)
	}

	ctx := With(context.Background())
	first, _ := Do(ctx, "k", load)
	second, _ := Do(ctx, "k", load)
	if first != second || calls != 3 {
		t.Fatalf("memoized lookup ran again: first=%d second=%d calls=%d", first, second, calls)
	}

	failing := 0
	fail := func() (int, error) { failing++; return 0, errors.New("boom") }
	_, _ = Do(ctx, "f", fail)
	_, _ = Do(ctx, "f", fail)
	if failing != 2 {
		t.Fatalf("errors must not be memoized, got %d calls", failing)
	}
}
