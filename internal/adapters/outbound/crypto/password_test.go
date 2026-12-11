package crypto

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestPasswordHasherPHCAndNeedsRehash(t *testing.T) {
	ctx := context.Background()
	lowParams := Argon2Params{MemoryKiB: 16384, Time: 1, Threads: 1, KeyLen: 32}
	h1 := NewPasswordHasher(lowParams, 2)

	hash, err := h1.Hash(ctx, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=16384,t=1,p=1$") {
		t.Fatalf("unexpected PHC format: %s", hash)
	}

	ok, err := h1.Verify(ctx, "correct-horse-battery-staple", hash)
	if err != nil || !ok {
		t.Fatalf("expected password verification success, ok=%v err=%v", ok, err)
	}

	okWrong, err := h1.Verify(ctx, "wrong-password", hash)
	if err != nil || okWrong {
		t.Fatalf("expected wrong password rejection, ok=%v err=%v", okWrong, err)
	}

	if h1.NeedsRehash(hash) {
		t.Fatal("did not expect NeedsRehash with identical params")
	}

	h2 := NewPasswordHasher(Argon2Params{MemoryKiB: 32768, Time: 2, Threads: 1, KeyLen: 32}, 2)
	if !h2.NeedsRehash(hash) {
		t.Fatal("expected NeedsRehash when cost parameters increased")
	}

	if _, err := h1.Hash(ctx, strings.Repeat("a", MaxPasswordBytes+1)); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong, got %v", err)
	}

	h1.VerifyDummy(ctx, "nonexistent-user-password")
}

func TestPasswordHasherConcurrencyAndCanceledContext(t *testing.T) {
	h := NewPasswordHasher(Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 1)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.Hash(context.Background(), "long-enough-test-password")
			if err != nil {
				t.Errorf("concurrent hash failed: %v", err)
			}
		}()
	}
	wg.Wait()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Hash(canceled, "long-enough-test-password"); err == nil {
		t.Fatal("expected canceled context error")
	}
}
