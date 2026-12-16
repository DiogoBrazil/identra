package management

import (
	"context"
	"net/http"
	"testing"
	"time"
	"uuid"

	"golang.org/x/time/rate"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

type fakePerClientLimiter struct {
	limiters map[string]*rate.Limiter
	err      error
}

func (f *fakePerClientLimiter) Allow(_ context.Context, policy outbound.RateLimitPolicy, _ uuid.UUID, subjects ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	if f.err != nil {
		return outbound.RateLimitDecision{}, f.err
	}
	for _, s := range subjects {
		if s.Dimension == outbound.DimClient {
			k := string(policy) + ":" + s.Key
			lim, ok := f.limiters[k]
			if !ok {
				lim = rate.NewLimiter(rate.Limit(1.0/60.0), 2)
				f.limiters[k] = lim
			}
			if !lim.Allow() {
				return outbound.RateLimitDecision{Allowed: false, RetryAfter: 30 * time.Second, Dimension: outbound.DimClient}, nil
			}
		}
	}
	return outbound.RateLimitDecision{Allowed: true}, nil
}

func (f *fakePerClientLimiter) Refund(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) error {
	return nil
}

func TestRegression_ManagementAPI_ClientIsolationAndStoreUnavailable503(t *testing.T) {
	perms := []string{cliententity.PermissionUsersRead, cliententity.PermissionUsersWrite}
	h := newHarness(perms, perms...)
	// Register HTTP signature key for the second service account ("svc2") sharing the exact same NAT IP.
	h.secStore.RegisterKey(h.realmID, h.otherSvc.ClientID, h.otherSvc.ID, cliententity.KeyPurposeHTTPSignature, "h1", &h.httpPriv.PublicKey)

	lim := &fakePerClientLimiter{limiters: make(map[string]*rate.Limiter)}
	h.h.deps.Limiter = lim

	// Client A ("svc") exhausts its per-client mgmt.read budget (2).
	for i := range 2 {
		if rec := h.do(http.MethodGet, "/api/v1/users", "token-svc", ""); rec.Code != http.StatusOK {
			t.Fatalf("client A req %d: expected 200, got %d", i+1, rec.Code)
		}
	}
	recBlocked := h.do(http.MethodGet, "/api/v1/users", "token-svc", "")
	if recBlocked.Code != http.StatusTooManyRequests || recBlocked.Header().Get("Retry-After") != "30" {
		t.Fatalf("client A req 3: expected 429 Retry-After=30, got %d %q", recBlocked.Code, recBlocked.Header().Get("Retry-After"))
	}

	// Client B ("svc2") from the SAME NAT IP and realm is completely unaffected!
	if recB := h.do(http.MethodGet, "/api/v1/users", "token-svc2", ""); recB.Code != http.StatusOK {
		t.Fatalf("client B on same NAT IP must not be blocked by client A, got %d %s", recB.Code, recB.Body.String())
	}

	// Store error returns HTTP 503 (distinct from 429).
	lim.err = outbound.ErrRateLimitUnavailable
	if rec503 := h.do(http.MethodGet, "/api/v1/users", "token-svc2", ""); rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on store error, got %d", rec503.Code)
	}
}
