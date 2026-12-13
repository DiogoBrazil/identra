package oidc

import (
	"context"
	"net/http"
	"sync"
	"time"
	"uuid"

	"github.com/rs/cors"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// OriginPolicy is implemented by repositories that know the browser origins registered on a
// realm's clients. Without it, cross-origin calls to protocol endpoints are refused.
type OriginPolicy interface {
	RealmAllowsOrigin(ctx context.Context, realmID uuid.UUID, origin string) (bool, error)
}

const (
	originCacheTTL     = 30 * time.Second
	originCacheMaxSize = 10_000
)

// corsOptions replaces zitadel's default, which reflects every origin with credentials allowed.
// Discovery and JWKS are public metadata and stay open; every other endpoint answers only origins
// listed in allowed_origins of some client of the realm. Credentials are never allowed: tokens
// travel in headers and bodies, and no protocol endpoint needs the browser's cookies cross-site.
func corsOptions(repo RealmRepository) *cors.Options {
	policy, _ := repo.(OriginPolicy)
	cache := &originCache{entries: make(map[string]originCacheEntry)}
	return &cors.Options{
		AllowCredentials: false,
		AllowedHeaders:   []string{"Origin", "Accept", "Accept-Language", "Authorization", "Content-Type", "DPoP", "X-Requested-With"},
		AllowedMethods:   []string{http.MethodGet, http.MethodHead, http.MethodPost},
		ExposedHeaders:   []string{"Location", "Content-Length", "DPoP-Nonce", "WWW-Authenticate"},
		AllowOriginVaryRequestFunc: func(r *http.Request, origin string) (bool, []string) {
			switch r.URL.Path {
			case zoidc.DiscoveryEndpoint, "/jwks":
				return true, nil
			}
			rc, ok := oidcentity.RealmFromContext(r.Context())
			if !ok || policy == nil {
				return false, nil
			}
			return cache.allowed(r.Context(), policy, rc.ID, origin), nil
		},
	}
}

type originCacheEntry struct {
	allowed bool
	expires time.Time
}

// originCache keeps recent origin decisions so preflights do not hit the database each time. A
// change to a client's allowed_origins takes effect within originCacheTTL.
type originCache struct {
	mu      sync.Mutex
	entries map[string]originCacheEntry
}

func (c *originCache) allowed(ctx context.Context, policy OriginPolicy, realmID uuid.UUID, origin string) bool {
	key := realmID.String() + " " + origin
	now := time.Now()
	c.mu.Lock()
	entry, hit := c.entries[key]
	c.mu.Unlock()
	if hit && now.Before(entry.expires) {
		return entry.allowed
	}
	ok, err := policy.RealmAllowsOrigin(ctx, realmID, origin)
	if err != nil {
		return false // fail closed and do not cache a transient error
	}
	c.mu.Lock()
	if len(c.entries) >= originCacheMaxSize {
		c.entries = make(map[string]originCacheEntry)
	}
	c.entries[key] = originCacheEntry{allowed: ok, expires: now.Add(originCacheTTL)}
	c.mu.Unlock()
	return ok
}
