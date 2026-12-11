package oidc

import (
	"context"

	"github.com/google/uuid"
)

// RealmContext identifies the resolved realm for the active OIDC request.
type RealmContext struct {
	ID     uuid.UUID
	Slug   string
	Issuer string
}

type realmCtxKey struct{}

// WithRealmContext attaches RealmContext to ctx.
func WithRealmContext(ctx context.Context, rc RealmContext) context.Context {
	return context.WithValue(ctx, realmCtxKey{}, rc)
}

// RealmFromContext retrieves RealmContext from ctx.
func RealmFromContext(ctx context.Context) (RealmContext, bool) {
	rc, ok := ctx.Value(realmCtxKey{}).(RealmContext)
	return rc, ok
}

// LogoutCookieState carries the browser SSO session cookie into RP-initiated logout
// and reports back whether the HTTP response should clear the SSO cookies.
type LogoutCookieState struct {
	RawSessionCookie string
	ClearCookie      bool
}

type logoutStateKey struct{}

// WithLogoutCookieState attaches LogoutCookieState to ctx.
func WithLogoutCookieState(ctx context.Context, st *LogoutCookieState) context.Context {
	return context.WithValue(ctx, logoutStateKey{}, st)
}

// LogoutCookieStateFromContext retrieves LogoutCookieState from ctx, if present.
func LogoutCookieStateFromContext(ctx context.Context) (*LogoutCookieState, bool) {
	st, ok := ctx.Value(logoutStateKey{}).(*LogoutCookieState)
	return st, ok && st != nil
}

// ManagementAPIPath is the path, under a realm issuer, of the realm management API.
const ManagementAPIPath = "/api/v1"

// ManagementAudience is the audience of service account tokens: the management API base URL of
// the realm. A resource server never lists it, so such a token is useless anywhere else.
func ManagementAudience(issuer string) string {
	return issuer + ManagementAPIPath
}
