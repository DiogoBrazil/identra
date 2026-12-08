package auth

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LogoutTarget is a client that took part in a terminated SSO session and registered an
// OpenID Connect Back-Channel Logout endpoint.
type LogoutTarget struct {
	ClientID  string
	URI       string
	SessionID uuid.UUID
	UserID    uuid.UUID
}

// LogoutNotifier delivers back-channel logout tokens once session termination has committed.
type LogoutNotifier interface {
	NotifyLogout(ctx context.Context, realmID uuid.UUID, realmSlug string, targets []LogoutTarget)
}

// SessionScope selects the SSO sessions of one user that RevokeSessionsTx terminates.
type SessionScope struct {
	UserID uuid.UUID
	// SessionIDs limits termination to these sessions. Empty means every session of the user.
	SessionIDs []uuid.UUID
	// ExceptID keeps one session alive (the caller's own, after a password change).
	ExceptID *uuid.UUID
}

// RevokeSessionsTx terminates the selected active SSO sessions and, in the same transaction, every
// grant bound to them: client sessions, refresh token families and tokens, and issued access tokens
// (JWT and opaque). Online checks (introspection, userinfo, refresh) fail immediately afterwards;
// JWT access tokens validated locally by resource servers expire on their own short TTL.
// It returns the terminated session IDs and the back-channel logout targets to notify after commit.
func RevokeSessionsTx(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, scope SessionScope) ([]uuid.UUID, []LogoutTarget, error) {
	if scope.UserID == uuid.Nil {
		return nil, nil, fmt.Errorf("revoke sessions: user is required")
	}
	limit := len(scope.SessionIDs) > 0
	ids := scope.SessionIDs
	if ids == nil {
		ids = []uuid.UUID{}
	}
	except := uuid.Nil
	if scope.ExceptID != nil {
		except = *scope.ExceptID
	}

	rows, err := tx.Query(ctx, `
		UPDATE user_sessions SET revoked_at = clock_timestamp()
		WHERE realm_id = $1 AND user_id = $2 AND revoked_at IS NULL
		  AND (NOT $3 OR id = ANY($4)) AND id <> $5
		RETURNING id`, realmID, scope.UserID, limit, ids, except)
	if err != nil {
		return nil, nil, fmt.Errorf("revoke user sessions: %w", err)
	}
	revoked, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, nil, fmt.Errorf("revoke user sessions: %w", err)
	}
	if len(revoked) == 0 {
		return nil, nil, nil
	}

	rows, err = tx.Query(ctx, `
		SELECT DISTINCT c.client_id, c.backchannel_logout_uri, cs.user_session_id
		FROM client_sessions cs
		JOIN clients c ON c.realm_id = cs.realm_id AND c.id = cs.client_ref_id
		WHERE cs.realm_id = $1 AND cs.user_session_id = ANY($2) AND cs.logged_out_at IS NULL
		  AND c.status = 'active' AND c.backchannel_logout_uri <> ''`, realmID, revoked)
	if err != nil {
		return nil, nil, fmt.Errorf("list logout targets: %w", err)
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (LogoutTarget, error) {
		t := LogoutTarget{UserID: scope.UserID}
		err := row.Scan(&t.ClientID, &t.URI, &t.SessionID)
		return t, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("list logout targets: %w", err)
	}

	for _, stmt := range []string{
		`UPDATE client_sessions SET logged_out_at = clock_timestamp()
		 WHERE realm_id = $1 AND user_session_id = ANY($2) AND logged_out_at IS NULL`,
		`UPDATE refresh_token_families SET revoked_at = clock_timestamp()
		 WHERE realm_id = $1 AND user_session_id = ANY($2) AND revoked_at IS NULL`,
		`UPDATE refresh_tokens SET revoked_at = clock_timestamp()
		 WHERE realm_id = $1 AND user_session_id = ANY($2) AND revoked_at IS NULL`,
		`UPDATE issued_access_tokens SET revoked_at = clock_timestamp()
		 WHERE realm_id = $1 AND user_session_id = ANY($2) AND revoked_at IS NULL`,
	} {
		if _, err := tx.Exec(ctx, stmt, realmID, revoked); err != nil {
			return nil, nil, fmt.Errorf("revoke session grants: %w", err)
		}
	}
	return revoked, targets, nil
}

// ClearSessionCookies expires the realm-scoped SSO session and CSRF cookies.
func ClearSessionCookies(w http.ResponseWriter, slug string, secure bool) {
	path := "/realms/" + slug
	for _, name := range []string{UserSessionCookieName, AuthCSRFCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     path,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})
	}
}

// HashSessionToken returns the lookup hash stored for a raw SSO session cookie value.
func HashSessionToken(raw string) []byte {
	return hashBytes(raw)
}
