package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
)

// revokeSessionsTx terminates the selected active SSO sessions and, in the same transaction, every
// grant bound to them: client sessions, refresh token families and tokens, and issued access tokens.
func revokeSessionsTx(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, scope authentity.SessionScope) ([]uuid.UUID, []authentity.LogoutTarget, error) {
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
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (authentity.LogoutTarget, error) {
		t := authentity.LogoutTarget{UserID: scope.UserID}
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
