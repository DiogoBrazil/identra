package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.EmailChangeRepository = (*EmailChangeRepository)(nil)

// EmailChangeRepository implements outbound.EmailChangeRepository over PostgreSQL with fail-closed RLS.
type EmailChangeRepository struct {
	pool *pgxpool.Pool
}

// NewEmailChangeRepository creates a PostgreSQL-backed e-mail change repository.
func NewEmailChangeRepository(pool *pgxpool.Pool) *EmailChangeRepository {
	return &EmailChangeRepository{pool: pool}
}

const emailChangeColumns = `id, realm_id, user_id, attribute_id, attribute_name,
	old_email, new_email, new_email_normalized, requested_session_id,
	status, expires_at, last_sent_at, created_at,
	requires_current_confirmation, new_confirmed_at, current_confirmed_at`

func scanEmailChangeRequest(row pgx.Row, out *authentity.EmailChangeRequest) error {
	return row.Scan(
		&out.ID,
		&out.RealmID,
		&out.UserID,
		&out.AttributeID,
		&out.AttributeName,
		&out.OldEmail,
		&out.NewEmail,
		&out.NewEmailNormalized,
		&out.RequestedSessionID,
		&out.Status,
		&out.ExpiresAt,
		&out.LastSentAt,
		&out.CreatedAt,
		&out.RequiresCurrentConfirmation,
		&out.NewConfirmedAt,
		&out.CurrentConfirmedAt,
	)
}

// lockUserTx locks one user row. Every flow that touches the credentials, e-mail change requests,
// action tokens or sessions of a user takes this lock first and then follows the order
// users, user_credentials, email_change_requests, action_tokens, user_sessions, so that concurrent
// flows of the same user wait for each other instead of deadlocking. FOR NO KEY UPDATE does not block
// the foreign-key checks of inserts that reference the user.
func lockUserTx(ctx context.Context, tx pgx.Tx, realmID, userID uuid.UUID) (bool, []byte, error) {
	var enabled bool
	var rawAttrs []byte
	err := tx.QueryRow(ctx, `
		SELECT enabled, attributes FROM users WHERE realm_id = $1 AND id = $2 FOR NO KEY UPDATE
	`, realmID, userID).Scan(&enabled, &rawAttrs)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil, identityentity.ErrUserNotFound
	}
	return enabled, rawAttrs, err
}

// cancelPendingEmailChangeTx cancels the user's pending e-mail change and retires its tokens. The
// caller holds the user lock (see lockUserTx).
func cancelPendingEmailChangeTx(ctx context.Context, tx pgx.Tx, realmID, userID uuid.UUID, reason string) (bool, error) {
	tag, err := tx.Exec(ctx, `
		UPDATE email_change_requests
		SET status = 'cancelled', cancel_reason = $3, cancelled_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE realm_id = $1 AND user_id = $2 AND status = 'pending'
	`, realmID, userID, reason)
	if err != nil {
		return false, fmt.Errorf("cancel pending email change: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	return true, retireEmailChangeTokensTx(ctx, tx, realmID, userID)
}

func retireEmailChangeTokensTx(ctx context.Context, tx pgx.Tx, realmID, userID uuid.UUID) error {
	if _, err := tx.Exec(ctx, `
		UPDATE action_tokens SET consumed_at = clock_timestamp()
		WHERE realm_id = $1 AND user_id = $2 AND purpose IN ($3, $4, $5) AND consumed_at IS NULL
	`, realmID, userID, authentity.PurposeEmailChange, authentity.PurposeEmailChangeApprove, authentity.PurposeEmailChangeCancel); err != nil {
		return fmt.Errorf("retire email change tokens: %w", err)
	}
	return nil
}

func insertEmailChangeTokenTx(ctx context.Context, tx pgx.Tx, req authentity.EmailChangeRequest, purpose string, tokenHash []byte, expiresAt time.Time) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO action_tokens (realm_id, user_id, purpose, target_attribute_id, target_value, token_hash, expires_at, request_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, req.RealmID, req.UserID, purpose, req.AttributeID, emailChangeTokenTarget(req, purpose), tokenHash, expiresAt, req.ID); err != nil {
		return fmt.Errorf("insert %s token: %w", purpose, err)
	}
	return nil
}

// emailChangeTokenTarget is the address a token of this purpose was mailed to.
func emailChangeTokenTarget(req authentity.EmailChangeRequest, purpose string) string {
	if purpose == authentity.PurposeEmailChange {
		return req.NewEmailNormalized
	}
	return strings.ToLower(strings.TrimSpace(req.OldEmail))
}

// lockPendingEmailChangeTx locks the user's live pending request.
func lockPendingEmailChangeTx(ctx context.Context, tx pgx.Tx, realmID, userID uuid.UUID) (authentity.EmailChangeRequest, error) {
	var req authentity.EmailChangeRequest
	err := scanEmailChangeRequest(tx.QueryRow(ctx, `
		SELECT `+emailChangeColumns+`
		FROM email_change_requests
		WHERE realm_id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > clock_timestamp()
		FOR UPDATE
	`, realmID, userID), &req)
	if errors.Is(err, pgx.ErrNoRows) {
		return req, authentity.ErrEmailChangeNoPending
	}
	return req, err
}

// requireRealmEmailAttributeTx refuses a request whose attribute is no longer the one the realm
// verifies: completing it would mark an unproven address as verified.
func requireRealmEmailAttributeTx(ctx context.Context, tx pgx.Tx, req authentity.EmailChangeRequest, attributeID uuid.UUID, attributeName string) error {
	var current string
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(settings ->> 'recovery_email_attribute', '') FROM realms WHERE id = $1
	`, req.RealmID).Scan(&current); err != nil {
		return fmt.Errorf("read realm e-mail attribute: %w", err)
	}
	if current != req.AttributeName || attributeName != req.AttributeName || attributeID != req.AttributeID {
		return authentity.ErrEmailChangeNotEditable
	}
	return nil
}

func (r *EmailChangeRepository) GetPendingEmailChange(ctx context.Context, realmID, userID uuid.UUID) (*authentity.EmailChangeRequest, error) {
	var out *authentity.EmailChangeRequest
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var req authentity.EmailChangeRequest
		err := scanEmailChangeRequest(tx.QueryRow(ctx, `
			SELECT `+emailChangeColumns+`
			FROM email_change_requests
			WHERE realm_id = $1 AND user_id = $2
			  AND status = 'pending' AND expires_at > clock_timestamp()
		`, realmID, userID), &req)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &req
		return nil
	})
	return out, err
}

func (r *EmailChangeRepository) IsUniqueAttributeAvailable(ctx context.Context, realmID, attributeID uuid.UUID, normalizedValue string, excludeUserID uuid.UUID) (bool, error) {
	var available bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT NOT EXISTS (
				SELECT 1 FROM user_unique_attributes
				WHERE realm_id = $1 AND attribute_id = $2
				  AND normalized_value = $3 AND user_id <> $4
			)
		`, realmID, attributeID, normalizedValue, excludeUserID).Scan(&available)
	})
	return available, err
}

func (r *EmailChangeRepository) CreateEmailChangeRequest(ctx context.Context, p outbound.EmailChangeCreateParams) (authentity.EmailChangeRequest, error) {
	var created authentity.EmailChangeRequest
	err := database.WithinRealmTx(ctx, r.pool, p.RealmID, func(tx pgx.Tx) error {
		enabled, _, err := lockUserTx(ctx, tx, p.RealmID, p.UserID)
		if err != nil {
			return err
		}
		if !enabled {
			return authentity.ErrSessionInvalid
		}
		// The step-up ran before this transaction: refuse if the password changed or the session ended since.
		if err := lockVerifiedPassword(ctx, tx, p.RealmID, p.UserID, p.VerifiedPasswordHash, ""); err != nil {
			return err
		}
		var sessionActive bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM user_sessions
			WHERE realm_id = $1 AND user_id = $2 AND id = $3 AND revoked_at IS NULL
			  AND expires_at > clock_timestamp() AND idle_expires_at > clock_timestamp())
		`, p.RealmID, p.UserID, p.RequestedSessionID).Scan(&sessionActive); err != nil {
			return err
		}
		if !sessionActive {
			return authentity.ErrSessionInvalid
		}

		// Supersede any existing pending request and retire prior e-mail change tokens atomically.
		if _, err := tx.Exec(ctx, `
			UPDATE email_change_requests
			SET status = 'superseded', updated_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2 AND status = 'pending'
		`, p.RealmID, p.UserID); err != nil {
			return fmt.Errorf("supersede pending email change: %w", err)
		}
		if err := retireEmailChangeTokensTx(ctx, tx, p.RealmID, p.UserID); err != nil {
			return err
		}

		err = scanEmailChangeRequest(tx.QueryRow(ctx, `
			INSERT INTO email_change_requests (
				realm_id, user_id, attribute_id, attribute_name,
				old_email, new_email, new_email_normalized,
				requested_session_id, status, expires_at, last_sent_at, requires_current_confirmation
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9, clock_timestamp(), $10)
			RETURNING `+emailChangeColumns,
			p.RealmID, p.UserID, p.AttributeID, p.AttributeName,
			p.OldEmail, p.NewEmail, p.NewEmailNormalized,
			p.RequestedSessionID, p.ExpiresAt, p.RequiresCurrentConfirmation), &created)
		if err != nil {
			return fmt.Errorf("insert email change request: %w", err)
		}

		if err := insertEmailChangeTokenTx(ctx, tx, created, authentity.PurposeEmailChange, p.ConfirmTokenHash, p.ExpiresAt); err != nil {
			return err
		}
		if p.RequiresCurrentConfirmation {
			if err := insertEmailChangeTokenTx(ctx, tx, created, authentity.PurposeEmailChangeApprove, p.ApproveTokenHash, p.ExpiresAt); err != nil {
				return err
			}
		}
		if len(p.CancelTokenHash) > 0 {
			return insertEmailChangeTokenTx(ctx, tx, created, authentity.PurposeEmailChangeCancel, p.CancelTokenHash, p.ExpiresAt)
		}
		return nil
	})
	return created, err
}

func (r *EmailChangeRepository) RotateEmailChangeTokens(ctx context.Context, p outbound.EmailChangeRotateParams) (authentity.EmailChangeRequest, error) {
	var updated authentity.EmailChangeRequest
	err := database.WithinRealmTx(ctx, r.pool, p.RealmID, func(tx pgx.Tx) error {
		if _, _, err := lockUserTx(ctx, tx, p.RealmID, p.UserID); err != nil {
			return err
		}
		req, err := lockPendingEmailChangeTx(ctx, tx, p.RealmID, p.UserID)
		if err != nil {
			return err
		}
		if err := requireRealmEmailAttributeTx(ctx, tx, req, p.AttributeID, p.AttributeName); err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if p.Cooldown > 0 && req.LastSentAt.Add(p.Cooldown).After(now) {
			return authentity.ErrEmailChangeCooldown
		}

		// Sides that already confirmed have no live token, so only the waiting ones are replaced.
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND request_id = $2
			  AND purpose IN ($3, $4) AND consumed_at IS NULL
		`, p.RealmID, req.ID, authentity.PurposeEmailChange, authentity.PurposeEmailChangeApprove); err != nil {
			return fmt.Errorf("retire old confirmation tokens: %w", err)
		}
		// Every cancel link already mailed keeps working for as long as the request does.
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens
			SET expires_at = GREATEST(expires_at, $3)
			WHERE realm_id = $1 AND request_id = $2
			  AND purpose = $4 AND consumed_at IS NULL
		`, p.RealmID, req.ID, p.ExpiresAt, authentity.PurposeEmailChangeCancel); err != nil {
			return fmt.Errorf("extend cancel token expiry: %w", err)
		}
		if req.AwaitingNew() {
			if err := insertEmailChangeTokenTx(ctx, tx, req, authentity.PurposeEmailChange, p.ConfirmTokenHash, p.ExpiresAt); err != nil {
				return err
			}
		}
		if req.AwaitingCurrent() {
			if err := insertEmailChangeTokenTx(ctx, tx, req, authentity.PurposeEmailChangeApprove, p.ApproveTokenHash, p.ExpiresAt); err != nil {
				return err
			}
			if err := insertEmailChangeTokenTx(ctx, tx, req, authentity.PurposeEmailChangeCancel, p.CancelTokenHash, p.ExpiresAt); err != nil {
				return err
			}
		}

		return scanEmailChangeRequest(tx.QueryRow(ctx, `
			UPDATE email_change_requests
			SET last_sent_at = clock_timestamp(), expires_at = $3, updated_at = clock_timestamp()
			WHERE realm_id = $1 AND id = $2
			RETURNING `+emailChangeColumns, p.RealmID, req.ID, p.ExpiresAt), &updated)
	})
	return updated, err
}

func (r *EmailChangeRepository) CancelPendingEmailChange(ctx context.Context, realmID, userID uuid.UUID) (bool, error) {
	cancelled := false
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, _, err := lockUserTx(ctx, tx, realmID, userID); err != nil {
			return err
		}
		var err error
		cancelled, err = cancelPendingEmailChangeTx(ctx, tx, realmID, userID, authentity.EmailChangeCancelledByUser)
		return err
	})
	return cancelled, err
}

func (r *EmailChangeRepository) PeekEmailChangeToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (authentity.EmailChangePreview, error) {
	var out authentity.EmailChangePreview
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var currentEmail string
		err := tx.QueryRow(ctx, `
			SELECT r.id, r.user_id, r.old_email, r.new_email, r.expires_at,
			       COALESCE(u.attributes ->> r.attribute_name, '')
			FROM action_tokens t
			JOIN email_change_requests r ON r.realm_id = t.realm_id AND r.id = t.request_id
			JOIN users u ON u.realm_id = t.realm_id AND u.id = t.user_id
			WHERE t.realm_id = $1 AND t.purpose = $2 AND t.token_hash = $3
			  AND t.consumed_at IS NULL AND t.expires_at > clock_timestamp()
			  AND r.status = 'pending' AND r.expires_at > clock_timestamp()
			  AND u.enabled = TRUE
		`, realmID, purpose, tokenHash).Scan(
			&out.RequestID, &out.UserID, &out.OldEmail, &out.NewEmail, &out.ExpiresAt, &currentEmail,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(currentEmail), strings.TrimSpace(out.OldEmail)) {
			return authentity.ErrActionTokenInvalid
		}
		return nil
	})
	return out, err
}

func (r *EmailChangeRepository) CancelEmailChangeByToken(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (uuid.UUID, error) {
	var userID uuid.UUID
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var err error
		userID, _, _, err = lockActionTokenUserTx(ctx, tx, realmID, authentity.PurposeEmailChangeCancel, tokenHash)
		if err != nil {
			return err
		}
		req, err := lockPendingEmailChangeTx(ctx, tx, realmID, userID)
		if errors.Is(err, authentity.ErrEmailChangeNoPending) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		if err := consumeEmailChangeTokenTx(ctx, tx, req, authentity.PurposeEmailChangeCancel, tokenHash); err != nil {
			return err
		}
		_, err = cancelPendingEmailChangeTx(ctx, tx, realmID, userID, authentity.EmailChangeCancelledByCurrentAddress)
		return err
	})
	return userID, err
}

// consumeEmailChangeTokenTx spends a token that must belong to req and to the address it was mailed to.
func consumeEmailChangeTokenTx(ctx context.Context, tx pgx.Tx, req authentity.EmailChangeRequest, purpose string, tokenHash []byte) error {
	tag, err := tx.Exec(ctx, `
		UPDATE action_tokens
		SET consumed_at = clock_timestamp()
		WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3 AND request_id = $4
		  AND target_attribute_id = $5 AND target_value = $6
		  AND consumed_at IS NULL AND expires_at > clock_timestamp()
	`, req.RealmID, purpose, tokenHash, req.ID, req.AttributeID, emailChangeTokenTarget(req, purpose))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return authentity.ErrActionTokenInvalid
	}
	return nil
}

func (r *EmailChangeRepository) ConfirmEmailChange(ctx context.Context, p outbound.EmailChangeConfirmParams) (authentity.EmailChangeResult, error) {
	var result authentity.EmailChangeResult
	err := database.WithinRealmTx(ctx, r.pool, p.RealmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, p.RealmID, p.ExpectedSchemaVersion); err != nil {
			return err
		}
		userID, enabled, rawAttrs, err := lockActionTokenUserTx(ctx, tx, p.RealmID, p.Purpose, p.TokenHash)
		if err != nil {
			return err
		}
		if !enabled {
			return authentity.ErrActionTokenInvalid
		}
		req, err := lockPendingEmailChangeTx(ctx, tx, p.RealmID, userID)
		if errors.Is(err, authentity.ErrEmailChangeNoPending) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		if err := consumeEmailChangeTokenTx(ctx, tx, req, p.Purpose, p.TokenHash); err != nil {
			return err
		}
		if err := requireRealmEmailAttributeTx(ctx, tx, req, p.AttributeID, p.AttributeName); err != nil {
			return err
		}

		currentAttrs := map[string]any{}
		if len(rawAttrs) > 0 {
			if err := json.Unmarshal(rawAttrs, &currentAttrs); err != nil {
				return fmt.Errorf("unmarshal current attributes: %w", err)
			}
		}
		currentEmail, _ := currentAttrs[req.AttributeName].(string)
		if !strings.EqualFold(strings.TrimSpace(currentEmail), strings.TrimSpace(req.OldEmail)) {
			return authentity.ErrActionTokenInvalid
		}

		if err := scanEmailChangeRequest(tx.QueryRow(ctx, `
			UPDATE email_change_requests
			SET new_confirmed_at = CASE WHEN $3 THEN clock_timestamp() ELSE new_confirmed_at END,
			    current_confirmed_at = CASE WHEN $3 THEN current_confirmed_at ELSE clock_timestamp() END,
			    updated_at = clock_timestamp()
			WHERE realm_id = $1 AND id = $2
			RETURNING `+emailChangeColumns, p.RealmID, req.ID, p.Purpose == authentity.PurposeEmailChange), &req); err != nil {
			return fmt.Errorf("record email change confirmation: %w", err)
		}
		result = authentity.EmailChangeResult{
			RequestID: req.ID,
			UserID:    userID,
			OldEmail:  req.OldEmail,
			NewEmail:  req.NewEmail,
		}
		if req.AwaitingNew() || req.AwaitingCurrent() {
			return nil
		}
		return completeEmailChangeTx(ctx, tx, req, currentAttrs, p, &result)
	})
	if err != nil {
		return authentity.EmailChangeResult{}, err
	}
	return result, nil
}

// completeEmailChangeTx applies a fully confirmed change to the locked user.
func completeEmailChangeTx(ctx context.Context, tx pgx.Tx, req authentity.EmailChangeRequest, currentAttrs map[string]any, p outbound.EmailChangeConfirmParams, result *authentity.EmailChangeResult) error {
	realmID, userID := req.RealmID, req.UserID
	mergedAttrs, uniqueEntries, err := p.BuildUpdated(currentAttrs, req.AttributeName, req.NewEmail)
	if err != nil {
		return err
	}
	attrBytes, err := json.Marshal(mergedAttrs)
	if err != nil {
		return fmt.Errorf("marshal updated attributes: %w", err)
	}

	var oldVerified bool
	if err := tx.QueryRow(ctx, `
		UPDATE users
		SET attributes = $1, schema_version = $2,
		    email_verified_at = clock_timestamp(),
		    version = version + 1, updated_at = NOW()
		WHERE realm_id = $3 AND id = $4
		RETURNING old.email_verified_at IS NOT NULL
	`, attrBytes, p.ExpectedSchemaVersion, realmID, userID).Scan(&oldVerified); err != nil {
		return fmt.Errorf("update user email: %w", err)
	}
	if !oldVerified {
		result.OldEmail = "" // never proven to be the user's, so it is not told about the account
	}

	if _, err := tx.Exec(ctx, `DELETE FROM user_unique_attributes WHERE realm_id = $1 AND user_id = $2`, realmID, userID); err != nil {
		return fmt.Errorf("clear unique attributes: %w", err)
	}
	// Enforces realm-scoped uniqueness atomically under concurrent confirmations (23505 -> ErrDuplicateAttribute).
	if err := insertUniqueEntries(ctx, tx, realmID, userID, uniqueEntries); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		UPDATE email_change_requests
		SET status = 'completed', completed_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE realm_id = $1 AND id = $2
	`, realmID, req.ID); err != nil {
		return fmt.Errorf("complete email change request: %w", err)
	}

	// Retire all outstanding verification, email change, cancel, and password reset tokens for the user.
	if err := retireEmailChangeTokensTx(ctx, tx, realmID, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE action_tokens
		SET consumed_at = clock_timestamp()
		WHERE realm_id = $1 AND user_id = $2
		  AND purpose IN ($3, $4) AND consumed_at IS NULL
	`, realmID, userID, authentity.PurposeIdentifierVerification, authentity.PurposePasswordReset); err != nil {
		return fmt.Errorf("retire outstanding user action tokens: %w", err)
	}

	result.Completed = true
	// When another attribute signs the user in, the e-mail is an ordinary one and the sessions stay.
	if err := tx.QueryRow(ctx, `
		SELECT login_without_email, EXISTS (
			SELECT 1 FROM user_sessions WHERE realm_id = $1 AND user_id = $2 AND id = $3 AND revoked_at IS NULL)
		FROM realms WHERE id = $1
	`, realmID, userID, p.CallerSessionID).Scan(&result.SessionsKept, &result.PreservedSession); err != nil {
		return fmt.Errorf("read login attribute: %w", err)
	}
	if result.SessionsKept {
		return nil
	}

	// Preserve the caller's session ONLY when it matches the reauthenticated session that requested the change.
	var exceptID *uuid.UUID
	if p.CallerSessionID != nil && req.RequestedSessionID != nil && *p.CallerSessionID == *req.RequestedSessionID {
		exceptID = p.CallerSessionID
	}
	revokedIDs, targets, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{
		UserID:   userID,
		ExceptID: exceptID,
	})
	if err != nil {
		return err
	}
	result.PreservedSession = exceptID != nil
	result.RevokedSessionCount = len(revokedIDs)
	result.LogoutTargets = targets
	return nil
}
