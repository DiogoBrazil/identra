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
	)
}

func (r *EmailChangeRepository) GetPendingEmailChange(ctx context.Context, realmID, userID uuid.UUID) (*authentity.EmailChangeRequest, error) {
	var out *authentity.EmailChangeRequest
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var req authentity.EmailChangeRequest
		err := scanEmailChangeRequest(tx.QueryRow(ctx, `
			SELECT id, realm_id, user_id, attribute_id, attribute_name,
			       old_email, new_email, new_email_normalized, requested_session_id,
			       status, expires_at, last_sent_at, created_at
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
		var enabled bool
		err := tx.QueryRow(ctx, `
			SELECT enabled FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, p.RealmID, p.UserID).Scan(&enabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return identityentity.ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if !enabled {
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
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2
			  AND purpose IN ($3, $4) AND consumed_at IS NULL
		`, p.RealmID, p.UserID, authentity.PurposeEmailChange, authentity.PurposeEmailChangeCancel); err != nil {
			return fmt.Errorf("retire prior email change tokens: %w", err)
		}

		err = scanEmailChangeRequest(tx.QueryRow(ctx, `
			INSERT INTO email_change_requests (
				realm_id, user_id, attribute_id, attribute_name,
				old_email, new_email, new_email_normalized,
				requested_session_id, status, expires_at, last_sent_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9, clock_timestamp())
			RETURNING id, realm_id, user_id, attribute_id, attribute_name,
			          old_email, new_email, new_email_normalized, requested_session_id,
			          status, expires_at, last_sent_at, created_at
		`, p.RealmID, p.UserID, p.AttributeID, p.AttributeName,
			p.OldEmail, p.NewEmail, p.NewEmailNormalized,
			p.RequestedSessionID, p.ExpiresAt), &created)
		if err != nil {
			return fmt.Errorf("insert email change request: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO action_tokens (realm_id, user_id, purpose, target_attribute_id, target_value, token_hash, expires_at, request_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, p.RealmID, p.UserID, authentity.PurposeEmailChange, p.AttributeID, p.NewEmailNormalized, p.ConfirmTokenHash, p.ExpiresAt, created.ID); err != nil {
			return fmt.Errorf("insert email change confirm token: %w", err)
		}

		if len(p.CancelTokenHash) > 0 {
			if _, err := tx.Exec(ctx, `
				INSERT INTO action_tokens (realm_id, user_id, purpose, target_attribute_id, target_value, token_hash, expires_at, request_id)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			`, p.RealmID, p.UserID, authentity.PurposeEmailChangeCancel, p.AttributeID, strings.ToLower(strings.TrimSpace(p.OldEmail)), p.CancelTokenHash, p.ExpiresAt, created.ID); err != nil {
				return fmt.Errorf("insert email change cancel token: %w", err)
			}
		}
		return nil
	})
	return created, err
}

func (r *EmailChangeRepository) RotateEmailChangeConfirmToken(ctx context.Context, realmID, userID uuid.UUID, newTokenHash []byte, expiresAt time.Time, cooldown time.Duration) (authentity.EmailChangeRequest, error) {
	var updated authentity.EmailChangeRequest
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var req authentity.EmailChangeRequest
		var now time.Time
		err := tx.QueryRow(ctx, `
			SELECT id, realm_id, user_id, attribute_id, attribute_name,
			       old_email, new_email, new_email_normalized, requested_session_id,
			       status, expires_at, last_sent_at, created_at, clock_timestamp()
			FROM email_change_requests
			WHERE realm_id = $1 AND user_id = $2
			  AND status = 'pending' AND expires_at > clock_timestamp()
			FOR UPDATE
		`, realmID, userID).Scan(
			&req.ID, &req.RealmID, &req.UserID, &req.AttributeID, &req.AttributeName,
			&req.OldEmail, &req.NewEmail, &req.NewEmailNormalized, &req.RequestedSessionID,
			&req.Status, &req.ExpiresAt, &req.LastSentAt, &req.CreatedAt, &now,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrEmailChangeNoPending
		}
		if err != nil {
			return err
		}
		if cooldown > 0 && req.LastSentAt.Add(cooldown).After(now) {
			return authentity.ErrEmailChangeCooldown
		}

		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2
			  AND purpose = $3 AND consumed_at IS NULL
		`, realmID, userID, authentity.PurposeEmailChange); err != nil {
			return fmt.Errorf("retire old confirm tokens: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO action_tokens (realm_id, user_id, purpose, target_attribute_id, target_value, token_hash, expires_at, request_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, realmID, userID, authentity.PurposeEmailChange, req.AttributeID, req.NewEmailNormalized, newTokenHash, expiresAt, req.ID); err != nil {
			return fmt.Errorf("insert rotated confirm token: %w", err)
		}

		// Keep any active cancel token aligned with the extended request expiry.
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens
			SET expires_at = GREATEST(expires_at, $3)
			WHERE realm_id = $1 AND request_id = $2
			  AND purpose = $4 AND consumed_at IS NULL
		`, realmID, req.ID, expiresAt, authentity.PurposeEmailChangeCancel); err != nil {
			return fmt.Errorf("extend cancel token expiry: %w", err)
		}

		return scanEmailChangeRequest(tx.QueryRow(ctx, `
			UPDATE email_change_requests
			SET last_sent_at = clock_timestamp(), expires_at = $3, updated_at = clock_timestamp()
			WHERE realm_id = $1 AND id = $2
			RETURNING id, realm_id, user_id, attribute_id, attribute_name,
			          old_email, new_email, new_email_normalized, requested_session_id,
			          status, expires_at, last_sent_at, created_at
		`, realmID, req.ID, expiresAt), &updated)
	})
	return updated, err
}

func (r *EmailChangeRepository) CancelPendingEmailChange(ctx context.Context, realmID, userID uuid.UUID) (bool, error) {
	cancelled := false
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var reqID uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE email_change_requests
			SET status = 'cancelled', cancelled_at = clock_timestamp(), updated_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2 AND status = 'pending'
			RETURNING id
		`, realmID, userID).Scan(&reqID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		cancelled = true
		_, err = tx.Exec(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2
			  AND purpose IN ($3, $4) AND consumed_at IS NULL
		`, realmID, userID, authentity.PurposeEmailChange, authentity.PurposeEmailChangeCancel)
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
		var reqID uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp()
			  AND request_id IS NOT NULL
			RETURNING user_id, request_id
		`, realmID, authentity.PurposeEmailChangeCancel, tokenHash).Scan(&userID, &reqID)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}

		tag, err := tx.Exec(ctx, `
			UPDATE email_change_requests
			SET status = 'cancelled', cancelled_at = clock_timestamp(), updated_at = clock_timestamp()
			WHERE realm_id = $1 AND id = $2 AND user_id = $3
			  AND status = 'pending' AND expires_at > clock_timestamp()
		`, realmID, reqID, userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return authentity.ErrActionTokenInvalid
		}

		_, err = tx.Exec(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND request_id = $2
			  AND purpose IN ($3, $4) AND consumed_at IS NULL
		`, realmID, reqID, authentity.PurposeEmailChange, authentity.PurposeEmailChangeCancel)
		return err
	})
	return userID, err
}

func (r *EmailChangeRepository) CompleteEmailChange(
	ctx context.Context,
	realmID uuid.UUID,
	tokenHash []byte,
	expectedSchemaVersion int,
	callerSessionID *uuid.UUID,
	buildUpdated func(currentAttrs map[string]any, attrName, newEmail string) (map[string]any, []identityentity.UniqueAttributeEntry, error),
) (authentity.EmailChangeResult, error) {
	var result authentity.EmailChangeResult
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, realmID, expectedSchemaVersion); err != nil {
			return err
		}

		var userID, reqID uuid.UUID
		var targetAttrID *uuid.UUID
		var targetValue string
		err := tx.QueryRow(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp()
			  AND request_id IS NOT NULL
			RETURNING user_id, request_id, target_attribute_id, target_value
		`, realmID, authentity.PurposeEmailChange, tokenHash).Scan(&userID, &reqID, &targetAttrID, &targetValue)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}

		var req authentity.EmailChangeRequest
		err = scanEmailChangeRequest(tx.QueryRow(ctx, `
			SELECT id, realm_id, user_id, attribute_id, attribute_name,
			       old_email, new_email, new_email_normalized, requested_session_id,
			       status, expires_at, last_sent_at, created_at
			FROM email_change_requests
			WHERE realm_id = $1 AND id = $2 AND user_id = $3
			  AND status = 'pending' AND expires_at > clock_timestamp()
			FOR UPDATE
		`, realmID, reqID, userID), &req)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		if targetAttrID == nil || *targetAttrID != req.AttributeID || targetValue != req.NewEmailNormalized {
			return authentity.ErrActionTokenInvalid
		}

		var enabled bool
		var rawAttrs []byte
		err = tx.QueryRow(ctx, `
			SELECT enabled, attributes
			FROM users
			WHERE realm_id = $1 AND id = $2
			FOR UPDATE
		`, realmID, userID).Scan(&enabled, &rawAttrs)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enabled) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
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

		mergedAttrs, uniqueEntries, err := buildUpdated(currentAttrs, req.AttributeName, req.NewEmail)
		if err != nil {
			return err
		}
		attrBytes, err := json.Marshal(mergedAttrs)
		if err != nil {
			return fmt.Errorf("marshal updated attributes: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			UPDATE users
			SET attributes = $1, schema_version = $2,
			    email_verified_at = clock_timestamp(),
			    version = version + 1, updated_at = NOW()
			WHERE realm_id = $3 AND id = $4
		`, attrBytes, expectedSchemaVersion, realmID, userID); err != nil {
			return fmt.Errorf("update user email: %w", err)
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
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2
			  AND purpose IN ($3, $4, $5, $6) AND consumed_at IS NULL
		`, realmID, userID,
			authentity.PurposeEmailChange,
			authentity.PurposeEmailChangeCancel,
			authentity.PurposeIdentifierVerification,
			authentity.PurposePasswordReset,
		); err != nil {
			return fmt.Errorf("retire outstanding user action tokens: %w", err)
		}

		// Preserve the caller's session ONLY when it matches the reauthenticated session that requested the change.
		var exceptID *uuid.UUID
		preserved := false
		if callerSessionID != nil && req.RequestedSessionID != nil && *callerSessionID == *req.RequestedSessionID {
			exceptID = callerSessionID
			preserved = true
		}
		revokedIDs, targets, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{
			UserID:   userID,
			ExceptID: exceptID,
		})
		if err != nil {
			return err
		}

		result = authentity.EmailChangeResult{
			UserID:              userID,
			NewEmail:            req.NewEmail,
			PreservedSession:    preserved,
			RevokedSessionCount: len(revokedIDs),
			LogoutTargets:       targets,
		}
		return nil
	})
	return result, err
}
