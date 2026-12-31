package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var (
	_ outbound.IdentityRepository   = (*IdentityRepository)(nil)
	_ outbound.UserAvatarRepository = (*IdentityRepository)(nil)
)

// IdentityRepository implements outbound.IdentityRepository using WithinRealmTx and PostgreSQL RLS.
type IdentityRepository struct {
	pool *pgxpool.Pool
}

// NewIdentityRepository creates a PostgreSQL-backed identity repository.
func NewIdentityRepository(pool *pgxpool.Pool) *IdentityRepository {
	return &IdentityRepository{pool: pool}
}

func (r *IdentityRepository) CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, def identityentity.SchemaDefinition, jsonSchema json.RawMessage) (identityentity.SchemaVersion, error) {
	defBytes, err := json.Marshal(def)
	if err != nil {
		return identityentity.SchemaVersion{}, fmt.Errorf("marshal schema definition: %w", err)
	}

	var out identityentity.SchemaVersion
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var nextVersion int
		if err := tx.QueryRow(ctx, `
			SELECT COALESCE(MAX(version_number), 0) + 1
			FROM user_schema_versions
			WHERE realm_id = $1
		`, realmID).Scan(&nextVersion); err != nil {
			return fmt.Errorf("next schema version: %w", err)
		}

		var rawDef []byte
		err := tx.QueryRow(ctx, `
			INSERT INTO user_schema_versions (realm_id, version_number, status, definition, json_schema)
			VALUES ($1, $2, 'draft', $3, $4)
			RETURNING id, realm_id, version_number, status, definition, json_schema, created_at, published_at
		`, realmID, nextVersion, defBytes, jsonSchema).Scan(
			&out.ID, &out.RealmID, &out.VersionNumber, &out.Status,
			&rawDef, &out.JSONSchema, &out.CreatedAt, &out.PublishedAt,
		)
		if err != nil {
			return fmt.Errorf("insert schema draft: %w", err)
		}
		return json.Unmarshal(rawDef, &out.Definition)
	})
	if err != nil {
		return identityentity.SchemaVersion{}, err
	}
	return out, nil
}

func (r *IdentityRepository) GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error) {
	var out identityentity.SchemaVersion
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanSchemaVersion(tx.QueryRow(ctx, `
			SELECT id, realm_id, version_number, status, definition, json_schema, created_at, published_at
			FROM user_schema_versions
			WHERE realm_id = $1 AND status = 'published'
		`, realmID), &out, identityentity.ErrSchemaNotPublished)
	})
	return out, err
}

func (r *IdentityRepository) GetSchemaVersion(ctx context.Context, realmID uuid.UUID, versionNumber int) (identityentity.SchemaVersion, error) {
	var out identityentity.SchemaVersion
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanSchemaVersion(tx.QueryRow(ctx, `
			SELECT id, realm_id, version_number, status, definition, json_schema, created_at, published_at
			FROM user_schema_versions
			WHERE realm_id = $1 AND version_number = $2
		`, realmID, versionNumber), &out, identityentity.ErrSchemaNotFound)
	})
	return out, err
}

func (r *IdentityRepository) CountUsers(ctx context.Context, realmID uuid.UUID) (int64, error) {
	var count int64
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE realm_id = $1`, realmID).Scan(&count)
	})
	return count, err
}

func (r *IdentityRepository) PublishSchema(ctx context.Context, realmID uuid.UUID, versionNumber, expectedPublished int, reindex outbound.UniqueReindexer) (identityentity.SchemaVersion, error) {
	var out identityentity.SchemaVersion
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 81167))`, realmID.String()); err != nil {
			return err
		}
		if err := requirePublishedVersion(ctx, tx, realmID, expectedPublished); err != nil {
			return err
		}
		var current identityentity.SchemaVersion
		if err := scanSchemaVersion(tx.QueryRow(ctx, `
			SELECT id, realm_id, version_number, status, definition, json_schema, created_at, published_at
			FROM user_schema_versions
			WHERE realm_id = $1 AND version_number = $2
			FOR UPDATE
		`, realmID, versionNumber), &current, identityentity.ErrSchemaNotFound); err != nil {
			return err
		}
		if current.Status != identityentity.SchemaStatusDraft {
			return identityentity.ErrSchemaVersionConflict
		}

		if _, err := tx.Exec(ctx, `
			UPDATE user_schema_versions
			SET status = 'archived'
			WHERE realm_id = $1 AND status = 'published'
		`, realmID); err != nil {
			return fmt.Errorf("archive previous schema: %w", err)
		}

		if err := scanSchemaVersion(tx.QueryRow(ctx, `
			UPDATE user_schema_versions
			SET status = 'published', published_at = NOW()
			WHERE realm_id = $1 AND version_number = $2
			RETURNING id, realm_id, version_number, status, definition, json_schema, created_at, published_at
		`, realmID, versionNumber), &out, identityentity.ErrSchemaNotFound); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, `
			UPDATE realms SET login_without_email = $2 WHERE id = $1 AND login_without_email <> $2
		`, realmID, !current.Definition.SignsInWithEmail()); err != nil {
			return fmt.Errorf("record login attribute: %w", err)
		}

		if reindex != nil {
			rows, err := tx.Query(ctx, `
				SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
				FROM users WHERE realm_id = $1 FOR UPDATE
			`, realmID)
			if err != nil {
				return fmt.Errorf("lock users for reindex: %w", err)
			}
			var existing []identityentity.User
			for rows.Next() {
				var u identityentity.User
				var rawAttrs []byte
				var avatarSHA, avatarPublicToken *string
				if err := rows.Scan(&u.ID, &u.RealmID, &u.Enabled, &u.LockedUntil, &rawAttrs, &u.SchemaVersion, &u.Version, &u.CreatedAt, &u.UpdatedAt, &u.EmailVerifiedAt, &avatarSHA, &avatarPublicToken); err != nil {
					rows.Close()
					return err
				}
				if err := json.Unmarshal(rawAttrs, &u.Attributes); err != nil {
					rows.Close()
					return fmt.Errorf("decode stored attributes: %w", err)
				}
				u.Avatar = avatarRef(avatarSHA, avatarPublicToken)
				existing = append(existing, u)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}

			if expectedPublished != 0 {
				var prev identityentity.SchemaDefinition
				if err := tx.QueryRow(ctx, "SELECT definition FROM user_schema_versions WHERE realm_id=$1 AND version_number=$2", realmID, expectedPublished).Scan(&prev); err != nil {
					return err
				}
				if err := identityentity.CheckRemovedAttributes(prev, current.Definition, existing); err != nil {
					return err
				}
				// The e-mail attribute in use cannot be removed, so this only happens while none is
				// configured. A later one must not inherit the verification of the removed address.
				if identityentity.RemovesEmailAttribute(prev, current.Definition) {
					if _, err := tx.Exec(ctx, `
						UPDATE users SET email_verified_at = NULL
						WHERE realm_id = $1 AND email_verified_at IS NOT NULL AND EXISTS (
							SELECT 1 FROM realms WHERE id = $1 AND COALESCE(settings ->> 'recovery_email_attribute', '') = '')
					`, realmID); err != nil {
						return fmt.Errorf("clear e-mail verification: %w", err)
					}
				}
			}
			for _, u := range existing {
				entries, err := reindex(u)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `DELETE FROM user_unique_attributes WHERE realm_id = $1 AND user_id = $2`, realmID, u.ID); err != nil {
					return err
				}
				if err := insertUniqueEntries(ctx, tx, realmID, u.ID, entries); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `
					UPDATE users SET schema_version = $3, version = version + 1, updated_at = NOW()
					WHERE realm_id = $1 AND id = $2`, realmID, u.ID, versionNumber); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return out, err
}

func (r *IdentityRepository) CreateUser(ctx context.Context, realmID uuid.UUID, user identityentity.User, uniqueEntries []identityentity.UniqueAttributeEntry, passwordHash string) (identityentity.User, error) {
	return r.createUser(ctx, realmID, user, uniqueEntries, passwordHash, nil)
}

func (r *IdentityRepository) CreateUserWithAvatar(ctx context.Context, realmID uuid.UUID, user identityentity.User, uniqueEntries []identityentity.UniqueAttributeEntry, passwordHash string, avatar identityentity.Avatar) (identityentity.User, error) {
	return r.createUser(ctx, realmID, user, uniqueEntries, passwordHash, &avatar)
}

func (r *IdentityRepository) createUser(ctx context.Context, realmID uuid.UUID, user identityentity.User, uniqueEntries []identityentity.UniqueAttributeEntry, passwordHash string, avatar *identityentity.Avatar) (identityentity.User, error) {
	attrBytes, err := json.Marshal(user.Attributes)
	if err != nil {
		return identityentity.User{}, fmt.Errorf("marshal user attributes: %w", err)
	}
	var avatarSHAArg, avatarTokenArg *string
	if avatar != nil {
		avatarSHAArg = &avatar.SHA256
		avatarTokenArg = &avatar.PublicToken
	}

	var created identityentity.User
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, realmID, user.SchemaVersion); err != nil {
			return err
		}
		var rawAttrs []byte
		var avatarSHA, avatarPublicToken *string
		err := tx.QueryRow(ctx, `
			INSERT INTO users (id, realm_id, enabled, attributes, schema_version, email_verified_at, avatar_sha256, avatar_public_token)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
		`, user.ID, realmID, user.Enabled, attrBytes, user.SchemaVersion, user.EmailVerifiedAt, avatarSHAArg, avatarTokenArg).Scan(
			&created.ID, &created.RealmID, &created.Enabled, &created.LockedUntil,
			&rawAttrs, &created.SchemaVersion, &created.Version, &created.CreatedAt, &created.UpdatedAt, &created.EmailVerifiedAt, &avatarSHA, &avatarPublicToken,
		)
		if err != nil {
			return fmt.Errorf("insert user: %w", err)
		}
		_ = json.Unmarshal(rawAttrs, &created.Attributes)
		created.Avatar = avatarRef(avatarSHA, avatarPublicToken)

		if err := insertUniqueEntries(ctx, tx, realmID, created.ID, uniqueEntries); err != nil {
			return err
		}

		if avatar != nil {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_avatars (realm_id, user_id, content_type, data, sha256, public_token, width, height)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			`, realmID, created.ID, avatar.ContentType, avatar.Data, avatar.SHA256, avatar.PublicToken, avatar.Width, avatar.Height); err != nil {
				return fmt.Errorf("insert user avatar: %w", err)
			}
		}

		if passwordHash != "" {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_credentials (realm_id, user_id, type, secret_data)
				VALUES ($1, $2, 'password', $3)
			`, realmID, created.ID, passwordHash); err != nil {
				return fmt.Errorf("insert password credential: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return identityentity.User{}, err
	}
	return created, nil
}

func (r *IdentityRepository) GetUserByID(ctx context.Context, realmID, userID uuid.UUID) (identityentity.User, error) {
	var out identityentity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
			FROM users WHERE realm_id = $1 AND id = $2
		`, realmID, userID), &out)
	})
	return out, err
}

func (r *IdentityRepository) ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]identityentity.User, error) {
	var out []identityentity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
			FROM users
			WHERE realm_id = $1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3
		`, realmID, limit, offset)
		if err != nil {
			return fmt.Errorf("list users: %w", err)
		}
		defer rows.Close()

		out = make([]identityentity.User, 0)
		for rows.Next() {
			var u identityentity.User
			var rawAttrs []byte
			var avatarSHA, avatarPublicToken *string
			if err := rows.Scan(
				&u.ID, &u.RealmID, &u.Enabled, &u.LockedUntil,
				&rawAttrs, &u.SchemaVersion, &u.Version, &u.CreatedAt, &u.UpdatedAt, &u.EmailVerifiedAt, &avatarSHA, &avatarPublicToken,
			); err != nil {
				return err
			}
			_ = json.Unmarshal(rawAttrs, &u.Attributes)
			u.Avatar = avatarRef(avatarSHA, avatarPublicToken)
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

func (r *IdentityRepository) UpdateUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []identityentity.UniqueAttributeEntry) (identityentity.User, error) {
	attrBytes, err := json.Marshal(attrs)
	if err != nil {
		return identityentity.User{}, fmt.Errorf("marshal user attributes: %w", err)
	}

	var updated identityentity.User
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, realmID, schemaVersion); err != nil {
			return err
		}
		var current identityentity.User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return identityentity.ErrUserConflict
		}

		var rawAttrs []byte
		var avatarSHA, avatarPublicToken *string
		err := tx.QueryRow(ctx, `
			UPDATE users
			SET attributes = $1, schema_version = $2, version = version + 1, updated_at = NOW()
			WHERE realm_id = $3 AND id = $4 AND version = $5
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
		`, attrBytes, schemaVersion, realmID, userID, expectedVersion).Scan(
			&updated.ID, &updated.RealmID, &updated.Enabled, &updated.LockedUntil,
			&rawAttrs, &updated.SchemaVersion, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt, &updated.EmailVerifiedAt, &avatarSHA, &avatarPublicToken,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return identityentity.ErrUserConflict
			}
			return fmt.Errorf("update user: %w", err)
		}
		_ = json.Unmarshal(rawAttrs, &updated.Attributes)
		updated.Avatar = avatarRef(avatarSHA, avatarPublicToken)

		if _, err := tx.Exec(ctx, `DELETE FROM user_unique_attributes WHERE realm_id = $1 AND user_id = $2`, realmID, userID); err != nil {
			return fmt.Errorf("clear unique attributes: %w", err)
		}
		if err := insertUniqueEntries(ctx, tx, realmID, userID, uniqueEntries); err != nil {
			return err
		}
		// If an admin or management update changed the user's e-mail attribute directly, retire any
		// stale pending self-service e-mail change request whose old_email no longer matches.
		if _, err := tx.Exec(ctx, `
			WITH superseded AS (
				UPDATE email_change_requests
				SET status = 'superseded', updated_at = clock_timestamp()
				WHERE realm_id = $1 AND user_id = $2 AND status = 'pending'
				  AND lower(btrim(COALESCE($3::jsonb ->> attribute_name, ''))) <> lower(btrim(old_email))
				RETURNING id
			)
			UPDATE action_tokens
			SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND request_id IN (SELECT id FROM superseded) AND consumed_at IS NULL
		`, realmID, userID, attrBytes); err != nil {
			return fmt.Errorf("retire stale email change requests: %w", err)
		}
		return nil
	})
	return updated, err
}

func (r *IdentityRepository) SetEmailVerified(ctx context.Context, realmID, userID uuid.UUID, verified bool) (identityentity.User, error) {
	var out identityentity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanUser(tx.QueryRow(ctx, `
			UPDATE users
			SET email_verified_at = CASE WHEN $3 THEN COALESCE(email_verified_at, clock_timestamp()) END
			WHERE realm_id = $1 AND id = $2
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
		`, realmID, userID, verified), &out)
	})
	return out, err
}

func (r *IdentityRepository) DisableUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int) (identityentity.User, error) {
	var updated identityentity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var current identityentity.User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return identityentity.ErrUserConflict
		}

		var rawAttrs []byte
		var avatarSHA, avatarPublicToken *string
		err := tx.QueryRow(ctx, `
			UPDATE users
			SET enabled = FALSE, version = version + 1, updated_at = NOW()
			WHERE realm_id = $1 AND id = $2 AND version = $3
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
		`, realmID, userID, expectedVersion).Scan(
			&updated.ID, &updated.RealmID, &updated.Enabled, &updated.LockedUntil,
			&rawAttrs, &updated.SchemaVersion, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt, &updated.EmailVerifiedAt, &avatarSHA, &avatarPublicToken,
		)
		if err != nil {
			return err
		}
		_ = json.Unmarshal(rawAttrs, &updated.Attributes)
		updated.Avatar = avatarRef(avatarSHA, avatarPublicToken)
		_, err = cancelPendingEmailChangeTx(ctx, tx, realmID, userID, authentity.EmailChangeCancelledByAccountDisabled)
		return err
	})
	return updated, err
}

func (r *IdentityRepository) DeleteUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var current identityentity.User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return identityentity.ErrUserConflict
		}

		tag, err := tx.Exec(ctx, `DELETE FROM users WHERE realm_id = $1 AND id = $2 AND version = $3`, realmID, userID, expectedVersion)
		if err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return identityentity.ErrUserConflict
		}
		return nil
	})
}

func (r *IdentityRepository) GetAvatar(ctx context.Context, realmID, userID uuid.UUID) (identityentity.Avatar, error) {
	var avatar identityentity.Avatar
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT content_type, data, sha256, public_token, width, height
			FROM user_avatars
			WHERE realm_id = $1 AND user_id = $2
		`, realmID, userID).Scan(&avatar.ContentType, &avatar.Data, &avatar.SHA256, &avatar.PublicToken, &avatar.Width, &avatar.Height)
		if errors.Is(err, pgx.ErrNoRows) {
			return identityentity.ErrAvatarNotFound
		}
		if err != nil {
			return fmt.Errorf("read user avatar: %w", err)
		}
		return nil
	})
	return avatar, err
}

func (r *IdentityRepository) GetAvatarByPublicToken(ctx context.Context, realmID uuid.UUID, publicToken string) (identityentity.Avatar, error) {
	var avatar identityentity.Avatar
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT content_type, data, sha256, public_token, width, height
			FROM user_avatars
			WHERE realm_id = $1 AND public_token = $2
		`, realmID, publicToken).Scan(&avatar.ContentType, &avatar.Data, &avatar.SHA256, &avatar.PublicToken, &avatar.Width, &avatar.Height)
		if errors.Is(err, pgx.ErrNoRows) {
			return identityentity.ErrAvatarNotFound
		}
		if err != nil {
			return fmt.Errorf("read user avatar by public token: %w", err)
		}
		return nil
	})
	return avatar, err
}

func (r *IdentityRepository) SetAvatar(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, avatar identityentity.Avatar) (identityentity.User, error) {
	var updated identityentity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var current identityentity.User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return identityentity.ErrUserConflict
		}
		if err := scanUser(tx.QueryRow(ctx, `
			UPDATE users
			SET avatar_sha256 = $1, avatar_public_token = $2, version = version + 1, updated_at = NOW()
			WHERE realm_id = $3 AND id = $4 AND version = $5
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
		`, avatar.SHA256, avatar.PublicToken, realmID, userID, expectedVersion), &updated); err != nil {
			if errors.Is(err, identityentity.ErrUserNotFound) {
				return identityentity.ErrUserConflict
			}
			return fmt.Errorf("update user avatar digest: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_avatars (realm_id, user_id, content_type, data, sha256, public_token, width, height)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (realm_id, user_id) DO UPDATE
			SET content_type = EXCLUDED.content_type, data = EXCLUDED.data, sha256 = EXCLUDED.sha256,
			    public_token = EXCLUDED.public_token, width = EXCLUDED.width, height = EXCLUDED.height, updated_at = NOW()
		`, realmID, userID, avatar.ContentType, avatar.Data, avatar.SHA256, avatar.PublicToken, avatar.Width, avatar.Height); err != nil {
			return fmt.Errorf("store user avatar: %w", err)
		}
		return nil
	})
	return updated, err
}

func (r *IdentityRepository) RemoveAvatar(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int) (identityentity.User, string, error) {
	var updated identityentity.User
	var previous string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var current identityentity.User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return identityentity.ErrUserConflict
		}
		if current.Avatar == nil {
			return identityentity.ErrAvatarNotFound
		}
		previous = current.Avatar.SHA256
		if _, err := tx.Exec(ctx, `DELETE FROM user_avatars WHERE realm_id = $1 AND user_id = $2`, realmID, userID); err != nil {
			return fmt.Errorf("delete user avatar: %w", err)
		}
		if err := scanUser(tx.QueryRow(ctx, `
			UPDATE users
			SET avatar_sha256 = NULL, avatar_public_token = NULL, version = version + 1, updated_at = NOW()
			WHERE realm_id = $1 AND id = $2 AND version = $3
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at, avatar_sha256, avatar_public_token
		`, realmID, userID, expectedVersion), &updated); err != nil {
			if errors.Is(err, identityentity.ErrUserNotFound) {
				return identityentity.ErrUserConflict
			}
			return fmt.Errorf("clear user avatar digest: %w", err)
		}
		return nil
	})
	return updated, previous, err
}

func (r *IdentityRepository) FindByLoginIdentifier(ctx context.Context, realmID uuid.UUID, version int, candidates []outbound.LoginCandidate) (identityentity.User, error) {
	if len(candidates) == 0 {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	ids := make([]uuid.UUID, 0, len(candidates))
	values := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		ids = append(ids, candidate.AttributeID)
		values = append(values, candidate.Value)
	}
	var out identityentity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, realmID, version); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT u.id, u.realm_id, u.enabled, u.locked_until, u.attributes, u.schema_version, u.version, u.created_at, u.updated_at, u.email_verified_at, u.avatar_sha256, u.avatar_public_token
			FROM (
				SELECT DISTINCT a.user_id
				FROM unnest($2::uuid[], $3::text[]) AS candidate(id, value)
				JOIN user_unique_attributes a ON a.attribute_id = candidate.id AND a.normalized_value = candidate.value
				WHERE a.realm_id = $1 AND a.is_login_identifier
				LIMIT 2
			) matched
			JOIN users u ON u.realm_id = $1 AND u.id = matched.user_id`, realmID, ids, values)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return identityentity.ErrUserNotFound
		}
		if err := scanUser(rows, &out); err != nil {
			return err
		}
		if rows.Next() {
			return identityentity.ErrUserNotFound
		}
		return rows.Err()
	})
	return out, err
}

func lockPublishedVersion(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, expected int) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1::text, 81167))`, realmID.String()); err != nil {
		return err
	}
	return requirePublishedVersion(ctx, tx, realmID, expected)
}

func requirePublishedVersion(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, expected int) error {
	var published int
	err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT version_number FROM user_schema_versions WHERE realm_id = $1 AND status = 'published'), 0)`, realmID).Scan(&published)
	if err != nil {
		return err
	}
	if published != expected {
		return identityentity.ErrSchemaVersionConflict
	}
	return nil
}

func insertUniqueEntries(ctx context.Context, tx pgx.Tx, realmID, userID uuid.UUID, entries []identityentity.UniqueAttributeEntry) error {
	for _, entry := range entries {
		_, err := tx.Exec(ctx, `
			INSERT INTO user_unique_attributes (realm_id, user_id, attribute_id, normalized_value, is_login_identifier)
			VALUES ($1, $2, $3, $4, $5)
		`, realmID, userID, entry.AttributeID, entry.NormalizedValue, entry.IsLoginIdentifier)
		if err != nil {
			if isUniqueViolation(err) {
				return &identityentity.DuplicateAttributeError{
					AttributeID:    entry.AttributeID,
					AttributeName:  entry.AttributeName,
					AttributeLabel: entry.AttributeLabel,
				}
			}
			return fmt.Errorf("insert unique attribute: %w", err)
		}
	}
	return nil
}

func scanSchemaVersion(row pgx.Row, out *identityentity.SchemaVersion, notFoundErr error) error {
	var rawDef []byte
	err := row.Scan(
		&out.ID, &out.RealmID, &out.VersionNumber, &out.Status,
		&rawDef, &out.JSONSchema, &out.CreatedAt, &out.PublishedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundErr
		}
		return fmt.Errorf("scan schema version: %w", err)
	}
	if err := json.Unmarshal(rawDef, &out.Definition); err != nil {
		return fmt.Errorf("unmarshal schema definition: %w", err)
	}
	return nil
}

func scanUser(row pgx.Row, out *identityentity.User) error {
	var rawAttrs []byte
	var avatarSHA, avatarPublicToken *string
	err := row.Scan(
		&out.ID, &out.RealmID, &out.Enabled, &out.LockedUntil,
		&rawAttrs, &out.SchemaVersion, &out.Version, &out.CreatedAt, &out.UpdatedAt, &out.EmailVerifiedAt, &avatarSHA, &avatarPublicToken,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return identityentity.ErrUserNotFound
		}
		return fmt.Errorf("scan user: %w", err)
	}
	if err := json.Unmarshal(rawAttrs, &out.Attributes); err != nil {
		return fmt.Errorf("unmarshal user attributes: %w", err)
	}
	out.Avatar = avatarRef(avatarSHA, avatarPublicToken)
	return nil
}

func avatarRef(sha, pubToken *string) *identityentity.AvatarRef {
	if sha == nil || *sha == "" {
		return nil
	}
	ref := &identityentity.AvatarRef{SHA256: *sha}
	if pubToken != nil {
		ref.PublicToken = *pubToken
	}
	return ref
}
