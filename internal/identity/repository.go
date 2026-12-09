package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

// UniqueReindexer builds updated unique attribute entries for an existing user when publishing a schema.
type UniqueReindexer func(user User) ([]UniqueAttributeEntry, error)

type LoginCandidate struct {
	AttributeID uuid.UUID
	Value       string
}

// Repository defines realm-isolated persistence for user schemas, users, and unique attributes.
type Repository interface {
	CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, def SchemaDefinition, jsonSchema json.RawMessage, auditEvent audit.Event) (SchemaVersion, error)
	GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (SchemaVersion, error)
	GetSchemaVersion(ctx context.Context, realmID uuid.UUID, versionNumber int) (SchemaVersion, error)
	CountUsers(ctx context.Context, realmID uuid.UUID) (int64, error)
	PublishSchema(ctx context.Context, realmID uuid.UUID, versionNumber, expectedPublished int, reindex UniqueReindexer, auditEvent audit.Event) (SchemaVersion, error)

	CreateUser(ctx context.Context, realmID uuid.UUID, user User, uniqueEntries []UniqueAttributeEntry, passwordHash string, auditEvent audit.Event) (User, error)
	GetUserByID(ctx context.Context, realmID, userID uuid.UUID) (User, error)
	ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]User, error)
	UpdateUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []UniqueAttributeEntry, auditEvent audit.Event) (User, error)
	DisableUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, auditEvent audit.Event) (User, error)
	DeleteUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, auditEvent audit.Event) error
	FindByLoginIdentifier(ctx context.Context, realmID uuid.UUID, version int, candidates []LoginCandidate) (User, error)
	SetEmailVerified(ctx context.Context, realmID, userID uuid.UUID, verified bool, auditEvent audit.Event) (User, error)
}

// PostgresRepository implements Repository using WithinRealmTx and PostgreSQL RLS.
type PostgresRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresRepository creates a PostgreSQL-backed identity repository.
func NewPostgresRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresRepository {
	return &PostgresRepository{pool: pool, auditSvc: auditSvc}
}

// CreateSchemaDraft inserts a new draft schema version for a realm.
func (r *PostgresRepository) CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, def SchemaDefinition, jsonSchema json.RawMessage, auditEvent audit.Event) (SchemaVersion, error) {
	defBytes, err := json.Marshal(def)
	if err != nil {
		return SchemaVersion{}, fmt.Errorf("marshal schema definition: %w", err)
	}

	var out SchemaVersion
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
		if err := json.Unmarshal(rawDef, &out.Definition); err != nil {
			return err
		}

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = out.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	if err != nil {
		return SchemaVersion{}, err
	}
	return out, nil
}

// GetPublishedSchema loads the currently published schema version for realmID.
func (r *PostgresRepository) GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (SchemaVersion, error) {
	var out SchemaVersion
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanSchemaVersion(tx.QueryRow(ctx, `
			SELECT id, realm_id, version_number, status, definition, json_schema, created_at, published_at
			FROM user_schema_versions
			WHERE realm_id = $1 AND status = 'published'
		`, realmID), &out, ErrSchemaNotPublished)
	})
	return out, err
}

// GetSchemaVersion loads a specific schema version for realmID.
func (r *PostgresRepository) GetSchemaVersion(ctx context.Context, realmID uuid.UUID, versionNumber int) (SchemaVersion, error) {
	var out SchemaVersion
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanSchemaVersion(tx.QueryRow(ctx, `
			SELECT id, realm_id, version_number, status, definition, json_schema, created_at, published_at
			FROM user_schema_versions
			WHERE realm_id = $1 AND version_number = $2
		`, realmID, versionNumber), &out, ErrSchemaNotFound)
	})
	return out, err
}

// CountUsers returns the number of users in realmID.
func (r *PostgresRepository) CountUsers(ctx context.Context, realmID uuid.UUID) (int64, error) {
	var count int64
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE realm_id = $1`, realmID).Scan(&count)
	})
	return count, err
}

// PublishSchema atomically promotes a draft schema to published, archives the previous one,
// and optionally rebuilds user_unique_attributes for existing users inside the same transaction.
func (r *PostgresRepository) PublishSchema(ctx context.Context, realmID uuid.UUID, versionNumber, expectedPublished int, reindex UniqueReindexer, auditEvent audit.Event) (SchemaVersion, error) {
	var out SchemaVersion
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 81167))`, realmID.String()); err != nil {
			return err
		}
		if err := requirePublishedVersion(ctx, tx, realmID, expectedPublished); err != nil {
			return err
		}
		var current SchemaVersion
		if err := scanSchemaVersion(tx.QueryRow(ctx, `
			SELECT id, realm_id, version_number, status, definition, json_schema, created_at, published_at
			FROM user_schema_versions
			WHERE realm_id = $1 AND version_number = $2
			FOR UPDATE
		`, realmID, versionNumber), &current, ErrSchemaNotFound); err != nil {
			return err
		}
		if current.Status != SchemaStatusDraft {
			return ErrSchemaVersionConflict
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
		`, realmID, versionNumber), &out, ErrSchemaNotFound); err != nil {
			return err
		}

		if reindex != nil {
			rows, err := tx.Query(ctx, `
				SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
				FROM users WHERE realm_id = $1 FOR UPDATE
			`, realmID)
			if err != nil {
				return fmt.Errorf("lock users for reindex: %w", err)
			}
			var existing []User
			for rows.Next() {
				var u User
				var rawAttrs []byte
				if err := rows.Scan(&u.ID, &u.RealmID, &u.Enabled, &u.LockedUntil, &rawAttrs, &u.SchemaVersion, &u.Version, &u.CreatedAt, &u.UpdatedAt, &u.EmailVerifiedAt); err != nil {
					rows.Close()
					return err
				}
				if err := json.Unmarshal(rawAttrs, &u.Attributes); err != nil {
					rows.Close()
					return fmt.Errorf("decode stored attributes: %w", err)
				}
				existing = append(existing, u)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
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

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = out.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return out, err
}

// CreateUser inserts the user, its unique attribute index rows, optional password credential,
// and an audit event in one atomic RLS-scoped transaction.
func (r *PostgresRepository) CreateUser(ctx context.Context, realmID uuid.UUID, user User, uniqueEntries []UniqueAttributeEntry, passwordHash string, auditEvent audit.Event) (User, error) {
	attrBytes, err := json.Marshal(user.Attributes)
	if err != nil {
		return User{}, fmt.Errorf("marshal user attributes: %w", err)
	}

	var created User
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, realmID, user.SchemaVersion); err != nil {
			return err
		}
		var rawAttrs []byte
		err := tx.QueryRow(ctx, `
			INSERT INTO users (id, realm_id, enabled, attributes, schema_version, email_verified_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
		`, user.ID, realmID, user.Enabled, attrBytes, user.SchemaVersion, user.EmailVerifiedAt).Scan(
			&created.ID, &created.RealmID, &created.Enabled, &created.LockedUntil,
			&rawAttrs, &created.SchemaVersion, &created.Version, &created.CreatedAt, &created.UpdatedAt, &created.EmailVerifiedAt,
		)
		if err != nil {
			return fmt.Errorf("insert user: %w", err)
		}
		_ = json.Unmarshal(rawAttrs, &created.Attributes)

		if err := insertUniqueEntries(ctx, tx, realmID, created.ID, uniqueEntries); err != nil {
			return err
		}

		if passwordHash != "" {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_credentials (realm_id, user_id, type, secret_data)
				VALUES ($1, $2, 'password', $3)
			`, realmID, created.ID, passwordHash); err != nil {
				return fmt.Errorf("insert password credential: %w", err)
			}
		}

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = created.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return created, nil
}

// GetUserByID fetches a user by ID within realmID.
func (r *PostgresRepository) GetUserByID(ctx context.Context, realmID, userID uuid.UUID) (User, error) {
	var out User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
			FROM users WHERE realm_id = $1 AND id = $2
		`, realmID, userID), &out)
	})
	return out, err
}

// ListUsers returns paginated users within realmID.
func (r *PostgresRepository) ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]User, error) {
	var out []User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
			FROM users
			WHERE realm_id = $1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3
		`, realmID, limit, offset)
		if err != nil {
			return fmt.Errorf("list users: %w", err)
		}
		defer rows.Close()

		out = make([]User, 0)
		for rows.Next() {
			var u User
			var rawAttrs []byte
			if err := rows.Scan(
				&u.ID, &u.RealmID, &u.Enabled, &u.LockedUntil,
				&rawAttrs, &u.SchemaVersion, &u.Version, &u.CreatedAt, &u.UpdatedAt, &u.EmailVerifiedAt,
			); err != nil {
				return err
			}
			_ = json.Unmarshal(rawAttrs, &u.Attributes)
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// UpdateUser updates user attributes with optimistic locking and atomically replaces unique index entries.
func (r *PostgresRepository) UpdateUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []UniqueAttributeEntry, auditEvent audit.Event) (User, error) {
	attrBytes, err := json.Marshal(attrs)
	if err != nil {
		return User{}, fmt.Errorf("marshal user attributes: %w", err)
	}

	var updated User
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, realmID, schemaVersion); err != nil {
			return err
		}
		var current User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return ErrUserConflict
		}

		var rawAttrs []byte
		err := tx.QueryRow(ctx, `
			UPDATE users
			SET attributes = $1, schema_version = $2, version = version + 1, updated_at = NOW()
			WHERE realm_id = $3 AND id = $4 AND version = $5
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
		`, attrBytes, schemaVersion, realmID, userID, expectedVersion).Scan(
			&updated.ID, &updated.RealmID, &updated.Enabled, &updated.LockedUntil,
			&rawAttrs, &updated.SchemaVersion, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt, &updated.EmailVerifiedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUserConflict
			}
			return fmt.Errorf("update user: %w", err)
		}
		_ = json.Unmarshal(rawAttrs, &updated.Attributes)

		if _, err := tx.Exec(ctx, `DELETE FROM user_unique_attributes WHERE realm_id = $1 AND user_id = $2`, realmID, userID); err != nil {
			return fmt.Errorf("clear unique attributes: %w", err)
		}
		if err := insertUniqueEntries(ctx, tx, realmID, userID, uniqueEntries); err != nil {
			return err
		}

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return updated, err
}

// SetEmailVerified marks the user's e-mail as verified (now) or unverified without touching the
// profile version, and records auditEvent in the same transaction.
func (r *PostgresRepository) SetEmailVerified(ctx context.Context, realmID, userID uuid.UUID, verified bool, auditEvent audit.Event) (User, error) {
	var out User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := scanUser(tx.QueryRow(ctx, `
			UPDATE users
			SET email_verified_at = CASE WHEN $3 THEN COALESCE(email_verified_at, clock_timestamp()) END
			WHERE realm_id = $1 AND id = $2
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
		`, realmID, userID, verified), &out); err != nil {
			return err
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return out, err
}

// DisableUser sets enabled=false with optimistic locking.
func (r *PostgresRepository) DisableUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, auditEvent audit.Event) (User, error) {
	var updated User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var current User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return ErrUserConflict
		}

		var rawAttrs []byte
		err := tx.QueryRow(ctx, `
			UPDATE users
			SET enabled = FALSE, version = version + 1, updated_at = NOW()
			WHERE realm_id = $1 AND id = $2 AND version = $3
			RETURNING id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
		`, realmID, userID, expectedVersion).Scan(
			&updated.ID, &updated.RealmID, &updated.Enabled, &updated.LockedUntil,
			&rawAttrs, &updated.SchemaVersion, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt, &updated.EmailVerifiedAt,
		)
		if err != nil {
			return err
		}
		_ = json.Unmarshal(rawAttrs, &updated.Attributes)

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return updated, err
}

// DeleteUser removes a user (cascading unique attributes and credentials) with optimistic locking.
func (r *PostgresRepository) DeleteUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var current User
		if err := scanUser(tx.QueryRow(ctx, `
			SELECT id, realm_id, enabled, locked_until, attributes, schema_version, version, created_at, updated_at, email_verified_at
			FROM users WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, userID), &current); err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return ErrUserConflict
		}

		tag, err := tx.Exec(ctx, `DELETE FROM users WHERE realm_id = $1 AND id = $2 AND version = $3`, realmID, userID, expectedVersion)
		if err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrUserConflict
		}

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// FindByLoginIdentifier resolves a user matching any of the candidate normalized login identifiers.
func (r *PostgresRepository) FindByLoginIdentifier(ctx context.Context, realmID uuid.UUID, version int, candidates []LoginCandidate) (User, error) {
	if len(candidates) == 0 {
		return User{}, ErrUserNotFound
	}
	ids := make([]uuid.UUID, 0, len(candidates))
	values := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		ids = append(ids, candidate.AttributeID)
		values = append(values, candidate.Value)
	}
	var out User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if err := lockPublishedVersion(ctx, tx, realmID, version); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT u.id, u.realm_id, u.enabled, u.locked_until, u.attributes, u.schema_version, u.version, u.created_at, u.updated_at, u.email_verified_at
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
			return ErrUserNotFound
		}
		if err := scanUser(rows, &out); err != nil {
			return err
		}
		if rows.Next() {
			return ErrUserNotFound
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
		return ErrSchemaVersionConflict
	}
	return nil
}

func insertUniqueEntries(ctx context.Context, tx pgx.Tx, realmID, userID uuid.UUID, entries []UniqueAttributeEntry) error {
	for _, entry := range entries {
		_, err := tx.Exec(ctx, `
			INSERT INTO user_unique_attributes (realm_id, user_id, attribute_id, normalized_value, is_login_identifier)
			VALUES ($1, $2, $3, $4, $5)
		`, realmID, userID, entry.AttributeID, entry.NormalizedValue, entry.IsLoginIdentifier)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrDuplicateAttribute
			}
			return fmt.Errorf("insert unique attribute: %w", err)
		}
	}
	return nil
}

func scanSchemaVersion(row pgx.Row, out *SchemaVersion, notFoundErr error) error {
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

func scanUser(row pgx.Row, out *User) error {
	var rawAttrs []byte
	err := row.Scan(
		&out.ID, &out.RealmID, &out.Enabled, &out.LockedUntil,
		&rawAttrs, &out.SchemaVersion, &out.Version, &out.CreatedAt, &out.UpdatedAt, &out.EmailVerifiedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("scan user: %w", err)
	}
	if err := json.Unmarshal(rawAttrs, &out.Attributes); err != nil {
		return fmt.Errorf("unmarshal user attributes: %w", err)
	}
	return nil
}
