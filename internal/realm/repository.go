package realm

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
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

// CreateParams defines inputs to create a new realm.
type CreateParams struct {
	Slug        string
	DisplayName string
	Settings    Settings
	Theme       Theme
}

// UpdateParams defines mutable fields for an existing realm (slug is intentionally excluded as immutable).
type UpdateParams struct {
	ID              uuid.UUID
	ExpectedVersion int
	DisplayName     *string
	Status          *Status
	Settings        *Settings
	Theme           *Theme
}

// Repository defines realm persistence operations.
type Repository interface {
	CreateWithKey(ctx context.Context, realm Realm, key crypto.GeneratedSigningKey, auditEvent audit.Event) (Realm, error)
	GetByID(ctx context.Context, id uuid.UUID) (Realm, error)
	GetBySlug(ctx context.Context, slug string) (Realm, error)
	List(ctx context.Context, limit, offset int) ([]Realm, error)
	ListByIDs(ctx context.Context, ids []uuid.UUID, limit, offset int) ([]Realm, error)
	Update(ctx context.Context, params UpdateParams, auditEvent audit.Event) (Realm, error)
	Disable(ctx context.Context, id uuid.UUID, expectedVersion int, auditEvent audit.Event) (Realm, error)
	Delete(ctx context.Context, id uuid.UUID, expectedVersion int, auditEvent audit.Event) error
}

// PostgresRepository implements Repository on PostgreSQL 19.
type PostgresRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresRepository creates a PostgreSQL realm repository.
func NewPostgresRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresRepository {
	return &PostgresRepository{pool: pool, auditSvc: auditSvc}
}

// CreateWithKey atomically inserts the realm, its initial ES256 signing key (under RLS), and an audit event.
func (r *PostgresRepository) CreateWithKey(ctx context.Context, realm Realm, key crypto.GeneratedSigningKey, auditEvent audit.Event) (Realm, error) {
	settingsJSON, err := json.Marshal(realm.Settings)
	if err != nil {
		return Realm{}, fmt.Errorf("marshal settings: %w", err)
	}
	themeJSON, err := json.Marshal(realm.Theme)
	if err != nil {
		return Realm{}, fmt.Errorf("marshal theme: %w", err)
	}

	var created Realm
	err = database.WithinTx(ctx, r.pool, func(tx pgx.Tx) error {
		var rawSettings, rawTheme []byte
		err := tx.QueryRow(ctx, `
			INSERT INTO realms (id, slug, display_name, status, settings, theme)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, slug, display_name, status, settings, theme, version, created_at, updated_at
		`, realm.ID, realm.Slug, realm.DisplayName, string(realm.Status), settingsJSON, themeJSON).Scan(
			&created.ID, &created.Slug, &created.DisplayName, &created.Status,
			&rawSettings, &rawTheme, &created.Version, &created.CreatedAt, &created.UpdatedAt,
		)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrRealmConflict
			}
			return fmt.Errorf("insert realm: %w", err)
		}

		// Scope transaction to the newly created realm so RLS permits signing_keys and audit_events inserts.
		if _, err := tx.Exec(ctx, `SELECT set_config('identra.realm_id', $1, true)`, created.ID.String()); err != nil {
			return fmt.Errorf("set realm context: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO signing_keys (realm_id, kid, algorithm, status, public_jwk, private_key_enc)
			VALUES ($1, $2, $3, 'active', $4, $5)
		`, created.ID, key.KID, key.Algorithm, key.PublicJWK, key.PrivateKeyEnc); err != nil {
			return fmt.Errorf("insert initial signing key: %w", err)
		}

		if r.auditSvc != nil {
			auditEvent.RealmID = &created.ID
			auditEvent.ResourceID = created.ID.String()
			if err := r.auditSvc.RecordTx(ctx, tx, auditEvent); err != nil {
				return err
			}
		}

		_ = json.Unmarshal(rawSettings, &created.Settings)
		_ = json.Unmarshal(rawTheme, &created.Theme)
		return nil
	})
	if err != nil {
		return Realm{}, err
	}
	return created, nil
}

// GetByID fetches a realm by UUID.
func (r *PostgresRepository) GetByID(ctx context.Context, id uuid.UUID) (Realm, error) {
	return scanRealm(r.pool.QueryRow(ctx, `
		SELECT id, slug, display_name, status, settings, theme, version, created_at, updated_at
		FROM realms WHERE id = $1
	`, id))
}

// GetBySlug fetches a realm by immutable slug.
func (r *PostgresRepository) GetBySlug(ctx context.Context, slug string) (Realm, error) {
	return scanRealm(r.pool.QueryRow(ctx, `
		SELECT id, slug, display_name, status, settings, theme, version, created_at, updated_at
		FROM realms WHERE slug = $1
	`, slug))
}

// List returns realms ordered by creation time.
func (r *PostgresRepository) List(ctx context.Context, limit, offset int) ([]Realm, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, slug, display_name, status, settings, theme, version, created_at, updated_at
		FROM realms ORDER BY created_at DESC LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list realms: %w", err)
	}
	defer rows.Close()
	return collectRealms(rows)
}

// ListByIDs returns realms restricted to the provided IDs.
func (r *PostgresRepository) ListByIDs(ctx context.Context, ids []uuid.UUID, limit, offset int) ([]Realm, error) {
	if len(ids) == 0 {
		return []Realm{}, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id, slug, display_name, status, settings, theme, version, created_at, updated_at
		FROM realms WHERE id = ANY($1) ORDER BY created_at DESC LIMIT $2 OFFSET $3
	`, ids, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list realms by ids: %w", err)
	}
	defer rows.Close()
	return collectRealms(rows)
}

// Update modifies mutable realm fields using optimistic concurrency (WHERE version = ExpectedVersion).
func (r *PostgresRepository) Update(ctx context.Context, params UpdateParams, auditEvent audit.Event) (Realm, error) {
	var updated Realm
	err := database.WithinRealmTx(ctx, r.pool, params.ID, func(tx pgx.Tx) error {
		cur, err := scanRealm(tx.QueryRow(ctx, `
			SELECT id, slug, display_name, status, settings, theme, version, created_at, updated_at
			FROM realms WHERE id = $1 FOR UPDATE
		`, params.ID))
		if err != nil {
			return err
		}
		if cur.Version != params.ExpectedVersion {
			return ErrRealmConflict
		}

		if params.DisplayName != nil {
			cur.DisplayName = *params.DisplayName
		}
		if params.Status != nil {
			cur.Status = *params.Status
		}
		if params.Settings != nil {
			cur.Settings = *params.Settings
		}
		if params.Theme != nil {
			cur.Theme = *params.Theme
		}

		settingsJSON, err := json.Marshal(cur.Settings)
		if err != nil {
			return err
		}
		themeJSON, err := json.Marshal(cur.Theme)
		if err != nil {
			return err
		}

		var rawSettings, rawTheme []byte
		err = tx.QueryRow(ctx, `
			UPDATE realms
			SET display_name = $1, status = $2, settings = $3, theme = $4, version = version + 1, updated_at = NOW()
			WHERE id = $5 AND version = $6
			RETURNING id, slug, display_name, status, settings, theme, version, created_at, updated_at
		`, cur.DisplayName, string(cur.Status), settingsJSON, themeJSON, params.ID, params.ExpectedVersion).Scan(
			&updated.ID, &updated.Slug, &updated.DisplayName, &updated.Status,
			&rawSettings, &rawTheme, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrRealmConflict
			}
			return fmt.Errorf("update realm: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &updated.Settings)
		_ = json.Unmarshal(rawTheme, &updated.Theme)

		if r.auditSvc != nil {
			auditEvent.RealmID = &updated.ID
			auditEvent.ResourceID = updated.ID.String()
			if err := r.auditSvc.RecordTx(ctx, tx, auditEvent); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Realm{}, err
	}
	return updated, nil
}

// Disable transitions a realm to disabled status with optimistic concurrency.
func (r *PostgresRepository) Disable(ctx context.Context, id uuid.UUID, expectedVersion int, auditEvent audit.Event) (Realm, error) {
	disabled := StatusDisabled
	return r.Update(ctx, UpdateParams{
		ID:              id,
		ExpectedVersion: expectedVersion,
		Status:          &disabled,
	}, auditEvent)
}

// Delete permanently removes a disabled realm that has no linked users or clients.
// It runs inside WithinRealmTx so RLS permits counting users and clients, locks the realm row
// to serialize against concurrent child creation, and records a global audit event.
func (r *PostgresRepository) Delete(ctx context.Context, id uuid.UUID, expectedVersion int, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, id, func(tx pgx.Tx) error {
		cur, err := scanRealm(tx.QueryRow(ctx, `
			SELECT id, slug, display_name, status, settings, theme, version, created_at, updated_at
			FROM realms WHERE id = $1 FOR UPDATE
		`, id))
		if err != nil {
			return err
		}
		if cur.Version != expectedVersion {
			return ErrRealmConflict
		}
		if cur.Status != StatusDisabled {
			return ErrRealmMustBeDisabled
		}

		var usersCount, clientsCount int
		if err := tx.QueryRow(ctx, `
			SELECT
				(SELECT COUNT(*) FROM users WHERE realm_id = $1),
				(SELECT COUNT(*) FROM clients WHERE realm_id = $1)
		`, id).Scan(&usersCount, &clientsCount); err != nil {
			return fmt.Errorf("count realm dependencies: %w", err)
		}
		if usersCount > 0 || clientsCount > 0 {
			return &DependencyError{
				UsersCount:   usersCount,
				ClientsCount: clientsCount,
			}
		}

		tag, err := tx.Exec(ctx, `DELETE FROM realms WHERE id = $1 AND version = $2`, id, expectedVersion)
		if err != nil {
			return fmt.Errorf("delete realm: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrRealmConflict
		}

		if r.auditSvc != nil {
			if _, err := tx.Exec(ctx, `SELECT set_config('identra.global_audit', 'true', true)`); err != nil {
				return fmt.Errorf("enable global audit context: %w", err)
			}
			meta := make(map[string]any, len(auditEvent.Metadata)+2)
			for k, v := range auditEvent.Metadata {
				meta[k] = v
			}
			meta["slug"] = cur.Slug
			meta["display_name"] = cur.DisplayName
			auditEvent.RealmID = nil
			auditEvent.ResourceID = cur.ID.String()
			auditEvent.Metadata = meta
			if err := r.auditSvc.RecordTx(ctx, tx, auditEvent); err != nil {
				return err
			}
		}
		return nil
	})
}

func scanRealm(row pgx.Row) (Realm, error) {
	var out Realm
	var rawSettings, rawTheme []byte
	err := row.Scan(
		&out.ID, &out.Slug, &out.DisplayName, &out.Status,
		&rawSettings, &rawTheme, &out.Version, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Realm{}, ErrRealmNotFound
		}
		return Realm{}, fmt.Errorf("scan realm: %w", err)
	}
	_ = json.Unmarshal(rawSettings, &out.Settings)
	_ = json.Unmarshal(rawTheme, &out.Theme)
	return out, nil
}

func collectRealms(rows pgx.Rows) ([]Realm, error) {
	out := make([]Realm, 0)
	for rows.Next() {
		var item Realm
		var rawSettings, rawTheme []byte
		if err := rows.Scan(
			&item.ID, &item.Slug, &item.DisplayName, &item.Status,
			&rawSettings, &rawTheme, &item.Version, &item.CreatedAt, &item.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan realm row: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &item.Settings)
		_ = json.Unmarshal(rawTheme, &item.Theme)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate realm rows: %w", err)
	}
	return out, nil
}
