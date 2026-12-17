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
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.RealmRepository = (*RealmRepository)(nil)

// RealmRepository implements outbound.RealmRepository on PostgreSQL 19.
type RealmRepository struct {
	pool *pgxpool.Pool
}

// NewRealmRepository creates a PostgreSQL realm repository.
func NewRealmRepository(pool *pgxpool.Pool) *RealmRepository {
	return &RealmRepository{pool: pool}
}

// CreateWithKey atomically inserts the realm, its initial ES256 signing key (under RLS), and an audit event.
func (r *RealmRepository) CreateWithKey(ctx context.Context, realm realmentity.Realm, key keyentity.GeneratedSigningKey, auditEvent auditentity.Event) (realmentity.Realm, error) {
	settingsJSON, err := json.Marshal(realm.Settings)
	if err != nil {
		return realmentity.Realm{}, fmt.Errorf("marshal settings: %w", err)
	}
	themeJSON, err := json.Marshal(realm.Theme)
	if err != nil {
		return realmentity.Realm{}, fmt.Errorf("marshal theme: %w", err)
	}

	var created realmentity.Realm
	err = database.WithinTx(ctx, r.pool, func(tx pgx.Tx) error {
		var rawSettings, rawTheme []byte
		var logoSHA *string
		err := tx.QueryRow(ctx, `
			INSERT INTO realms (id, slug, display_name, subtitle, status, settings, theme)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
		`, realm.ID, realm.Slug, realm.DisplayName, realm.Subtitle, string(realm.Status), settingsJSON, themeJSON).Scan(
			&created.ID, &created.Slug, &created.DisplayName, &created.Subtitle, &created.Status,
			&rawSettings, &rawTheme, &logoSHA, &created.LoginWithoutEmail, &created.Version, &created.CreatedAt, &created.UpdatedAt,
		)
		if err != nil {
			if isUniqueViolation(err) {
				return realmentity.ErrRealmConflict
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

		if auditEvent.EventType != "" {
			auditEvent.RealmID = &created.ID
			auditEvent.ResourceID = created.ID.String()
			if err := insertAuditEventTx(ctx, tx, auditEvent); err != nil {
				return err
			}
		}

		_ = json.Unmarshal(rawSettings, &created.Settings)
		_ = json.Unmarshal(rawTheme, &created.Theme)
		created.Logo = logoRef(logoSHA)
		return nil
	})
	if err != nil {
		return realmentity.Realm{}, err
	}
	return created, nil
}

func (r *RealmRepository) GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error) {
	return scanRealm(database.Reader(ctx, r.pool).QueryRow(ctx, `
		SELECT id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
		FROM realms WHERE id = $1
	`, id))
}

func (r *RealmRepository) GetBySlug(ctx context.Context, slug string) (realmentity.Realm, error) {
	return scanRealm(database.Reader(ctx, r.pool).QueryRow(ctx, `
		SELECT id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
		FROM realms WHERE slug = $1
	`, slug))
}

var _ outbound.RealmLookup = (*RealmRepository)(nil)

// GetActiveBySlug resolves the OIDC issuer realm on every realm request. It reads only the columns it
// needs, never the theme with its logo.
func (r *RealmRepository) GetActiveBySlug(ctx context.Context, slug string) (oidcentity.RealmInfo, error) {
	var info oidcentity.RealmInfo
	var status realmentity.Status
	err := database.Reader(ctx, r.pool).QueryRow(ctx, `SELECT id, slug, status FROM realms WHERE slug = $1`, slug).Scan(&info.ID, &info.Slug, &status)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return oidcentity.RealmInfo{}, realmentity.ErrRealmNotFound
	case err != nil:
		return oidcentity.RealmInfo{}, fmt.Errorf("lookup realm: %w", err)
	case status != realmentity.StatusActive:
		return oidcentity.RealmInfo{}, oidcentity.ErrRealmDisabled
	}
	return info, nil
}

func (r *RealmRepository) List(ctx context.Context, limit, offset int) ([]realmentity.Realm, error) {
	rows, err := database.Reader(ctx, r.pool).Query(ctx, `
		SELECT id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
		FROM realms ORDER BY created_at DESC LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list realms: %w", err)
	}
	defer rows.Close()
	return collectRealms(rows)
}

func (r *RealmRepository) ListByIDs(ctx context.Context, ids []uuid.UUID, limit, offset int) ([]realmentity.Realm, error) {
	if len(ids) == 0 {
		return []realmentity.Realm{}, nil
	}
	rows, err := database.Reader(ctx, r.pool).Query(ctx, `
		SELECT id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
		FROM realms WHERE id = ANY($1) ORDER BY created_at DESC LIMIT $2 OFFSET $3
	`, ids, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list realms by ids: %w", err)
	}
	defer rows.Close()
	return collectRealms(rows)
}

func (r *RealmRepository) Update(ctx context.Context, params outbound.RealmUpdateParams) (realmentity.Realm, error) {
	var updated realmentity.Realm
	err := database.WithinRealmTx(ctx, r.pool, params.ID, func(tx pgx.Tx) error {
		cur, err := scanRealm(tx.QueryRow(ctx, `
			SELECT id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
			FROM realms WHERE id = $1 FOR UPDATE
		`, params.ID))
		if err != nil {
			return err
		}
		if cur.Version != params.ExpectedVersion {
			return realmentity.ErrRealmConflict
		}

		if params.DisplayName != nil {
			cur.DisplayName = *params.DisplayName
		}
		if params.Subtitle != nil {
			cur.Subtitle = *params.Subtitle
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
		var logoSHA *string
		err = tx.QueryRow(ctx, `
			UPDATE realms
			SET display_name = $1, subtitle = $2, status = $3, settings = $4, theme = $5, version = version + 1, updated_at = NOW()
			WHERE id = $6 AND version = $7
			RETURNING id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
		`, cur.DisplayName, cur.Subtitle, string(cur.Status), settingsJSON, themeJSON, params.ID, params.ExpectedVersion).Scan(
			&updated.ID, &updated.Slug, &updated.DisplayName, &updated.Subtitle, &updated.Status,
			&rawSettings, &rawTheme, &logoSHA, &updated.LoginWithoutEmail, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return realmentity.ErrRealmConflict
			}
			return fmt.Errorf("update realm: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &updated.Settings)
		_ = json.Unmarshal(rawTheme, &updated.Theme)
		updated.Logo = logoRef(logoSHA)
		return nil
	})
	if err != nil {
		return realmentity.Realm{}, err
	}
	return updated, nil
}

func (r *RealmRepository) Disable(ctx context.Context, id uuid.UUID, expectedVersion int) (realmentity.Realm, error) {
	disabled := realmentity.StatusDisabled
	return r.Update(ctx, outbound.RealmUpdateParams{
		ID:              id,
		ExpectedVersion: expectedVersion,
		Status:          &disabled,
	})
}

// Delete permanently removes a disabled realm that has no linked users or clients,
// and records the global audit event atomically in the same transaction.
func (r *RealmRepository) Delete(ctx context.Context, id uuid.UUID, expectedVersion int, auditEvent auditentity.Event) error {
	return database.WithinRealmTx(ctx, r.pool, id, func(tx pgx.Tx) error {
		cur, err := scanRealm(tx.QueryRow(ctx, `
			SELECT id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
			FROM realms WHERE id = $1 FOR UPDATE
		`, id))
		if err != nil {
			return err
		}
		if cur.Version != expectedVersion {
			return realmentity.ErrRealmConflict
		}
		if cur.Status != realmentity.StatusDisabled {
			return realmentity.ErrRealmMustBeDisabled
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
			return &realmentity.DependencyError{
				UsersCount:   usersCount,
				ClientsCount: clientsCount,
			}
		}

		tag, err := tx.Exec(ctx, `DELETE FROM realms WHERE id = $1 AND version = $2`, id, expectedVersion)
		if err != nil {
			return fmt.Errorf("delete realm: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return realmentity.ErrRealmConflict
		}

		if auditEvent.EventType != "" {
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
			if err := insertAuditEventTx(ctx, tx, auditEvent); err != nil {
				return err
			}
		}
		return nil
	})
}

func scanRealm(row pgx.Row) (realmentity.Realm, error) {
	var out realmentity.Realm
	var rawSettings, rawTheme []byte
	var logoSHA *string
	err := row.Scan(
		&out.ID, &out.Slug, &out.DisplayName, &out.Subtitle, &out.Status,
		&rawSettings, &rawTheme, &logoSHA, &out.LoginWithoutEmail, &out.Version, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return realmentity.Realm{}, realmentity.ErrRealmNotFound
		}
		return realmentity.Realm{}, fmt.Errorf("scan realm: %w", err)
	}
	_ = json.Unmarshal(rawSettings, &out.Settings)
	_ = json.Unmarshal(rawTheme, &out.Theme)
	out.Logo = logoRef(logoSHA)
	return out, nil
}

func collectRealms(rows pgx.Rows) ([]realmentity.Realm, error) {
	out := make([]realmentity.Realm, 0)
	for rows.Next() {
		var item realmentity.Realm
		var rawSettings, rawTheme []byte
		var logoSHA *string
		if err := rows.Scan(
			&item.ID, &item.Slug, &item.DisplayName, &item.Subtitle, &item.Status,
			&rawSettings, &rawTheme, &logoSHA, &item.LoginWithoutEmail, &item.Version, &item.CreatedAt, &item.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan realm row: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &item.Settings)
		_ = json.Unmarshal(rawTheme, &item.Theme)
		item.Logo = logoRef(logoSHA)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate realm rows: %w", err)
	}
	return out, nil
}

func logoRef(sha *string) *realmentity.LogoRef {
	if sha == nil || *sha == "" {
		return nil
	}
	return &realmentity.LogoRef{SHA256: *sha}
}

// SetLogo stores (or replaces) the realm logo and bumps the realm version, under the realm's RLS
// context. Replacing overwrites the single row, so no previous image is left behind.
func (r *RealmRepository) SetLogo(ctx context.Context, realmID uuid.UUID, expectedVersion int, logo realmentity.Logo) (realmentity.Realm, error) {
	var updated realmentity.Realm
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var err error
		updated, err = bumpLogoDigest(ctx, tx, realmID, expectedVersion, &logo.SHA256)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO realm_logos (realm_id, content_type, data, sha256, width, height)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (realm_id) DO UPDATE
			SET content_type = EXCLUDED.content_type, data = EXCLUDED.data, sha256 = EXCLUDED.sha256,
			    width = EXCLUDED.width, height = EXCLUDED.height, updated_at = NOW()
		`, realmID, logo.ContentType, logo.Data, logo.SHA256, logo.Width, logo.Height); err != nil {
			return fmt.Errorf("store realm logo: %w", err)
		}
		return nil
	})
	if err != nil {
		return realmentity.Realm{}, err
	}
	return updated, nil
}

// RemoveLogo deletes the realm logo and bumps the realm version; the realm falls back to the
// default mark. It returns realm.ErrLogoNotFound when the realm has no logo.
func (r *RealmRepository) RemoveLogo(ctx context.Context, realmID uuid.UUID, expectedVersion int) (realmentity.Realm, string, error) {
	var updated realmentity.Realm
	var previous string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		cur, err := scanRealm(tx.QueryRow(ctx, `
			SELECT id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
			FROM realms WHERE id = $1 FOR UPDATE
		`, realmID))
		if err != nil {
			return err
		}
		if cur.Version != expectedVersion {
			return realmentity.ErrRealmConflict
		}
		if cur.Logo == nil {
			return realmentity.ErrLogoNotFound
		}
		previous = cur.Logo.SHA256
		if _, err := tx.Exec(ctx, `DELETE FROM realm_logos WHERE realm_id = $1`, realmID); err != nil {
			return fmt.Errorf("delete realm logo: %w", err)
		}
		updated, err = bumpLogoDigest(ctx, tx, realmID, expectedVersion, nil)
		return err
	})
	if err != nil {
		return realmentity.Realm{}, "", err
	}
	return updated, previous, nil
}

// GetLogo reads the realm logo bytes under the realm's RLS context.
func (r *RealmRepository) GetLogo(ctx context.Context, realmID uuid.UUID) (realmentity.Logo, error) {
	var logo realmentity.Logo
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var w, h *int
		err := tx.QueryRow(ctx, `
			SELECT content_type, data, sha256, width, height FROM realm_logos WHERE realm_id = $1
		`, realmID).Scan(&logo.ContentType, &logo.Data, &logo.SHA256, &w, &h)
		if errors.Is(err, pgx.ErrNoRows) {
			return realmentity.ErrLogoNotFound
		}
		if err != nil {
			return fmt.Errorf("read realm logo: %w", err)
		}
		if w != nil && h != nil {
			logo.Width, logo.Height = *w, *h
		}
		return nil
	})
	return logo, err
}

// bumpLogoDigest records the logo digest on the realm row with optimistic locking.
func bumpLogoDigest(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, expectedVersion int, sha *string) (realmentity.Realm, error) {
	updated, err := scanRealm(tx.QueryRow(ctx, `
		UPDATE realms SET logo_sha256 = $1, version = version + 1, updated_at = NOW()
		WHERE id = $2 AND version = $3
		RETURNING id, slug, display_name, subtitle, status, settings, theme, logo_sha256, login_without_email, version, created_at, updated_at
	`, sha, realmID, expectedVersion))
	if errors.Is(err, realmentity.ErrRealmNotFound) {
		// The realm exists (the RLS-scoped transaction was opened for it) unless it was deleted:
		// tell the two cases apart so a stale version reads as a conflict.
		var exists bool
		if qErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM realms WHERE id = $1)`, realmID).Scan(&exists); qErr == nil && exists {
			return realmentity.Realm{}, realmentity.ErrRealmConflict
		}
	}
	return updated, err
}
