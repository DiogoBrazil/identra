package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

// UpdateParams defines mutable fields for an existing client.
type UpdateParams struct {
	ID                     uuid.UUID
	ExpectedVersion        int
	Name                   *string
	Description            *string
	Status                 *Status
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedOrigins         []string
	Audiences              []string
	AllowedScopes          []string
	DefaultScopes          []string
	BackChannelLogoutURI   *string
	Settings               *Settings
}

// Repository defines realm-isolated persistence for OAuth/OIDC clients and secrets.
type Repository interface {
	Create(ctx context.Context, c Client, initialSecretHash string, auditEvent audit.Event) (Client, error)
	GetByID(ctx context.Context, realmID, id uuid.UUID) (Client, error)
	GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (Client, error)
	List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]Client, error)
	Update(ctx context.Context, realmID uuid.UUID, params UpdateParams, auditEvent audit.Event) (Client, error)
	Disable(ctx context.Context, realmID, id uuid.UUID, expectedVersion int, auditEvent audit.Event) (Client, error)
	Delete(ctx context.Context, realmID, id uuid.UUID, expectedVersion int, auditEvent audit.Event) error
	RotateSecret(ctx context.Context, realmID, clientRefID uuid.UUID, newSecretHash, desc string, prevExpiresAt *time.Time, auditEvent audit.Event) error
	ListActiveSecretHashes(ctx context.Context, realmID uuid.UUID, clientID string) ([]string, error)
}

// PostgresRepository implements Repository over PostgreSQL 19 within WithinRealmTx.
type PostgresRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresRepository creates a PostgreSQL-backed client repository.
func NewPostgresRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresRepository {
	return &PostgresRepository{pool: pool, auditSvc: auditSvc}
}

// Create inserts a client, its optional initial confidential secret, and an audit event atomically.
func (r *PostgresRepository) Create(ctx context.Context, c Client, initialSecretHash string, auditEvent audit.Event) (Client, error) {
	settingsBytes, err := json.Marshal(c.Settings)
	if err != nil {
		return Client{}, fmt.Errorf("marshal client settings: %w", err)
	}

	var created Client
	err = database.WithinRealmTx(ctx, r.pool, c.RealmID, func(tx pgx.Tx) error {
		var rawSettings []byte
		err := tx.QueryRow(ctx, `
			INSERT INTO clients (
				id, realm_id, client_id, name, description, client_type, status,
				redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
				allowed_scopes, default_scopes, backchannel_logout_uri, settings
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
			RETURNING id, realm_id, client_id, name, description, client_type, status,
			          redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			          allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
		`, c.ID, c.RealmID, c.ClientID, c.Name, c.Description, string(c.ClientType), string(c.Status),
			nonNilSlice(c.RedirectURIs), nonNilSlice(c.PostLogoutRedirectURIs), nonNilSlice(c.AllowedOrigins),
			nonNilSlice(c.Audiences), nonNilSlice(c.AllowedScopes), nonNilSlice(c.DefaultScopes),
			c.BackChannelLogoutURI, settingsBytes,
		).Scan(
			&created.ID, &created.RealmID, &created.ClientID, &created.Name, &created.Description,
			&created.ClientType, &created.Status, &created.RedirectURIs, &created.PostLogoutRedirectURIs,
			&created.AllowedOrigins, &created.Audiences, &created.AllowedScopes, &created.DefaultScopes,
			&created.BackChannelLogoutURI, &rawSettings, &created.Version, &created.CreatedAt, &created.UpdatedAt,
		)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrClientConflict
			}
			return fmt.Errorf("insert client: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &created.Settings)

		if initialSecretHash != "" {
			if _, err := tx.Exec(ctx, `
				INSERT INTO client_secrets (realm_id, client_ref_id, secret_hash, description)
				VALUES ($1, $2, $3, 'initial')
			`, c.RealmID, created.ID, initialSecretHash); err != nil {
				return fmt.Errorf("insert initial client secret: %w", err)
			}
		}

		if r.auditSvc != nil {
			auditEvent.RealmID = &c.RealmID
			auditEvent.ResourceID = created.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return created, err
}

// GetByID fetches a client by UUID within realmID.
func (r *PostgresRepository) GetByID(ctx context.Context, realmID, id uuid.UUID) (Client, error) {
	var out Client
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanClient(tx.QueryRow(ctx, `
			SELECT id, realm_id, client_id, name, description, client_type, status,
			       redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			       allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
			FROM clients WHERE realm_id = $1 AND id = $2
		`, realmID, id), &out)
	})
	return out, err
}

// GetByClientID fetches a client by OAuth client_id within realmID.
func (r *PostgresRepository) GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (Client, error) {
	var out Client
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return scanClient(tx.QueryRow(ctx, `
			SELECT id, realm_id, client_id, name, description, client_type, status,
			       redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			       allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
			FROM clients WHERE realm_id = $1 AND client_id = $2
		`, realmID, clientID), &out)
	})
	return out, err
}

// List returns paginated clients for realmID.
func (r *PostgresRepository) List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]Client, error) {
	var out []Client
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, client_id, name, description, client_type, status,
			       redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			       allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
			FROM clients
			WHERE realm_id = $1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3
		`, realmID, limit, offset)
		if err != nil {
			return fmt.Errorf("list clients: %w", err)
		}
		defer rows.Close()

		out = make([]Client, 0)
		for rows.Next() {
			var c Client
			var rawSettings []byte
			if err := rows.Scan(
				&c.ID, &c.RealmID, &c.ClientID, &c.Name, &c.Description,
				&c.ClientType, &c.Status, &c.RedirectURIs, &c.PostLogoutRedirectURIs,
				&c.AllowedOrigins, &c.Audiences, &c.AllowedScopes, &c.DefaultScopes,
				&c.BackChannelLogoutURI, &rawSettings, &c.Version, &c.CreatedAt, &c.UpdatedAt,
			); err != nil {
				return err
			}
			_ = json.Unmarshal(rawSettings, &c.Settings)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Update modifies mutable client fields with optimistic locking.
func (r *PostgresRepository) Update(ctx context.Context, realmID uuid.UUID, params UpdateParams, auditEvent audit.Event) (Client, error) {
	var updated Client
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var cur Client
		if err := scanClient(tx.QueryRow(ctx, `
			SELECT id, realm_id, client_id, name, description, client_type, status,
			       redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			       allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
			FROM clients WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, params.ID), &cur); err != nil {
			return err
		}
		if cur.Version != params.ExpectedVersion {
			return ErrClientConflict
		}

		if params.Name != nil {
			cur.Name = *params.Name
		}
		if params.Description != nil {
			cur.Description = *params.Description
		}
		if params.Status != nil {
			cur.Status = *params.Status
		}
		if params.RedirectURIs != nil {
			cur.RedirectURIs = params.RedirectURIs
		}
		if params.PostLogoutRedirectURIs != nil {
			cur.PostLogoutRedirectURIs = params.PostLogoutRedirectURIs
		}
		if params.AllowedOrigins != nil {
			cur.AllowedOrigins = params.AllowedOrigins
		}
		if params.Audiences != nil {
			cur.Audiences = params.Audiences
		}
		if params.AllowedScopes != nil {
			cur.AllowedScopes = params.AllowedScopes
		}
		if params.DefaultScopes != nil {
			cur.DefaultScopes = params.DefaultScopes
		}
		if params.BackChannelLogoutURI != nil {
			cur.BackChannelLogoutURI = *params.BackChannelLogoutURI
		}
		if params.Settings != nil {
			cur.Settings = *params.Settings
		}

		settingsBytes, err := json.Marshal(cur.Settings)
		if err != nil {
			return err
		}

		var rawSettings []byte
		err = tx.QueryRow(ctx, `
			UPDATE clients
			SET name = $1, description = $2, status = $3, redirect_uris = $4,
			    post_logout_redirect_uris = $5, allowed_origins = $6, audiences = $7,
			    allowed_scopes = $8, default_scopes = $9, backchannel_logout_uri = $10,
			    settings = $11, version = version + 1, updated_at = NOW()
			WHERE realm_id = $12 AND id = $13 AND version = $14
			RETURNING id, realm_id, client_id, name, description, client_type, status,
			          redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			          allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
		`, cur.Name, cur.Description, string(cur.Status), nonNilSlice(cur.RedirectURIs),
			nonNilSlice(cur.PostLogoutRedirectURIs), nonNilSlice(cur.AllowedOrigins), nonNilSlice(cur.Audiences),
			nonNilSlice(cur.AllowedScopes), nonNilSlice(cur.DefaultScopes), cur.BackChannelLogoutURI,
			settingsBytes, realmID, params.ID, params.ExpectedVersion,
		).Scan(
			&updated.ID, &updated.RealmID, &updated.ClientID, &updated.Name, &updated.Description,
			&updated.ClientType, &updated.Status, &updated.RedirectURIs, &updated.PostLogoutRedirectURIs,
			&updated.AllowedOrigins, &updated.Audiences, &updated.AllowedScopes, &updated.DefaultScopes,
			&updated.BackChannelLogoutURI, &rawSettings, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrClientConflict
			}
			return fmt.Errorf("update client: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &updated.Settings)

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = updated.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return updated, err
}

// Disable transitions a client to disabled status with optimistic locking.
func (r *PostgresRepository) Disable(ctx context.Context, realmID, id uuid.UUID, expectedVersion int, auditEvent audit.Event) (Client, error) {
	disabled := StatusDisabled
	return r.Update(ctx, realmID, UpdateParams{
		ID:              id,
		ExpectedVersion: expectedVersion,
		Status:          &disabled,
	}, auditEvent)
}

// Delete permanently removes a client (cascading secrets, consents, sessions, and tokens) with optimistic locking.
func (r *PostgresRepository) Delete(ctx context.Context, realmID, id uuid.UUID, expectedVersion int, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var cur Client
		if err := scanClient(tx.QueryRow(ctx, `
			SELECT id, realm_id, client_id, name, description, client_type, status,
			       redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			       allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
			FROM clients WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, id), &cur); err != nil {
			return err
		}
		if cur.Version != expectedVersion {
			return ErrClientConflict
		}

		tag, err := tx.Exec(ctx, `DELETE FROM clients WHERE realm_id = $1 AND id = $2 AND version = $3`, realmID, id, expectedVersion)
		if err != nil {
			return fmt.Errorf("delete client: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrClientConflict
		}

		if r.auditSvc != nil {
			meta := make(map[string]any, len(auditEvent.Metadata)+2)
			for k, v := range auditEvent.Metadata {
				meta[k] = v
			}
			meta["client_id"] = cur.ClientID
			meta["name"] = cur.Name
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = id.String()
			auditEvent.Metadata = meta
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// RotateSecret inserts a new active secret hash and sets expiration/revocation on previous active secrets.
func (r *PostgresRepository) RotateSecret(ctx context.Context, realmID, clientRefID uuid.UUID, newSecretHash, desc string, prevExpiresAt *time.Time, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if prevExpiresAt == nil {
			if _, err := tx.Exec(ctx, `
				UPDATE client_secrets SET revoked_at = NOW()
				WHERE realm_id = $1 AND client_ref_id = $2 AND revoked_at IS NULL
			`, realmID, clientRefID); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `
				UPDATE client_secrets SET expires_at = COALESCE(LEAST(expires_at, $3), $3)
				WHERE realm_id = $1 AND client_ref_id = $2 AND revoked_at IS NULL
			`, realmID, clientRefID, *prevExpiresAt); err != nil {
				return err
			}
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO client_secrets (realm_id, client_ref_id, secret_hash, description)
			VALUES ($1, $2, $3, $4)
		`, realmID, clientRefID, newSecretHash, desc); err != nil {
			return fmt.Errorf("insert rotated secret: %w", err)
		}

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = clientRefID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// ListActiveSecretHashes returns non-revoked, non-expired secret hashes for clientID in realmID.
func (r *PostgresRepository) ListActiveSecretHashes(ctx context.Context, realmID uuid.UUID, clientID string) ([]string, error) {
	var hashes []string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT cs.secret_hash
			FROM client_secrets cs
			JOIN clients c ON c.realm_id = cs.realm_id AND c.id = cs.client_ref_id
			WHERE c.realm_id = $1
			  AND c.client_id = $2
			  AND c.status = 'active'
			  AND cs.revoked_at IS NULL
			  AND (cs.expires_at IS NULL OR cs.expires_at > NOW())
		`, realmID, clientID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				return err
			}
			hashes = append(hashes, h)
		}
		return rows.Err()
	})
	return hashes, err
}

func scanClient(row pgx.Row, out *Client) error {
	var rawSettings []byte
	err := row.Scan(
		&out.ID, &out.RealmID, &out.ClientID, &out.Name, &out.Description,
		&out.ClientType, &out.Status, &out.RedirectURIs, &out.PostLogoutRedirectURIs,
		&out.AllowedOrigins, &out.Audiences, &out.AllowedScopes, &out.DefaultScopes,
		&out.BackChannelLogoutURI, &rawSettings, &out.Version, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrClientNotFound
		}
		return fmt.Errorf("scan client: %w", err)
	}
	_ = json.Unmarshal(rawSettings, &out.Settings)
	return nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
