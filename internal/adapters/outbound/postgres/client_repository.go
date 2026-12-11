package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.ClientRepository = (*ClientRepository)(nil)

// ClientRepository implements outbound.ClientRepository over PostgreSQL 19 within WithinRealmTx.
type ClientRepository struct {
	pool *pgxpool.Pool
}

// NewClientRepository creates a PostgreSQL-backed client repository.
func NewClientRepository(pool *pgxpool.Pool) *ClientRepository {
	return &ClientRepository{pool: pool}
}

func (r *ClientRepository) Create(ctx context.Context, c cliententity.Client, initialSecretHash string) (cliententity.Client, error) {
	settingsBytes, err := json.Marshal(c.Settings)
	if err != nil {
		return cliententity.Client{}, fmt.Errorf("marshal client settings: %w", err)
	}

	var created cliententity.Client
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
			if isUniqueViolation(err) {
				return cliententity.ErrClientConflict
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
		return nil
	})
	return created, err
}

func (r *ClientRepository) GetByID(ctx context.Context, realmID, id uuid.UUID) (cliententity.Client, error) {
	var out cliententity.Client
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

func (r *ClientRepository) GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error) {
	var out cliententity.Client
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

func (r *ClientRepository) List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]cliententity.Client, error) {
	var out []cliententity.Client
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

		out = make([]cliententity.Client, 0)
		for rows.Next() {
			var c cliententity.Client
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

func (r *ClientRepository) Update(ctx context.Context, realmID uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error) {
	var updated cliententity.Client
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var cur cliententity.Client
		if err := scanClient(tx.QueryRow(ctx, `
			SELECT id, realm_id, client_id, name, description, client_type, status,
			       redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			       allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
			FROM clients WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, params.ID), &cur); err != nil {
			return err
		}
		if cur.Version != params.ExpectedVersion {
			return cliententity.ErrClientConflict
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
				return cliententity.ErrClientConflict
			}
			return fmt.Errorf("update client: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &updated.Settings)
		return nil
	})
	return updated, err
}

func (r *ClientRepository) Disable(ctx context.Context, realmID, id uuid.UUID, expectedVersion int) (cliententity.Client, error) {
	disabled := cliententity.StatusDisabled
	return r.Update(ctx, realmID, outbound.ClientUpdateParams{
		ID:              id,
		ExpectedVersion: expectedVersion,
		Status:          &disabled,
	})
}

func (r *ClientRepository) Delete(ctx context.Context, realmID, id uuid.UUID, expectedVersion int) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var cur cliententity.Client
		if err := scanClient(tx.QueryRow(ctx, `
			SELECT id, realm_id, client_id, name, description, client_type, status,
			       redirect_uris, post_logout_redirect_uris, allowed_origins, audiences,
			       allowed_scopes, default_scopes, backchannel_logout_uri, settings, version, created_at, updated_at
			FROM clients WHERE realm_id = $1 AND id = $2 FOR UPDATE
		`, realmID, id), &cur); err != nil {
			return err
		}
		if cur.Version != expectedVersion {
			return cliententity.ErrClientConflict
		}

		tag, err := tx.Exec(ctx, `DELETE FROM clients WHERE realm_id = $1 AND id = $2 AND version = $3`, realmID, id, expectedVersion)
		if err != nil {
			return fmt.Errorf("delete client: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return cliententity.ErrClientConflict
		}
		return nil
	})
}

func (r *ClientRepository) RotateSecret(ctx context.Context, realmID, clientRefID uuid.UUID, newSecretHash, desc string, prevExpiresAt *time.Time) error {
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
		return nil
	})
}

func (r *ClientRepository) ListActiveSecretHashes(ctx context.Context, realmID uuid.UUID, clientID string) ([]string, error) {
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

// clientColumnsC lists the columns scanned by clientScanTargets, for a query aliasing clients as c.
const clientColumnsC = `c.id, c.realm_id, c.client_id, c.name, c.description, c.client_type, c.status,
	c.redirect_uris, c.post_logout_redirect_uris, c.allowed_origins, c.audiences,
	c.allowed_scopes, c.default_scopes, c.backchannel_logout_uri, c.settings, c.version, c.created_at, c.updated_at`

// clientScanTargets returns the scan destinations of the client columns, in clientColumnsC order;
// the settings JSON goes to rawSettings.
func clientScanTargets(out *cliententity.Client, rawSettings *[]byte) []any {
	return []any{
		&out.ID, &out.RealmID, &out.ClientID, &out.Name, &out.Description,
		&out.ClientType, &out.Status, &out.RedirectURIs, &out.PostLogoutRedirectURIs,
		&out.AllowedOrigins, &out.Audiences, &out.AllowedScopes, &out.DefaultScopes,
		&out.BackChannelLogoutURI, rawSettings, &out.Version, &out.CreatedAt, &out.UpdatedAt,
	}
}

func scanClient(row pgx.Row, out *cliententity.Client) error {
	var rawSettings []byte
	err := row.Scan(clientScanTargets(out, &rawSettings)...)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return cliententity.ErrClientNotFound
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
