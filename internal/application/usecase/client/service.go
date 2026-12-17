// Package client implements application use cases for OAuth 2.0 / OIDC clients and asymmetric credentials.
package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var _ inbound.ClientUseCase = (*Service)(nil)

// SchemaLookup provides read-only access to a realm's published schema for claim source validation.
type SchemaLookup interface {
	GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error)
}

// RealmLookup reads the realm settings that claim source validation depends on.
type RealmLookup interface {
	GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error)
}

// Service manages OAuth 2.0 / OIDC clients and confidential credentials within a realm.
type Service struct {
	repo         outbound.ClientRepository
	keyRepo      outbound.ClientPublicKeyRepository
	keyValidator outbound.ClientPublicKeyValidator
	tx           outbound.TxManager
	audit        inbound.AuditUseCase
	// schemas validates claim mappings against the published user schema; nil skips that check.
	schemas SchemaLookup
	// realms tells which attribute is the realm's verified e-mail; nil treats it as any other.
	realms         RealmLookup
	callbackPolicy func(string) error
}

// NewService creates a client Service.
func NewService(
	repo outbound.ClientRepository,
	keyRepo outbound.ClientPublicKeyRepository,
	keyValidator outbound.ClientPublicKeyValidator,
	tx outbound.TxManager,
	audit inbound.AuditUseCase,
	schemas SchemaLookup,
	options ...Option,
) *Service {
	svc := &Service{
		repo:         repo,
		keyRepo:      keyRepo,
		keyValidator: keyValidator,
		tx:           tx,
		audit:        audit,
		schemas:      schemas,
	}
	for _, opt := range options {
		opt(svc)
	}
	return svc
}

// Option configures the validation policy used by the deployment.
type Option func(*Service)

func WithCallbackPolicy(validate func(string) error) Option {
	return func(s *Service) { s.callbackPolicy = validate }
}

// WithRealmLookup lets custom claims read the realm's verified e-mail attribute even when users can
// change it.
func WithRealmLookup(realms RealmLookup) Option {
	return func(s *Service) { s.realms = realms }
}

func (s *Service) Create(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params inbound.CreateClientParams) (inbound.CreateClientResult, error) {
	if err := cliententity.ValidateClientID(params.ClientID); err != nil {
		return inbound.CreateClientResult{}, err
	}
	name := strings.TrimSpace(params.Name)
	if name == "" || len(name) > 120 {
		return inbound.CreateClientResult{}, fmt.Errorf("%w: name must be 1..120 characters", cliententity.ErrInvalidClientConfig)
	}
	if params.ClientType != cliententity.TypePublic && params.ClientType != cliententity.TypeConfidential {
		return inbound.CreateClientResult{}, fmt.Errorf("%w: client_type must be public or confidential", cliententity.ErrInvalidClientConfig)
	}
	for _, uri := range params.RedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return inbound.CreateClientResult{}, err
		}
	}
	for _, uri := range params.PostLogoutRedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return inbound.CreateClientResult{}, err
		}
	}

	settings := cliententity.DefaultSettings()
	if params.Settings != nil {
		settings = *params.Settings
		def := cliententity.DefaultSettings()
		if settings.AccessTokenTTLSeconds == 0 {
			settings.AccessTokenTTLSeconds = def.AccessTokenTTLSeconds
		}
		if settings.IDTokenTTLSeconds == 0 {
			settings.IDTokenTTLSeconds = def.IDTokenTTLSeconds
		}
		if settings.RefreshTokenTTLSeconds == 0 {
			settings.RefreshTokenTTLSeconds = def.RefreshTokenTTLSeconds
		}
		if settings.AccessTokenFormat == "" {
			settings.AccessTokenFormat = def.AccessTokenFormat
		}
	}
	if err := settings.Validate(); err != nil {
		return inbound.CreateClientResult{}, err
	}
	if err := validateClientShape(params.ClientType, settings, params.RedirectURIs); err != nil {
		return inbound.CreateClientResult{}, err
	}

	if err := validateRegularScopes(params.AllowedScopes, params.DefaultScopes); err != nil {
		return inbound.CreateClientResult{}, err
	}
	allowedScopes := normalizeScopes(params.AllowedScopes, []string{"openid", "profile", "email", "phone", "offline_access"})
	defaultScopes := normalizeScopes(params.DefaultScopes, []string{"openid"})
	if err := s.validateConfiguration(params.AllowedOrigins, params.Audiences, params.BackChannelLogoutURI, allowedScopes, defaultScopes); err != nil {
		return inbound.CreateClientResult{}, err
	}
	if err := validateMappingScopes(settings, allowedScopes); err != nil {
		return inbound.CreateClientResult{}, err
	}
	if err := s.validateClaimSources(ctx, realmID, settings); err != nil {
		return inbound.CreateClientResult{}, err
	}

	id := uuid.NewV7()

	c := cliententity.Client{
		ID:                     id,
		RealmID:                realmID,
		ClientID:               params.ClientID,
		Name:                   name,
		Description:            strings.TrimSpace(params.Description),
		ClientType:             params.ClientType,
		Status:                 cliententity.StatusActive,
		RedirectURIs:           params.RedirectURIs,
		PostLogoutRedirectURIs: params.PostLogoutRedirectURIs,
		AllowedOrigins:         params.AllowedOrigins,
		Audiences:              params.Audiences,
		AllowedScopes:          allowedScopes,
		DefaultScopes:          defaultScopes,
		BackChannelLogoutURI:   strings.TrimSpace(params.BackChannelLogoutURI),
		Settings:               settings,
		Version:                1,
	}

	var created cliententity.Client
	run := func(txCtx context.Context) error {
		var err error
		created, err = s.repo.Create(txCtx, c)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "client.created",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "client",
			ResourceID:   created.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"client_id": params.ClientID, "client_type": string(params.ClientType)},
		})
	}
	err := txaudit.InRealm(ctx, s.tx, realmID, run)
	if err != nil {
		return inbound.CreateClientResult{}, err
	}
	return inbound.CreateClientResult{Client: created}, nil
}

func (s *Service) GetByID(ctx context.Context, realmID, id uuid.UUID) (cliententity.Client, error) {
	return s.repo.GetByID(ctx, realmID, id)
}

func (s *Service) GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error) {
	return s.repo.GetByClientID(ctx, realmID, clientID)
}

func (s *Service) List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]cliententity.Client, error) {
	if limit <= 0 || limit > 100 {
		return nil, errors.New("limit must be between 1 and 100")
	}
	if offset < 0 {
		offset = 0
	}
	return s.repo.List(ctx, realmID, limit, offset)
}

func (s *Service) Update(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error) {
	if params.Name != nil {
		trimmed := strings.TrimSpace(*params.Name)
		if trimmed == "" || len(trimmed) > 120 {
			return cliententity.Client{}, fmt.Errorf("%w: name must be 1..120 characters", cliententity.ErrInvalidClientConfig)
		}
		params.Name = &trimmed
	}
	if params.Status != nil && *params.Status != cliententity.StatusActive && *params.Status != cliententity.StatusDisabled {
		return cliententity.Client{}, fmt.Errorf("%w: invalid client status", cliententity.ErrInvalidClientConfig)
	}
	for _, uri := range params.RedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return cliententity.Client{}, err
		}
	}
	for _, uri := range params.PostLogoutRedirectURIs {
		if err := cliententity.ValidateRedirectURI(uri); err != nil {
			return cliententity.Client{}, err
		}
	}
	if params.Settings != nil {
		if params.Settings.AccessTokenFormat == "" {
			params.Settings.AccessTokenFormat = cliententity.AccessTokenFormatJWT
		}
		if err := params.Settings.Validate(); err != nil {
			return cliententity.Client{}, err
		}
		if err := s.validateClaimSources(ctx, realmID, *params.Settings); err != nil {
			return cliententity.Client{}, err
		}
	}
	if err := validateRegularScopes(params.AllowedScopes, params.DefaultScopes); err != nil {
		return cliententity.Client{}, err
	}

	if params.AllowedScopes != nil {
		params.AllowedScopes = normalizeScopes(params.AllowedScopes, []string{"openid"})
	}
	if params.DefaultScopes != nil {
		params.DefaultScopes = normalizeScopes(params.DefaultScopes, []string{"openid"})
	}
	var updated cliententity.Client
	run := func(txCtx context.Context) error {
		cur, err := s.repo.GetByID(txCtx, realmID, params.ID)
		if err != nil {
			return err
		}
		settings, scopes, redirects := cur.Settings, cur.AllowedScopes, cur.RedirectURIs
		defaults, origins, audiences, callback := cur.DefaultScopes, cur.AllowedOrigins, cur.Audiences, cur.BackChannelLogoutURI
		if params.DefaultScopes != nil {
			defaults = params.DefaultScopes
		}
		if params.AllowedOrigins != nil {
			origins = params.AllowedOrigins
		}
		if params.Audiences != nil {
			audiences = params.Audiences
		}
		if params.BackChannelLogoutURI != nil {
			callback = *params.BackChannelLogoutURI
		}

		if params.Settings != nil {
			settings = *params.Settings
		}
		if params.AllowedScopes != nil {
			scopes = params.AllowedScopes
		}
		if params.RedirectURIs != nil {
			redirects = params.RedirectURIs
		}
		if err := validateClientShape(cur.ClientType, settings, redirects); err != nil {
			return err
		}
		if err := validateMappingScopes(settings, scopes); err != nil {
			return err
		}
		if err := s.validateConfiguration(origins, audiences, callback, scopes, defaults); err != nil {
			return err
		}
		updated, err = s.repo.Update(txCtx, realmID, params)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "client.updated",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "client",
			ResourceID:   updated.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

func (s *Service) Disable(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (cliententity.Client, error) {
	var updated cliententity.Client
	run := func(txCtx context.Context) error {
		var err error
		updated, err = s.repo.Disable(txCtx, realmID, id, expectedVersion)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "client.disabled",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "client",
			ResourceID:   updated.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	err := txaudit.InRealm(ctx, s.tx, realmID, run)
	return updated, err
}

func (s *Service) Delete(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error {
	run := func(txCtx context.Context) error {
		if s.keyRepo == nil || s.tx == nil || s.audit == nil {
			return errors.New("credential custody is unavailable")
		}
		if err := s.keyRepo.LockClientForDeletion(txCtx, realmID, id); err != nil {
			return err
		}
		keys, err := s.keyRepo.ListPublicKeys(txCtx, realmID, id)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if key.RevokedAt != nil {
				continue
			}
			if _, err := s.RevokePublicKey(txCtx, realmID, actorType, actorID, id, key.ID); err != nil {
				return err
			}
		}
		cur, err := s.repo.GetByID(txCtx, realmID, id)
		if err != nil {
			return err
		}
		if err := s.repo.Delete(txCtx, realmID, id, expectedVersion); err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "client.deleted",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "client",
			ResourceID:   id.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"client_id": cur.ClientID, "name": cur.Name},
		})
	}
	return txaudit.InRealm(ctx, s.tx, realmID, run)
}

func (s *Service) CanManageCredentials(ctx context.Context, realmID, actorID uuid.UUID) (bool, error) {
	err := s.keyRepo.RequireCredentialAuthority(ctx, realmID, actorID, false)
	if errors.Is(err, cliententity.ErrCredentialAuthority) {
		return false, nil
	}
	return err == nil, err
}

func (s *Service) ListCredentialDelegates(ctx context.Context, realmID, actorID uuid.UUID) ([]cliententity.CredentialDelegate, error) {
	var members []cliententity.CredentialDelegate
	err := s.tx.WithinRealm(ctx, realmID, func(ctx context.Context) error {
		if err := s.keyRepo.RequireCredentialAuthority(ctx, realmID, actorID, true); err != nil {
			return err
		}
		var err error
		members, err = s.keyRepo.ListCredentialDelegates(ctx, realmID)
		return err
	})
	return members, err
}

func (s *Service) SetCredentialDelegation(ctx context.Context, realmID, actorID, targetID uuid.UUID, granted bool) error {
	return s.tx.WithinRealm(ctx, realmID, func(ctx context.Context) error {
		if err := s.keyRepo.RequireCredentialAuthority(ctx, realmID, actorID, true); err != nil {
			return err
		}
		if err := s.keyRepo.SetCredentialDelegation(ctx, realmID, targetID, granted); err != nil {
			return err
		}
		event := "client.credential_delegation.revoked"
		if granted {
			event = "client.credential_delegation.granted"
		}
		return s.audit.Record(ctx, auditentity.Event{RealmID: &realmID, ActorType: auditentity.ActorAdministrator, ActorID: &actorID, ResourceType: "administrator", ResourceID: targetID.String(), EventType: event, Outcome: auditentity.OutcomeSuccess})
	})
}

func (s *Service) authorizeKeyMutation(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID) error {
	if actorType != auditentity.ActorAdministrator || actorID == nil {
		return cliententity.ErrCredentialAuthority
	}
	return s.keyRepo.RequireCredentialAuthority(ctx, realmID, *actorID, false)
}

func (s *Service) RegisterPublicKey(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params inbound.RegisterClientKeyParams) (cliententity.ClientPublicKey, error) {
	if s.keyRepo == nil || s.keyValidator == nil {
		return cliententity.ClientPublicKey{}, fmt.Errorf("%w: client public keys are not configured", cliententity.ErrInvalidClientKey)
	}
	if !cliententity.IsValidPurpose(params.Purpose) {
		return cliententity.ClientPublicKey{}, fmt.Errorf("%w: purpose must be client_auth or http_signature", cliententity.ErrInvalidClientKey)
	}
	kid := strings.TrimSpace(params.KID)
	if err := cliententity.ValidateKID(kid); err != nil {
		return cliententity.ClientPublicKey{}, err
	}
	desc := strings.TrimSpace(params.Description)
	if len(desc) > 256 {
		return cliententity.ClientPublicKey{}, fmt.Errorf("%w: description must be at most 256 characters", cliententity.ErrInvalidClientKey)
	}
	if params.NotBefore != nil && params.ExpiresAt != nil && !params.ExpiresAt.After(*params.NotBefore) {
		return cliententity.ClientPublicKey{}, fmt.Errorf("%w: expires_at must be after not_before", cliententity.ErrInvalidClientKey)
	}
	validated, err := s.keyValidator.ValidatePublicJWK(params.Purpose, kid, params.PublicJWK)
	if err != nil {
		return cliententity.ClientPublicKey{}, err
	}

	var registered cliententity.ClientPublicKey
	run := func(txCtx context.Context) error {
		if err := s.authorizeKeyMutation(txCtx, realmID, actorType, actorID); err != nil {
			return err
		}

		c, err := s.repo.GetByID(txCtx, realmID, params.ClientRefID)
		if err != nil {
			return err
		}
		if c.ClientType != cliententity.TypeConfidential {
			return cliententity.ErrPublicClientKeysUnsupported
		}
		registered, err = s.keyRepo.RegisterPublicKey(txCtx, cliententity.ClientPublicKey{
			ID:            uuid.NewV7(),
			RealmID:       realmID,
			ClientRefID:   params.ClientRefID,
			Purpose:       params.Purpose,
			KID:           kid,
			PublicJWK:     validated.CanonicalJWK,
			Thumbprint:    validated.Thumbprint,
			ThumbprintJKT: validated.ThumbprintJKT,
			Description:   desc,
			NotBefore:     params.NotBefore,
			ExpiresAt:     params.ExpiresAt,
		})
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "client.key.registered",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "client_public_key",
			ResourceID:   registered.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata: map[string]any{
				"client_ref_id":  params.ClientRefID.String(),
				"client_id":      c.ClientID,
				"purpose":        string(params.Purpose),
				"kid":            kid,
				"thumbprint_jkt": validated.ThumbprintJKT,
			},
		})
	}
	if err := txaudit.InRealm(ctx, s.tx, realmID, run); err != nil {
		return cliententity.ClientPublicKey{}, err
	}
	return registered, nil
}

func (s *Service) ListPublicKeys(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, clientRefID uuid.UUID) ([]cliententity.ClientPublicKey, error) {
	if s.keyRepo == nil || s.tx == nil {
		return nil, fmt.Errorf("%w: client public keys are not configured", cliententity.ErrInvalidClientKey)
	}
	var keys []cliententity.ClientPublicKey
	err := txaudit.InRealm(ctx, s.tx, realmID, func(txCtx context.Context) error {
		if err := s.authorizeKeyMutation(txCtx, realmID, actorType, actorID); err != nil {
			return err
		}
		client, err := s.repo.GetByID(txCtx, realmID, clientRefID)
		if err != nil {
			return err
		}
		keys, err = s.keyRepo.ListPublicKeys(txCtx, realmID, clientRefID)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "client.keys.listed",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "client",
			ResourceID:   clientRefID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"client_id": client.ClientID},
		})
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

func (s *Service) RevokePublicKey(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, clientRefID, keyID uuid.UUID) (cliententity.ClientPublicKey, error) {
	if s.keyRepo == nil {
		return cliententity.ClientPublicKey{}, fmt.Errorf("%w: client public keys are not configured", cliententity.ErrInvalidClientKey)
	}
	var revoked cliententity.ClientPublicKey
	run := func(txCtx context.Context) error {
		if err := s.authorizeKeyMutation(txCtx, realmID, actorType, actorID); err != nil {
			return err
		}

		var err error
		revoked, err = s.keyRepo.RevokePublicKey(txCtx, realmID, clientRefID, keyID)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "client.key.revoked",
			ActorType:    actorType,
			ActorID:      actorID,
			ResourceType: "client_public_key",
			ResourceID:   revoked.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata: map[string]any{
				"client_ref_id":  clientRefID.String(),
				"purpose":        string(revoked.Purpose),
				"kid":            revoked.KID,
				"thumbprint_jkt": revoked.ThumbprintJKT,
			},
		})
	}
	if err := txaudit.InRealm(ctx, s.tx, realmID, run); err != nil {
		return cliententity.ClientPublicKey{}, err
	}
	return revoked, nil
}

// validateClaimSources verifies that every custom claim mapping in settings references
// a non-sensitive attribute in the realm's published schema that users cannot set to any value they like.
func (s *Service) validateClaimSources(ctx context.Context, realmID uuid.UUID, settings cliententity.Settings) error {
	if len(settings.ClaimMappings) == 0 || s.schemas == nil {
		return nil
	}
	sv, err := s.schemas.GetPublishedSchema(ctx, realmID)
	if err != nil {
		if errors.Is(err, identityentity.ErrSchemaNotPublished) || errors.Is(err, identityentity.ErrSchemaNotFound) {
			return fmt.Errorf("%w: publish a user schema before adding custom claim mappings", cliententity.ErrInvalidClientConfig)
		}
		return err
	}
	emailAttr := ""
	if s.realms != nil {
		rl, err := s.realms.GetByID(ctx, realmID)
		if err != nil {
			return err
		}
		emailAttr = rl.Settings.RecoveryEmailAttribute
	}
	for _, m := range settings.ClaimMappings {
		if _, err := sv.Definition.CustomClaimSource(m.SourceAttribute, emailAttr); err != nil {
			return fmt.Errorf("%w: claim %q: %v", cliententity.ErrInvalidClientConfig, m.TargetClaim, err)
		}
	}
	return nil
}

func validateMappingScopes(settings cliententity.Settings, allowedScopes []string) error {
	for _, m := range settings.ClaimMappings {
		if !slices.Contains(allowedScopes, m.RequiredScope) {
			return fmt.Errorf("%w: claim %q requires scope %q, which is not an allowed scope", cliententity.ErrInvalidClientConfig, m.TargetClaim, m.RequiredScope)
		}
	}
	return nil
}

// validateClientShape enforces the rules that depend on the client type: a service account only on
// a confidential client, and at least one redirect URI unless the client is a service account,
// which never uses the browser flows.
func validateClientShape(clientType cliententity.ClientType, settings cliententity.Settings, redirectURIs []string) error {
	if err := settings.ValidateServiceAccount(clientType); err != nil {
		return err
	}
	if len(redirectURIs) == 0 && !settings.ServiceAccountEnabled() {
		return fmt.Errorf("%w: at least one redirect_uri is required", cliententity.ErrInvalidClientConfig)
	}
	return nil
}

// validateRegularScopes refuses management permissions among the scopes users can grant: those are
// issued only to service accounts, through the client_credentials grant.
func validateRegularScopes(lists ...[]string) error {
	for _, list := range lists {
		for _, scope := range list {
			if scope == "" || strings.IndexFunc(scope, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' || r == '\\' }) >= 0 {
				return fmt.Errorf("%w: invalid scope", cliententity.ErrInvalidClientConfig)
			}
			if cliententity.IsReservedScope(scope) {
				return fmt.Errorf("%w: scope %q is reserved for service account permissions", cliententity.ErrInvalidClientConfig, scope)
			}
		}
	}
	return nil
}

func normalizeScopes(in, fallback []string) []string {
	if len(in) == 0 {
		return slices.Clone(fallback)
	}
	out := make([]string, 0, len(in)+1)
	if !slices.Contains(in, "openid") {
		out = append(out, "openid")
	}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func (s *Service) validateConfiguration(origins, audiences []string, callback string, allowed, defaults []string) error {
	if err := cliententity.ValidateEndpoints(origins, audiences, callback, s.callbackPolicy != nil); err != nil {
		return err
	}
	if callback != "" && s.callbackPolicy != nil {
		if err := s.callbackPolicy(callback); err != nil {
			return fmt.Errorf("%w: backchannel_logout_uri rejected by callback policy", cliententity.ErrInvalidClientConfig)
		}
	}
	for _, scope := range defaults {
		if scope != "openid" && !slices.Contains(allowed, scope) {
			return fmt.Errorf("%w: default scope %q is not allowed", cliententity.ErrInvalidClientConfig, scope)
		}
	}
	return nil
}
