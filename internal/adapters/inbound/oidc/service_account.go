package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/crypto"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// serviceAccountClient is implemented by clients that may use the client_credentials grant.
type serviceAccountClient interface {
	op.Client
	// ServiceAccountPermissions returns the granted management permissions, or nil when the
	// client has no enabled service account.
	ServiceAccountPermissions() []string
	AccessTokenLifetime() time.Duration
}

// maxServiceAccountTokenSize bounds the work done on a bearer token before its signature is checked.
const maxServiceAccountTokenSize = 8 << 10

// serviceAccountClockSkew tolerates small clock differences between Identra instances.
const serviceAccountClockSkew = 5 * time.Second

// clientCredentialsHandler serves the client_credentials grant (RFC 6749 §4.4) for service
// accounts. The client authenticates with private_key_jwt; the token is a JWT access token
// (typ at+jwt) whose subject is the client itself, addressed only to the realm management API
// and carrying the permissions granted, or the requested subset of them. No refresh or ID token
// is issued, and nothing is stored: the management API re-checks the client on every call.
func clientCredentialsHandler(provider *op.Provider, assertions *httpsec.ClientAssertionVerifier, dpop *httpsec.DPoPVerifier, limiter outbound.RateLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if httpsec.TargetErrorFromContext(req.Context()) != nil {
			op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("invalid request target"), nil)
			return
		}
		form, ok := parsedTokenFormFromContext(req.Context())
		if !ok {
			var err error
			form, err = httpsec.ParseStrictOAuthForm(req,
				"grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type", "scope",
			)
			if err != nil {
				op.RequestError(w, req, zoidc.ErrInvalidRequest().WithDescription("%s", err.Error()), nil)
				return
			}
		}
		ctx := req.Context()
		storage := provider.Storage()
		client, err := authenticateBackchannelClient(req, form, storage, assertions, true)
		if err != nil {
			writeBackchannelError(w, req, err)
			return
		}
		if !allowOIDCLimit(w, req, limiter, outbound.PolicyOIDCToken,
			outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: client.GetID()},
		) {
			return
		}
		account, ok := client.(serviceAccountClient)
		if !ok || len(account.ServiceAccountPermissions()) == 0 {
			op.RequestError(w, req, zoidc.ErrUnauthorizedClient().WithDescription("the client has no service account"), nil)
			return
		}
		var requestedScopes []string
		if rawScope := strings.TrimSpace(httpsec.FormValue(form, "scope")); rawScope != "" {
			requestedScopes = strings.Fields(rawScope)
		}
		scopes, err := serviceAccountScopes(requestedScopes, account.ServiceAccountPermissions())
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		rc, err := requireRealm(ctx)
		if err != nil {
			op.RequestError(w, req, err, nil)
			return
		}
		target, _ := oidcentity.RequestTargetFromContext(ctx)
		dpopRes, err := dpop.Verify(ctx, httpsec.DPoPVerifyInput{
			RealmID:              rc.ID,
			Request:              req,
			Target:               target,
			Purpose:              oidcentity.ReplayPurposeDPoPAS,
			RequireNonce:         true,
			RejectRegisteredKeys: true,
		})
		if err != nil {
			writeDPoPTokenError(w, req, err)
			return
		}
		token, validity, err := signServiceAccountToken(oidcentity.WithDPoPJKT(ctx, dpopRes.JKT), storage, account, scopes)
		if err != nil {
			op.RequestError(w, req, zoidc.ErrServerError(), nil)
			return
		}
		httphelper.MarshalJSON(w, &zoidc.AccessTokenResponse{
			AccessToken: token,
			TokenType:   "DPoP",
			ExpiresIn:   uint64(validity.Seconds()),
			Scope:       scopes,
		})
	})
}

// serviceAccountScopes returns the scopes of a service account token: every permission when none
// is requested, otherwise the requested ones, each of which must be granted.
func serviceAccountScopes(requested, granted []string) ([]string, error) {
	if len(requested) == 0 {
		return slices.Clone(granted), nil
	}
	out := make([]string, 0, len(requested))
	for _, s := range requested {
		if !slices.Contains(granted, s) {
			return nil, zoidc.ErrInvalidScope().WithDescription("scope %q is not granted to this service account", s)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

func signServiceAccountToken(ctx context.Context, storage op.Storage, client serviceAccountClient, scopes []string) (string, time.Duration, error) {
	jkt, bound := oidcentity.DPoPJKTFromContext(ctx)
	if !bound || httpsec.ValidateDPoPJKT(jkt) != nil {
		return "", 0, errors.New("service access token requires a DPoP binding")
	}
	issuer := op.IssuerFromContext(ctx)
	id := uuid.NewV7()
	lifetime := client.AccessTokenLifetime()
	exp := time.Now().UTC().Add(lifetime)
	claims := zoidc.NewAccessTokenClaims(issuer, client.GetID(), []string{oidcentity.ManagementAudience(issuer)}, exp, id.String(), client.GetID(), 0)
	claims.Scopes = scopes
	claims.Claims = map[string]any{"cnf": map[string]string{"jkt": jkt}}
	token, err := signTypedJWT(ctx, storage, claims)
	return token, lifetime, err
}

// signTypedJWT signs claims with the realm's active key as an RFC 9068 access token (typ at+jwt).
func signTypedJWT(ctx context.Context, storage op.Storage, claims any) (string, error) {
	key, err := storage.SigningKey(ctx)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: key.SignatureAlgorithm(),
		Key:       &jose.JSONWebKey{Key: key.Key(), KeyID: key.ID()},
	}, (&jose.SignerOptions{}).WithType(accessTokenJWTType))
	if err != nil {
		return "", op.ErrSignerCreationFailed
	}
	return crypto.Sign(claims, signer)
}

// ErrInvalidServiceAccountToken is returned, wrapped with the reason, for every rejected token.
var ErrInvalidServiceAccountToken = errors.New("invalid service account token")

// ServiceAccountToken is the verified content of a service account access token.
type ServiceAccountToken struct {
	ClientID string
	TokenID  string
	Scopes   []string
	DPoPJKT  string
}

// RealmKeyStore lists a realm's public verification keys.
type RealmKeyStore interface {
	RealmKeySet(ctx context.Context, realmID uuid.UUID) ([]op.Key, error)
}

// ServiceAccountVerifier verifies service account tokens for the management API of the realm in
// the request context. It checks what a resource server would (algorithm, type, signature,
// issuer, audience, validity window) and that the token was issued to a client for itself.
// Whether the client still holds the permission is the caller's live check.
type ServiceAccountVerifier struct {
	keys RealmKeyStore
	now  func() time.Time
}

// NewServiceAccountVerifier creates a verifier backed by the realms' signing keys.
func NewServiceAccountVerifier(keys RealmKeyStore) *ServiceAccountVerifier {
	return &ServiceAccountVerifier{keys: keys, now: time.Now}
}

type serviceAccountConfirmation struct {
	JKT string `json:"jkt"`
}

type serviceAccountClaims struct {
	Issuer       string                      `json:"iss"`
	Subject      string                      `json:"sub"`
	Audience     zoidc.Audience              `json:"aud"`
	Expiry       zoidc.Time                  `json:"exp"`
	NotBefore    zoidc.Time                  `json:"nbf"`
	IssuedAt     zoidc.Time                  `json:"iat"`
	JWTID        string                      `json:"jti"`
	ClientID     string                      `json:"client_id"`
	Scope        zoidc.SpaceDelimitedArray   `json:"scope"`
	Confirmation *serviceAccountConfirmation `json:"cnf"`
}

// Verify validates raw for the realm resolved in ctx.
func (v *ServiceAccountVerifier) Verify(ctx context.Context, raw string) (ServiceAccountToken, error) {
	rc, ok := oidcentity.RealmFromContext(ctx)
	if !ok {
		return ServiceAccountToken{}, invalidServiceAccountToken("no realm in context")
	}
	if raw == "" || len(raw) > maxServiceAccountTokenSize || strings.Count(raw, ".") != 2 {
		return ServiceAccountToken{}, invalidServiceAccountToken("malformed token")
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return ServiceAccountToken{}, invalidServiceAccountToken("malformed or unsupported JWS")
	}
	header := jws.Signatures[0].Protected
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, accessTokenJWTType) {
		return ServiceAccountToken{}, invalidServiceAccountToken("not an access token")
	}
	keys, err := v.keys.RealmKeySet(ctx, rc.ID)
	if err != nil {
		return ServiceAccountToken{}, err
	}
	var payload []byte
	for _, k := range keys {
		if k.ID() == header.KeyID && k.Algorithm() == jose.ES256 {
			payload, err = jws.Verify(k.Key())
			break
		}
	}
	if payload == nil || err != nil {
		return ServiceAccountToken{}, invalidServiceAccountToken("signature verification failed")
	}
	var claims serviceAccountClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ServiceAccountToken{}, invalidServiceAccountToken("malformed claims")
	}
	now := v.now()
	switch {
	case claims.Issuer != rc.Issuer:
		return ServiceAccountToken{}, invalidServiceAccountToken("issuer mismatch")
	case !slices.Contains([]string(claims.Audience), oidcentity.ManagementAudience(rc.Issuer)):
		return ServiceAccountToken{}, invalidServiceAccountToken("audience mismatch")
	case claims.Expiry.AsTime().IsZero() || !now.Before(claims.Expiry.AsTime().Add(serviceAccountClockSkew)):
		return ServiceAccountToken{}, invalidServiceAccountToken("token expired")
	case claims.NotBefore.AsTime().After(now.Add(serviceAccountClockSkew)):
		return ServiceAccountToken{}, invalidServiceAccountToken("token not yet valid")
	case claims.IssuedAt.AsTime().IsZero() || claims.IssuedAt.AsTime().After(now.Add(serviceAccountClockSkew)):
		return ServiceAccountToken{}, invalidServiceAccountToken("missing or future iat")
	case claims.JWTID == "":
		return ServiceAccountToken{}, invalidServiceAccountToken("missing jti")
	case claims.ClientID == "" || claims.Subject != claims.ClientID:
		return ServiceAccountToken{}, invalidServiceAccountToken("not a service account token")
	case claims.Confirmation == nil || httpsec.ValidateDPoPJKT(claims.Confirmation.JKT) != nil:
		return ServiceAccountToken{}, invalidServiceAccountToken("missing or invalid DPoP confirmation cnf.jkt")
	}
	return ServiceAccountToken{
		ClientID: claims.ClientID,
		TokenID:  claims.JWTID,
		Scopes:   claims.Scope,
		DPoPJKT:  claims.Confirmation.JKT,
	}, nil
}

func invalidServiceAccountToken(reason string) error {
	return errors.Join(ErrInvalidServiceAccountToken, errors.New(reason))
}
