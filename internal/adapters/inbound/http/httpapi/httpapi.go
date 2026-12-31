// Package httpapi holds the JSON and RFC 9457 helpers, domain error mappings and request bodies
// shared by the admin and management REST APIs.
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// ProblemDetail implements RFC 9457 Problem Details for HTTP APIs.
type ProblemDetail struct {
	BlockingAttributes []string `json:"blocking_attributes,omitempty"`
	Attribute          string   `json:"attribute,omitempty"`
	AttributeLabel     string   `json:"attribute_label,omitempty"`
	ValidationCode     string   `json:"validation_code,omitempty"`
	Limit              string   `json:"limit,omitempty"`
	MinLength          int      `json:"min_length,omitempty"`
	Type               string   `json:"type"`
	Title              string   `json:"title"`
	Status             int      `json:"status"`
	Detail             string   `json:"detail,omitempty"`
	Instance           string   `json:"instance,omitempty"`
}

// NewProblem builds the problem document for status and code on request r.
func NewProblem(r *http.Request, status int, code, detail string) ProblemDetail {
	return ProblemDetail{
		Type:     "https://identra.dev/problems/" + code,
		Title:    http.StatusText(status),
		Status:   status,
		Detail:   detail,
		Instance: r.URL.Path,
	}
}

// WriteJSON writes payload as a JSON response with status. Authenticated API responses may carry
// PII or CSRF tokens, so they are marked no-store to keep them out of shared/browser caches (D-3).
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteProblemDocument writes any problem document (possibly extended) with status.
func WriteProblemDocument(w http.ResponseWriter, status int, doc any) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(doc)
}

// WriteProblem writes an RFC 9457 problem response.
func WriteProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	WriteProblemDocument(w, status, NewProblem(r, status, code, detail))
}

// RetryAfterSeconds converts a wait duration into a positive integer Retry-After value (RFC 9110 §10.2.3).
func RetryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	secs := int(math.Ceil(d.Seconds()))
	if secs < 1 {
		return 1
	}
	return secs
}

// SetRetryAfter sets the HTTP Retry-After header in integer seconds.
func SetRetryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(RetryAfterSeconds(d)))
}

// WriteRateLimited writes an HTTP 429 problem response with a dynamic Retry-After header.
func WriteRateLimited(w http.ResponseWriter, r *http.Request, retryAfter time.Duration, detail string) {
	SetRetryAfter(w, retryAfter)
	WriteProblem(w, r, http.StatusTooManyRequests, "rate_limited", detail)
}

// WriteRateLimitUnavailable writes an HTTP 503 problem response when a fail-closed rate-limit store is unavailable.
func WriteRateLimitUnavailable(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "Service temporarily unavailable; retry later")
}

// DecodeStrictJSON decodes a single JSON object into dst, rejecting unknown fields and trailing data.
func DecodeStrictJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

// ExpectedVersion reads the optimistic-lock version from If-Match, or else from the body.
func ExpectedVersion(ifMatch string, bodyVersion *int) (int, bool) {
	if ifMatch != "" {
		cleaned := strings.Trim(strings.TrimPrefix(strings.TrimSpace(ifMatch), "W/"), `"`)
		if v, err := strconv.Atoi(cleaned); err == nil && v > 0 {
			return v, true
		}
		return 0, false
	}
	if bodyVersion != nil && *bodyVersion > 0 {
		return *bodyVersion, true
	}
	return 0, false
}

// VersionETag formats version as a strong ETag.
func VersionETag(version int) string {
	return `"` + strconv.Itoa(version) + `"`
}

// IntQuery returns the integer query parameter name, or fallback when absent or invalid.
func IntQuery(r *http.Request, name string, fallback int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return fallback
	}
	return v
}

// PageLimit distinguishes an omitted limit from invalid or duplicated input.
func PageLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Malformed query parameters")
		return 0, false
	}
	values, ok := query["limit"]
	if !ok {
		return 25, true
	}
	n, err := strconv.Atoi(values[0])
	if len(values) != 1 || err != nil || n < 1 || n > 100 {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "limit must be a single integer between 1 and 100")
		return 0, false
	}
	return n, true
}

// WriteIdentityError maps identity domain errors to problem responses.
func WriteIdentityError(w http.ResponseWriter, r *http.Request, err error) {
	var weak *authentity.WeakPasswordError
	var dup *identityentity.DuplicateAttributeError
	var attrErr *identityentity.AttributeValidationError
	switch {
	case errors.As(err, &weak):
		doc := NewProblem(r, http.StatusBadRequest, "weak_password", fmt.Sprintf("Password must be at least %d characters", weak.MinLength))
		doc.MinLength = weak.MinLength
		WriteProblemDocument(w, http.StatusBadRequest, doc)
	case errors.Is(err, realmentity.ErrRealmNotFound):
		WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
	case errors.Is(err, identityentity.ErrUserNotFound):
		WriteProblem(w, r, http.StatusNotFound, "not_found", "User not found")
	case errors.As(err, &dup):
		detail := "Unique attribute value already exists in realm"
		if dup.AttributeName != "" {
			detail = fmt.Sprintf("Unique attribute %q value already exists in realm", dup.AttributeName)
		}
		doc := NewProblem(r, http.StatusConflict, "duplicate_attribute", detail)
		doc.Attribute = dup.AttributeName
		doc.AttributeLabel = dup.AttributeLabel
		WriteProblemDocument(w, http.StatusConflict, doc)
	case errors.Is(err, identityentity.ErrDuplicateAttribute):
		WriteProblem(w, r, http.StatusConflict, "duplicate_attribute", "Unique attribute value already exists in realm")
	case errors.Is(err, identityentity.ErrUserConflict):
		WriteProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "User was modified concurrently")
	case errors.Is(err, identityentity.ErrSchemaNotPublished):
		WriteProblem(w, r, http.StatusPreconditionFailed, "schema_not_published", "Realm has no published user schema")
	case errors.Is(err, identityentity.ErrAvatarNotFound):
		WriteProblem(w, r, http.StatusNotFound, "avatar_not_found", "User has no profile photo")
	case errors.Is(err, identityentity.ErrAvatarTooLarge):
		WriteProblem(w, r, http.StatusRequestEntityTooLarge, "avatar_too_large", oneLine(err))
	case errors.Is(err, identityentity.ErrUnsupportedAvatarFormat):
		WriteProblem(w, r, http.StatusUnsupportedMediaType, "unsupported_avatar_format", oneLine(err))
	case errors.Is(err, identityentity.ErrInvalidAvatar):
		WriteProblem(w, r, http.StatusBadRequest, "invalid_avatar", oneLine(err))
	case errors.Is(err, identityentity.ErrAvatarNotEnabled):
		WriteProblem(w, r, http.StatusConflict, "avatar_not_enabled", "Profile photo attribute is not enabled in the realm schema")
	case errors.Is(err, identityentity.ErrAvatarNotEditable):
		WriteProblem(w, r, http.StatusForbidden, "avatar_not_editable", "Profile photo cannot be edited by the user")
	case errors.As(err, &attrErr):
		doc := NewProblem(r, http.StatusBadRequest, "validation_error", attrErr.Error())
		doc.Attribute = attrErr.AttributeName
		doc.AttributeLabel = attrErr.AttributeLabel
		doc.ValidationCode = string(attrErr.Code)
		doc.Limit = attrErr.Limit
		WriteProblemDocument(w, http.StatusBadRequest, doc)
	case errors.Is(err, identityentity.ErrProfileTooLarge):
		doc := NewProblem(r, http.StatusBadRequest, "validation_error", err.Error())
		doc.ValidationCode = "profile_too_large"
		WriteProblemDocument(w, http.StatusBadRequest, doc)
	case errors.Is(err, identityentity.ErrInvalidUserAttributes), errors.Is(err, identityentity.ErrAttributeNotEditable), errors.Is(err, identityentity.ErrEmailChangeRequiresVerification):
		WriteProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
	default:
		WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Operation failed")
	}
}

// WriteClientError maps OIDC client domain errors to problem responses.
func WriteClientError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, cliententity.ErrCredentialAuthority):
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Credential management permission required")
	case errors.Is(err, cliententity.ErrRealmMemberNotFound):
		WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm administrator membership not found")
	case errors.Is(err, cliententity.ErrClientNotFound), errors.Is(err, cliententity.ErrClientKeyNotFound):
		WriteProblem(w, r, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, cliententity.ErrClientConflict):
		WriteProblem(w, r, http.StatusPreconditionFailed, "client_conflict", "Client already exists or version conflict")
	case errors.Is(err, cliententity.ErrClientKeyConflict), errors.Is(err, cliententity.ErrClientKeyMaterialReused):
		WriteProblem(w, r, http.StatusConflict, "client_key_conflict", err.Error())
	case errors.Is(err, cliententity.ErrInvalidClientConfig), errors.Is(err, cliententity.ErrReservedClaim), errors.Is(err, cliententity.ErrInvalidRedirectURI),
		errors.Is(err, cliententity.ErrInvalidClientKey), errors.Is(err, cliententity.ErrPublicClientKeysUnsupported):
		WriteProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
	default:
		WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Client operation failed")
	}
}

// WriteRealmUpdateError maps realm update errors to problem responses.
func WriteRealmUpdateError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, realmentity.ErrRealmNotFound):
		WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
	case errors.Is(err, realmentity.ErrRealmConflict):
		WriteProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
	case errors.Is(err, realmentity.ErrLogoNotFound):
		WriteProblem(w, r, http.StatusNotFound, "logo_not_found", "Realm has no custom logo")
	case errors.Is(err, realmentity.ErrLogoTooLarge):
		WriteProblem(w, r, http.StatusRequestEntityTooLarge, "logo_too_large", oneLine(err))
	case errors.Is(err, realmentity.ErrUnsupportedLogoFormat):
		WriteProblem(w, r, http.StatusUnsupportedMediaType, "unsupported_logo_format", oneLine(err))
	case errors.Is(err, realmentity.ErrInvalidLogo):
		WriteProblem(w, r, http.StatusBadRequest, "invalid_logo", oneLine(err))
	case errors.Is(err, realmentity.ErrInvalidSubtitle):
		WriteProblem(w, r, http.StatusBadRequest, "invalid_subtitle", oneLine(err))
	default:
		WriteProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
	}
}

// oneLine renders an errors.Join chain ("sentinel\ndetail") as "sentinel: detail".
func oneLine(err error) string {
	return strings.ReplaceAll(err.Error(), "\n", ": ")
}

// CreateClientRequest is the body of the create-client endpoints.
type CreateClientRequest struct {
	ClientID               string                  `json:"client_id"`
	Name                   string                  `json:"name"`
	Description            string                  `json:"description"`
	ClientType             cliententity.ClientType `json:"client_type"`
	RedirectURIs           []string                `json:"redirect_uris"`
	PostLogoutRedirectURIs []string                `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string                `json:"allowed_origins"`
	Audiences              []string                `json:"audiences"`
	AllowedScopes          []string                `json:"allowed_scopes"`
	DefaultScopes          []string                `json:"default_scopes"`
	BackChannelLogoutURI   string                  `json:"backchannel_logout_uri"`
	Settings               *cliententity.Settings  `json:"settings"`
}

// UpdateClientRequest is the body of the update-client endpoints; nil fields are left unchanged.
type UpdateClientRequest struct {
	Version                *int                   `json:"version"`
	Name                   *string                `json:"name"`
	Description            *string                `json:"description"`
	Status                 *cliententity.Status   `json:"status"`
	RedirectURIs           []string               `json:"redirect_uris"`
	PostLogoutRedirectURIs []string               `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string               `json:"allowed_origins"`
	Audiences              []string               `json:"audiences"`
	AllowedScopes          []string               `json:"allowed_scopes"`
	DefaultScopes          []string               `json:"default_scopes"`
	BackChannelLogoutURI   *string                `json:"backchannel_logout_uri"`
	Settings               *cliententity.Settings `json:"settings"`
}
