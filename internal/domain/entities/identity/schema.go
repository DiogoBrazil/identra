package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// AttributeType enumerates supported dynamic user profile attribute types.
type AttributeType string

const (
	TypeString   AttributeType = "string"
	TypeInteger  AttributeType = "integer"
	TypeDecimal  AttributeType = "decimal"
	TypeBoolean  AttributeType = "boolean"
	TypeDate     AttributeType = "date"
	TypeDateTime AttributeType = "datetime"
	TypeEmail    AttributeType = "email"
	TypePhone    AttributeType = "phone"
	TypeCPF      AttributeType = "cpf"
	TypeCNPJ     AttributeType = "cnpj"
	TypeEnum     AttributeType = "enum"
	TypeArray    AttributeType = "array"
	TypeAvatar   AttributeType = "avatar"
)

const (
	MaxAttributesPerRealm  = 50
	MaxAttributesJSONBytes = 32 * 1024
	MaxStringValueLen      = 2048
	MaxArrayItems          = 50
	MaxEnumOptions         = 100
	MaxRegexPatternLen     = 256
	schemaResourceURI      = "https://identra.dev/schemas/realm-user.json"
)

var (
	attrNameRegexp = regexp.MustCompile(`^[a-z][a-z0-9_]{1,48}$`)

	reservedAttributeNames = []string{
		// OIDC / JWT reserved claims
		"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp",
		"auth_time", "acr", "amr", "sid", "jti", "at_hash", "c_hash",
		// Internal identity / security fields
		"id", "realm_id", "enabled", "locked_until", "schema_version", "version",
		"created_at", "updated_at", "password", "password_hash", "totp_secret",
		"is_global_admin", "role", "roles",
	}

	// reservedNewAttributeNames are refused only for attributes added from now on (see
	// CheckNewAttributeNames). PrepareAndCompile also loads schemas that are already published, and
	// refusing one of these names there would lock every user of that realm out.
	reservedNewAttributeNames = []string{
		"totp_pending_secret", "mfa_enabled", "email_verified", "email_verified_at",
		"phone_number_verified", "pending_email", "avatar_sha256", "avatar_public_token",
		"is_admin", "permissions", "privileges", "authorities", "scopes",
	}

	ErrInvalidSchemaDefinition  = errors.New("invalid dynamic user schema definition")
	ErrReservedAttributeName    = errors.New("attribute name is reserved")
	ErrIncompatibleSchemaChange = errors.New("incompatible schema transition")
	ErrProfileTooLarge          = errors.New("user attributes JSON exceeds 32 KiB limit")
	ErrInvalidUserAttributes    = errors.New("user attributes failed schema validation")
	ErrInvalidClaimSource       = errors.New("invalid claim source attribute")
)

// AttributeValidation defines declarative validation bounds for an attribute.
type AttributeValidation struct {
	MinLength     *int          `json:"min_length,omitempty"`
	MaxLength     *int          `json:"max_length,omitempty"`
	Min           *float64      `json:"min,omitempty"`
	Max           *float64      `json:"max,omitempty"`
	Pattern       string        `json:"pattern,omitempty"`
	EnumOptions   []string      `json:"enum_options,omitempty"`
	ArrayItemType AttributeType `json:"array_item_type,omitempty"`
	MaxItems      *int          `json:"max_items,omitempty"`
	CaseSensitive *bool         `json:"case_sensitive,omitempty"`
}

// AttributeDefinition describes a single dynamic attribute within a realm's user schema.
type AttributeDefinition struct {
	ID                   uuid.UUID           `json:"id"`
	Name                 string              `json:"name"`
	Label                string              `json:"label"`
	Description          string              `json:"description,omitempty"`
	Type                 AttributeType       `json:"type"`
	Required             bool                `json:"required"`
	Unique               bool                `json:"unique"`
	Searchable           bool                `json:"searchable"`
	LoginIdentifier      bool                `json:"login_identifier"`
	EditableByUser       bool                `json:"editable_by_user"`
	VisibleToUser        bool                `json:"visible_to_user"`
	Sensitive            bool                `json:"sensitive"`
	VerificationRequired bool                `json:"verification_required"`
	Validation           AttributeValidation `json:"validation,omitempty"`
	DefaultValue         any                 `json:"default_value,omitempty"`
	DisplayOrder         int                 `json:"display_order"`
	// ShowOnRegistration controls whether an optional attribute appears in self-registration.
	// nil keeps the legacy behaviour (shown). Required attributes are always shown.
	ShowOnRegistration *bool `json:"show_on_registration,omitempty"`
	// PublicURL (avatar attributes only) opts into serving user profile photos at an opaque,
	// revocable URL (/realms/{slug}/static/avatars/{token}), exposing avatar.url in the
	// Management API and releasing the OIDC picture claim under the profile scope.
	PublicURL bool `json:"public_url,omitempty"`
}

// OnRegistration reports whether the attribute is collected by the self-registration form.
func (a AttributeDefinition) OnRegistration() bool {
	return a.Required || a.ShowOnRegistration == nil || *a.ShowOnRegistration
}

// SchemaDefinition holds the complete ordered list of attributes for a realm schema version.
type SchemaDefinition struct {
	Attributes []AttributeDefinition `json:"attributes"`
}

// SchemaStatus tracks the lifecycle of a user schema version.
type SchemaStatus string

const (
	SchemaStatusDraft     SchemaStatus = "draft"
	SchemaStatusPublished SchemaStatus = "published"
	SchemaStatusArchived  SchemaStatus = "archived"
)

// SchemaVersion represents a persisted schema version for a realm.
type SchemaVersion struct {
	ID            uuid.UUID        `json:"id"`
	RealmID       uuid.UUID        `json:"realm_id"`
	VersionNumber int              `json:"version_number"`
	Status        SchemaStatus     `json:"status"`
	Definition    SchemaDefinition `json:"definition"`
	JSONSchema    json.RawMessage  `json:"json_schema"`
	CreatedAt     time.Time        `json:"created_at"`
	PublishedAt   *time.Time       `json:"published_at,omitempty"`
}

// SchemaImpactReport summarizes changes and potential compatibility impact before publishing.
type SchemaImpactReport struct {
	AddedAttributes         []string    `json:"added_attributes"`
	RemovedAttributeIDs     []uuid.UUID `json:"removed_attribute_ids"`
	NewlyRequiredIDs        []uuid.UUID `json:"newly_required_ids"`
	NewlyUniqueIDs          []uuid.UUID `json:"newly_unique_ids"`
	NewlyLoginIdentifierIDs []uuid.UUID `json:"newly_login_identifier_ids"`
	AffectedUsersCount      int64       `json:"affected_users_count"`
}

// CompiledSchema validates user attribute documents using JSON Schema Draft 2020-12
// plus domain-specific format normalizers and RE2 regexes.
type CompiledSchema struct {
	Definition    SchemaDefinition
	JSONSchemaRaw json.RawMessage
	jsonSchema    *jsonschema.Schema
	byName        map[string]AttributeDefinition
	compiledRegex map[string]*regexp.Regexp
}

// PrepareAndCompile validates def, assigns missing attribute UUIDs, builds a strict
// JSON Schema Draft 2020-12 document (`additionalProperties: false`), and compiles it.
func PrepareAndCompile(def SchemaDefinition) (*CompiledSchema, error) {
	if len(def.Attributes) == 0 || len(def.Attributes) > MaxAttributesPerRealm {
		return nil, fmt.Errorf("%w: attribute count must be between 1 and %d", ErrInvalidSchemaDefinition, MaxAttributesPerRealm)
	}

	seenIDs := make(map[uuid.UUID]struct{}, len(def.Attributes))
	byName := make(map[string]AttributeDefinition, len(def.Attributes))
	compiledRegex := make(map[string]*regexp.Regexp)

	properties := make(map[string]any, len(def.Attributes))
	required := make([]string, 0)
	hasLoginIdentifier := false

	for i := range def.Attributes {
		attr := &def.Attributes[i]
		if attr.ID == uuid.Nil() {
			attr.ID = uuid.NewV7()
		}
		if _, dup := seenIDs[attr.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate attribute id %s", ErrInvalidSchemaDefinition, attr.ID)
		}
		seenIDs[attr.ID] = struct{}{}

		if !attrNameRegexp.MatchString(attr.Name) {
			return nil, fmt.Errorf("%w: invalid attribute name %q", ErrInvalidSchemaDefinition, attr.Name)
		}
		if slices.Contains(reservedAttributeNames, attr.Name) {
			return nil, fmt.Errorf("%w: %q cannot be used as an attribute name", ErrReservedAttributeName, attr.Name)
		}
		// byName is filled for every accepted attribute, so it also detects duplicate names.
		if _, dup := byName[attr.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate attribute name %q", ErrInvalidSchemaDefinition, attr.Name)
		}

		if attr.Label == "" || len(attr.Label) > 100 {
			return nil, fmt.Errorf("%w: attribute %q label must be 1..100 characters", ErrInvalidSchemaDefinition, attr.Name)
		}
		if attr.Type == TypeAvatar {
			if attr.Required || attr.Unique || attr.LoginIdentifier || attr.Searchable || attr.VerificationRequired {
				return nil, fmt.Errorf("%w: avatar attribute %q must be optional and cannot be unique, searchable, verified or a login_identifier", ErrInvalidSchemaDefinition, attr.Name)
			}
			// Avatar bytes live in user_avatars (never inside users.attributes JSONB), so the JSON
			// Schema omits this property and rejects arbitrary JSON payloads under its name.
			byName[attr.Name] = *attr
			continue
		}
		if attr.PublicURL {
			return nil, fmt.Errorf("%w: public_url is only supported on avatar attributes", ErrInvalidSchemaDefinition)
		}

		if attr.LoginIdentifier {
			hasLoginIdentifier = true
			if !attr.Unique {
				return nil, fmt.Errorf("%w: login_identifier %q must also have unique=true", ErrInvalidSchemaDefinition, attr.Name)
			}
			switch attr.Type {
			case TypeString, TypeEmail, TypePhone, TypeCPF, TypeCNPJ:
			default:
				return nil, fmt.Errorf("%w: attribute type %q cannot be a login_identifier", ErrInvalidSchemaDefinition, attr.Type)
			}
		}
		if attr.VerificationRequired && attr.Type != TypeEmail && attr.Type != TypePhone {
			return nil, fmt.Errorf("%w: verification_required only supported for email or phone", ErrInvalidSchemaDefinition)
		}

		propSchema, re, err := buildPropertySchema(*attr)
		if err != nil {
			return nil, err
		}
		if re != nil {
			compiledRegex[attr.Name] = re
		}
		properties[attr.Name] = propSchema
		if attr.Required {
			required = append(required, attr.Name)
		}
		byName[attr.Name] = *attr
	}
	if !hasLoginIdentifier {
		return nil, fmt.Errorf("%w: at least one attribute must be a login_identifier", ErrInvalidSchemaDefinition)
	}

	rawDoc := map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"type":                 "object",
		"additionalProperties": false,
		"properties":           properties,
	}
	if len(required) > 0 {
		rawDoc["required"] = required
	}

	rawBytes, err := json.Marshal(rawDoc)
	if err != nil {
		return nil, fmt.Errorf("marshal compiled json schema: %w", err)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawBytes))
	if err != nil {
		return nil, fmt.Errorf("decode compiled json schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(schemaResourceURI, doc); err != nil {
		return nil, fmt.Errorf("add json schema resource: %w", err)
	}
	compiled, err := c.Compile(schemaResourceURI)
	if err != nil {
		return nil, fmt.Errorf("compile json schema: %w", err)
	}

	return &CompiledSchema{
		Definition:    def,
		JSONSchemaRaw: rawBytes,
		jsonSchema:    compiled,
		byName:        byName,
		compiledRegex: compiledRegex,
	}, nil
}

func buildPropertySchema(attr AttributeDefinition) (map[string]any, *regexp.Regexp, error) {
	prop := make(map[string]any)
	var re *regexp.Regexp

	if attr.Validation.Pattern != "" {
		if len(attr.Validation.Pattern) > MaxRegexPatternLen {
			return nil, nil, fmt.Errorf("%w: regex pattern for %q exceeds %d chars", ErrInvalidSchemaDefinition, attr.Name, MaxRegexPatternLen)
		}
		var err error
		re, err = regexp.Compile(attr.Validation.Pattern)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid regex for %q: %v", ErrInvalidSchemaDefinition, attr.Name, err)
		}
	}

	switch attr.Type {
	case TypeString, TypeEmail, TypePhone, TypeCPF, TypeCNPJ, TypeDate, TypeDateTime:
		prop["type"] = "string"
		maxLen := MaxStringValueLen
		if attr.Validation.MaxLength != nil && *attr.Validation.MaxLength > 0 && *attr.Validation.MaxLength <= MaxStringValueLen {
			maxLen = *attr.Validation.MaxLength
		}
		prop["maxLength"] = maxLen
		if attr.Validation.MinLength != nil && *attr.Validation.MinLength >= 0 {
			prop["minLength"] = *attr.Validation.MinLength
		}
	case TypeInteger, TypeDecimal:
		prop["type"] = "number"
		if attr.Type == TypeInteger {
			prop["type"] = "integer"
		}
		if attr.Validation.Min != nil {
			prop["minimum"] = *attr.Validation.Min
		}
		if attr.Validation.Max != nil {
			prop["maximum"] = *attr.Validation.Max
		}
	case TypeBoolean:
		prop["type"] = "boolean"
	case TypeEnum:
		opts := attr.Validation.EnumOptions
		if len(opts) == 0 || len(opts) > MaxEnumOptions {
			return nil, nil, fmt.Errorf("%w: enum %q must have 1..%d options", ErrInvalidSchemaDefinition, attr.Name, MaxEnumOptions)
		}
		prop["type"] = "string"
		prop["enum"] = opts
	case TypeArray:
		maxItems := MaxArrayItems
		if attr.Validation.MaxItems != nil && *attr.Validation.MaxItems > 0 && *attr.Validation.MaxItems <= MaxArrayItems {
			maxItems = *attr.Validation.MaxItems
		}
		itemSchema, err := scalarItemSchema(attr.Validation.ArrayItemType)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: array %q %v", ErrInvalidSchemaDefinition, attr.Name, err)
		}
		prop["type"] = "array"
		prop["maxItems"] = maxItems
		prop["items"] = itemSchema
	default:
		return nil, nil, fmt.Errorf("%w: unsupported attribute type %q", ErrInvalidSchemaDefinition, attr.Type)
	}

	return prop, re, nil
}

func scalarItemSchema(t AttributeType) (map[string]any, error) {
	switch t {
	case "", TypeString:
		return map[string]any{"type": "string", "maxLength": MaxStringValueLen}, nil
	case TypeInteger:
		return map[string]any{"type": "integer"}, nil
	case TypeDecimal:
		return map[string]any{"type": "number"}, nil
	case TypeBoolean:
		return map[string]any{"type": "boolean"}, nil
	default:
		return nil, fmt.Errorf("unsupported array_item_type %q (nested objects/arrays disallowed)", t)
	}
}

// ValidateAttributes enforces JSON size cap, JSON Schema Draft 2020-12 compliance,
// RE2 regexes, and domain-specific formats (email, cpf, phone, date, datetime).
func (cs *CompiledSchema) ValidateAttributes(attrs map[string]any) (json.RawMessage, error) {
	if attrs == nil {
		attrs = map[string]any{}
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal attributes: %v", ErrInvalidUserAttributes, err)
	}
	if len(raw) > MaxAttributesJSONBytes {
		return nil, ErrProfileTooLarge
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: decode attributes: %v", ErrInvalidUserAttributes, err)
	}
	if err := cs.jsonSchema.Validate(inst); err != nil {
		return nil, cs.wrapJSONSchemaError(err)
	}

	for name, val := range attrs {
		attr, ok := cs.byName[name]
		if !ok {
			return nil, &AttributeValidationError{
				AttributeName: name,
				Code:          ValidationUnknownAttr,
				Detail:        fmt.Sprintf("unknown attribute %q", name),
			}
		}
		if err := cs.validateSpecializedValue(attr, val); err != nil {
			return nil, err
		}
	}

	return raw, nil
}

func (cs *CompiledSchema) wrapJSONSchemaError(err error) error {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return fmt.Errorf("%w: %v", ErrInvalidUserAttributes, err)
	}
	leaf := firstLeafValidationError(ve)
	attrName := ""
	if len(leaf.InstanceLocation) > 0 {
		attrName = leaf.InstanceLocation[0]
	}

	lookupLabel := func(name string) string {
		if a, ok := cs.byName[name]; ok && a.Label != "" {
			return a.Label
		}
		return name
	}

	switch k := leaf.ErrorKind.(type) {
	case *kind.Required:
		if len(k.Missing) > 0 {
			attrName = k.Missing[0]
		}
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationRequired,
			Detail:         fmt.Sprintf("missing required attribute %q", attrName),
		}
	case *kind.MinLength:
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationMinLength,
			Limit:          strconv.Itoa(k.Want),
			Detail:         fmt.Sprintf("attribute %q must be at least %d characters", attrName, k.Want),
		}
	case *kind.MaxLength:
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationMaxLength,
			Limit:          strconv.Itoa(k.Want),
			Detail:         fmt.Sprintf("attribute %q must be at most %d characters", attrName, k.Want),
		}
	case *kind.Minimum:
		limit := formatBigRat(k.Want)
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationMinValue,
			Limit:          limit,
			Detail:         fmt.Sprintf("attribute %q must be >= %s", attrName, limit),
		}
	case *kind.Maximum:
		limit := formatBigRat(k.Want)
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationMaxValue,
			Limit:          limit,
			Detail:         fmt.Sprintf("attribute %q must be <= %s", attrName, limit),
		}
	case *kind.MaxItems:
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationMaxItems,
			Limit:          strconv.Itoa(k.Want),
			Detail:         fmt.Sprintf("attribute %q allows at most %d items", attrName, k.Want),
		}
	case *kind.Enum:
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationInvalidEnum,
			Detail:         fmt.Sprintf("attribute %q must be one of the allowed options", attrName),
		}
	case *kind.AdditionalProperties:
		if len(k.Properties) > 0 {
			attrName = k.Properties[0]
		}
		return &AttributeValidationError{
			AttributeName: attrName,
			Code:          ValidationUnknownAttr,
			Detail:        fmt.Sprintf("unknown attribute %q", attrName),
		}
	case *kind.Type:
		code := ValidationInvalidType
		if slices.Contains(k.Want, "integer") {
			code = ValidationInvalidInteger
		} else if slices.Contains(k.Want, "number") {
			code = ValidationInvalidNumber
		}
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           code,
			Detail:         fmt.Sprintf("attribute %q has invalid type %q", attrName, k.Got),
		}
	case *kind.Pattern:
		return &AttributeValidationError{
			AttributeName:  attrName,
			AttributeLabel: lookupLabel(attrName),
			Code:           ValidationPattern,
			Detail:         fmt.Sprintf("attribute %q does not match pattern", attrName),
		}
	default:
		return fmt.Errorf("%w: %v", ErrInvalidUserAttributes, err)
	}
}

func firstLeafValidationError(ve *jsonschema.ValidationError) *jsonschema.ValidationError {
	cur := ve
	for len(cur.Causes) > 0 {
		cur = cur.Causes[0]
	}
	return cur
}

func formatBigRat(r *big.Rat) string {
	if r == nil {
		return ""
	}
	if r.IsInt() {
		return r.Num().String()
	}
	f, _ := r.Float64()
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func (cs *CompiledSchema) validateSpecializedValue(attr AttributeDefinition, val any) error {
	if val == nil {
		return nil
	}
	strVal, isStr := val.(string)
	if isStr {
		if re := cs.compiledRegex[attr.Name]; re != nil && !re.MatchString(strVal) {
			return &AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           ValidationPattern,
				Detail:         fmt.Sprintf("attribute %q does not match pattern", attr.Name),
			}
		}
	}

	switch attr.Type {
	case TypeEmail:
		if _, err := NormalizeEmail(strVal); err != nil {
			return &AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           ValidationInvalidEmail,
				Detail:         fmt.Sprintf("%s: %v", attr.Name, err),
			}
		}
	case TypeCPF:
		if _, err := NormalizeCPF(strVal); err != nil {
			return &AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           ValidationInvalidCPF,
				Detail:         fmt.Sprintf("%s: %v", attr.Name, err),
			}
		}
	case TypeCNPJ:
		if _, err := NormalizeCNPJ(strVal); err != nil {
			return &AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           ValidationInvalidCNPJ,
				Detail:         fmt.Sprintf("%s: %v", attr.Name, err),
			}
		}
	case TypePhone:
		if _, err := NormalizePhone(strVal); err != nil {
			return &AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           ValidationInvalidPhone,
				Detail:         fmt.Sprintf("%s: %v", attr.Name, err),
			}
		}
	case TypeDate:
		if _, err := time.Parse("2006-01-02", strVal); err != nil {
			return &AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           ValidationInvalidDate,
				Detail:         fmt.Sprintf("%s must be YYYY-MM-DD", attr.Name),
			}
		}
	case TypeDateTime:
		if _, err := time.Parse(time.RFC3339, strVal); err != nil {
			return &AttributeValidationError{
				AttributeName:  attr.Name,
				AttributeLabel: attr.Label,
				Code:           ValidationInvalidDateTime,
				Detail:         fmt.Sprintf("%s must be RFC3339", attr.Name),
			}
		}
	}
	return nil
}

// NormalizeUniqueValue returns the normalized index value for a unique attribute,
// applying HMAC-SHA256 when the attribute is marked sensitive.
func NormalizeUniqueValue(masterKey []byte, realmID uuid.UUID, attr AttributeDefinition, raw any) (string, error) {
	return IndexValue(realmID, attr, raw, func(r, id uuid.UUID, n string) (string, error) { return DeriveSensitiveIndexValue(masterKey, r, id, n) })
}

// IndexValue shares canonicalization across login, profile writes and offline key rotation.
func IndexValue(realmID uuid.UUID, attr AttributeDefinition, raw any, derive func(uuid.UUID, uuid.UUID, string) (string, error)) (string, error) {
	var normalized string
	var err error
	strVal, isString := raw.(string)
	if isString == (attr.Type == TypeInteger) {
		return "", fmt.Errorf("%w: unique attribute %q has an unexpected value type", ErrInvalidUserAttributes, attr.Name)
	}
	switch attr.Type {
	case TypeEmail:
		normalized, err = NormalizeEmail(strVal)
	case TypeCPF:
		normalized, err = NormalizeCPF(strVal)
	case TypeCNPJ:
		normalized, err = NormalizeCNPJ(strVal)
	case TypePhone:
		normalized, err = NormalizePhone(strVal)
	case TypeInteger:
		normalized, err = normalizeInteger(raw)
	case TypeDate:
		normalized, err = normalizeTime(strVal, time.DateOnly)
	case TypeDateTime:
		normalized, err = normalizeTime(strVal, time.RFC3339Nano)
	case TypeString:
		caseSensitive := attr.Validation.CaseSensitive != nil && *attr.Validation.CaseSensitive
		normalized, err = NormalizeStringIdentifier(strVal, caseSensitive)
	default:
		return "", fmt.Errorf("%w: type %q cannot be unique", ErrInvalidSchemaDefinition, attr.Type)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrInvalidUserAttributes, attr.Name, err)
	}
	if attr.Sensitive {
		if derive == nil {
			return "", fmt.Errorf("sensitive index hasher is required")
		}
		return derive(realmID, attr.ID, normalized)
	}
	return normalized, nil
}

// normalizeInteger renders an integer as it reads back from the stored JSON profile, where every
// number is a float64, so that indexing on write and reindexing on publish agree.
func normalizeInteger(raw any) (string, error) {
	var v float64
	switch n := raw.(type) {
	case float64:
		v = n
	case int64:
		v = float64(n)
	case int:
		v = float64(n)
	default:
		return "", ErrInvalidIdentifier
	}
	return strconv.FormatFloat(v, 'f', -1, 64), nil
}

// normalizeTime renders the same instant the same way, whatever offset it was written with.
func normalizeTime(raw, layout string) (string, error) {
	t, err := time.Parse(layout, raw)
	if err != nil {
		return "", ErrInvalidIdentifier
	}
	return t.UTC().Format(layout), nil
}

// BlockingAttributesError contains schema names only, never stored values or user IDs.
type BlockingAttributesError struct{ Names []string }

func (e *BlockingAttributesError) Error() string {
	return "clear stored attributes before removal: " + strings.Join(e.Names, ", ")
}
func (e *BlockingAttributesError) Unwrap() error { return ErrIncompatibleSchemaChange }

// ValidateSchemaTransition checks compatibility between prev and next schema definitions,
// rejecting destructive type changes on existing attributes and summarizing impact.
func ValidateSchemaTransition(prev, next SchemaDefinition) (SchemaImpactReport, error) {
	prevByID := make(map[uuid.UUID]AttributeDefinition, len(prev.Attributes))
	for _, a := range prev.Attributes {
		prevByID[a.ID] = a
	}

	nextByID := make(map[uuid.UUID]AttributeDefinition, len(next.Attributes))
	var report SchemaImpactReport
	for _, a := range next.Attributes {
		nextByID[a.ID] = a
		old, existed := prevByID[a.ID]
		if !existed {
			report.AddedAttributes = append(report.AddedAttributes, a.Name)
			if a.Required {
				report.NewlyRequiredIDs = append(report.NewlyRequiredIDs, a.ID)
			}
			if a.Unique {
				report.NewlyUniqueIDs = append(report.NewlyUniqueIDs, a.ID)
			}
			if a.LoginIdentifier {
				report.NewlyLoginIdentifierIDs = append(report.NewlyLoginIdentifierIDs, a.ID)
			}
			continue
		}
		if old.Type != a.Type {
			return SchemaImpactReport{}, fmt.Errorf("%w: cannot change type of attribute %q from %s to %s",
				ErrIncompatibleSchemaChange, a.Name, old.Type, a.Type)
		}
		if old.Name != a.Name {
			// Stored profiles are keyed by name, so a rename would orphan existing values.
			return SchemaImpactReport{}, fmt.Errorf("%w: cannot rename attribute %q to %q",
				ErrIncompatibleSchemaChange, old.Name, a.Name)
		}
		if !old.Required && a.Required {
			report.NewlyRequiredIDs = append(report.NewlyRequiredIDs, a.ID)
		}
		if !old.Unique && a.Unique {
			report.NewlyUniqueIDs = append(report.NewlyUniqueIDs, a.ID)
		}
		if !old.LoginIdentifier && a.LoginIdentifier {
			report.NewlyLoginIdentifierIDs = append(report.NewlyLoginIdentifierIDs, a.ID)
		}
	}

	for _, old := range prev.Attributes {
		if _, stillPresent := nextByID[old.ID]; !stillPresent {
			report.RemovedAttributeIDs = append(report.RemovedAttributeIDs, old.ID)
		}
	}
	return report, nil
}

// CheckNewAttributeNames refuses verification, security and privilege names on attributes that next
// introduces. An attribute already in published (same ID and name) keeps its name; published is nil
// when the realm has no published schema.
func CheckNewAttributeNames(published *SchemaDefinition, next SchemaDefinition) error {
	for _, a := range next.Attributes {
		if !slices.Contains(reservedNewAttributeNames, a.Name) {
			continue
		}
		if published != nil && slices.ContainsFunc(published.Attributes, func(old AttributeDefinition) bool {
			return old.ID == a.ID && old.Name == a.Name
		}) {
			continue
		}
		return fmt.Errorf("%w: %q cannot be used as an attribute name", ErrReservedAttributeName, a.Name)
	}
	return nil
}

// identityTypes identify a person or company: a user has at most one value of each, and the value
// belongs to a single user of the realm.
var identityTypes = []AttributeType{TypeEmail, TypePhone, TypeCPF, TypeCNPJ}

// NormalizeIdentityAttributes makes every identity attribute unique, so that callers need not say so.
func NormalizeIdentityAttributes(def SchemaDefinition) SchemaDefinition {
	def.Attributes = slices.Clone(def.Attributes)
	for i := range def.Attributes {
		if slices.Contains(identityTypes, def.Attributes[i].Type) {
			def.Attributes[i].Unique = true
		}
	}
	return def
}

// CheckIdentityRules enforces what a schema needs to be published: at most one attribute of each
// identity type, always unique; exactly one login identifier; and uniqueness only on types with a
// canonical form. PrepareAndCompile does not check it, because schemas published before these rules
// must keep loading.
func CheckIdentityRules(def SchemaDefinition) error {
	byType := make(map[AttributeType]string, len(identityTypes))
	login := ""
	avatarAttr := ""
	for _, a := range def.Attributes {
		if a.Type == TypeAvatar {
			if avatarAttr != "" {
				return fmt.Errorf("%w: only one attribute of type %s is allowed, found %q and %q", ErrInvalidSchemaDefinition, TypeAvatar, avatarAttr, a.Name)
			}
			avatarAttr = a.Name
			if a.Required || a.Unique || a.LoginIdentifier || a.Searchable || a.VerificationRequired {
				return fmt.Errorf("%w: avatar attribute %q must be optional and cannot be unique, searchable, verified or a login_identifier", ErrInvalidSchemaDefinition, a.Name)
			}
			continue
		}
		if slices.Contains(identityTypes, a.Type) {
			if first, dup := byType[a.Type]; dup {
				return fmt.Errorf("%w: only one attribute of type %s is allowed, found %q and %q", ErrInvalidSchemaDefinition, a.Type, first, a.Name)
			}
			byType[a.Type] = a.Name
			if !a.Unique {
				return fmt.Errorf("%w: attribute %q of type %s must be unique", ErrInvalidSchemaDefinition, a.Name, a.Type)
			}
		}
		if a.LoginIdentifier {
			if login != "" {
				return fmt.Errorf("%w: only one login_identifier is allowed, found %q and %q", ErrInvalidSchemaDefinition, login, a.Name)
			}
			login = a.Name
		}
		switch a.Type {
		case TypeDecimal, TypeBoolean, TypeEnum, TypeArray:
			if a.Unique {
				return fmt.Errorf("%w: attribute %q of type %s cannot be unique", ErrInvalidSchemaDefinition, a.Name, a.Type)
			}
		}
	}
	return nil
}

// AvatarAttribute returns the realm's profile photo attribute definition when enabled.
func (d SchemaDefinition) AvatarAttribute() (AttributeDefinition, bool) {
	for _, a := range d.Attributes {
		if a.Type == TypeAvatar {
			return a, true
		}
	}
	return AttributeDefinition{}, false
}

// SignsInWithEmail reports whether an e-mail attribute is a login identifier.
func (d SchemaDefinition) SignsInWithEmail() bool {
	return slices.ContainsFunc(d.Attributes, func(a AttributeDefinition) bool {
		return a.LoginIdentifier && a.Type == TypeEmail
	})
}

// EmailAttributes lists the names of the e-mail attributes.
func (d SchemaDefinition) EmailAttributes() []string {
	var names []string
	for _, a := range d.Attributes {
		if a.Type == TypeEmail {
			names = append(names, a.Name)
		}
	}
	return names
}

// RemovesEmailAttribute reports whether next drops an e-mail attribute of prev.
func RemovesEmailAttribute(prev, next SchemaDefinition) bool {
	kept := make(map[uuid.UUID]bool, len(next.Attributes))
	for _, a := range next.Attributes {
		kept[a.ID] = true
	}
	return slices.ContainsFunc(prev.Attributes, func(a AttributeDefinition) bool { return a.Type == TypeEmail && !kept[a.ID] })
}

// ClaimSource resolves attrName as the source of a standard OIDC token claim. Sensitive attributes
// are never released, and the attribute type must be one of allowedTypes when that list is not empty.
func (d SchemaDefinition) ClaimSource(attrName string, allowedTypes []string) (AttributeDefinition, error) {
	for _, a := range d.Attributes {
		if a.Name != attrName {
			continue
		}
		if a.Type == TypeAvatar {
			return AttributeDefinition{}, fmt.Errorf("%w: attribute %q of type %s cannot be released as a claim", ErrInvalidClaimSource, attrName, a.Type)
		}
		if a.Sensitive {
			return AttributeDefinition{}, fmt.Errorf("%w: attribute %q is sensitive and cannot be released as a claim", ErrInvalidClaimSource, attrName)
		}
		if len(allowedTypes) > 0 && !slices.Contains(allowedTypes, string(a.Type)) {
			return AttributeDefinition{}, fmt.Errorf("%w: attribute %q has type %s, expected one of %v", ErrInvalidClaimSource, attrName, a.Type, allowedTypes)
		}
		return a, nil
	}
	return AttributeDefinition{}, fmt.Errorf("%w: attribute %q does not exist in the published schema", ErrInvalidClaimSource, attrName)
}

// CustomClaimSource resolves attrName for a client's custom ClaimMapping. In addition to ClaimSource
// checks, it refuses user-editable attributes so end users cannot self-assign values into custom
// authorization or organizational claims. The exception is verifiedEmailAttr, the realm's e-mail
// attribute: users can change it, but only to an address they proved to control.
func (d SchemaDefinition) CustomClaimSource(attrName, verifiedEmailAttr string) (AttributeDefinition, error) {
	a, err := d.ClaimSource(attrName, nil)
	if err != nil {
		return AttributeDefinition{}, err
	}
	if a.EditableByUser && (a.Type != TypeEmail || a.Name != verifiedEmailAttr) {
		return AttributeDefinition{}, fmt.Errorf("%w: attribute %q is editable by user and cannot be mapped to a custom claim", ErrInvalidClaimSource, attrName)
	}
	return a, nil
}

// CheckRemovedAttributes runs against the locked profiles during publication.
func CheckRemovedAttributes(prev, next SchemaDefinition, users []User) error {
	retained := make(map[string]bool, len(next.Attributes))
	for _, a := range next.Attributes {
		retained[a.Name] = true
	}
	var names []string
	for _, a := range prev.Attributes {
		if retained[a.Name] {
			continue
		}
		for _, u := range users {
			if _, ok := u.Attributes[a.Name]; ok {
				names = append(names, a.Name)
				break
			}
		}
	}
	if len(names) > 0 {
		return &BlockingAttributesError{Names: names}
	}
	return nil
}
