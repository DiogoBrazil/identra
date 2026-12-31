package identity

import "fmt"

// AttributeValidationCode identifies a structured user-attribute validation failure
// so HTTP handlers and UI layers can render clear, localized, field-level feedback.
type AttributeValidationCode string

const (
	ValidationRequired        AttributeValidationCode = "required"
	ValidationInvalidEmail    AttributeValidationCode = "invalid_email"
	ValidationInvalidCPF      AttributeValidationCode = "invalid_cpf"
	ValidationInvalidCNPJ     AttributeValidationCode = "invalid_cnpj"
	ValidationInvalidPhone    AttributeValidationCode = "invalid_phone"
	ValidationInvalidDate     AttributeValidationCode = "invalid_date"
	ValidationInvalidDateTime AttributeValidationCode = "invalid_datetime"
	ValidationInvalidInteger  AttributeValidationCode = "invalid_integer"
	ValidationInvalidNumber   AttributeValidationCode = "invalid_number"
	ValidationInvalidEnum     AttributeValidationCode = "invalid_enum"
	ValidationInvalidType     AttributeValidationCode = "invalid_type"
	ValidationMinLength       AttributeValidationCode = "min_length"
	ValidationMaxLength       AttributeValidationCode = "max_length"
	ValidationMinValue        AttributeValidationCode = "min_value"
	ValidationMaxValue        AttributeValidationCode = "max_value"
	ValidationMaxItems        AttributeValidationCode = "max_items"
	ValidationPattern         AttributeValidationCode = "pattern"
	ValidationUnknownAttr     AttributeValidationCode = "unknown_attribute"
	ValidationAvatarEndpoint  AttributeValidationCode = "avatar_endpoint_required"
)

// AttributeValidationError wraps ErrInvalidUserAttributes with structured attribute and rule context.
type AttributeValidationError struct {
	AttributeName  string
	AttributeLabel string
	Code           AttributeValidationCode
	Limit          string
	Detail         string
}

func (e *AttributeValidationError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", ErrInvalidUserAttributes.Error(), e.Detail)
	}
	if e.AttributeName != "" {
		return fmt.Sprintf("%s: %s (%s)", ErrInvalidUserAttributes.Error(), e.AttributeName, e.Code)
	}
	return ErrInvalidUserAttributes.Error()
}

func (e *AttributeValidationError) Unwrap() error { return ErrInvalidUserAttributes }

// DisplayLabel returns the human label of the attribute, falling back to its technical name.
func (e *AttributeValidationError) DisplayLabel() string {
	if e.AttributeLabel != "" {
		return e.AttributeLabel
	}
	return e.AttributeName
}
