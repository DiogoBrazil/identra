package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"uuid"

	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

func TestWriteIdentityErrorStructuredMetadata(t *testing.T) {
	t.Run("duplicate attribute includes attribute name and label", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms/r1/users", nil)

		WriteIdentityError(rec, req, &identityentity.DuplicateAttributeError{
			AttributeID:    uuid.NewV7(),
			AttributeName:  "phone",
			AttributeLabel: "Telefone",
		})

		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
		var doc ProblemDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal problem: %v", err)
		}
		if doc.Type != "https://identra.dev/problems/duplicate_attribute" {
			t.Fatalf("type = %q, want duplicate_attribute", doc.Type)
		}
		if doc.Attribute != "phone" || doc.AttributeLabel != "Telefone" {
			t.Fatalf("got attribute=%q label=%q, want phone / Telefone", doc.Attribute, doc.AttributeLabel)
		}
	})

	t.Run("attribute validation error includes field, code, and limit", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms/r1/users", nil)

		WriteIdentityError(rec, req, &identityentity.AttributeValidationError{
			AttributeName:  "nickname",
			AttributeLabel: "Apelido",
			Code:           identityentity.ValidationMinLength,
			Limit:          "3",
			Detail:         `attribute "nickname" must be at least 3 characters`,
		})

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		var doc ProblemDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal problem: %v", err)
		}
		if doc.Type != "https://identra.dev/problems/validation_error" {
			t.Fatalf("type = %q, want validation_error", doc.Type)
		}
		if doc.Attribute != "nickname" || doc.AttributeLabel != "Apelido" || doc.ValidationCode != "min_length" || doc.Limit != "3" {
			t.Fatalf("unexpected problem fields: %+v", doc)
		}
	})

	t.Run("weak password includes min_length", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms/r1/users", nil)

		WriteIdentityError(rec, req, &authentity.WeakPasswordError{MinLength: 15})

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		var doc ProblemDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal problem: %v", err)
		}
		if doc.Type != "https://identra.dev/problems/weak_password" || doc.MinLength != 15 {
			t.Fatalf("unexpected weak_password problem: %+v", doc)
		}
	})
}
