package adminhttp

import (
	"errors"
	"net/http"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
)

// Administrator self-service TOTP. A wrong password answers 400, not 401: the SPA treats 401 as an
// expired session and would sign the administrator out.

type mfaEnrollRequest struct {
	Password string `json:"password"`
	// Code is a current code of the active factor, required to replace it.
	Code string `json:"code,omitempty"`
}

type mfaConfirmRequest struct {
	Code string `json:"code"`
}

type mfaDisableRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (h *Handler) handleMFAStatus(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	st, err := h.adminSvc.MFAStatus(r.Context(), actor)
	if err != nil {
		writeMFAError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) handleMFAEnroll(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	var req mfaEnrollRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	enrollment, err := h.adminSvc.EnrollMFA(r.Context(), actor, req.Password, req.Code)
	if err != nil {
		writeMFAError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, enrollment)
}

func (h *Handler) handleMFAQR(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	png, err := h.adminSvc.MFAEnrollmentQR(r.Context(), actor)
	if err != nil {
		writeMFAError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png)
}

func (h *Handler) handleMFAConfirm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	var req mfaConfirmRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := h.adminSvc.ConfirmMFA(r.Context(), actor, req.Code); err != nil {
		writeMFAError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleMFADisable(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	var req mfaDisableRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := h.adminSvc.DisableMFA(r.Context(), actor, req.Password, req.Code); err != nil {
		writeMFAError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeMFAError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, adminentity.ErrInvalidCredentials):
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_password", "Current password is incorrect")
	case errors.Is(err, adminentity.ErrInvalidMFACode), errors.Is(err, adminentity.ErrMFACodeReused):
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_mfa_code", "Invalid or already used verification code")
	case errors.Is(err, adminentity.ErrMFANotPending):
		httpapi.WriteProblem(w, r, http.StatusConflict, "mfa_not_pending", "No matching TOTP enrollment or active factor")
	case errors.Is(err, adminentity.ErrRateLimited):
		httpapi.WriteRateLimited(w, r, adminentity.RetryAfterFrom(err), "Too many attempts; try again later")
	case errors.Is(err, adminentity.ErrRateLimitUnavailable):
		httpapi.WriteRateLimitUnavailable(w, r)
	default:
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "MFA operation failed")
	}
}
