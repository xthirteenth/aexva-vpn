package users

import (
	"net/http"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

var (
	errValidation = &httpapi.Error{Code: "validation_error", Message: "invalid input", Status: http.StatusBadRequest}
	errEmailTaken = &httpapi.Error{Code: "email_taken", Message: "email is already registered", Status: http.StatusConflict}
	errInvalid    = &httpapi.Error{Code: "invalid_credentials", Message: "email or password is incorrect", Status: http.StatusUnauthorized}
	errExpired    = &httpapi.Error{Code: "session_expired", Message: "session expired", Status: http.StatusUnauthorized}
	errUnauth     = &httpapi.Error{Code: "unauthenticated", Message: "authentication required", Status: http.StatusUnauthorized}
	errRateLimit  = &httpapi.Error{Code: "rate_limited", Message: "too many attempts", Status: http.StatusTooManyRequests}
	errCSRF       = &httpapi.Error{Code: "csrf_invalid", Message: "csrf token is invalid", Status: http.StatusForbidden}
	errOrigin     = &httpapi.Error{Code: "origin_not_allowed", Message: "origin is not allowed", Status: http.StatusForbidden}
)
