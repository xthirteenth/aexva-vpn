package payments

import (
	"net/http"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

const creditAttempts = 3

var (
	errValidation = &httpapi.Error{
		Code: "validation_error", Message: "invalid input", Status: http.StatusBadRequest,
	}
	errNotFound = &httpapi.Error{
		Code: "not_found", Message: "payment order not found", Status: http.StatusNotFound,
	}
	errAccountUnavailable = &httpapi.Error{
		Code: "account_unavailable", Message: "account is unavailable", Status: http.StatusForbidden,
	}
	errIdempotencyConflict = &httpapi.Error{
		Code: "idempotency_conflict", Message: "idempotency key is already used", Status: http.StatusConflict,
	}
	errPaymentMismatch = &httpapi.Error{
		Code: "payment_mismatch", Message: "payment does not match the order", Status: http.StatusConflict,
	}
	errPaymentNotConfirmed = &httpapi.Error{
		Code: "payment_not_confirmed", Message: "payment is not confirmed", Status: http.StatusServiceUnavailable,
	}
)

// CreditError is the diagnostic result of exhausted credit attempts.
// Unwrap returns only the HTTP payment_not_confirmed error.
type CreditError struct {
	SQLSTATE string
	Cause    error
	Attempts int
}

func (e *CreditError) Error() string {
	return errPaymentNotConfirmed.Code
}

func (e *CreditError) Unwrap() error {
	return errPaymentNotConfirmed
}

// CallbackMismatchError names the callback field that differs from the order.
// Unwrap returns only the HTTP payment_mismatch error.
type CallbackMismatchError struct {
	Field string
}

func (e *CallbackMismatchError) Error() string {
	return errPaymentMismatch.Code
}

func (e *CallbackMismatchError) Unwrap() error {
	return errPaymentMismatch
}
