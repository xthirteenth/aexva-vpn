package subscriptions

import (
	"net/http"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

var (
	ErrValidation = &httpapi.Error{Code: "validation_error", Message: "invalid input", Status: http.StatusBadRequest}
	ErrNotFound   = &httpapi.Error{Code: "not_found", Message: "payment order not found", Status: http.StatusNotFound}
)

// ErrCoveringPurchaseMissing means an extension found no purchase covering
// transaction_timestamp(). The caller keeps the transaction.
type ErrCoveringPurchaseMissing struct{}

func (ErrCoveringPurchaseMissing) Error() string {
	return "covering purchase is missing"
}
