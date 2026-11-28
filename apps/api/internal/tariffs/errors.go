package tariffs

import (
	"net/http"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

var (
	ErrValidation = &httpapi.Error{Code: "validation_error", Message: "invalid input", Status: http.StatusBadRequest}
	ErrNotFound   = &httpapi.Error{Code: "not_found", Message: "tariff not found", Status: http.StatusNotFound}
	ErrCodeTaken  = &httpapi.Error{Code: "tariff_code_taken", Message: "tariff code is already used", Status: http.StatusConflict}
)
