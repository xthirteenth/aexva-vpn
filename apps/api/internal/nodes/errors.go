package nodes

import (
	"net/http"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

var (
	ErrValidation = &httpapi.Error{
		Code: "validation_error", Message: "invalid input", Status: http.StatusBadRequest,
	}
	ErrCountryNotFound = &httpapi.Error{
		Code: "country_not_found", Message: "country not found", Status: http.StatusNotFound,
	}
	ErrNodeNotFound = &httpapi.Error{
		Code: "node_not_found", Message: "node not found", Status: http.StatusNotFound,
	}
	ErrCountryCodeTaken = &httpapi.Error{
		Code: "country_code_taken", Message: "country code is already used", Status: http.StatusConflict,
	}
	ErrNodeCodeTaken = &httpapi.Error{
		Code: "node_code_taken", Message: "node code is already used", Status: http.StatusConflict,
	}
	ErrCountryClosed = &httpapi.Error{
		Code: "country_closed", Message: "country does not accept nodes", Status: http.StatusConflict,
	}
	ErrAdapterAttached = &httpapi.Error{
		Code: "adapter_already_attached", Message: "adapter is already attached", Status: http.StatusConflict,
	}
	ErrAddressTaken = &httpapi.Error{
		Code: "address_already_listed", Message: "address is already listed", Status: http.StatusConflict,
	}
	ErrNodeLocked = &httpapi.Error{
		Code: "node_locked", Message: "node is locked", Status: http.StatusConflict,
	}
	ErrCountryLocked = &httpapi.Error{
		Code: "country_locked", Message: "country is locked", Status: http.StatusConflict,
	}
)
