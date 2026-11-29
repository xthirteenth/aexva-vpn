package devices

import (
	"net/http"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

var (
	ErrValidation = &httpapi.Error{
		Code: "validation_error", Message: "invalid input", Status: http.StatusBadRequest,
	}
	ErrNotFound = &httpapi.Error{
		Code: "not_found", Message: "device not found", Status: http.StatusNotFound,
	}
	ErrSubscriptionInactive = &httpapi.Error{
		Code: "subscription_inactive", Message: "subscription is inactive", Status: http.StatusForbidden,
	}
	ErrDeviceLimit = &httpapi.Error{
		Code: "device_limit_reached", Message: "device limit reached", Status: http.StatusConflict,
	}
	ErrAccountUnavailable = &httpapi.Error{
		Code: "account_unavailable", Message: "account is unavailable", Status: http.StatusForbidden,
	}
)
