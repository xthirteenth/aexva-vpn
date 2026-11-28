package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
)

// Error is the only error body returned by the API.
type Error struct {
	Code    string
	Message string
	Status  int
}

func (e *Error) Error() string {
	return e.Code
}

func Write(w http.ResponseWriter, err error) {
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr == nil {
		apiErr = &Error{Code: "internal", Message: "internal error", Status: http.StatusInternalServerError}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(apiErr.Status)
	_ = json.NewEncoder(w).Encode(map[string]map[string]string{
		"error": {
			"code":    apiErr.Code,
			"message": apiErr.Message,
		},
	})
}
