package users

import (
	"net/mail"
	"strings"
)

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if len(email) == 0 || len(email) > 320 {
		return "", errValidation
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil {
		return "", errValidation
	}
	if parsed.Address != email || parsed.Name != "" {
		return "", errValidation
	}
	return email, nil
}
