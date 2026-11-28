package tariffs

import (
	"crypto/rand"
	"fmt"
	"strings"
)

// Tariff is a catalog template. Purchased terms are not read from this value.
type Tariff struct {
	ID                       string
	Code                     string
	Name                     string
	PriceMinor               int64
	Currency                 string
	DurationUnit             string
	DurationCount            int
	MaxDevices               int
	MaxConcurrentConnections int
	IsPublic                 bool
}

// CreateInput is an admin insert. Code is stored once and is not updated later.
type CreateInput struct {
	Code                     string
	Name                     string
	Currency                 string
	DurationUnit             string
	PriceMinor               int64
	DurationCount            int
	MaxDevices               int
	MaxConcurrentConnections int
	IsPublic                 bool
}

// UpdateInput replaces the mutable catalog columns. It has no code field.
type UpdateInput struct {
	Name                     string
	Currency                 string
	DurationUnit             string
	PriceMinor               int64
	DurationCount            int
	MaxDevices               int
	MaxConcurrentConnections int
	IsPublic                 bool
}

func validateCreate(in CreateInput) error {
	if !validLabel(in.Code) || !validLabel(in.Name) {
		return ErrValidation
	}
	return validateMutable(in.PriceMinor, in.Currency, in.DurationUnit, in.DurationCount, in.MaxDevices, in.MaxConcurrentConnections)
}

func validateUpdate(in UpdateInput) error {
	if !validLabel(in.Name) {
		return ErrValidation
	}
	return validateMutable(in.PriceMinor, in.Currency, in.DurationUnit, in.DurationCount, in.MaxDevices, in.MaxConcurrentConnections)
}

func validateMutable(price int64, currency, unit string, count, devices, connections int) error {
	if price <= 0 || count <= 0 || devices <= 0 || connections <= 0 {
		return ErrValidation
	}
	if !validCurrency(currency) || !validUnit(unit) {
		return ErrValidation
	}
	return nil
}

func validLabel(value string) bool {
	return strings.TrimSpace(value) != ""
}

func validCurrency(value string) bool {
	if len(value) != 3 {
		return false
	}
	for _, r := range value {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

func validUnit(value string) bool {
	switch value {
	case "day", "month", "year":
		return true
	default:
		return false
	}
}

func normalizeLabel(value string) string {
	return strings.TrimSpace(value)
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
