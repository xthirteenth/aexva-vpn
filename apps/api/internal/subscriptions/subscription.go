package subscriptions

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"
)

// CurrentView is the caller's subscription after lazy expiration.
// Status none means the user has no subscription row.
// Commercial fields come from one subscription_purchases row.
// Status and both period bounds come from subscriptions.
type CurrentView struct {
	Status                   string
	ID                       string
	UserID                   string
	TariffCode               string
	PriceMinor               int64
	Currency                 string
	DurationUnit             string
	DurationCount            int
	MaxDevices               int
	MaxConcurrentConnections int
	PeriodStart              time.Time
	PeriodEnd                time.Time
}

// Purchase is one immutable paid interval.
type Purchase struct {
	ID                       string
	SubscriptionID           string
	PaymentOrderID           string
	TariffID                 string
	TariffCode               string
	PriceMinor               int64
	Currency                 string
	DurationUnit             string
	DurationCount            int
	MaxDevices               int
	MaxConcurrentConnections int
	PeriodStart              time.Time
	PeriodEnd                time.Time
}

// ApplyInput is the order snapshot already chosen by the caller.
type ApplyInput struct {
	UserID                   string
	OrderID                  string
	TariffID                 string
	TariffCode               string
	PriceMinor               int64
	Currency                 string
	DurationUnit             string
	DurationCount            int
	MaxDevices               int
	MaxConcurrentConnections int
}

func validateApply(in ApplyInput) error {
	if strings.TrimSpace(in.UserID) == "" || strings.TrimSpace(in.OrderID) == "" || strings.TrimSpace(in.TariffID) == "" {
		return ErrValidation
	}
	if strings.TrimSpace(in.TariffCode) == "" {
		return ErrValidation
	}
	if in.PriceMinor <= 0 || in.DurationCount <= 0 || in.MaxDevices <= 0 || in.MaxConcurrentConnections <= 0 {
		return ErrValidation
	}
	if !validCurrency(in.Currency) || !validUnit(in.DurationUnit) {
		return ErrValidation
	}
	return nil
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

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
