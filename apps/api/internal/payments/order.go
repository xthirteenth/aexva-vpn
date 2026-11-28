package payments

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Order is one payment_orders row. Provider is stored as the caller supplied it.
type Order struct {
	ID                       string
	UserID                   string
	SubscriptionID           *string
	TariffID                 string
	TariffCode               string
	Provider                 string
	ProviderPaymentID        *string
	IdempotencyKey           string
	RequestHash              []byte
	PriceMinor               int64
	Currency                 string
	DurationUnit             string
	DurationCount            int
	MaxDevices               int
	MaxConcurrentConnections int
	Status                   string
	CreatedAt                time.Time
	UpdatedAt                time.Time
}

// CreateInput is the caller request for a new order.
// Provider is required and is stored unchanged.
type CreateInput struct {
	UserID         string
	TariffID       string
	IdempotencyKey string
	Provider       string
	IP             string
}

// ConfirmInput is callback data already read by the caller.
// Provider is the provider name. ProviderPaymentID is that provider's payment id.
type ConfirmInput struct {
	OrderID           string
	Provider          string
	ProviderPaymentID string
	ProviderStatus    string
	PriceMinor        int64
	Currency          string
	TariffCode        string
}

func validateCreate(in CreateInput) error {
	if in.UserID == "" || in.TariffID == "" || blank(in.Provider) {
		return errValidation
	}
	length := utf8.RuneCountInString(in.IdempotencyKey)
	if length < 1 || length > 200 {
		return errValidation
	}
	return nil
}

func blank(value string) bool {
	return strings.TrimSpace(value) == ""
}

func requestHash(tariffID string) []byte {
	sum := sha256.Sum256([]byte("v1\n" + strings.ToLower(tariffID)))
	return sum[:]
}

func newID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}
