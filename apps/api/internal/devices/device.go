package devices

import "time"

// Device is one installation registered to a user.
// UserID stays on the domain value. HTTP DTOs are a later step.
type Device struct {
	ID            string
	UserID        string
	AppInstanceID string
	Platform      string
	Name          string
	Status        string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	UnboundAt     *time.Time
}

// RegisterInput identifies an application installation.
// Name may be empty. AppInstanceID belongs to this user and is not a global key.
type RegisterInput struct {
	UserID        string
	AppInstanceID string
	Platform      string
	Name          string
}
