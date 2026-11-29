package devices

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Service registers, lists, and unbinds a user's devices.
// Each operation owns its transaction. Register locks the user and then the subscription.
// Unbind locks the subscription and then the device, including after the subscription has ended.
type Service struct {
	store *store
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{store: newStore(pool)}
}

// Register returns the caller's active device for this installation.
// An active row is returned unchanged. An unbound row is activated again when a slot is free.
// The same installation id for another user creates a separate row and does not change the owner.
func (s *Service) Register(ctx context.Context, in RegisterInput) (Device, error) {
	in.UserID = strings.TrimSpace(in.UserID)
	in.AppInstanceID = strings.TrimSpace(in.AppInstanceID)
	in.Platform = strings.TrimSpace(in.Platform)
	in.Name = strings.TrimSpace(in.Name)
	if in.UserID == "" || !textLen(in.AppInstanceID, 1, 200) || !textLen(in.Platform, 1, 32) || utf8.RuneCountInString(in.Name) > 100 {
		return Device{}, ErrValidation
	}

	tx, err := s.store.begin(ctx)
	if err != nil {
		return Device{}, err
	}
	defer tx.Rollback(ctx)

	// Users before subscriptions, the same order Block uses, so a concurrent
	// block is visible before a new active device can be inserted.
	status, err := s.store.lockUser(ctx, tx, in.UserID)
	if err != nil {
		return Device{}, err
	}
	if status == "blocked" {
		return Device{}, ErrAccountUnavailable
	}
	sub, found, err := s.store.lockSubscription(ctx, tx, in.UserID)
	if err != nil {
		return Device{}, err
	}
	if !found || !sub.InForce {
		return Device{}, ErrSubscriptionInactive
	}

	current, owned, err := s.store.lockOwn(ctx, tx, in.UserID, in.AppInstanceID)
	if err != nil {
		return Device{}, err
	}
	if owned && current.Status == "active" {
		if err := tx.Commit(ctx); err != nil {
			return Device{}, err
		}
		return current, nil
	}

	occupied, err := s.store.countActive(ctx, tx, in.UserID)
	if err != nil {
		return Device{}, err
	}
	if occupied >= sub.MaxDevices {
		return Device{}, ErrDeviceLimit
	}

	var saved Device
	if owned {
		saved, err = s.store.activate(ctx, tx, current.ID, in)
	} else {
		saved, err = s.store.insert(ctx, tx, in)
	}
	if err != nil {
		return Device{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Device{}, err
	}
	return saved, nil
}

// List returns every device of this user, active and unbound, ordered by creation time and id.
func (s *Service) List(ctx context.Context, userID string) ([]Device, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, ErrValidation
	}
	return s.store.list(ctx, userID)
}

// Unbind marks the caller's device unbound and revokes sessions linked to that device.
// A missing device and another user's device are the same not_found result.
// Unbind does not require an active subscription. Repeating it is a no-op success.
func (s *Service) Unbind(ctx context.Context, userID, deviceID string) error {
	userID = strings.TrimSpace(userID)
	deviceID = strings.TrimSpace(deviceID)
	if userID == "" || deviceID == "" {
		return ErrValidation
	}

	tx, err := s.store.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, _, err := s.store.lockSubscription(ctx, tx, userID); err != nil {
		return err
	}
	current, found, err := s.store.lockByOwner(ctx, tx, userID, deviceID)
	if err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	if current.Status == "active" {
		if err := s.store.unbind(ctx, tx, current.ID, userID); err != nil {
			return err
		}
	}
	if err := s.store.revokeDeviceSessions(ctx, tx, current.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func textLen(value string, min, max int) bool {
	length := utf8.RuneCountInString(value)
	return length >= min && length <= max
}
