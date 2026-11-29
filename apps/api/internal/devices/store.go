package devices

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const deviceColumns = `
	id::text, user_id::text, app_instance_id, platform, name, status,
	created_at, updated_at, unbound_at`

type store struct {
	pool *pgxpool.Pool
}

type subscriptionLock struct {
	MaxDevices int
	InForce    bool
}

func newStore(pool *pgxpool.Pool) *store {
	return &store{pool: pool}
}

func (s *store) begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return tx, nil
}

func (s *store) lockSubscription(ctx context.Context, tx pgx.Tx, userID string) (subscriptionLock, bool, error) {
	var sub subscriptionLock
	err := tx.QueryRow(ctx, `
		SELECT max_devices,
		       status = 'active'
		       AND period_start <= transaction_timestamp()
		       AND transaction_timestamp() < period_end
		  FROM subscriptions
		 WHERE user_id = $1
		 FOR UPDATE
	`, userID).Scan(&sub.MaxDevices, &sub.InForce)
	if errors.Is(err, pgx.ErrNoRows) {
		return subscriptionLock{}, false, nil
	}
	if err != nil {
		return subscriptionLock{}, false, mapDevice(err)
	}
	return sub, true, nil
}

func (s *store) lockUser(ctx context.Context, tx pgx.Tx, userID string) (string, error) {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrValidation
	}
	if err != nil {
		return "", mapDevice(err)
	}
	return status, nil
}

func (s *store) lockOwn(ctx context.Context, tx pgx.Tx, userID, appInstanceID string) (Device, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT `+deviceColumns+`
		  FROM devices
		 WHERE user_id = $1
		   AND app_instance_id = $2
		 ORDER BY status = 'active' DESC, created_at, id
		 LIMIT 1
		 FOR UPDATE
	`, userID, appInstanceID)
	device, err := scanDevice(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, mapDevice(err)
	}
	return device, true, nil
}

func (s *store) lockByOwner(ctx context.Context, tx pgx.Tx, userID, deviceID string) (Device, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT `+deviceColumns+`
		  FROM devices
		 WHERE id = $1
		   AND user_id = $2
		 FOR UPDATE
	`, deviceID, userID)
	device, err := scanDevice(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, mapDevice(err)
	}
	return device, true, nil
}

func (s *store) countActive(ctx context.Context, tx pgx.Tx, userID string) (int, error) {
	var count int
	err := tx.QueryRow(ctx, `
		SELECT count(*)
		  FROM devices
		 WHERE user_id = $1
		   AND status = 'active'
	`, userID).Scan(&count)
	if err != nil {
		return 0, mapDevice(err)
	}
	return count, nil
}

func (s *store) insert(ctx context.Context, tx pgx.Tx, in RegisterInput) (Device, error) {
	row := tx.QueryRow(ctx, `
		INSERT INTO devices (
		    id, user_id, app_instance_id, platform, name, status, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $2, $3, $4, 'active',
		    transaction_timestamp(), transaction_timestamp()
		)
		RETURNING `+deviceColumns,
		in.UserID, in.AppInstanceID, in.Platform, in.Name,
	)
	device, err := scanDevice(row)
	if err != nil {
		return Device{}, mapDevice(err)
	}
	return device, nil
}

func (s *store) activate(ctx context.Context, tx pgx.Tx, deviceID string, in RegisterInput) (Device, error) {
	row := tx.QueryRow(ctx, `
		UPDATE devices
		   SET status = 'active',
		       platform = $2,
		       name = $3,
		       unbound_at = NULL,
		       updated_at = transaction_timestamp()
		 WHERE id = $1
		   AND user_id = $4
		   AND status = 'unbound'
		RETURNING `+deviceColumns,
		deviceID, in.Platform, in.Name, in.UserID,
	)
	device, err := scanDevice(row)
	if err != nil {
		return Device{}, mapDevice(err)
	}
	return device, nil
}

func (s *store) unbind(ctx context.Context, tx pgx.Tx, deviceID, userID string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE devices
		   SET status = 'unbound',
		       unbound_at = transaction_timestamp(),
		       updated_at = transaction_timestamp()
		 WHERE id = $1
		   AND user_id = $2
		   AND status = 'active'
	`, deviceID, userID)
	if err != nil {
		return mapDevice(err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("unbind device: updated %d rows", tag.RowsAffected())
	}
	return nil
}

func (s *store) revokeDeviceSessions(ctx context.Context, tx pgx.Tx, deviceID string) error {
	rows, err := tx.Query(ctx, `
		SELECT id
		  FROM user_sessions
		 WHERE device_id = $1
		   AND revoked_at IS NULL
		 ORDER BY id
		 FOR UPDATE
	`, deviceID)
	if err != nil {
		return mapDevice(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return mapDevice(err)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return mapDevice(err)
	}
	rows.Close()
	_, err = tx.Exec(ctx, `
		UPDATE user_sessions
		   SET revoked_at = transaction_timestamp(),
		       replay_nonce = NULL,
		       replay_secret = NULL,
		       replay_kek_version = NULL,
		       previous_csrf_secret_hash = NULL
		 WHERE device_id = $1
		   AND revoked_at IS NULL
	`, deviceID)
	if err != nil {
		return mapDevice(err)
	}
	return nil
}

func (s *store) list(ctx context.Context, userID string) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+deviceColumns+`
		  FROM devices
		 WHERE user_id = $1
		 ORDER BY created_at, id
	`, userID)
	if err != nil {
		return nil, mapDevice(err)
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		device, err := scanDevice(rows)
		if err != nil {
			return nil, mapDevice(err)
		}
		out = append(out, device)
	}
	if err := rows.Err(); err != nil {
		return nil, mapDevice(err)
	}
	return out, nil
}

func scanDevice(row pgx.Row) (Device, error) {
	var device Device
	if err := row.Scan(
		&device.ID, &device.UserID, &device.AppInstanceID, &device.Platform, &device.Name,
		&device.Status, &device.CreatedAt, &device.UpdatedAt, &device.UnboundAt,
	); err != nil {
		return Device{}, err
	}
	return device, nil
}

func mapDevice(err error) error {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
		return ErrValidation
	}
	if errors.As(err, &pgErr) {
		switch pgErr.ConstraintName {
		case "devices_active_limit":
			return ErrDeviceLimit
		case "devices_subscription_required":
			return ErrSubscriptionInactive
		case "devices_user_blocked":
			return ErrAccountUnavailable
		}
	}
	return fmt.Errorf("device: %v", err)
}
