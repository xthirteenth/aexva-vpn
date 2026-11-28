package payments

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/subscriptions"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const orderColumns = `
	id::text, user_id::text, subscription_id::text, tariff_id::text, tariff_code,
	provider, provider_payment_id, idempotency_key, request_hash,
	price_minor, currency, duration_unit, duration_count,
	max_devices, max_concurrent_connections, status, created_at, updated_at`

type store struct {
	pool *pgxpool.Pool
}

type rowQuery interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *store) lock(ctx context.Context, tx pgx.Tx, orderID string) (Order, error) {
	row := tx.QueryRow(ctx, `SELECT `+orderColumns+` FROM payment_orders WHERE id = $1 FOR UPDATE`, orderID)
	order, err := scanOrder(row)
	if err != nil {
		return Order{}, mapRead(err)
	}
	return order, nil
}

func (s *store) byUser(ctx context.Context, orderID, userID string) (Order, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+orderColumns+` FROM payment_orders WHERE id = $1 AND user_id = $2`, orderID, userID)
	order, err := scanOrder(row)
	if err != nil {
		return Order{}, mapRead(err)
	}
	return order, nil
}

func (s *store) byIdempotency(ctx context.Context, tx pgx.Tx, userID, key string) (Order, bool, error) {
	row := tx.QueryRow(ctx, `SELECT `+orderColumns+` FROM payment_orders WHERE user_id = $1 AND idempotency_key = $2`, userID, key)
	order, err := scanOrder(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Order{}, false, nil
	}
	if err != nil {
		return Order{}, false, mapRead(err)
	}
	return order, true, nil
}

func (s *store) insert(ctx context.Context, tx pgx.Tx, order Order) (Order, error) {
	row := tx.QueryRow(ctx, `
		INSERT INTO payment_orders (
			id, user_id, tariff_id, tariff_code, provider, idempotency_key, request_hash,
			price_minor, currency, duration_unit, duration_count, max_devices,
			max_concurrent_connections, status, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12,
			$13, 'created', transaction_timestamp(), transaction_timestamp()
		)
		RETURNING `+orderColumns,
		order.ID, order.UserID, order.TariffID, order.TariffCode, order.Provider, order.IdempotencyKey, order.RequestHash,
		order.PriceMinor, order.Currency, order.DurationUnit, order.DurationCount, order.MaxDevices,
		order.MaxConcurrentConnections,
	)
	saved, err := scanOrder(row)
	if err != nil {
		return Order{}, mapInsert(err)
	}
	return saved, nil
}

func (s *store) setStatus(ctx context.Context, tx pgx.Tx, orderID, status string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE payment_orders
		   SET status = $2,
		       updated_at = transaction_timestamp()
		 WHERE id = $1
		   AND status IN ('created', 'pending')
	`, orderID, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("payment order status was not updated")
	}
	return nil
}

func (s *store) claimPayment(ctx context.Context, tx pgx.Tx, orderID, provider, paymentID string) (pgconn.CommandTag, error) {
	return tx.Exec(ctx, `
		UPDATE payment_orders
		   SET provider_payment_id = $2,
		       updated_at = transaction_timestamp()
		 WHERE id = $1
		   AND provider = $3
		   AND provider_payment_id IS NULL
		   AND status IN ('created', 'pending')
	`, orderID, paymentID, provider)
}

func (s *store) purchaseByOrder(ctx context.Context, q rowQuery, orderID string) (subscriptions.Purchase, error) {
	var item subscriptions.Purchase
	err := q.QueryRow(ctx, `
		SELECT id::text, subscription_id::text, payment_order_id::text, tariff_id::text,
		       tariff_code, price_minor, currency, duration_unit, duration_count,
		       max_devices, max_concurrent_connections, period_start, period_end
		  FROM subscription_purchases
		 WHERE payment_order_id = $1
	`, orderID).Scan(
		&item.ID, &item.SubscriptionID, &item.PaymentOrderID, &item.TariffID,
		&item.TariffCode, &item.PriceMinor, &item.Currency, &item.DurationUnit, &item.DurationCount,
		&item.MaxDevices, &item.MaxConcurrentConnections, &item.PeriodStart, &item.PeriodEnd,
	)
	if err != nil {
		return subscriptions.Purchase{}, mapRead(err)
	}
	item.Currency = strings.TrimRight(item.Currency, " ")
	return item, nil
}

func scanOrder(row pgx.Row) (Order, error) {
	var order Order
	var subscriptionID, paymentID *string
	var start, updated time.Time
	if err := row.Scan(
		&order.ID, &order.UserID, &subscriptionID, &order.TariffID, &order.TariffCode,
		&order.Provider, &paymentID, &order.IdempotencyKey, &order.RequestHash,
		&order.PriceMinor, &order.Currency, &order.DurationUnit, &order.DurationCount,
		&order.MaxDevices, &order.MaxConcurrentConnections, &order.Status, &start, &updated,
	); err != nil {
		return Order{}, err
	}
	order.SubscriptionID = subscriptionID
	order.ProviderPaymentID = paymentID
	order.Currency = strings.TrimRight(order.Currency, " ")
	order.CreatedAt = start
	order.UpdatedAt = updated
	return order, nil
}

func mapRead(err error) error {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
		return errValidation
	}
	return fmt.Errorf("read payment order: %v", err)
}

func mapInsert(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("create payment order: %v", err)
	}
	if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
		return errValidation
	}
	return fmt.Errorf("create payment order: %v", err)
}
