package subscriptions

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) Begin(ctx context.Context) (pgx.Tx, error) {
	return s.pool.Begin(ctx)
}

func (s *Store) Expire(ctx context.Context, tx pgx.Tx, userID string) error {
	_, err := tx.Exec(ctx, `
		UPDATE subscriptions
		   SET status = 'expired',
		       updated_at = statement_timestamp()
		 WHERE user_id = $1
		   AND status = 'active'
		   AND period_end <= statement_timestamp()
	`, userID)
	return mapWrite(err, "expire subscription")
}

func (s *Store) LoadCurrent(ctx context.Context, tx pgx.Tx, userID string) (CurrentView, bool, error) {
	var view CurrentView
	var code, currency, unit *string
	var price *int64
	var count, devices, conns *int
	err := tx.QueryRow(ctx, `
		SELECT s.id::text, s.user_id::text, s.status, s.period_start, s.period_end,
		       p.tariff_code, p.price_minor, p.currency, p.duration_unit, p.duration_count,
		       p.max_devices, p.max_concurrent_connections
		  FROM subscriptions s
		  LEFT JOIN LATERAL (
		        SELECT sp.tariff_code, sp.price_minor, sp.currency, sp.duration_unit, sp.duration_count,
		               sp.max_devices, sp.max_concurrent_connections
		          FROM subscription_purchases sp
		         WHERE sp.subscription_id = s.id
		           AND (
		                (s.status = 'active'
		                 AND sp.period_start <= statement_timestamp()
		                 AND sp.period_end > statement_timestamp())
		             OR (s.status <> 'active'
		                 AND sp.period_end = (
		                        SELECT max(p2.period_end)
		                          FROM subscription_purchases p2
		                         WHERE p2.subscription_id = s.id
		                    ))
		           )
		         ORDER BY sp.period_end DESC, sp.id
		         LIMIT 1
		  ) p ON true
		 WHERE s.user_id = $1
	`, userID).Scan(
		&view.ID,
		&view.UserID,
		&view.Status,
		&view.PeriodStart,
		&view.PeriodEnd,
		&code,
		&price,
		&currency,
		&unit,
		&count,
		&devices,
		&conns,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return CurrentView{}, false, nil
	}
	if err != nil {
		return CurrentView{}, false, mapWrite(err, "read subscription")
	}
	if code == nil || *code == "" || price == nil || currency == nil || unit == nil || count == nil || devices == nil || conns == nil {
		return CurrentView{}, false, fmt.Errorf("subscription purchase is missing")
	}
	view.TariffCode = *code
	view.PriceMinor = *price
	view.Currency = strings.TrimRight(*currency, " ")
	view.DurationUnit = *unit
	view.DurationCount = *count
	view.MaxDevices = *devices
	view.MaxConcurrentConnections = *conns
	return view, true, nil
}

func (s *Store) ListPurchases(ctx context.Context, userID string) ([]Purchase, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT p.id::text, p.subscription_id::text, p.payment_order_id::text,
		       p.tariff_id::text, p.tariff_code, p.price_minor, p.currency,
		       p.duration_unit, p.duration_count, p.max_devices, p.max_concurrent_connections,
		       p.period_start, p.period_end
		  FROM subscription_purchases p
		  JOIN subscriptions s ON s.id = p.subscription_id
		 WHERE s.user_id = $1
		 ORDER BY p.period_start, p.id
	`, userID)
	if err != nil {
		return nil, mapWrite(err, "list purchases")
	}
	defer rows.Close()
	out := []Purchase{}
	for rows.Next() {
		item, err := scanPurchase(rows)
		if err != nil {
			return nil, mapWrite(err, "list purchases")
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapWrite(err, "list purchases")
	}
	return out, nil
}

func (s *Store) InsertSubscription(ctx context.Context, tx pgx.Tx, id string, in ApplyInput) (bool, error) {
	var got string
	err := tx.QueryRow(ctx, `
		INSERT INTO subscriptions (
		    id, user_id, tariff_id, status, price_minor, currency,
		    duration_unit, duration_count, max_devices, max_concurrent_connections,
		    period_start, period_end, created_at, updated_at
		) VALUES (
		    $1, $2, $3, 'active', $4, $5,
		    $6, $7, $8, $9,
		    transaction_timestamp(),
		    CASE $6
		        WHEN 'day' THEN transaction_timestamp() + make_interval(days => $7::integer)
		        WHEN 'month' THEN transaction_timestamp() + make_interval(months => $7::integer)
		        WHEN 'year' THEN transaction_timestamp() + make_interval(years => $7::integer)
		    END,
		    transaction_timestamp(),
		    transaction_timestamp()
		)
		ON CONFLICT (user_id) DO NOTHING
		RETURNING id::text
	`, id, in.UserID, in.TariffID, in.PriceMinor, in.Currency, in.DurationUnit, in.DurationCount, in.MaxDevices, in.MaxConcurrentConnections).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, mapWrite(err, "insert subscription")
	}
	return true, nil
}

type lockedSubscription struct {
	ID          string
	PeriodStart time.Time
	PeriodEnd   time.Time
	LastEnd     *time.Time
	ConfirmedAt time.Time
}

func (s *Store) LockSubscription(ctx context.Context, tx pgx.Tx, userID string) (lockedSubscription, error) {
	var item lockedSubscription
	err := tx.QueryRow(ctx, `
		SELECT s.id::text, s.period_start, s.period_end, p.last_end, transaction_timestamp()
		  FROM subscriptions s
		  LEFT JOIN (
		        SELECT subscription_id, max(period_end) AS last_end
		          FROM subscription_purchases
		         GROUP BY subscription_id
		  ) p ON p.subscription_id = s.id
		 WHERE s.user_id = $1
		 FOR UPDATE OF s
	`, userID).Scan(&item.ID, &item.PeriodStart, &item.PeriodEnd, &item.LastEnd, &item.ConfirmedAt)
	if err != nil {
		return lockedSubscription{}, mapWrite(err, "lock subscription")
	}
	return item, nil
}

func (s *Store) AttachOrder(ctx context.Context, tx pgx.Tx, orderID, userID, subscriptionID string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE payment_orders
		   SET subscription_id = $1,
		       updated_at = transaction_timestamp()
		 WHERE id = $2
		   AND user_id = $3
		   AND (subscription_id IS NULL OR subscription_id = $1)
	`, subscriptionID, orderID, userID)
	if err != nil {
		return mapWrite(err, "attach payment order")
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) InsertPurchaseAtNow(ctx context.Context, tx pgx.Tx, id, subscriptionID string, in ApplyInput) (Purchase, error) {
	row := tx.QueryRow(ctx, `
		INSERT INTO subscription_purchases (
		    id, subscription_id, payment_order_id, tariff_id, tariff_code,
		    price_minor, currency, duration_unit, duration_count,
		    max_devices, max_concurrent_connections,
		    period_start, period_end, created_at
		) VALUES (
		    $1, $2, $3, $4, $5,
		    $6, $7, $8, $9,
		    $10, $11,
		    transaction_timestamp(),
		    CASE $8
		        WHEN 'day' THEN transaction_timestamp() + make_interval(days => $9::integer)
		        WHEN 'month' THEN transaction_timestamp() + make_interval(months => $9::integer)
		        WHEN 'year' THEN transaction_timestamp() + make_interval(years => $9::integer)
		    END,
		    transaction_timestamp()
		)
		RETURNING id::text, subscription_id::text, payment_order_id::text,
		          tariff_id::text, tariff_code, price_minor, currency,
		          duration_unit, duration_count, max_devices, max_concurrent_connections,
		          period_start, period_end
	`, id, subscriptionID, in.OrderID, in.TariffID, strings.TrimSpace(in.TariffCode), in.PriceMinor, in.Currency, in.DurationUnit, in.DurationCount, in.MaxDevices, in.MaxConcurrentConnections)
	item, err := scanPurchase(row)
	if err != nil {
		return Purchase{}, mapWrite(err, "insert purchase")
	}
	return item, nil
}

func (s *Store) InsertPurchaseAt(ctx context.Context, tx pgx.Tx, id, subscriptionID string, in ApplyInput, start time.Time) (Purchase, error) {
	row := tx.QueryRow(ctx, `
		INSERT INTO subscription_purchases (
		    id, subscription_id, payment_order_id, tariff_id, tariff_code,
		    price_minor, currency, duration_unit, duration_count,
		    max_devices, max_concurrent_connections,
		    period_start, period_end, created_at
		) VALUES (
		    $1, $2, $3, $4, $5,
		    $6, $7, $8, $9,
		    $10, $11,
		    $12::timestamptz,
		    CASE $8
		        WHEN 'day' THEN $12::timestamptz + make_interval(days => $9::integer)
		        WHEN 'month' THEN $12::timestamptz + make_interval(months => $9::integer)
		        WHEN 'year' THEN $12::timestamptz + make_interval(years => $9::integer)
		    END,
		    transaction_timestamp()
		)
		RETURNING id::text, subscription_id::text, payment_order_id::text,
		          tariff_id::text, tariff_code, price_minor, currency,
		          duration_unit, duration_count, max_devices, max_concurrent_connections,
		          period_start, period_end
	`, id, subscriptionID, in.OrderID, in.TariffID, strings.TrimSpace(in.TariffCode), in.PriceMinor, in.Currency, in.DurationUnit, in.DurationCount, in.MaxDevices, in.MaxConcurrentConnections, start)
	item, err := scanPurchase(row)
	if err != nil {
		return Purchase{}, mapWrite(err, "insert purchase")
	}
	return item, nil
}

func (s *Store) AlignFirstBounds(ctx context.Context, tx pgx.Tx, subscriptionID string, in ApplyInput) error {
	tag, err := tx.Exec(ctx, `
		UPDATE subscriptions
		   SET tariff_id = $2,
		       price_minor = $3,
		       currency = $4,
		       duration_unit = $5,
		       duration_count = $6,
		       max_devices = $7,
		       max_concurrent_connections = $8,
		       status = 'active',
		       period_start = transaction_timestamp(),
		       period_end = CASE $5
		           WHEN 'day' THEN transaction_timestamp() + make_interval(days => $6::integer)
		           WHEN 'month' THEN transaction_timestamp() + make_interval(months => $6::integer)
		           WHEN 'year' THEN transaction_timestamp() + make_interval(years => $6::integer)
		       END,
		       updated_at = transaction_timestamp()
		 WHERE id = $1
	`, subscriptionID, in.TariffID, in.PriceMinor, in.Currency, in.DurationUnit, in.DurationCount, in.MaxDevices, in.MaxConcurrentConnections)
	if err != nil {
		return mapWrite(err, "align first subscription")
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("align first subscription: updated %d rows", tag.RowsAffected())
	}
	return nil
}

func (s *Store) ExtendFromCoveringPurchase(ctx context.Context, tx pgx.Tx, subscriptionID string, periodEnd time.Time) error {
	tag, err := tx.Exec(ctx, `
		UPDATE subscriptions s
		   SET period_end = $2,
		       tariff_id = c.tariff_id,
		       price_minor = c.price_minor,
		       currency = c.currency,
		       duration_unit = c.duration_unit,
		       duration_count = c.duration_count,
		       max_devices = c.max_devices,
		       max_concurrent_connections = c.max_concurrent_connections,
		       updated_at = transaction_timestamp()
		  FROM subscription_purchases c
		 WHERE s.id = $1
		   AND c.subscription_id = s.id
		   AND c.period_start <= transaction_timestamp()
		   AND c.period_end > transaction_timestamp()
	`, subscriptionID, periodEnd)
	if err != nil {
		return mapWrite(err, "extend subscription")
	}
	if tag.RowsAffected() != 1 {
		return ErrCoveringPurchaseMissing{}
	}
	return nil
}

func (s *Store) RestartPeriod(ctx context.Context, tx pgx.Tx, subscriptionID string, in ApplyInput, moveStart bool, start, end time.Time) error {
	tag, err := tx.Exec(ctx, `
		UPDATE subscriptions
		   SET tariff_id = $2,
		       price_minor = $3,
		       currency = $4,
		       duration_unit = $5,
		       duration_count = $6,
		       max_devices = $7,
		       max_concurrent_connections = $8,
		       status = 'active',
		       period_start = CASE WHEN $9 THEN $10 ELSE period_start END,
		       period_end = $11,
		       updated_at = transaction_timestamp()
		 WHERE id = $1
	`, subscriptionID, in.TariffID, in.PriceMinor, in.Currency, in.DurationUnit, in.DurationCount, in.MaxDevices, in.MaxConcurrentConnections, moveStart, start, end)
	if err != nil {
		return mapWrite(err, "restart subscription")
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("restart subscription: updated %d rows", tag.RowsAffected())
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanPurchase(row scanner) (Purchase, error) {
	var item Purchase
	if err := row.Scan(
		&item.ID,
		&item.SubscriptionID,
		&item.PaymentOrderID,
		&item.TariffID,
		&item.TariffCode,
		&item.PriceMinor,
		&item.Currency,
		&item.DurationUnit,
		&item.DurationCount,
		&item.MaxDevices,
		&item.MaxConcurrentConnections,
		&item.PeriodStart,
		&item.PeriodEnd,
	); err != nil {
		return Purchase{}, err
	}
	item.Currency = strings.TrimRight(item.Currency, " ")
	return item, nil
}

func mapWrite(err error, wrap string) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
		return ErrValidation
	}
	return fmt.Errorf("%s: %w", wrap, err)
}
