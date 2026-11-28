package tariffs

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) Begin(ctx context.Context) (pgx.Tx, error) {
	return s.pool.Begin(ctx)
}

func (s *Store) ListPublic(ctx context.Context) ([]Tariff, error) {
	rows, err := s.pool.Query(ctx, publicColumns+` WHERE is_public ORDER BY code, id`)
	if err != nil {
		return nil, fmt.Errorf("list tariffs: %w", err)
	}
	defer rows.Close()
	var out []Tariff
	for rows.Next() {
		item, err := scanTariff(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list tariffs: %w", err)
	}
	return out, nil
}

func (s *Store) PublicByID(ctx context.Context, q queryer, id string) (Tariff, error) {
	row := q.QueryRow(ctx, publicColumns+` WHERE id = $1 AND is_public`, id)
	item, err := scanTariff(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Tariff{}, ErrNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
			return Tariff{}, ErrValidation
		}
		return Tariff{}, fmt.Errorf("get tariff: %w", err)
	}
	return item, nil
}

func (s *Store) Insert(ctx context.Context, tx pgx.Tx, item Tariff) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO tariffs (
			id, code, name, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, is_public, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
			transaction_timestamp(), transaction_timestamp()
		)`,
		item.ID,
		item.Code,
		item.Name,
		item.PriceMinor,
		item.Currency,
		item.DurationUnit,
		item.DurationCount,
		item.MaxDevices,
		item.MaxConcurrentConnections,
		item.IsPublic,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "tariffs_code_uidx" {
			return ErrCodeTaken
		}
		return fmt.Errorf("insert tariff: %w", err)
	}
	return nil
}

func (s *Store) Update(ctx context.Context, tx pgx.Tx, id string, in UpdateInput) (Tariff, error) {
	row := tx.QueryRow(ctx, `
		UPDATE tariffs SET
			name = $2,
			price_minor = $3,
			currency = $4,
			duration_unit = $5,
			duration_count = $6,
			max_devices = $7,
			max_concurrent_connections = $8,
			is_public = $9,
			updated_at = transaction_timestamp()
		WHERE id = $1
		RETURNING id, code, name, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, is_public`,
		id,
		in.Name,
		in.PriceMinor,
		in.Currency,
		in.DurationUnit,
		in.DurationCount,
		in.MaxDevices,
		in.MaxConcurrentConnections,
		in.IsPublic,
	)
	item, err := scanTariff(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Tariff{}, ErrNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
			return Tariff{}, ErrValidation
		}
		return Tariff{}, fmt.Errorf("update tariff: %w", err)
	}
	return item, nil
}

const publicColumns = `
	SELECT id, code, name, price_minor, currency, duration_unit, duration_count,
		max_devices, max_concurrent_connections, is_public
	FROM tariffs`

type scanner interface {
	Scan(dest ...any) error
}

func scanTariff(row scanner) (Tariff, error) {
	var item Tariff
	if err := row.Scan(
		&item.ID,
		&item.Code,
		&item.Name,
		&item.PriceMinor,
		&item.Currency,
		&item.DurationUnit,
		&item.DurationCount,
		&item.MaxDevices,
		&item.MaxConcurrentConnections,
		&item.IsPublic,
	); err != nil {
		return Tariff{}, err
	}
	item.Currency = strings.TrimRight(item.Currency, " ")
	return item, nil
}
