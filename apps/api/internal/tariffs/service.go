package tariffs

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Service reads the public catalog and edits tariff templates.
// It does not serve HTTP and does not read purchased terms.
type Service struct {
	store *Store
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{store: NewStore(pool)}
}

// ListPublic returns tariffs with is_public. It does not open a transaction.
// An empty catalog is a non-nil slice.
func (s *Service) ListPublic(ctx context.Context) ([]Tariff, error) {
	items, err := s.store.ListPublic(ctx)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []Tariff{}
	}
	return items, nil
}

// GetPublic returns one public tariff. A hidden or missing id is ErrNotFound.
func (s *Service) GetPublic(ctx context.Context, tariffID string) (Tariff, error) {
	if tariffID == "" {
		return Tariff{}, ErrValidation
	}
	return s.store.PublicByID(ctx, s.store.pool, tariffID)
}

// PublicForOrder reads a public tariff inside the caller's transaction.
// It does not begin, commit, or roll back that transaction.
func (s *Service) PublicForOrder(ctx context.Context, tx pgx.Tx, tariffID string) (Tariff, error) {
	if tx == nil {
		return Tariff{}, fmt.Errorf("tariff transaction is required")
	}
	if tariffID == "" {
		return Tariff{}, ErrValidation
	}
	return s.store.PublicByID(ctx, tx, tariffID)
}

// Create inserts a catalog row. Code cannot be changed afterwards.
func (s *Service) Create(ctx context.Context, in CreateInput) (Tariff, error) {
	if err := validateCreate(in); err != nil {
		return Tariff{}, err
	}
	id, err := newID()
	if err != nil {
		return Tariff{}, err
	}
	item := Tariff{
		ID:                       id,
		Code:                     normalizeLabel(in.Code),
		Name:                     normalizeLabel(in.Name),
		PriceMinor:               in.PriceMinor,
		Currency:                 in.Currency,
		DurationUnit:             in.DurationUnit,
		DurationCount:            in.DurationCount,
		MaxDevices:               in.MaxDevices,
		MaxConcurrentConnections: in.MaxConcurrentConnections,
		IsPublic:                 in.IsPublic,
	}
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Tariff{}, err
	}
	defer tx.Rollback(ctx)
	if err := s.store.Insert(ctx, tx, item); err != nil {
		return Tariff{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Tariff{}, err
	}
	return item, nil
}

// Update replaces mutable columns. The SQL does not assign code.
func (s *Service) Update(ctx context.Context, tariffID string, in UpdateInput) (Tariff, error) {
	if tariffID == "" {
		return Tariff{}, ErrValidation
	}
	if err := validateUpdate(in); err != nil {
		return Tariff{}, err
	}
	in.Name = normalizeLabel(in.Name)
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Tariff{}, err
	}
	defer tx.Rollback(ctx)
	item, err := s.store.Update(ctx, tx, tariffID, in)
	if err != nil {
		return Tariff{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Tariff{}, err
	}
	return item, nil
}
