package subscriptions

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Service reads a user's subscription and applies one paid period.
// Apply uses the caller's transaction and does not retry a deferred constraint failure.
type Service struct {
	store *Store
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{store: NewStore(pool)}
}

// Current expires an active row whose period has ended, then returns the subscription.
// A user without a row gets status none and the transaction is not committed.
// A found row is committed so the expiration persists.
func (s *Service) Current(ctx context.Context, userID string) (CurrentView, error) {
	if userID == "" {
		return CurrentView{}, ErrValidation
	}
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return CurrentView{}, err
	}
	defer tx.Rollback(ctx)
	if err := s.store.Expire(ctx, tx, userID); err != nil {
		return CurrentView{}, err
	}
	view, found, err := s.store.LoadCurrent(ctx, tx, userID)
	if err != nil {
		return CurrentView{}, err
	}
	if !found {
		return CurrentView{Status: "none"}, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return CurrentView{}, err
	}
	return view, nil
}

// Purchases returns the user's paid intervals. No subscription is an empty slice.
func (s *Service) Purchases(ctx context.Context, userID string) ([]Purchase, error) {
	if userID == "" {
		return nil, ErrValidation
	}
	return s.store.ListPurchases(ctx, userID)
}

// Apply adds one purchase inside the caller's transaction.
// It does not begin, commit, or roll back that transaction, and it does not
// change the payment order status. The caller locks the order and commits.
func (s *Service) Apply(ctx context.Context, tx pgx.Tx, in ApplyInput) (Purchase, error) {
	if tx == nil {
		return Purchase{}, fmt.Errorf("subscription transaction is required")
	}
	if err := validateApply(in); err != nil {
		return Purchase{}, err
	}
	in.TariffCode = strings.TrimSpace(in.TariffCode)
	subscriptionID, err := newID()
	if err != nil {
		return Purchase{}, err
	}
	purchaseID, err := newID()
	if err != nil {
		return Purchase{}, err
	}
	inserted, err := s.store.InsertSubscription(ctx, tx, subscriptionID, in)
	if err != nil {
		return Purchase{}, err
	}
	if inserted {
		if err := s.store.AttachOrder(ctx, tx, in.OrderID, in.UserID, subscriptionID); err != nil {
			return Purchase{}, err
		}
		return s.store.InsertPurchaseAtNow(ctx, tx, purchaseID, subscriptionID, in)
	}
	locked, err := s.store.LockSubscription(ctx, tx, in.UserID)
	if err != nil {
		return Purchase{}, err
	}
	if err := s.store.AttachOrder(ctx, tx, in.OrderID, in.UserID, locked.ID); err != nil {
		return Purchase{}, err
	}
	if locked.LastEnd == nil {
		if err := s.store.AlignFirstBounds(ctx, tx, locked.ID, in); err != nil {
			return Purchase{}, err
		}
		return s.store.InsertPurchaseAtNow(ctx, tx, purchaseID, locked.ID, in)
	}
	if locked.ConfirmedAt.Before(locked.PeriodEnd) {
		purchase, err := s.store.InsertPurchaseAt(ctx, tx, purchaseID, locked.ID, in, locked.PeriodEnd)
		if err != nil {
			return Purchase{}, err
		}
		if err := s.store.ExtendFromCoveringPurchase(ctx, tx, locked.ID, purchase.PeriodEnd); err != nil {
			return Purchase{}, err
		}
		return purchase, nil
	}
	purchase, err := s.store.InsertPurchaseAtNow(ctx, tx, purchaseID, locked.ID, in)
	if err != nil {
		return Purchase{}, err
	}
	moveStart := purchase.PeriodStart.After(locked.PeriodEnd)
	if err := s.store.RestartPeriod(ctx, tx, locked.ID, in, moveStart, purchase.PeriodStart, purchase.PeriodEnd); err != nil {
		return Purchase{}, err
	}
	return purchase, nil
}
