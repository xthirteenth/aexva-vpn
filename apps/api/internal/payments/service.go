package payments

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aexva/vpn/apps/api/internal/audit"
	"github.com/aexva/vpn/apps/api/internal/subscriptions"
	"github.com/aexva/vpn/apps/api/internal/tariffs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	coveringPurchaseMessage   = "subscription must have exactly one purchase covering transaction_timestamp()"
	providerPaymentConstraint = "payment_orders_provider_payment_uidx"
	claimSavepoint            = "claim_provider_payment"
)

const (
	actionContinue = iota
	actionRollback
	actionCommit
	actionRetry
)

// UserLocker locks a user row. *users.Store implements it.
type UserLocker interface {
	LockUser(ctx context.Context, tx pgx.Tx, userID string) (string, error)
}

// Service creates payment orders and confirms them.
type Service struct {
	pool          *pgxpool.Pool
	users         UserLocker
	tariffs       *tariffs.Service
	subscriptions *subscriptions.Service
	afterBegin    func(context.Context, pgx.Tx)
}

type attempt struct {
	action   int
	purchase subscriptions.Purchase
	err      error
}

type txControl interface {
	Commit(context.Context) error
	Rollback(context.Context) error
}

func NewService(pool *pgxpool.Pool, users UserLocker, tariffsSvc *tariffs.Service, subscriptionsSvc *subscriptions.Service) *Service {
	return &Service{pool: pool, users: users, tariffs: tariffsSvc, subscriptions: subscriptionsSvc}
}

// CreateOrder opens and finishes its own transaction.
func (s *Service) CreateOrder(ctx context.Context, in CreateInput) (Order, error) {
	if err := validateCreate(in); err != nil {
		return Order{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Order{}, err
	}
	defer tx.Rollback(ctx)
	status, err := s.users.LockUser(ctx, tx, in.UserID)
	if err != nil {
		return Order{}, err
	}
	if status == "blocked" {
		return Order{}, errAccountUnavailable
	}
	if status != "active" {
		return Order{}, fmt.Errorf("user status %q", status)
	}
	existing, found, err := s.store().byIdempotency(ctx, tx, in.UserID, in.IdempotencyKey)
	if err != nil {
		return Order{}, err
	}
	if found {
		if bytes.Equal(existing.RequestHash, requestHash(in.TariffID)) {
			return existing, nil
		}
		return Order{}, errIdempotencyConflict
	}
	tariff, err := s.tariffs.PublicForOrder(ctx, tx, in.TariffID)
	if err != nil {
		return Order{}, err
	}
	id, err := newID()
	if err != nil {
		return Order{}, err
	}
	saved, err := s.store().insert(ctx, tx, Order{
		ID: id, UserID: in.UserID, TariffID: tariff.ID, TariffCode: tariff.Code, Provider: in.Provider,
		IdempotencyKey: in.IdempotencyKey, RequestHash: requestHash(tariff.ID),
		PriceMinor: tariff.PriceMinor, Currency: tariff.Currency, DurationUnit: tariff.DurationUnit,
		DurationCount: tariff.DurationCount, MaxDevices: tariff.MaxDevices,
		MaxConcurrentConnections: tariff.MaxConcurrentConnections,
	})
	if err != nil {
		return Order{}, err
	}
	if err := writeAudit(ctx, tx, "order_create", saved, nil, snapshotAfter("create", "created", saved), in.IP, true); err != nil {
		return Order{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Order{}, err
	}
	return saved, nil
}

// GetOrder reads one order for its owner. A missing or foreign order is not_found.
func (s *Service) GetOrder(ctx context.Context, orderID, userID string) (Order, error) {
	if orderID == "" || userID == "" {
		return Order{}, errValidation
	}
	order, err := s.store().byUser(ctx, orderID, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Order{}, errNotFound
	}
	if err != nil {
		return Order{}, err
	}
	return order, nil
}

// Confirm owns every attempt transaction. Only a missing covering purchase
// and the exact deferred covering-purchase failure are retried.
func (s *Service) Confirm(ctx context.Context, in ConfirmInput) (subscriptions.Purchase, error) {
	return runAttempts(ctx, s.pool.Begin, func(ctx context.Context, tx pgx.Tx) attempt {
		return s.credit(ctx, tx, in)
	})
}

func runAttempts[T txControl](ctx context.Context, begin func(context.Context) (T, error), credit func(context.Context, T) attempt) (subscriptions.Purchase, error) {
	var last error
	for attemptN := 1; attemptN <= creditAttempts; attemptN++ {
		tx, err := begin(ctx)
		if err != nil {
			return subscriptions.Purchase{}, err
		}
		result := credit(ctx, tx)
		switch result.action {
		case actionCommit:
			if err := tx.Commit(ctx); err != nil {
				_ = tx.Rollback(ctx)
				if retryable(err) {
					last = err
					continue
				}
				return subscriptions.Purchase{}, err
			}
			if result.err != nil {
				return subscriptions.Purchase{}, result.err
			}
			return result.purchase, nil
		case actionRetry:
			_ = tx.Rollback(ctx)
			if retryable(result.err) {
				last = result.err
				continue
			}
			if result.err == nil {
				return subscriptions.Purchase{}, fmt.Errorf("credit retry has no cause")
			}
			return subscriptions.Purchase{}, result.err
		case actionRollback:
			_ = tx.Rollback(ctx)
			if result.err != nil {
				return subscriptions.Purchase{}, result.err
			}
			if result.purchase.ID != "" {
				return result.purchase, nil
			}
			return subscriptions.Purchase{}, fmt.Errorf("payment rollback has no error")
		default:
			_ = tx.Rollback(ctx)
			return subscriptions.Purchase{}, fmt.Errorf("unknown payment action %d", result.action)
		}
	}
	return subscriptions.Purchase{}, &CreditError{SQLSTATE: sqlState(last), Cause: last, Attempts: creditAttempts}
}

func retryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, subscriptions.ErrCoveringPurchaseMissing{}) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23514" && pgErr.ConstraintName == "" && pgErr.Message == coveringPurchaseMessage
	}
	return false
}

func (s *Service) credit(ctx context.Context, tx pgx.Tx, in ConfirmInput) attempt {
	if s.afterBegin != nil {
		s.afterBegin(ctx, tx)
	}
	order, err := s.store().lock(ctx, tx, in.OrderID)
	if errors.Is(err, pgx.ErrNoRows) {
		return attempt{action: actionRollback, err: errNotFound}
	}
	if err != nil {
		return attempt{action: actionRollback, err: err}
	}
	if in.ProviderStatus != "succeeded" {
		return attempt{action: actionRollback, err: errPaymentNotConfirmed}
	}
	if blank(in.Provider) || blank(in.ProviderPaymentID) {
		return attempt{action: actionRollback, err: errValidation}
	}
	if in.Provider != order.Provider {
		return attempt{action: actionRollback, err: errValidation}
	}
	if order.Status == "succeeded" {
		return s.repeatSucceeded(ctx, tx, order, in)
	}
	if order.Status != "created" && order.Status != "pending" {
		return attempt{action: actionRollback, err: errPaymentNotConfirmed}
	}
	if field := commercialField(order, in); field != "" {
		return s.mismatch(ctx, tx, order, field)
	}
	if done := s.claim(ctx, tx, order, in.ProviderPaymentID); done.action != actionContinue {
		return done
	}
	purchase, err := s.subscriptions.Apply(ctx, tx, subscriptions.ApplyInput{
		UserID: order.UserID, OrderID: order.ID, TariffID: order.TariffID, TariffCode: order.TariffCode,
		PriceMinor: order.PriceMinor, Currency: order.Currency, DurationUnit: order.DurationUnit,
		DurationCount: order.DurationCount, MaxDevices: order.MaxDevices,
		MaxConcurrentConnections: order.MaxConcurrentConnections,
	})
	if errors.Is(err, subscriptions.ErrCoveringPurchaseMissing{}) {
		return attempt{action: actionRetry, err: err}
	}
	if err != nil {
		return attempt{action: actionRollback, err: hideApply(err)}
	}
	if err := s.store().setStatus(ctx, tx, order.ID, "succeeded"); err != nil {
		return attempt{action: actionRollback, err: fmt.Errorf("succeed payment order: %v", err)}
	}
	if err := writeAudit(ctx, tx, "order_confirm", order, map[string]string{"order_status": order.Status}, snapshotAfter("", "succeeded", order), "", false); err != nil {
		return attempt{action: actionRollback, err: err}
	}
	return attempt{action: actionCommit, purchase: purchase}
}

func (s *Service) repeatSucceeded(ctx context.Context, tx pgx.Tx, order Order, in ConfirmInput) attempt {
	field := ""
	storedID := ""
	if order.ProviderPaymentID != nil {
		storedID = *order.ProviderPaymentID
	}
	switch {
	case order.ProviderPaymentID == nil || storedID != in.ProviderPaymentID:
		field = "provider_payment_id"
	case order.PriceMinor != in.PriceMinor:
		field = "price_minor"
	case order.Currency != in.Currency:
		field = "currency"
	case order.TariffCode != in.TariffCode:
		field = "tariff_code"
	}
	if field != "" {
		return attempt{action: actionRollback, err: &CallbackMismatchError{Field: field}}
	}
	purchase, err := s.store().purchaseByOrder(ctx, tx, order.ID)
	if err != nil {
		return attempt{action: actionRollback, err: fmt.Errorf("read succeeded purchase: %v", err)}
	}
	return attempt{action: actionRollback, purchase: purchase}
}

func (s *Service) mismatch(ctx context.Context, tx pgx.Tx, order Order, field string) attempt {
	if err := s.store().setStatus(ctx, tx, order.ID, "mismatch"); err != nil {
		return attempt{action: actionRollback, err: fmt.Errorf("mark payment mismatch: %v", err)}
	}
	if err := writeAudit(ctx, tx, "order_mismatch", order, map[string]string{"order_status": order.Status}, map[string]string{
		"reason": field, "order_status": "mismatch",
	}, "", false); err != nil {
		return attempt{action: actionRollback, err: err}
	}
	return attempt{action: actionCommit, err: &CallbackMismatchError{Field: field}}
}

func (s *Service) claim(ctx context.Context, tx pgx.Tx, order Order, paymentID string) attempt {
	if order.ProviderPaymentID != nil && *order.ProviderPaymentID == paymentID {
		return attempt{}
	}
	if order.ProviderPaymentID != nil {
		return s.mismatch(ctx, tx, order, "provider_payment")
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT "+claimSavepoint); err != nil {
		return attempt{action: actionRollback, err: fmt.Errorf("claim provider payment: %v", err)}
	}
	tag, err := s.store().claimPayment(ctx, tx, order.ID, order.Provider, paymentID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == providerPaymentConstraint {
			if releaseErr := rollbackClaim(ctx, tx); releaseErr != nil {
				return attempt{action: actionRollback, err: releaseErr}
			}
			return s.mismatch(ctx, tx, order, "provider_payment")
		}
		return attempt{action: actionRollback, err: fmt.Errorf("claim provider payment: %v", err)}
	}
	if tag.RowsAffected() == 0 {
		if releaseErr := rollbackClaim(ctx, tx); releaseErr != nil {
			return attempt{action: actionRollback, err: releaseErr}
		}
		return attempt{action: actionRollback, err: fmt.Errorf("provider payment claim matched no order")}
	}
	if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT "+claimSavepoint); err != nil {
		return attempt{action: actionRollback, err: fmt.Errorf("claim provider payment: %v", err)}
	}
	return attempt{}
}

func rollbackClaim(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+claimSavepoint); err != nil {
		return fmt.Errorf("claim provider payment: %v", err)
	}
	if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT "+claimSavepoint); err != nil {
		return fmt.Errorf("claim provider payment: %v", err)
	}
	return nil
}

func (s *Service) store() *store {
	return &store{pool: s.pool}
}

func commercialField(order Order, in ConfirmInput) string {
	if order.PriceMinor != in.PriceMinor {
		return "price_minor"
	}
	if order.Currency != in.Currency {
		return "currency"
	}
	if order.TariffCode != in.TariffCode {
		return "tariff_code"
	}
	return ""
}

func hideApply(err error) error {
	if errors.Is(err, subscriptions.ErrNotFound) || errors.Is(err, subscriptions.ErrValidation) {
		return fmt.Errorf("apply subscription: %v", err)
	}
	return err
}

func snapshotAfter(reason, status string, order Order) map[string]string {
	after := map[string]string{
		"order_status":               status,
		"tariff_code":                order.TariffCode,
		"currency":                   strings.TrimRight(order.Currency, " "),
		"price_minor":                strconv.FormatInt(order.PriceMinor, 10),
		"duration_unit":              order.DurationUnit,
		"duration_count":             strconv.Itoa(order.DurationCount),
		"max_devices":                strconv.Itoa(order.MaxDevices),
		"max_concurrent_connections": strconv.Itoa(order.MaxConcurrentConnections),
	}
	if reason != "" {
		after["reason"] = reason
	}
	return after
}

func writeAudit(ctx context.Context, tx pgx.Tx, action string, order Order, before, after map[string]string, ip string, userActor bool) error {
	actorType := "system"
	var actorID *string
	if userActor {
		actorType = "user"
		id := order.UserID
		actorID = &id
	}
	entityID := order.ID
	return audit.WriteBilling(ctx, tx, audit.Change{
		ActorType: actorType, ActorID: actorID, Action: action, EntityType: "payment_order",
		EntityID: &entityID, Before: before, After: after, IP: ip,
	})
}

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}
