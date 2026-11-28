package payments

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
	"github.com/aexva/vpn/apps/api/internal/subscriptions"
	"github.com/aexva/vpn/apps/api/internal/tariffs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type userLock struct{}

func (userLock) LockUser(ctx context.Context, tx pgx.Tx, userID string) (string, error) {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("user not found")
	}
	return status, err
}

type fixedLock struct{ status string }

func (f fixedLock) LockUser(context.Context, pgx.Tx, string) (string, error) {
	return f.status, nil
}

type scriptTx struct {
	commit    error
	rollbacks int
}

func (s *scriptTx) Commit(context.Context) error { return s.commit }
func (s *scriptTx) Rollback(context.Context) error {
	s.rollbacks++
	return nil
}

func TestRetryableCauses(t *testing.T) {
	if !retryable(subscriptions.ErrCoveringPurchaseMissing{}) {
		t.Fatal("sentinel")
	}
	if !retryable(fmt.Errorf("wrap: %w", subscriptions.ErrCoveringPurchaseMissing{})) {
		t.Fatal("wrapped sentinel")
	}
	exact := &pgconn.PgError{Code: "23514", Message: coveringPurchaseMessage}
	if !retryable(exact) {
		t.Fatal("exact 23514")
	}
	if retryable(&pgconn.PgError{Code: "23514", ConstraintName: "payment_orders_purchase_status", Message: "payment order status must match its purchase (payment_orders_purchase_status_au)"}) {
		t.Fatal("named 23514")
	}
	if retryable(&pgconn.PgError{Code: "23514", Message: "subscription snapshot must match the purchase covering transaction_timestamp()"}) {
		t.Fatal("other 23514")
	}
	if retryable(&pgconn.PgError{Code: "23P01", Message: coveringPurchaseMessage}) {
		t.Fatal("other sqlstate")
	}
	if retryable(errValidation) || retryable(errPaymentMismatch) || retryable(nil) {
		t.Fatal("non credit error")
	}
}

func TestRunAttemptsRetriesOnlyAgreedCauses(t *testing.T) {
	var begins int
	purchase, err := runAttempts(context.Background(), func(context.Context) (*scriptTx, error) {
		begins++
		if begins == 1 {
			return &scriptTx{commit: &pgconn.PgError{Code: "23514", Message: coveringPurchaseMessage}}, nil
		}
		return &scriptTx{}, nil
	}, func(context.Context, *scriptTx) attempt {
		return attempt{action: actionCommit, purchase: subscriptions.Purchase{ID: "again"}}
	})
	if err != nil || purchase.ID != "again" || begins != 2 {
		t.Fatalf("retry commit: %v begins %d purchase %s", err, begins, purchase.ID)
	}

	begins = 0
	_, err = runAttempts(context.Background(), func(context.Context) (*scriptTx, error) {
		begins++
		return &scriptTx{commit: &pgconn.PgError{Code: "23514", Message: "subscription snapshot must match the purchase covering transaction_timestamp()"}}, nil
	}, func(context.Context, *scriptTx) attempt {
		return attempt{action: actionCommit}
	})
	var credit *CreditError
	if begins != 1 || errors.As(err, &credit) {
		t.Fatalf("other 23514 begins %d err %v", begins, err)
	}

	begins = 0
	_, err = runAttempts(context.Background(), func(context.Context) (*scriptTx, error) {
		begins++
		return &scriptTx{}, nil
	}, func(context.Context, *scriptTx) attempt {
		return attempt{action: actionRetry, err: subscriptions.ErrCoveringPurchaseMissing{}}
	})
	if !errors.As(err, &credit) || credit.Attempts != creditAttempts || credit.SQLSTATE != "" || !errors.Is(credit.Cause, subscriptions.ErrCoveringPurchaseMissing{}) || begins != creditAttempts {
		t.Fatalf("exhausted sentinel: %v begins %d", err, begins)
	}
	var api *httpapi.Error
	var pgErr *pgconn.PgError
	if !errors.As(err, &api) || api.Code != "payment_not_confirmed" || api.Status != 503 || errors.As(err, &pgErr) {
		t.Fatalf("http view: %v", err)
	}

	begins = 0
	_, err = runAttempts(context.Background(), func(context.Context) (*scriptTx, error) {
		begins++
		return &scriptTx{commit: &pgconn.PgError{Code: "23514", Message: coveringPurchaseMessage}}, nil
	}, func(context.Context, *scriptTx) attempt {
		return attempt{action: actionCommit}
	})
	if !errors.As(err, &credit) || credit.Attempts != 3 || credit.SQLSTATE != "23514" || begins != 3 {
		t.Fatalf("exhausted commit: %+v begins %d err %v", credit, begins, err)
	}
}

func TestRunAttemptsRollbackWithoutError(t *testing.T) {
	tx := &scriptTx{}
	begins := 0
	purchase, err := runAttempts(context.Background(), func(context.Context) (*scriptTx, error) {
		begins++
		return tx, nil
	}, func(context.Context, *scriptTx) attempt {
		return attempt{action: actionRollback}
	})
	var api *httpapi.Error
	if err == nil || purchase.ID != "" || begins != 1 || tx.rollbacks != 1 || errors.As(err, &api) {
		t.Fatalf("rollback without error: purchase %q err %v begins %d rollbacks %d", purchase.ID, err, begins, tx.rollbacks)
	}
}

func TestRunAttemptsUnknownAction(t *testing.T) {
	tx := &scriptTx{}
	purchase, err := runAttempts(context.Background(), func(context.Context) (*scriptTx, error) {
		return tx, nil
	}, func(context.Context, *scriptTx) attempt {
		return attempt{action: 99}
	})
	if err == nil || purchase.ID != "" || !strings.Contains(err.Error(), "99") || tx.rollbacks != 1 {
		t.Fatalf("unknown action: purchase %q err %v rollbacks %d", purchase.ID, err, tx.rollbacks)
	}
}

func TestHideApplyDoesNotLeakClientErrors(t *testing.T) {
	for _, err := range []error{subscriptions.ErrNotFound, subscriptions.ErrValidation} {
		hidden := hideApply(err)
		var api *httpapi.Error
		if errors.As(hidden, &api) {
			t.Fatalf("leaked %#v", api)
		}
	}
	if hideApply(subscriptions.ErrCoveringPurchaseMissing{}) == nil || !retryable(subscriptions.ErrCoveringPurchaseMissing{}) {
		t.Fatal("sentinel hidden")
	}
}

func TestCreateOrderValidation(t *testing.T) {
	svc := NewService(nil, nil, nil, nil)
	ctx := context.Background()
	base := CreateInput{UserID: "user", TariffID: "tariff", IdempotencyKey: "key", Provider: "desk"}
	cases := []CreateInput{
		{TariffID: base.TariffID, IdempotencyKey: base.IdempotencyKey, Provider: base.Provider},
		{UserID: base.UserID, IdempotencyKey: base.IdempotencyKey, Provider: base.Provider},
		{UserID: base.UserID, TariffID: base.TariffID, Provider: base.Provider},
		{UserID: base.UserID, TariffID: base.TariffID, IdempotencyKey: base.IdempotencyKey, Provider: " \t "},
		{UserID: base.UserID, TariffID: base.TariffID, IdempotencyKey: strings.Repeat("k", 201), Provider: base.Provider},
	}
	for _, in := range cases {
		if _, err := svc.CreateOrder(ctx, in); !errors.Is(err, errValidation) {
			t.Fatalf("%#v: %v", in, err)
		}
	}
}

func TestCreateOrderAndIdempotency(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := newSvc(pool, userLock{})
	userID := insertUser(t, pool, "active")
	tariff := makeTariff(t, pool, "month", 9900, true)
	hidden := makeTariff(t, pool, "hidden", 9900, false)
	provider := " desk "
	order, err := svc.CreateOrder(ctx, CreateInput{
		UserID: userID, TariffID: tariff.ID, IdempotencyKey: "order-1", Provider: provider, IP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if order.Status != "created" || order.SubscriptionID != nil || order.ProviderPaymentID != nil || order.Provider != provider || order.PriceMinor != 9900 || order.TariffCode != tariff.Code {
		t.Fatalf("order %+v", order)
	}
	sum := sha256.Sum256([]byte("v1\n" + strings.ToLower(tariff.ID)))
	if !bytes.Equal(order.RequestHash, sum[:]) {
		t.Fatal("request hash")
	}
	rows := readAudit(t, pool, order.ID)
	if len(rows) != 1 || rows[0].actorType != "user" || rows[0].actorID == nil || *rows[0].actorID != userID || rows[0].action != "order_create" || rows[0].before != nil {
		t.Fatalf("audit %+v", rows)
	}
	var after map[string]string
	if err := json.Unmarshal(rows[0].after, &after); err != nil {
		t.Fatal(err)
	}
	if after["reason"] != "create" || after["order_status"] != "created" || after["price_minor"] != "9900" || after["tariff_code"] != tariff.Code {
		t.Fatalf("after %v", after)
	}

	again, err := svc.CreateOrder(ctx, CreateInput{
		UserID: userID, TariffID: strings.ToUpper(tariff.ID), IdempotencyKey: "order-1", Provider: "other-provider",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != order.ID || again.Provider != provider || again.PriceMinor != order.PriceMinor {
		t.Fatalf("replay %+v", again)
	}
	if len(readAudit(t, pool, order.ID)) != 1 {
		t.Fatal("replay wrote audit")
	}
	if _, err := tariffs.NewService(pool).Update(ctx, tariff.ID, tariffs.UpdateInput{
		Name: "changed", Currency: "USD", DurationUnit: "day", PriceMinor: 100, DurationCount: 2, MaxDevices: 1, MaxConcurrentConnections: 1, IsPublic: true,
	}); err != nil {
		t.Fatal(err)
	}
	same, err := svc.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: tariff.ID, IdempotencyKey: "order-1", Provider: provider})
	if err != nil || same.PriceMinor != 9900 || same.Currency != "RUB" {
		t.Fatalf("snapshot %+v err %v", same, err)
	}
	other := makeTariff(t, pool, "other", 5000, true)
	if _, err := svc.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: other.ID, IdempotencyKey: "order-1", Provider: provider}); !errors.Is(err, errIdempotencyConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if _, err := svc.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: hidden.ID, IdempotencyKey: "hidden", Provider: provider}); !errors.Is(err, tariffs.ErrNotFound) {
		t.Fatalf("hidden: %v", err)
	}
	if _, err := svc.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: "00000000-0000-4000-8000-000000000099", IdempotencyKey: "missing", Provider: provider}); !errors.Is(err, tariffs.ErrNotFound) {
		t.Fatalf("missing tariff: %v", err)
	}
	long, err := svc.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: tariff.ID, IdempotencyKey: strings.Repeat("a", 200), Provider: provider})
	if err != nil || long.IdempotencyKey != strings.Repeat("a", 200) {
		t.Fatalf("long key: %+v %v", long, err)
	}
	got, err := svc.GetOrder(ctx, order.ID, userID)
	if err != nil || got.ID != order.ID {
		t.Fatalf("get %+v %v", got, err)
	}
	if _, err := svc.GetOrder(ctx, order.ID, insertUser(t, pool, "active")); !errors.Is(err, errNotFound) {
		t.Fatalf("foreign: %v", err)
	}
}

func TestCreateOrderRejectsBlockedAndUnknownStatus(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "blocked")
	tariff := makeTariff(t, pool, "blocked", 1000, true)
	svc := newSvc(pool, userLock{})
	if _, err := svc.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: tariff.ID, IdempotencyKey: "b", Provider: "desk"}); !errors.Is(err, errAccountUnavailable) {
		t.Fatalf("blocked: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM payment_orders WHERE user_id = $1`, userID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("orders %d err %v", n, err)
	}
	unknown := newSvc(pool, fixedLock{status: "paused"})
	_, err := unknown.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: tariff.ID, IdempotencyKey: "u", Provider: "desk"})
	var api *httpapi.Error
	if err == nil || errors.As(err, &api) || !strings.Contains(err.Error(), "user status") {
		t.Fatalf("unknown: %v", err)
	}
}

func TestParallelCreateOrderUsesUserLock(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := newSvc(pool, userLock{})
	userID := insertUser(t, pool, "active")
	tariff := makeTariff(t, pool, "parallel", 1500, true)
	var wg sync.WaitGroup
	ids := make(chan string, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			order, err := svc.CreateOrder(ctx, CreateInput{UserID: userID, TariffID: tariff.ID, IdempotencyKey: "same", Provider: "parallel-desk"})
			if err != nil {
				errs <- err
				return
			}
			ids <- order.ID
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	close(ids)
	first := <-ids
	second := <-ids
	if first == "" || first != second {
		t.Fatalf("ids %s %s", first, second)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM payment_orders WHERE user_id = $1`, userID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("orders %d err %v", n, err)
	}
}

func TestConfirmFirstPurchaseExtensionAndCallbacks(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := newSvc(pool, userLock{})
	userID := insertUser(t, pool, "active")
	tariff := makeTariff(t, pool, "confirm", 2500, true)
	provider := "confirm-desk"
	order := mustCreate(t, svc, userID, tariff, "c1", provider)
	purchase, err := svc.Confirm(ctx, confirmOf(order, "pay-1"))
	if err != nil {
		t.Fatal(err)
	}
	if purchase.PaymentOrderID != order.ID || purchase.PriceMinor != 2500 || purchase.TariffCode != tariff.Code {
		t.Fatalf("purchase %+v", purchase)
	}
	stored := mustOrder(t, pool, order.ID)
	if stored.Status != "succeeded" || stored.SubscriptionID == nil || stored.ProviderPaymentID == nil || *stored.ProviderPaymentID != "pay-1" {
		t.Fatalf("stored %+v", stored)
	}
	if countPurchases(t, pool, userID) != 1 {
		t.Fatal("purchase count")
	}
	confirmAudit := readAudit(t, pool, order.ID)
	if len(confirmAudit) != 2 || confirmAudit[1].action != "order_confirm" || confirmAudit[1].actorType != "system" || confirmAudit[1].actorID != nil {
		t.Fatalf("confirm audit %+v", confirmAudit)
	}

	again, err := svc.Confirm(ctx, confirmOf(stored, "pay-1"))
	if err != nil || again.ID != purchase.ID || countPurchases(t, pool, userID) != 1 || len(readAudit(t, pool, order.ID)) != 2 {
		t.Fatalf("repeat %+v %v", again, err)
	}
	if _, err := svc.Confirm(ctx, ConfirmInput{OrderID: order.ID, ProviderStatus: "failed", Provider: provider, ProviderPaymentID: "pay-1", PriceMinor: order.PriceMinor, Currency: order.Currency, TariffCode: order.TariffCode}); !errors.Is(err, errPaymentNotConfirmed) {
		t.Fatalf("not succeeded: %v", err)
	}
	if _, err := svc.Confirm(ctx, ConfirmInput{OrderID: order.ID, ProviderStatus: "succeeded", Provider: "other", ProviderPaymentID: "pay-1", PriceMinor: order.PriceMinor, Currency: order.Currency, TariffCode: order.TariffCode}); !errors.Is(err, errValidation) {
		t.Fatalf("provider: %v", err)
	}
	if _, err := svc.Confirm(ctx, ConfirmInput{OrderID: order.ID, ProviderStatus: "succeeded", Provider: " ", ProviderPaymentID: " ", PriceMinor: order.PriceMinor, Currency: order.Currency, TariffCode: order.TariffCode}); !errors.Is(err, errValidation) {
		t.Fatalf("blank: %v", err)
	}
	if _, err := svc.Confirm(ctx, ConfirmInput{OrderID: order.ID, ProviderStatus: "succeeded", Provider: provider, ProviderPaymentID: "other-pay", PriceMinor: order.PriceMinor, Currency: order.Currency, TariffCode: order.TariffCode}); err == nil {
		t.Fatal("changed payment id")
	} else {
		var mismatch *CallbackMismatchError
		if !errors.As(err, &mismatch) || mismatch.Field != "provider_payment_id" || mustOrder(t, pool, order.ID).Status != "succeeded" {
			t.Fatalf("succeeded mismatch: %v", err)
		}
	}

	second := mustCreate(t, svc, userID, tariff, "c2", provider)
	extended, err := svc.Confirm(ctx, confirmOf(second, "pay-2"))
	if err != nil {
		t.Fatal(err)
	}
	if !extended.PeriodStart.Equal(purchase.PeriodEnd) || countPurchases(t, pool, userID) != 2 {
		t.Fatalf("extension %+v count %d", extended, countPurchases(t, pool, userID))
	}
	pending := mustCreate(t, svc, userID, tariff, "c-pending", provider)
	if _, err := pool.Exec(ctx, `UPDATE payment_orders SET status = 'pending' WHERE id = $1`, pending.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Confirm(ctx, confirmOf(pending, "pay-pending")); err != nil || countPurchases(t, pool, userID) != 3 {
		t.Fatal(err)
	}
}

func TestConfirmMismatchesDoNotClaimPayment(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := newSvc(pool, userLock{})
	userID := insertUser(t, pool, "active")
	tariff := makeTariff(t, pool, "mismatch", 3000, true)
	provider := "mismatch-desk"
	price := mustCreate(t, svc, userID, tariff, "price", provider)
	_, err := svc.Confirm(ctx, ConfirmInput{OrderID: price.ID, Provider: provider, ProviderPaymentID: "should-stay-null", ProviderStatus: "succeeded", PriceMinor: 1, Currency: price.Currency, TariffCode: price.TariffCode})
	assertMismatch(t, err, "price_minor")
	if got := mustOrder(t, pool, price.ID); got.Status != "mismatch" || got.ProviderPaymentID != nil || countPurchases(t, pool, userID) != 0 {
		t.Fatalf("price claim %+v", got)
	}
	rows := readAudit(t, pool, price.ID)
	var after map[string]string
	if len(rows) != 2 || rows[1].action != "order_mismatch" || rows[1].actorType != "system" || rows[1].actorID != nil || json.Unmarshal(rows[1].after, &after) != nil || after["reason"] != "price_minor" || after["order_status"] != "mismatch" {
		t.Fatalf("mismatch audit %+v", rows)
	}

	currency := mustCreate(t, svc, userID, tariff, "currency", provider)
	_, err = svc.Confirm(ctx, ConfirmInput{OrderID: currency.ID, Provider: provider, ProviderPaymentID: "cur", ProviderStatus: "succeeded", PriceMinor: currency.PriceMinor, Currency: "USD", TariffCode: currency.TariffCode})
	assertMismatch(t, err, "currency")
	code := mustCreate(t, svc, userID, tariff, "code", provider)
	_, err = svc.Confirm(ctx, ConfirmInput{OrderID: code.ID, Provider: provider, ProviderPaymentID: "code", ProviderStatus: "succeeded", PriceMinor: code.PriceMinor, Currency: code.Currency, TariffCode: "other"})
	assertMismatch(t, err, "tariff_code")
	if mustOrder(t, pool, currency.ID).ProviderPaymentID != nil || mustOrder(t, pool, code.ID).ProviderPaymentID != nil {
		t.Fatal("commercial mismatch stored a payment id")
	}

	kept := mustCreate(t, svc, userID, tariff, "kept", provider)
	if _, err := pool.Exec(ctx, `UPDATE payment_orders SET provider_payment_id = 'keep-me' WHERE id = $1`, kept.ID); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Confirm(ctx, confirmOf(kept, "other-id"))
	assertMismatch(t, err, "provider_payment")
	if got := mustOrder(t, pool, kept.ID); got.ProviderPaymentID == nil || *got.ProviderPaymentID != "keep-me" || got.Status != "mismatch" {
		t.Fatalf("kept %+v", got)
	}

	same := mustCreate(t, svc, userID, tariff, "same-id", provider)
	if _, err := pool.Exec(ctx, `UPDATE payment_orders SET provider_payment_id = 'already' WHERE id = $1`, same.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Confirm(ctx, confirmOf(same, "already")); err != nil {
		t.Fatal(err)
	}
	canceled := mustCreate(t, svc, userID, tariff, "canceled", provider)
	if _, err := pool.Exec(ctx, `UPDATE payment_orders SET status = 'canceled' WHERE id = $1`, canceled.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Confirm(ctx, confirmOf(canceled, "can")); !errors.Is(err, errPaymentNotConfirmed) || mustOrder(t, pool, canceled.ID).Status != "canceled" {
		t.Fatalf("canceled: %v", err)
	}
}

func TestProviderPaymentUniqueness(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := newSvc(pool, userLock{})
	userID := insertUser(t, pool, "active")
	tariff := makeTariff(t, pool, "uidx", 4000, true)
	first := mustCreate(t, svc, userID, tariff, "u1", "same-desk")
	if _, err := svc.Confirm(ctx, confirmOf(first, "shared")); err != nil {
		t.Fatal(err)
	}
	second := mustCreate(t, svc, userID, tariff, "u2", "same-desk")
	_, err := svc.Confirm(ctx, confirmOf(second, "shared"))
	assertMismatch(t, err, "provider_payment")
	if got := mustOrder(t, pool, second.ID); got.Status != "mismatch" || got.ProviderPaymentID != nil {
		t.Fatalf("duplicate %+v", got)
	}
	if countPurchases(t, pool, userID) != 1 {
		t.Fatal("duplicate created a purchase")
	}
	otherProvider := mustCreate(t, svc, userID, tariff, "u3", "other-desk")
	if _, err := svc.Confirm(ctx, confirmOf(otherProvider, "shared")); err != nil {
		t.Fatal(err)
	}
	if got := mustOrder(t, pool, otherProvider.ID); got.ProviderPaymentID == nil || *got.ProviderPaymentID != "shared" || got.Status != "succeeded" {
		t.Fatalf("other provider %+v", got)
	}
}

func TestConfirmRollsBackCreditWhenCallerRollsBack(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := newSvc(pool, userLock{})
	userID := insertUser(t, pool, "active")
	tariff := makeTariff(t, pool, "rollback", 4200, true)
	order := mustCreate(t, svc, userID, tariff, "rb", "rollback-desk")
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	result := svc.credit(ctx, tx, confirmOf(order, "rb-pay"))
	if result.action != actionCommit || result.err != nil {
		t.Fatalf("credit %+v", result.err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	stored := mustOrder(t, pool, order.ID)
	if stored.Status != "created" || stored.SubscriptionID != nil || stored.ProviderPaymentID != nil || countPurchases(t, pool, userID) != 0 {
		t.Fatalf("rolled back %+v", stored)
	}
	rows := readAudit(t, pool, order.ID)
	if len(rows) != 1 || rows[0].action != "order_create" {
		t.Fatalf("audit %+v", rows)
	}
}

func TestConfirmRetriesMissingCoveringPurchase(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := newSvc(pool, userLock{})
	userID := insertUser(t, pool, "active")
	tariff := makeTariff(t, pool, "race", 5100, true)
	provider := "race-desk"
	earlyOrder := mustCreate(t, svc, userID, tariff, "early", provider)
	winnerOrder := mustCreate(t, svc, userID, tariff, "winner", provider)
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	svc.afterBegin = func(context.Context, pgx.Tx) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}
	done := make(chan error, 1)
	var finished sync.WaitGroup
	finished.Add(1)
	defer func() {
		unblock()
		finished.Wait()
		svc.afterBegin = nil
	}()
	go func() {
		defer finished.Done()
		_, err := svc.Confirm(ctx, confirmOf(earlyOrder, "early-pay"))
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("early finished before the gate: %v", err)
	}
	winner, err := svc.Confirm(ctx, confirmOf(winnerOrder, "winner-pay"))
	if err != nil {
		t.Fatal(err)
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if countPurchases(t, pool, userID) != 2 {
		t.Fatal(countPurchases(t, pool, userID))
	}
	early := mustPurchase(t, pool, earlyOrder.ID)
	if !early.PeriodStart.Equal(winner.PeriodEnd) {
		t.Fatalf("periods early %s-%s winner %s-%s", early.PeriodStart, early.PeriodEnd, winner.PeriodStart, winner.PeriodEnd)
	}
	if len(readAudit(t, pool, earlyOrder.ID)) != 2 || len(readAudit(t, pool, winnerOrder.ID)) != 2 {
		t.Fatal("retry wrote an extra audit")
	}
}

func newSvc(pool *pgxpool.Pool, lock UserLocker) *Service {
	return NewService(pool, lock, tariffs.NewService(pool), subscriptions.NewService(pool))
}

func insertUser(t *testing.T, pool *pgxpool.Pool, status string) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(), `
		INSERT INTO users (id, email, password_hash, status, created_at, updated_at)
		VALUES (gen_random_uuid(), $1, 'x', $2, transaction_timestamp(), transaction_timestamp())
		RETURNING id::text
	`, t.Name()+"-"+status+"-"+fmt.Sprint(time.Now().UnixNano())+"@example.com", status).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func makeTariff(t *testing.T, pool *pgxpool.Pool, code string, price int64, public bool) tariffs.Tariff {
	t.Helper()
	item, err := tariffs.NewService(pool).Create(context.Background(), tariffs.CreateInput{
		Code: code + "-" + strings.ReplaceAll(t.Name(), "/", "_"), Name: code, Currency: "RUB",
		DurationUnit: "month", PriceMinor: price, DurationCount: 1, MaxDevices: 3, MaxConcurrentConnections: 2, IsPublic: public,
	})
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func mustCreate(t *testing.T, svc *Service, userID string, tariff tariffs.Tariff, key, provider string) Order {
	t.Helper()
	order, err := svc.CreateOrder(context.Background(), CreateInput{UserID: userID, TariffID: tariff.ID, IdempotencyKey: key, Provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	return order
}

func confirmOf(order Order, paymentID string) ConfirmInput {
	return ConfirmInput{
		OrderID: order.ID, Provider: order.Provider, ProviderPaymentID: paymentID, ProviderStatus: "succeeded",
		PriceMinor: order.PriceMinor, Currency: order.Currency, TariffCode: order.TariffCode,
	}
}

func assertMismatch(t *testing.T, err error, field string) {
	t.Helper()
	var mismatch *CallbackMismatchError
	var api *httpapi.Error
	if !errors.As(err, &mismatch) || mismatch.Field != field || !errors.As(err, &api) || api.Code != "payment_mismatch" || api.Status != 409 {
		t.Fatalf("field %s: %v", field, err)
	}
}

func mustOrder(t *testing.T, pool *pgxpool.Pool, id string) Order {
	t.Helper()
	order, err := (&store{pool: pool}).byUser(context.Background(), id, userOf(t, pool, id))
	if err != nil {
		t.Fatal(err)
	}
	return order
}

func userOf(t *testing.T, pool *pgxpool.Pool, orderID string) string {
	t.Helper()
	var userID string
	if err := pool.QueryRow(context.Background(), `SELECT user_id::text FROM payment_orders WHERE id = $1`, orderID).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	return userID
}

func countPurchases(t *testing.T, pool *pgxpool.Pool, userID string) int {
	t.Helper()
	var n int
	err := pool.QueryRow(context.Background(), `
		SELECT count(*) FROM subscription_purchases p
		  JOIN subscriptions s ON s.id = p.subscription_id
		 WHERE s.user_id = $1
	`, userID).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func mustPurchase(t *testing.T, pool *pgxpool.Pool, orderID string) subscriptions.Purchase {
	t.Helper()
	item, err := (&store{pool: pool}).purchaseByOrder(context.Background(), pool, orderID)
	if err != nil {
		t.Fatal(err)
	}
	return item
}

type auditRow struct {
	actorType string
	actorID   *string
	action    string
	before    []byte
	after     []byte
}

func readAudit(t *testing.T, pool *pgxpool.Pool, orderID string) []auditRow {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT actor_type, actor_id::text, action, before, after
		  FROM audit_log
		 WHERE entity_id = $1
		 ORDER BY created_at, action
	`, orderID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var row auditRow
		if err := rows.Scan(&row.actorType, &row.actorID, &row.action, &row.before, &row.after); err != nil {
			t.Fatal(err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
