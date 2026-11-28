package subscriptions

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestApplyRejectsEmptyTransactionAndInvalidInput(t *testing.T) {
	svc := NewService(nil)
	_, err := svc.Apply(context.Background(), nil, ApplyInput{})
	if err == nil || err.Error() != "subscription transaction is required" {
		t.Fatalf("nil tx: %v", err)
	}
	pool := requirePool(t)
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	valid := ApplyInput{
		UserID: "00000000-0000-4000-8000-000000000001", OrderID: "00000000-0000-4000-8000-000000000002",
		TariffID: "00000000-0000-4000-8000-000000000003", TariffCode: "month", Currency: "RUB",
		DurationUnit: "month", PriceMinor: 9900, DurationCount: 1, MaxDevices: 3, MaxConcurrentConnections: 2,
	}
	cases := []ApplyInput{
		{OrderID: valid.OrderID, TariffID: valid.TariffID, TariffCode: valid.TariffCode, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{UserID: valid.UserID, TariffID: valid.TariffID, TariffCode: valid.TariffCode, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{UserID: valid.UserID, OrderID: valid.OrderID, TariffCode: valid.TariffCode, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{UserID: valid.UserID, OrderID: valid.OrderID, TariffID: valid.TariffID, TariffCode: "  ", Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{UserID: valid.UserID, OrderID: valid.OrderID, TariffID: valid.TariffID, TariffCode: valid.TariffCode, Currency: "rub", DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{UserID: valid.UserID, OrderID: valid.OrderID, TariffID: valid.TariffID, TariffCode: valid.TariffCode, Currency: valid.Currency, DurationUnit: "week", PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{UserID: valid.UserID, OrderID: valid.OrderID, TariffID: valid.TariffID, TariffCode: valid.TariffCode, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: 0, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
	}
	for _, in := range cases {
		if _, err := svc.Apply(ctx, tx, in); !errors.Is(err, ErrValidation) {
			t.Fatalf("apply %#v: %v", in, err)
		}
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM subscriptions WHERE user_id = $1`, valid.UserID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("invalid apply wrote %d subscriptions", n)
	}
}

func TestCurrentWithoutSubscription(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	userID := insertUser(t, ctx, tx, "none")
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	view, err := NewService(pool).Current(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != "none" || view.ID != "" {
		t.Fatalf("current %+v", view)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM subscriptions WHERE user_id = $1`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("rows %d", n)
	}
	history, err := NewService(pool).Purchases(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(history)
	if err != nil {
		t.Fatal(err)
	}
	if history == nil || len(history) != 0 || string(body) != "[]" {
		t.Fatalf("purchases %s", body)
	}
}

func TestFirstPurchaseUsesTransactionTime(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	fx := seedCatalog(t, ctx, tx, "first", 9900, "month-first")
	lockOrder(t, ctx, tx, fx.OrderID)
	purchase, err := NewService(pool).Apply(ctx, tx, fx.input())
	if err != nil {
		t.Fatal(err)
	}
	var same bool
	var status string
	var subStart, subEnd time.Time
	if err := tx.QueryRow(ctx, `
		SELECT p.period_start = transaction_timestamp(),
		       o.status,
		       s.period_start, s.period_end
		  FROM subscription_purchases p
		  JOIN payment_orders o ON o.id = p.payment_order_id
		  JOIN subscriptions s ON s.id = p.subscription_id
		 WHERE p.id = $1
	`, purchase.ID).Scan(&same, &status, &subStart, &subEnd); err != nil {
		t.Fatal(err)
	}
	if !same || status != "created" || !purchase.PeriodStart.Equal(subStart) || !purchase.PeriodEnd.Equal(subEnd) {
		t.Fatalf("same %v status %s purchase %s %s sub %s %s", same, status, purchase.PeriodStart, purchase.PeriodEnd, subStart, subEnd)
	}
	if purchase.TariffCode != "month-first" {
		t.Fatalf("code %s", purchase.TariffCode)
	}
	succeed(t, ctx, tx, fx.OrderID)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	view, err := NewService(pool).Current(ctx, fx.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != "active" ||
		view.TariffCode != purchase.TariffCode || view.PriceMinor != purchase.PriceMinor || view.Currency != purchase.Currency ||
		view.DurationUnit != purchase.DurationUnit || view.DurationCount != purchase.DurationCount ||
		view.MaxDevices != purchase.MaxDevices || view.MaxConcurrentConnections != purchase.MaxConcurrentConnections ||
		!view.PeriodStart.Equal(purchase.PeriodStart) || !view.PeriodEnd.Equal(purchase.PeriodEnd) {
		t.Fatalf("current %+v purchase %+v", view, purchase)
	}
}

func TestApplyRollbackRemovesCredit(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	setup, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fx := seedCatalog(t, ctx, setup, "rollback", 9900, "month-rollback")
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lockOrder(t, ctx, tx, fx.OrderID)
	if _, err := NewService(pool).Apply(ctx, tx, fx.input()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var subs, purchases int
	var linked bool
	if err := pool.QueryRow(ctx, `
		SELECT
		    (SELECT count(*) FROM subscriptions WHERE user_id = $1),
		    (SELECT count(*) FROM subscription_purchases WHERE payment_order_id = $2),
		    subscription_id IS NOT NULL
		  FROM payment_orders WHERE id = $2
	`, fx.UserID, fx.OrderID).Scan(&subs, &purchases, &linked); err != nil {
		t.Fatal(err)
	}
	if subs != 0 || purchases != 0 || linked {
		t.Fatalf("subs %d purchases %d linked %v", subs, purchases, linked)
	}
}

func TestExtensionKeepsSnapshotAndAppends(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := NewService(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := seedCatalog(t, ctx, tx, "extend", 9900, "month-a")
	lockOrder(t, ctx, tx, first.OrderID)
	original, err := svc.Apply(ctx, tx, first.input())
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, first.OrderID)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	second := insertOrder(t, ctx, tx, first.UserID, first.TariffID, "month-b", 1500, "RUB", "month", 1, 1, 1, "extend-b")
	lockOrder(t, ctx, tx, second)
	added, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: first.UserID, OrderID: second, TariffID: first.TariffID, TariffCode: "month-b",
		PriceMinor: 1500, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 1, MaxConcurrentConnections: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !added.PeriodStart.Equal(original.PeriodEnd) {
		t.Fatalf("extension start %s previous end %s", added.PeriodStart, original.PeriodEnd)
	}
	succeed(t, ctx, tx, second)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var price int64
	var start, end time.Time
	var code string
	if err := pool.QueryRow(ctx, `
		SELECT price_minor, period_start, period_end
		  FROM subscriptions WHERE user_id = $1
	`, first.UserID).Scan(&price, &start, &end); err != nil {
		t.Fatal(err)
	}
	if price != 9900 || !start.Equal(original.PeriodStart) || !end.Equal(added.PeriodEnd) {
		t.Fatalf("subscription price %d start %s end %s", price, start, end)
	}
	history, err := svc.Purchases(ctx, first.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[0].TariffCode != "month-a" || history[1].TariffCode != "month-b" {
		t.Fatalf("history %+v", history)
	}
	if err := pool.QueryRow(ctx, `SELECT code FROM tariffs WHERE id = $1`, first.TariffID).Scan(&code); err != nil {
		t.Fatal(err)
	}
	if code == history[1].TariffCode {
		t.Fatal("purchase code was read from tariffs")
	}
}

func TestRestartAfterExpiryUpdatesBoundsAndSnapshot(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := NewService(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := seedCatalog(t, ctx, tx, "restart", 9900, "month-old")
	lockOrder(t, ctx, tx, first.OrderID)
	original, err := svc.Apply(ctx, tx, first.input())
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, first.OrderID)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	shiftPeriodToPast(t, pool, original.SubscriptionID, original.ID, "")

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	orderID := insertOrder(t, ctx, tx, first.UserID, first.TariffID, "month-new", 2500, "USD", "day", 3, 4, 2, "restart-b")
	lockOrder(t, ctx, tx, orderID)
	added, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: first.UserID, OrderID: orderID, TariffID: first.TariffID, TariffCode: "month-new",
		PriceMinor: 2500, Currency: "USD", DurationUnit: "day", DurationCount: 3,
		MaxDevices: 4, MaxConcurrentConnections: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	var same bool
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz = transaction_timestamp()`, added.PeriodStart).Scan(&same); err != nil {
		t.Fatal(err)
	}
	if !same {
		t.Fatal("restart does not start at transaction_timestamp()")
	}
	succeed(t, ctx, tx, orderID)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var price int64
	var currency, unit string
	var start time.Time
	var n int
	if err := pool.QueryRow(ctx, `
		SELECT price_minor, currency, duration_unit, period_start,
		       (SELECT count(*) FROM subscription_purchases WHERE subscription_id = $1)
		  FROM subscriptions WHERE id = $1
	`, original.SubscriptionID).Scan(&price, &currency, &unit, &start, &n); err != nil {
		t.Fatal(err)
	}
	if price != 2500 || strings.TrimRight(currency, " ") != "USD" || unit != "day" || !start.Equal(added.PeriodStart) || n != 2 {
		t.Fatalf("price %d currency %s unit %s start %s purchases %d", price, currency, unit, start, n)
	}
}

func TestCurrentExpiresPlantedPeriod(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := NewService(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fx := seedCatalog(t, ctx, tx, "expire", 9900, "month-live")
	lockOrder(t, ctx, tx, fx.OrderID)
	purchase, err := svc.Apply(ctx, tx, fx.input())
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, fx.OrderID)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	shiftPeriodToPast(t, pool, purchase.SubscriptionID, purchase.ID, "")
	var before time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	view, err := svc.Current(ctx, fx.UserID)
	if err != nil {
		t.Fatal(err)
	}
	var after, updated time.Time
	var status, code string
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		SELECT status, updated_at FROM subscriptions WHERE id = $1
	`, purchase.SubscriptionID).Scan(&status, &updated); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT code FROM tariffs WHERE id = $1`, fx.TariffID).Scan(&code); err != nil {
		t.Fatal(err)
	}
	if view.Status != "expired" || status != "expired" || view.TariffCode != fx.Code || code == view.TariffCode {
		t.Fatalf("view %+v status %s tariff %s", view, status, code)
	}
	if updated.Before(before) || updated.After(after) {
		t.Fatalf("updated_at %s outside %s %s", updated, before, after)
	}
}

func TestParallelFirstApplyCoveringConflictThenExtends(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := NewService(pool)
	setup, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := seedCatalog(t, ctx, setup, "race", 9900, "month-race")
	second := insertOrder(t, ctx, setup, first.UserID, first.TariffID, "month-race-2", 9900, "RUB", "month", 1, 3, 2, "race-b")
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	early, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer early.Rollback(ctx)
	time.Sleep(30 * time.Millisecond)
	winner, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lockOrder(t, ctx, winner, first.OrderID)
	original, err := svc.Apply(ctx, winner, first.input())
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, winner, first.OrderID)
	if err := winner.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	lockOrder(t, ctx, early, second)
	if _, err := svc.Apply(ctx, early, ApplyInput{
		UserID: first.UserID, OrderID: second, TariffID: first.TariffID, TariffCode: "month-race-2",
		PriceMinor: 9900, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 3, MaxConcurrentConnections: 2,
	}); err == nil || !strings.Contains(err.Error(), "covering purchase is missing") {
		t.Fatalf("early apply: %v", err)
	}
	if err := early.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	retry, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer retry.Rollback(ctx)
	lockOrder(t, ctx, retry, second)
	added, err := svc.Apply(ctx, retry, ApplyInput{
		UserID: first.UserID, OrderID: second, TariffID: first.TariffID, TariffCode: "month-race-2",
		PriceMinor: 9900, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 3, MaxConcurrentConnections: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !added.PeriodStart.Equal(original.PeriodEnd) {
		t.Fatalf("retry start %s original end %s", added.PeriodStart, original.PeriodEnd)
	}
	succeed(t, ctx, retry, second)
	if err := retry.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestApplyMissingCoveringPurchaseKeepsCallerTransaction(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := NewService(pool)
	setup, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first := seedCatalog(t, ctx, setup, "missing-cover", 9900, "month-missing")
	second := insertOrder(t, ctx, setup, first.UserID, first.TariffID, "month-missing-2", 9900, "RUB", "month", 1, 3, 2, "missing-b")
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	early, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer early.Rollback(ctx)
	time.Sleep(30 * time.Millisecond)
	winner, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lockOrder(t, ctx, winner, first.OrderID)
	original, err := svc.Apply(ctx, winner, first.input())
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, winner, first.OrderID)
	if err := winner.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	lockOrder(t, ctx, early, second)
	_, got := svc.Apply(ctx, early, ApplyInput{
		UserID: first.UserID, OrderID: second, TariffID: first.TariffID, TariffCode: "month-missing-2",
		PriceMinor: 9900, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 3, MaxConcurrentConnections: 2,
	})
	if !errors.Is(got, ErrCoveringPurchaseMissing{}) {
		t.Fatalf("errors.Is: %v", got)
	}
	var target ErrCoveringPurchaseMissing
	if !errors.As(got, &target) {
		t.Fatalf("errors.As: %v", got)
	}
	if _, err := early.Exec(ctx, `SELECT 1`); err != nil {
		t.Fatalf("caller transaction: %v", err)
	}
	var openCount int
	if err := early.QueryRow(ctx, `
		SELECT count(*) FROM subscription_purchases WHERE subscription_id = $1
	`, original.SubscriptionID).Scan(&openCount); err != nil {
		t.Fatal(err)
	}
	if openCount != 2 {
		t.Fatalf("open purchases %d", openCount)
	}
	if err := early.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var committed int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM subscription_purchases WHERE subscription_id = $1
	`, original.SubscriptionID).Scan(&committed); err != nil {
		t.Fatal(err)
	}
	if committed != 1 {
		t.Fatalf("committed purchases %d", committed)
	}
}

func TestExtensionInsideFutureSegmentUsesCoveringSnapshot(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := NewService(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	userID := insertUser(t, ctx, tx, "cover")
	tariffA := insertTariff(t, ctx, tx, "seg-a", 1100)
	orderA := insertOrder(t, ctx, tx, userID, tariffA, "seg-a", 1100, "RUB", "month", 1, 3, 2, "a")
	lockOrder(t, ctx, tx, orderA)
	purchaseA, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: userID, OrderID: orderA, TariffID: tariffA, TariffCode: "seg-a",
		PriceMinor: 1100, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 3, MaxConcurrentConnections: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, orderA)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tariffB := insertTariff(t, ctx, tx, "seg-b", 2200)
	orderB := insertOrder(t, ctx, tx, userID, tariffB, "seg-b", 2200, "USD", "day", 2, 4, 1, "b")
	lockOrder(t, ctx, tx, orderB)
	purchaseB, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: userID, OrderID: orderB, TariffID: tariffB, TariffCode: "seg-b",
		PriceMinor: 2200, Currency: "USD", DurationUnit: "day", DurationCount: 2,
		MaxDevices: 4, MaxConcurrentConnections: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, orderB)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	placeChainAroundNow(t, pool, purchaseA.SubscriptionID, []string{purchaseA.ID, purchaseB.ID}, 1)

	var storedPrice int64
	if err := pool.QueryRow(ctx, `SELECT price_minor FROM subscriptions WHERE id = $1`, purchaseA.SubscriptionID).Scan(&storedPrice); err != nil {
		t.Fatal(err)
	}
	if storedPrice != 1100 {
		t.Fatalf("snapshot changed before the inner extension: %d", storedPrice)
	}
	view, err := svc.Current(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != "active" || view.TariffCode != "seg-b" || view.PriceMinor != 2200 || view.Currency != "USD" || view.DurationUnit != "day" || view.DurationCount != 2 || view.MaxDevices != 4 || view.MaxConcurrentConnections != 1 {
		t.Fatalf("current segment %+v", view)
	}
	var chainStart, farEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT period_start, period_end FROM subscriptions WHERE id = $1`, purchaseA.SubscriptionID).Scan(&chainStart, &farEnd); err != nil {
		t.Fatal(err)
	}
	if !view.PeriodStart.Equal(chainStart) || !view.PeriodEnd.Equal(farEnd) {
		t.Fatalf("bounds view %s %s row %s %s", view.PeriodStart, view.PeriodEnd, chainStart, farEnd)
	}

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	tariffC := insertTariff(t, ctx, tx, "seg-c", 3300)
	orderC := insertOrder(t, ctx, tx, userID, tariffC, "seg-c", 3300, "RUB", "year", 1, 5, 2, "c")
	lockOrder(t, ctx, tx, orderC)
	purchaseC, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: userID, OrderID: orderC, TariffID: tariffC, TariffCode: "seg-c",
		PriceMinor: 3300, Currency: "RUB", DurationUnit: "year", DurationCount: 1,
		MaxDevices: 5, MaxConcurrentConnections: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, orderC)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var price int64
	var currency, unit string
	var count, devices, conns int
	var start, end time.Time
	if err := pool.QueryRow(ctx, `
		SELECT price_minor, currency, duration_unit, duration_count, max_devices, max_concurrent_connections,
		       period_start, period_end
		  FROM subscriptions WHERE id = $1
	`, purchaseA.SubscriptionID).Scan(&price, &currency, &unit, &count, &devices, &conns, &start, &end); err != nil {
		t.Fatal(err)
	}
	if price != 2200 || strings.TrimRight(currency, " ") != "USD" || unit != "day" || count != 2 || devices != 4 || conns != 1 {
		t.Fatalf("snapshot price %d %s %s %d %d %d", price, currency, unit, count, devices, conns)
	}
	if !start.Equal(chainStart) || !end.Equal(purchaseC.PeriodEnd) {
		t.Fatalf("chain start %s end %s want %s %s", start, end, chainStart, purchaseC.PeriodEnd)
	}
	view, err = svc.Current(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if view.TariffCode != "seg-b" || view.PriceMinor != 2200 || view.MaxDevices != 4 || !view.PeriodEnd.Equal(purchaseC.PeriodEnd) {
		t.Fatalf("current with future segment %+v", view)
	}
}

func TestSequentialExtensionsWithDifferentTariffs(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	svc := NewService(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	userID := insertUser(t, ctx, tx, "seq")
	first := creditSegment(t, ctx, tx, svc, userID, "p0", 1000, "RUB", "month", 1, 1, 1)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	segments := []Purchase{first}
	specs := []struct {
		code, currency, unit string
		price                int64
		devices, conns       int
	}{
		{"p1", "USD", "day", 2000, 2, 1},
		{"p2", "EUR", "year", 3000, 3, 2},
		{"p3", "RUB", "month", 4000, 4, 2},
	}
	for i, spec := range specs {
		if i > 0 {
			ids := make([]string, len(segments))
			for n := range segments {
				ids[n] = segments[n].ID
			}
			placeChainAroundNow(t, pool, first.SubscriptionID, ids, len(ids)-1)
		}
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		added := creditSegment(t, ctx, tx, svc, userID, spec.code, spec.price, spec.currency, spec.unit, 1, spec.devices, spec.conns)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		segments = append(segments, added)
	}
	var price int64
	var currency, unit string
	var devices int
	var start, end time.Time
	if err := pool.QueryRow(ctx, `
		SELECT price_minor, currency, duration_unit, max_devices, period_start, period_end
		  FROM subscriptions WHERE id = $1
	`, first.SubscriptionID).Scan(&price, &currency, &unit, &devices, &start, &end); err != nil {
		t.Fatal(err)
	}
	var anchor time.Time
	if err := pool.QueryRow(ctx, `SELECT period_start FROM subscription_purchases WHERE id = $1`, first.ID).Scan(&anchor); err != nil {
		t.Fatal(err)
	}
	if price != 3000 || strings.TrimRight(currency, " ") != "EUR" || unit != "year" || devices != 3 {
		t.Fatalf("covering snapshot %d %s %s devices %d", price, currency, unit, devices)
	}
	if !start.Equal(anchor) || !end.Equal(segments[len(segments)-1].PeriodEnd) {
		t.Fatalf("bounds %s %s want %s %s", start, end, anchor, segments[len(segments)-1].PeriodEnd)
	}
}

func creditSegment(t *testing.T, ctx context.Context, tx pgx.Tx, svc *Service, userID, code string, price int64, currency, unit string, count, devices, conns int) Purchase {
	t.Helper()
	tariffID := insertTariff(t, ctx, tx, code, price)
	orderID := insertOrder(t, ctx, tx, userID, tariffID, code, price, currency, unit, count, devices, conns, code)
	lockOrder(t, ctx, tx, orderID)
	purchase, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: userID, OrderID: orderID, TariffID: tariffID, TariffCode: code,
		PriceMinor: price, Currency: currency, DurationUnit: unit, DurationCount: count,
		MaxDevices: devices, MaxConcurrentConnections: conns,
	})
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, orderID)
	return purchase
}

type catalog struct {
	UserID   string
	TariffID string
	OrderID  string
	Code     string
	Price    int64
}

func (c catalog) input() ApplyInput {
	return ApplyInput{
		UserID: c.UserID, OrderID: c.OrderID, TariffID: c.TariffID, TariffCode: c.Code,
		PriceMinor: c.Price, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 3, MaxConcurrentConnections: 2,
	}
}

func seedCatalog(t *testing.T, ctx context.Context, tx pgx.Tx, name string, price int64, code string) catalog {
	t.Helper()
	userID := insertUser(t, ctx, tx, name)
	tariffID := insertTariff(t, ctx, tx, code, price)
	orderID := insertOrder(t, ctx, tx, userID, tariffID, code, price, "RUB", "month", 1, 3, 2, name)
	return catalog{UserID: userID, TariffID: tariffID, OrderID: orderID, Code: code, Price: price}
}

func insertUser(t *testing.T, ctx context.Context, tx pgx.Tx, name string) string {
	t.Helper()
	var id string
	if err := tx.QueryRow(ctx, `
		INSERT INTO users (id, email, password_hash, status, created_at, updated_at)
		VALUES (gen_random_uuid(), $1, 'x', 'active', transaction_timestamp(), transaction_timestamp())
		RETURNING id::text
	`, name+"-"+t.Name()+"@example.com").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func insertTariff(t *testing.T, ctx context.Context, tx pgx.Tx, code string, price int64) string {
	t.Helper()
	var id string
	if err := tx.QueryRow(ctx, `
		INSERT INTO tariffs (
		    id, code, name, price_minor, currency, duration_unit, duration_count,
		    max_devices, max_concurrent_connections, is_public, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $1, $2, 'RUB', 'month', 1, 3, 2, true,
		    transaction_timestamp(), transaction_timestamp()
		)
		RETURNING id::text
	`, code+"-"+strings.ReplaceAll(t.Name(), "/", "_"), price).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func insertOrder(t *testing.T, ctx context.Context, tx pgx.Tx, userID, tariffID, code string, price int64, currency, unit string, count, devices, conns int, key string) string {
	t.Helper()
	var id string
	if err := tx.QueryRow(ctx, `
		INSERT INTO payment_orders (
		    id, user_id, tariff_id, tariff_code, provider, idempotency_key, request_hash,
		    price_minor, currency, duration_unit, duration_count, max_devices,
		    max_concurrent_connections, status, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $2, $3, 'test', $4, $5,
		    $6, $7, $8, $9, $10, $11, 'created',
		    transaction_timestamp(), transaction_timestamp()
		)
		RETURNING id::text
	`, userID, tariffID, code, key+"-"+t.Name(), []byte("0123456789abcdef0123456789abcdef"), price, currency, unit, count, devices, conns).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func lockOrder(t *testing.T, ctx context.Context, tx pgx.Tx, orderID string) {
	t.Helper()
	var id string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM payment_orders WHERE id = $1 FOR UPDATE`, orderID).Scan(&id); err != nil {
		t.Fatal(err)
	}
}

func succeed(t *testing.T, ctx context.Context, tx pgx.Tx, orderID string) {
	t.Helper()
	tag, err := tx.Exec(ctx, `
		UPDATE payment_orders
		   SET status = 'succeeded',
		       updated_at = transaction_timestamp()
		 WHERE id = $1
	`, orderID)
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		t.Fatalf("succeeded rows %d", tag.RowsAffected())
	}
}

func placeChainAroundNow(t *testing.T, pool *pgxpool.Pool, subscriptionID string, purchaseIDs []string, inside int) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `ALTER TABLE subscription_purchases ENABLE TRIGGER subscription_purchases_immutable_bud`)
		_, _ = pool.Exec(context.Background(), `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_au`)
	})
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_immutable_bud`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscriptions DISABLE TRIGGER subscriptions_align_au`); err != nil {
		t.Fatal(err)
	}
	starts := make([]float64, len(purchaseIDs))
	ends := make([]float64, len(purchaseIDs))
	for i := range purchaseIDs {
		starts[i] = float64((i-inside)*60 - 30)
		ends[i] = starts[i] + 60
	}
	if _, err := tx.Exec(ctx, `
		UPDATE subscription_purchases p
		       SET period_start = statement_timestamp() + (u.start_min * interval '1 minute'),
		       period_end = statement_timestamp() + (u.end_min * interval '1 minute')
		  FROM unnest($1::text[], $2::float8[], $3::float8[]) AS u(id, start_min, end_min)
		 WHERE p.id = u.id::uuid
	`, purchaseIDs, starts, ends); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE subscriptions s
		   SET period_start = first_purchase.period_start,
		       period_end = last_purchase.period_end
		  FROM subscription_purchases first_purchase, subscription_purchases last_purchase
		 WHERE s.id = $1
		   AND first_purchase.id = $2
		   AND last_purchase.id = $3
	`, subscriptionID, purchaseIDs[0], purchaseIDs[len(purchaseIDs)-1]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscription_purchases ENABLE TRIGGER subscription_purchases_immutable_bud`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_au`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func shiftPeriodToPast(t *testing.T, pool *pgxpool.Pool, subscriptionID, purchaseID, code string) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `ALTER TABLE subscription_purchases ENABLE TRIGGER subscription_purchases_immutable_bud`)
		_, _ = pool.Exec(context.Background(), `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_au`)
	})
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_immutable_bud`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscriptions DISABLE TRIGGER subscriptions_align_au`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		WITH bounds AS (
		    SELECT statement_timestamp() - interval '2 hours' AS period_start,
		           statement_timestamp() - interval '1 second' AS period_end
		)
		UPDATE subscription_purchases p
		   SET period_start = b.period_start,
		       period_end = b.period_end,
		       tariff_code = CASE WHEN $2 = '' THEN p.tariff_code ELSE $2 END
		  FROM bounds b
		 WHERE p.id = $1
	`, purchaseID, code); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE subscriptions s
		   SET period_start = p.period_start,
		       period_end = p.period_end
		  FROM subscription_purchases p
		 WHERE s.id = $1
		   AND p.id = $2
	`, subscriptionID, purchaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscription_purchases ENABLE TRIGGER subscription_purchases_immutable_bud`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_au`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
