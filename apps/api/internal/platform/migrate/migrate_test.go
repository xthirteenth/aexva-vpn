package migrate

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUpIsRepeatableAndDownDropsTables(t *testing.T) {
	raw := os.Getenv("DATABASE_URL")
	if raw == "" {
		t.Skip("DATABASE_URL is not set")
	}
	ctx := t.Context()
	admin, err := withDatabase(raw, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `DROP DATABASE IF EXISTS aexva_migrate_test WITH (FORCE)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `CREATE DATABASE aexva_migrate_test`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), `DROP DATABASE IF EXISTS aexva_migrate_test WITH (FORCE)`)
	})

	dsn, err := withDatabase(raw, "aexva_migrate_test")
	if err != nil {
		t.Fatal(err)
	}
	requireMigrateDSN(t, dsn)
	dir := migrationsDir(t)
	if err := Run(ctx, dsn, dir, []string{"up"}); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, dsn, dir, []string{"up"}); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, dsn, dir, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
	assertBilling(t, dsn, true)
	assertPurchaseRules(t, dsn)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
	assertBilling(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, false)
	assertBilling(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, false)
	assertBilling(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"up"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
	assertBilling(t, dsn, true)
}

func assertTables(t *testing.T, dsn string, want bool) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	requireMigrateDatabase(t, conn)
	for _, name := range []string{"users", "user_sessions", "audit_log"} {
		var exists bool
		if err := conn.QueryRow(t.Context(), `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables
				WHERE table_schema = 'public' AND table_name = $1
			)`, name).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Fatalf("table %s exists=%v want %v", name, exists, want)
		}
	}
}

func assertReplayColumns(t *testing.T, dsn string, want bool) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	requireMigrateDatabase(t, conn)
	for _, name := range []string{"replay_nonce", "replay_secret", "replay_kek_version", "previous_csrf_secret_hash"} {
		var exists bool
		if err := conn.QueryRow(t.Context(), `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = 'user_sessions' AND column_name = $1
			)`, name).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Fatalf("column %s exists=%v want %v", name, exists, want)
		}
	}
}

func assertBilling(t *testing.T, dsn string, want bool) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	requireMigrateDatabase(t, conn)
	for _, name := range []string{"tariffs", "subscriptions", "subscription_purchases", "payment_orders"} {
		var exists bool
		if err := conn.QueryRow(t.Context(), `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables
				WHERE table_schema = 'public' AND table_name = $1
			)`, name).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Fatalf("table %s exists=%v want %v", name, exists, want)
		}
	}
	for _, name := range []string{
		"subscription_purchases_before_insert",
		"subscription_purchases_immutable",
		"subscription_purchases_align_subscription",
	} {
		var exists bool
		if err := conn.QueryRow(t.Context(), `
			SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname = $1)`, name).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Fatalf("function %s exists=%v want %v", name, exists, want)
		}
	}
	var extension bool
	if err := conn.QueryRow(t.Context(), `
		SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'btree_gist')`).Scan(&extension); err != nil {
		t.Fatal(err)
	}
	if extension != want {
		t.Fatalf("btree_gist exists=%v want %v", extension, want)
	}
	if !want {
		return
	}
	for _, name := range []string{
		"tariffs_price_minor_chk",
		"subscriptions_price_minor_chk",
		"subscriptions_period_chk",
		"subscriptions_status_chk",
		"subscription_purchases_price_minor_chk",
		"subscription_purchases_period_chk",
		"subscription_purchases_period_excl",
		"payment_orders_price_minor_chk",
		"payment_orders_status_chk",
		"payment_orders_succeeded_subscription_chk",
	} {
		assertCatalog(t, conn, `SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = $1)`, name)
	}
	for _, name := range []string{
		"subscription_purchases_period_bi",
		"subscription_purchases_immutable_bud",
		"subscription_purchases_align_ai",
	} {
		assertCatalog(t, conn, `
			SELECT EXISTS (
				SELECT 1 FROM pg_trigger WHERE tgname = $1 AND NOT tgisinternal
			)`, name)
	}
	for _, name := range []string{
		"tariffs_code_uidx",
		"subscriptions_user_id_uidx",
		"subscriptions_status_period_end_idx",
		"subscription_purchases_payment_order_id_uidx",
		"subscription_purchases_subscription_period_end_idx",
		"payment_orders_user_idempotency_uidx",
		"payment_orders_provider_payment_uidx",
		"payment_orders_user_status_idx",
	} {
		assertCatalog(t, conn, `
			SELECT EXISTS (
				SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1
			)`, name)
	}
}

func assertCatalog(t *testing.T, conn *pgx.Conn, query, name string) {
	t.Helper()
	var exists bool
	if err := conn.QueryRow(t.Context(), query, name).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatalf("missing %s", name)
	}
}

func assertPurchaseRules(t *testing.T, dsn string) {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	requireMigrateDatabase(t, conn)

	const (
		user1    = "00000000-0000-4000-8000-000000000001"
		user2    = "00000000-0000-4000-8000-000000000002"
		user3    = "00000000-0000-4000-8000-000000000003"
		tariffID = "00000000-0000-4000-8000-000000000010"
		sub1     = "00000000-0000-4000-8000-000000000101"
		sub2     = "00000000-0000-4000-8000-000000000102"
		order1   = "00000000-0000-4000-8000-000000000201"
		order2   = "00000000-0000-4000-8000-000000000202"
		order9   = "00000000-0000-4000-8000-000000000290"
		buy1     = "00000000-0000-4000-8000-000000000301"
		buy2     = "00000000-0000-4000-8000-000000000302"
		buy9     = "00000000-0000-4000-8000-000000000390"
		shortOrd = "00000000-0000-4000-8000-000000000211"
		shortBuy = "00000000-0000-4000-8000-000000000311"
		renewOrd = "00000000-0000-4000-8000-000000000212"
		renewBuy = "00000000-0000-4000-8000-000000000312"
	)

	mustExec(t, conn, userSQL(user1, "buyer-1@example.com"))
	mustExec(t, conn, userSQL(user2, "buyer-2@example.com"))
	mustExec(t, conn, userSQL(user3, "buyer-3@example.com"))
	mustExec(t, conn, `
		INSERT INTO tariffs (
			id, code, name, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, is_public, created_at, updated_at
		) VALUES (
			'`+tariffID+`', 'month-3', 'Month', 9900, 'RUB', 'month', 1, 3, 2, true,
			transaction_timestamp(), transaction_timestamp()
		)`)

	first := begin(t, conn)
	mustExecTx(t, first, orderSQL(order1, user1, "order-1"))
	mustExecTx(t, first, `
		INSERT INTO subscriptions (
			id, user_id, tariff_id, status, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at, updated_at
		) VALUES (
			'`+sub1+`', '`+user1+`', '`+tariffID+`', 'active', 9900, 'RUB', 'month', 1, 3, 2,
			transaction_timestamp(), transaction_timestamp() + interval '30 days',
			transaction_timestamp(), transaction_timestamp()
		)`)
	mustExecTx(t, first, purchaseSQL(buy1, sub1, order1, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"))
	mustBoolTx(t, first, `
		SELECT period_start = transaction_timestamp()
		   AND period_end = transaction_timestamp() + interval '30 days'
		  FROM subscriptions WHERE id = '`+sub1+`'`)
	commit(t, first)

	expectTx(t, conn, "23514", "first purchase",
		orderSQL(order9, user1, "order-mismatch"),
		`
		INSERT INTO subscriptions (
			id, user_id, tariff_id, status, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at, updated_at
		) VALUES (
			'00000000-0000-4000-8000-000000000199', '`+user3+`', '`+tariffID+`', 'active',
			9900, 'RUB', 'month', 1, 3, 2,
			transaction_timestamp() + interval '1 hour',
			transaction_timestamp() + interval '31 days',
			transaction_timestamp(), transaction_timestamp()
		)`,
		purchaseSQL(buy9, "00000000-0000-4000-8000-000000000199", order9,
			"transaction_timestamp() + interval '1 hour'",
			"transaction_timestamp() + interval '31 days'"),
	)
	expectTx(t, conn, "23503", "subscription not found",
		orderSQL(order9, user1, "order-missing-sub"),
		purchaseSQL(buy9, "00000000-0000-4000-8000-000000000198", order9,
			"transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
	)

	extension := begin(t, conn)
	mustExecTx(t, extension, orderSQL(order2, user1, "order-2"))
	mustExecTx(t, extension, `
		INSERT INTO subscription_purchases (
			id, subscription_id, payment_order_id, tariff_id, tariff_code,
			price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at
		)
		SELECT
			'`+buy2+`', s.id, '`+order2+`', s.tariff_id, 'month-3',
			9900, 'RUB', 'month', 1, 5, 3,
			s.period_end, s.period_end + interval '30 days', transaction_timestamp()
		FROM subscriptions s
		WHERE s.id = '`+sub1+`'`)
	mustExecTx(t, extension, `
		UPDATE subscriptions
		   SET period_end = period_end + interval '30 days',
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	commit(t, extension)
	mustBool(t, conn, `
		SELECT s.period_end = max(p.period_end)
		   AND min(p.period_end) FILTER (WHERE p.id = '`+buy1+`')
		     = min(p.period_start) FILTER (WHERE p.id = '`+buy2+`')
		  FROM subscriptions s
		  JOIN subscription_purchases p ON p.subscription_id = s.id
		 WHERE s.id = '`+sub1+`'
		 GROUP BY s.period_end`)

	expectTx(t, conn, "23514", "cannot start after period_end",
		orderSQL(order9, user1, "order-gap"),
		purchaseFromSubscription(buy9, sub1, order9, "s.period_end + interval '1 microsecond'", "s.period_end + interval '30 days'"),
	)
	expectTx(t, conn, "23514", "cannot start before period_end",
		orderSQL(order9, user1, "order-overlap"),
		purchaseFromSubscription(buy9, sub1, order9, "s.period_end - interval '1 microsecond'", "s.period_end + interval '30 days'"),
	)
	expectTx(t, conn, "23514", "must equal the last purchase period_end",
		`UPDATE subscriptions SET period_end = period_end + interval '1 day', updated_at = transaction_timestamp() WHERE id = '`+sub1+`'`,
		orderSQL(order9, user1, "order-moved-end"),
		purchaseFromSubscription(buy9, sub1, order9, "s.period_end", "s.period_end + interval '30 days'"),
	)
	expectCommit(t, conn, "23514", "committed subscription period_end",
		orderSQL(order9, user1, "order-no-shift"),
		purchaseFromSubscription(buy9, sub1, order9, "s.period_end", "s.period_end + interval '30 days'"),
	)

	expectTx(t, conn, "23514", "cannot be updated or deleted",
		`UPDATE subscription_purchases SET price_minor = 9900 WHERE id = '`+buy1+`'`)
	expectTx(t, conn, "23514", "cannot be updated or deleted",
		`DELETE FROM subscription_purchases WHERE id = '`+buy1+`'`)

	expectTx(t, conn, "23P01", "subscription_purchases_period_excl",
		`ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_period_bi`,
		orderSQL(order9, user1, "order-exclude"),
		`
		INSERT INTO subscription_purchases (
			id, subscription_id, payment_order_id, tariff_id, tariff_code,
			price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at
		)
		SELECT
			'`+buy9+`', p.subscription_id, '`+order9+`', p.tariff_id, p.tariff_code,
			p.price_minor, p.currency, p.duration_unit, p.duration_count,
			p.max_devices, p.max_concurrent_connections, p.period_start, p.period_end,
			transaction_timestamp()
		FROM subscription_purchases p
		WHERE p.id = '`+buy1+`'`)
	mustBool(t, conn, `
		SELECT tgenabled = 'O'
		  FROM pg_trigger
		 WHERE tgname = 'subscription_purchases_period_bi'`)

	mustExec(t, conn, orderSQL(shortOrd, user2, "order-short"))
	short := begin(t, conn)
	mustExecTx(t, short, `
		INSERT INTO subscriptions (
			id, user_id, tariff_id, status, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at, updated_at
		) VALUES (
			'`+sub2+`', '`+user2+`', '`+tariffID+`', 'active', 9900, 'RUB', 'day', 1, 3, 2,
			transaction_timestamp(), transaction_timestamp() + interval '1 second',
			transaction_timestamp(), transaction_timestamp()
		)`)
	mustExecTx(t, short, purchaseSQL(shortBuy, sub2, shortOrd, "transaction_timestamp()", "transaction_timestamp() + interval '1 second'"))
	commit(t, short)
	time.Sleep(1500 * time.Millisecond)

	expectTx(t, conn, "23514", "must not start before",
		orderSQL(order9, user2, "order-early"),
		purchaseSQL(buy9, sub2, order9, "transaction_timestamp() - interval '1 second'", "transaction_timestamp() + interval '30 days'"),
	)
	expectTx(t, conn, "23514", "must not start after",
		orderSQL(order9, user2, "order-late"),
		purchaseSQL(buy9, sub2, order9, "transaction_timestamp() + interval '1 second'", "transaction_timestamp() + interval '30 days'"),
	)

	renewed := begin(t, conn)
	mustExecTx(t, renewed, orderSQL(renewOrd, user2, "order-renew"))
	mustExecTx(t, renewed, purchaseSQL(renewBuy, sub2, renewOrd, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"))
	mustBoolTx(t, renewed, `
		SELECT p.period_start = transaction_timestamp()
		   AND p.period_start > prev.period_end
		  FROM subscription_purchases p
		  JOIN subscription_purchases prev ON prev.id = '`+shortBuy+`'
		 WHERE p.id = '`+renewBuy+`'`)
	mustExecTx(t, renewed, `
		UPDATE subscriptions
		   SET period_start = transaction_timestamp(),
		       period_end = transaction_timestamp() + interval '30 days',
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub2+`'`)
	commit(t, renewed)

	expectExec(t, conn, "23514", "tariffs_price_minor_chk", `
		INSERT INTO tariffs (
			id, code, name, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, is_public, created_at, updated_at
		) VALUES (
			'00000000-0000-4000-8000-000000000011', 'free', 'Free', 0, 'RUB', 'day', 1, 3, 2, false,
			transaction_timestamp(), transaction_timestamp()
		)`)
	expectExec(t, conn, "23514", "tariffs_currency_chk", `
		INSERT INTO tariffs (
			id, code, name, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, is_public, created_at, updated_at
		) VALUES (
			'00000000-0000-4000-8000-000000000012', 'lower', 'Lower', 100, 'rub', 'day', 1, 3, 2, false,
			transaction_timestamp(), transaction_timestamp()
		)`)
	expectExec(t, conn, "23514", "subscriptions_price_minor_chk", `
		INSERT INTO subscriptions (
			id, user_id, tariff_id, status, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at, updated_at
		) VALUES (
			'00000000-0000-4000-8000-000000000103', '`+user3+`', '`+tariffID+`', 'active', 0, 'RUB',
			'month', 1, 3, 2, transaction_timestamp(), transaction_timestamp() + interval '1 day',
			transaction_timestamp(), transaction_timestamp()
		)`)
	expectExec(t, conn, "23514", "payment_orders_price_minor_chk", `
		INSERT INTO payment_orders (
			id, user_id, tariff_id, tariff_code, provider, idempotency_key, request_hash,
			price_minor, currency, duration_unit, duration_count, max_devices,
			max_concurrent_connections, status, created_at, updated_at
		) VALUES (
			'`+order9+`', '`+user3+`', '`+tariffID+`', 'month-3', 'test', 'order-zero',
			decode(repeat('ab', 32), 'hex'), 0, 'RUB', 'month', 1, 3, 2, 'created',
			transaction_timestamp(), transaction_timestamp()
		)`)
	expectTx(t, conn, "23514", "subscription_purchases_price_minor_chk",
		orderSQL(order9, user1, "order-zero-purchase"),
		`
		INSERT INTO subscription_purchases (
			id, subscription_id, payment_order_id, tariff_id, tariff_code,
			price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at
		)
		SELECT
			'`+buy9+`', s.id, '`+order9+`', s.tariff_id, 'month-3',
			0, 'RUB', 'month', 1, 3, 2,
			s.period_end, s.period_end + interval '30 days', transaction_timestamp()
		FROM subscriptions s
		WHERE s.id = '`+sub1+`'`)
	expectExec(t, conn, "23514", "payment_orders_succeeded_subscription_chk", `
		UPDATE payment_orders
		   SET status = 'succeeded', updated_at = transaction_timestamp()
		 WHERE id = '`+order1+`'`)
	mustBool(t, conn, `SELECT count(*) = 2 FROM subscription_purchases WHERE subscription_id = '`+sub1+`'`)
	mustBool(t, conn, `SELECT count(*) = 2 FROM subscription_purchases WHERE subscription_id = '`+sub2+`'`)
}

func userSQL(id, email string) string {
	return `
		INSERT INTO users (id, email, password_hash, status, created_at, updated_at)
		VALUES ('` + id + `', '` + email + `', 'hash', 'active', transaction_timestamp(), transaction_timestamp())`
}

func orderSQL(id, userID, key string) string {
	return `
		INSERT INTO payment_orders (
			id, user_id, tariff_id, tariff_code, provider, idempotency_key, request_hash,
			price_minor, currency, duration_unit, duration_count, max_devices,
			max_concurrent_connections, status, created_at, updated_at
		) VALUES (
			'` + id + `', '` + userID + `', '00000000-0000-4000-8000-000000000010', 'month-3', 'test', '` + key + `',
			decode(repeat('ab', 32), 'hex'), 9900, 'RUB', 'month', 1, 3, 2, 'created',
			transaction_timestamp(), transaction_timestamp()
		)`
}

func purchaseSQL(id, subscriptionID, orderID, startExpr, endExpr string) string {
	return `
		INSERT INTO subscription_purchases (
			id, subscription_id, payment_order_id, tariff_id, tariff_code,
			price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at
		) VALUES (
			'` + id + `', '` + subscriptionID + `', '` + orderID + `',
			'00000000-0000-4000-8000-000000000010', 'month-3',
			9900, 'RUB', 'month', 1, 3, 2,
			` + startExpr + `, ` + endExpr + `, transaction_timestamp()
		)`
}

func purchaseFromSubscription(id, subscriptionID, orderID, startExpr, endExpr string) string {
	return `
		INSERT INTO subscription_purchases (
			id, subscription_id, payment_order_id, tariff_id, tariff_code,
			price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at
		)
		SELECT
			'` + id + `', s.id, '` + orderID + `', s.tariff_id, 'month-3',
			9900, 'RUB', 'month', 1, 3, 2,
			` + startExpr + `, ` + endExpr + `, transaction_timestamp()
		FROM subscriptions s
		WHERE s.id = '` + subscriptionID + `'`
}

func mustExec(t *testing.T, conn *pgx.Conn, sql string) {
	t.Helper()
	if _, err := conn.Exec(t.Context(), sql); err != nil {
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

func mustBool(t *testing.T, conn *pgx.Conn, sql string) {
	t.Helper()
	var ok bool
	if err := conn.QueryRow(t.Context(), sql).Scan(&ok); err != nil {
		t.Fatalf("query: %v\n%s", err, sql)
	}
	if !ok {
		t.Fatalf("condition false:\n%s", sql)
	}
}

func begin(t *testing.T, conn *pgx.Conn) pgx.Tx {
	t.Helper()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func commit(t *testing.T, tx pgx.Tx) {
	t.Helper()
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func mustExecTx(t *testing.T, tx pgx.Tx, sql string) {
	t.Helper()
	if _, err := tx.Exec(t.Context(), sql); err != nil {
		_ = tx.Rollback(t.Context())
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

func mustBoolTx(t *testing.T, tx pgx.Tx, sql string) {
	t.Helper()
	var ok bool
	if err := tx.QueryRow(t.Context(), sql).Scan(&ok); err != nil {
		_ = tx.Rollback(t.Context())
		t.Fatalf("query: %v\n%s", err, sql)
	}
	if !ok {
		_ = tx.Rollback(t.Context())
		t.Fatalf("condition false:\n%s", sql)
	}
}

func expectExec(t *testing.T, conn *pgx.Conn, code, part, sql string) {
	t.Helper()
	_, err := conn.Exec(t.Context(), sql)
	expectDBError(t, err, code, part)
}

func expectTx(t *testing.T, conn *pgx.Conn, code, part string, stmts ...string) {
	t.Helper()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	for i, stmt := range stmts {
		_, err = tx.Exec(t.Context(), stmt)
		if i < len(stmts)-1 {
			if err != nil {
				t.Fatalf("setup: %v\n%s", err, stmt)
			}
			continue
		}
		expectDBError(t, err, code, part)
	}
}

func expectCommit(t *testing.T, conn *pgx.Conn, code, part string, stmts ...string) {
	t.Helper()
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	for _, stmt := range stmts {
		if _, err = tx.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("setup: %v\n%s", err, stmt)
		}
	}
	expectDBError(t, tx.Commit(t.Context()), code, part)
}

func expectDBError(t *testing.T, err error, code, part string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected sqlstate %s (%s)", code, part)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("got %v want sqlstate %s", err, code)
	}
	if pgErr.Code != code || (part != "" && !strings.Contains(pgErr.Message, part) && pgErr.ConstraintName != part) {
		t.Fatalf("got %s %s constraint %s, want %s %q", pgErr.Code, pgErr.Message, pgErr.ConstraintName, code, part)
	}
}

func requireMigrateDSN(t *testing.T, dsn string) {
	t.Helper()
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimPrefix(parsed.Path, "/") != "aexva_migrate_test" {
		fmt.Fprintf(os.Stderr, "refusing migrate test database %q\n", parsed.Path)
		os.Exit(1)
	}
}

func requireMigrateDatabase(t *testing.T, conn *pgx.Conn) {
	t.Helper()
	var name string
	if err := conn.QueryRow(t.Context(), `SELECT current_database()`).Scan(&name); err != nil {
		fmt.Fprintf(os.Stderr, "refusing tests: current_database: %v\n", err)
		os.Exit(1)
	}
	if name != "aexva_migrate_test" {
		fmt.Fprintf(os.Stderr, "refusing tests: current_database() = %q\n", name)
		os.Exit(1)
	}
	t.Logf("current_database=%s", name)
}

func withDatabase(raw, name string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	parsed.Path = "/" + name
	return parsed.String(), nil
}

func migrationsDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "migrations"))
}
