package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/testdb"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUpIsRepeatableAndDownDropsTables(t *testing.T) {
	raw := os.Getenv("DATABASE_URL")
	if raw == "" {
		t.Skip("DATABASE_URL is not set")
	}
	ctx := t.Context()
	dsn, lease, err := testdb.Recreate(ctx, raw, testdb.Migrate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer lease.Unlock()
		_ = lease.Drop(context.Background())
	})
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
	assertDevices(t, dsn, true)
	assertNodes(t, dsn, true)
	assertAgent(t, dsn, true)
	assertPurchaseRules(t, dsn)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
	assertBilling(t, dsn, true)
	assertDevices(t, dsn, true)
	assertNodes(t, dsn, true)
	assertAgent(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
	assertBilling(t, dsn, true)
	assertDevices(t, dsn, true)
	assertNodes(t, dsn, false)
	assertAgent(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
	assertBilling(t, dsn, true)
	assertDevices(t, dsn, false)
	assertNodes(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
	assertBilling(t, dsn, false)
	assertDevices(t, dsn, false)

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
	assertDevices(t, dsn, true)
	assertNodes(t, dsn, true)
	assertAgent(t, dsn, true)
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

func assertDevices(t *testing.T, dsn string, want bool) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	requireMigrateDatabase(t, conn)
	var table bool
	if err := conn.QueryRow(t.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = 'public' AND table_name = 'devices'
		)`).Scan(&table); err != nil {
		t.Fatal(err)
	}
	var column bool
	if err := conn.QueryRow(t.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'user_sessions' AND column_name = 'device_id'
		)`).Scan(&column); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"devices_active_limit", "user_sessions_device_active"} {
		var function bool
		if err := conn.QueryRow(t.Context(), `
			SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname = $1)
		`, name).Scan(&function); err != nil {
			t.Fatal(err)
		}
		if function != want {
			t.Fatalf("function %s exists=%v want %v", name, function, want)
		}
	}
	if table != want || column != want {
		t.Fatalf("devices table=%v column=%v want %v", table, column, want)
	}
}

func assertNodes(t *testing.T, dsn string, want bool) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	requireMigrateDatabase(t, conn)
	for _, name := range []string{"countries", "nodes", "node_addresses", "node_protocols"} {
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
	for _, name := range []string{"nodes_country_open", "nodes_address_required", "node_addresses_lock_node", "node_version_lte"} {
		var function bool
		if err := conn.QueryRow(t.Context(), `
			SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname = $1)
		`, name).Scan(&function); err != nil {
			t.Fatal(err)
		}
		if function != want {
			t.Fatalf("function %s exists=%v want %v", name, function, want)
		}
	}
}

func assertAgent(t *testing.T, dsn string, want bool) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	requireMigrateDatabase(t, conn)
	for _, name := range []string{
		"node_enrollment_tokens", "node_credentials", "node_agent_reports",
		"node_agent_report_addresses", "node_agent_report_engines", "node_agent_report_diagnostics",
		"node_commands", "node_command_events",
	} {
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
		"payment_orders_match_purchase",
		"billing_user_id_immutable",
		"tariffs_code_immutable",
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
		"subscriptions_id_user_key",
		"payment_orders_subscription_user_fkey",
		"payment_orders_snapshot_key",
		"subscription_purchases_order_snapshot_fkey",
	} {
		assertCatalog(t, conn, `SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = $1)`, name)
	}
	for _, name := range []string{
		"subscription_purchases_period_bi",
		"subscription_purchases_immutable_bud",
		"subscription_purchases_align_ai",
		"subscriptions_align_au",
		"subscriptions_align_ai",
		"subscription_purchases_order_status_ai",
		"subscription_purchases_immutable_trunc",
		"payment_orders_purchase_status_au",
		"subscriptions_user_id_immutable_bu",
		"payment_orders_user_id_immutable_bu",
		"tariffs_code_immutable_bu",
	} {
		assertCatalog(t, conn, `
			SELECT EXISTS (
				SELECT 1 FROM pg_trigger WHERE tgname = $1 AND NOT tgisinternal
			)`, name)
	}
	var alignUpdate bool
	if err := conn.QueryRow(t.Context(), `
		SELECT pg_get_triggerdef(oid) LIKE '%AFTER UPDATE OF period_start, period_end, tariff_id, price_minor, currency, duration_unit, duration_count, max_devices, max_concurrent_connections%'
		   AND position('status' IN pg_get_triggerdef(oid)) = 0
		   AND position('updated_at' IN pg_get_triggerdef(oid)) = 0
		   AND tgdeferrable
		   AND tginitdeferred
		  FROM pg_trigger
		 WHERE tgname = 'subscriptions_align_au' AND NOT tgisinternal`).Scan(&alignUpdate); err != nil {
		t.Fatal(err)
	}
	if !alignUpdate {
		t.Fatal("subscriptions_align_au columns or timing")
	}
	var truncateStatement bool
	if err := conn.QueryRow(t.Context(), `
		SELECT pg_get_triggerdef(oid) LIKE '%BEFORE TRUNCATE ON public.subscription_purchases FOR EACH STATEMENT%'
		  FROM pg_trigger
		 WHERE tgname = 'subscription_purchases_immutable_trunc' AND NOT tgisinternal`).Scan(&truncateStatement); err != nil {
		t.Fatal(err)
	}
	if !truncateStatement {
		t.Fatal("subscription_purchases_immutable_trunc is not a statement truncate trigger")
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
	assertSnapshotKey(t, conn)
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

func assertSnapshotKey(t *testing.T, conn *pgx.Conn) {
	t.Helper()
	mustBool(t, conn, `
		WITH fk AS (
			SELECT conrelid, confrelid, conkey, confkey
			  FROM pg_constraint
			 WHERE conname = 'subscription_purchases_order_snapshot_fkey'
		),
		pairs AS (
			SELECT s.ordinality,
			       sa.attname AS src_name,
			       da.attname AS dst_name,
			       sa.atttypid = da.atttypid AND sa.atttypmod = da.atttypmod AS same_type,
			       sa.attnotnull AS src_not_null
			  FROM fk
			  JOIN LATERAL unnest(fk.conkey) WITH ORDINALITY AS s(attnum, ordinality) ON true
			  JOIN LATERAL unnest(fk.confkey) WITH ORDINALITY AS d(attnum, ordinality)
			    ON d.ordinality = s.ordinality
			  JOIN pg_attribute sa ON sa.attrelid = fk.conrelid AND sa.attnum = s.attnum
			  JOIN pg_attribute da ON da.attrelid = fk.confrelid AND da.attnum = d.attnum
		)
		SELECT count(*) = 10
		   AND bool_and(same_type)
		   AND bool_and(src_not_null)
		   AND bool_and(
		        (ordinality = 1 AND src_name = 'payment_order_id' AND dst_name = 'id')
		     OR (ordinality = 2 AND src_name = 'subscription_id' AND dst_name = 'subscription_id')
		     OR (ordinality = 3 AND src_name = 'tariff_id' AND dst_name = 'tariff_id')
		     OR (ordinality = 4 AND src_name = 'tariff_code' AND dst_name = 'tariff_code')
		     OR (ordinality = 5 AND src_name = 'price_minor' AND dst_name = 'price_minor')
		     OR (ordinality = 6 AND src_name = 'currency' AND dst_name = 'currency')
		     OR (ordinality = 7 AND src_name = 'duration_unit' AND dst_name = 'duration_unit')
		     OR (ordinality = 8 AND src_name = 'duration_count' AND dst_name = 'duration_count')
		     OR (ordinality = 9 AND src_name = 'max_devices' AND dst_name = 'max_devices')
		     OR (ordinality = 10 AND src_name = 'max_concurrent_connections' AND dst_name = 'max_concurrent_connections')
		   )
		  FROM pairs`)
	mustBool(t, conn, `
		WITH fk AS (
			SELECT conrelid, confrelid, conkey, confkey
			  FROM pg_constraint
			 WHERE conname = 'payment_orders_subscription_user_fkey'
		),
		pairs AS (
			SELECT s.ordinality, sa.attname AS src_name, da.attname AS dst_name, sa.attnotnull
			  FROM fk
			  JOIN LATERAL unnest(fk.conkey) WITH ORDINALITY AS s(attnum, ordinality) ON true
			  JOIN LATERAL unnest(fk.confkey) WITH ORDINALITY AS d(attnum, ordinality)
			    ON d.ordinality = s.ordinality
			  JOIN pg_attribute sa ON sa.attrelid = fk.conrelid AND sa.attnum = s.attnum
			  JOIN pg_attribute da ON da.attrelid = fk.confrelid AND da.attnum = d.attnum
		)
		SELECT count(*) = 2
		   AND bool_and(
		        (ordinality = 1 AND src_name = 'subscription_id' AND dst_name = 'id' AND NOT attnotnull)
		     OR (ordinality = 2 AND src_name = 'user_id' AND dst_name = 'user_id' AND attnotnull)
		   )
		  FROM pairs`)
	mustBool(t, conn, `
		SELECT attnotnull
		  FROM pg_attribute
		 WHERE attrelid = 'subscription_purchases'::regclass
		   AND attname = 'subscription_id'
		   AND NOT attisdropped`)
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
		user4    = "00000000-0000-4000-8000-000000000004"
		user5    = "00000000-0000-4000-8000-000000000005"
		tariffID = "00000000-0000-4000-8000-000000000010"
		tariff2  = "00000000-0000-4000-8000-000000000013"
		sub1     = "00000000-0000-4000-8000-000000000101"
		sub2     = "00000000-0000-4000-8000-000000000102"
		sub3     = "00000000-0000-4000-8000-000000000105"
		sub4     = "00000000-0000-4000-8000-000000000114"
		order1   = "00000000-0000-4000-8000-000000000201"
		order2   = "00000000-0000-4000-8000-000000000202"
		order9   = "00000000-0000-4000-8000-000000000290"
		bareOrd  = "00000000-0000-4000-8000-000000000280"
		buy1     = "00000000-0000-4000-8000-000000000301"
		buy2     = "00000000-0000-4000-8000-000000000302"
		buy9     = "00000000-0000-4000-8000-000000000390"
		ordA     = "00000000-0000-4000-8000-000000000221"
		ordB     = "00000000-0000-4000-8000-000000000222"
		buyA     = "00000000-0000-4000-8000-000000000321"
		buyB     = "00000000-0000-4000-8000-000000000322"
		shortOrd = "00000000-0000-4000-8000-000000000211"
		shortBuy = "00000000-0000-4000-8000-000000000311"
		renewOrd = "00000000-0000-4000-8000-000000000212"
		renewBuy = "00000000-0000-4000-8000-000000000312"
	)

	mustExec(t, conn, userSQL(user1, "buyer-1@example.com"))
	mustExec(t, conn, userSQL(user2, "buyer-2@example.com"))
	mustExec(t, conn, userSQL(user3, "buyer-3@example.com"))
	mustExec(t, conn, userSQL(user4, "buyer-4@example.com"))
	mustExec(t, conn, userSQL(user5, "buyer-5@example.com"))
	mustExec(t, conn, `
		INSERT INTO tariffs (
			id, code, name, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, is_public, created_at, updated_at
		) VALUES (
			'`+tariffID+`', 'month-3', 'Month', 9900, 'RUB', 'month', 1, 3, 2, true,
			transaction_timestamp(), transaction_timestamp()
		)`)
	mustExec(t, conn, `
		INSERT INTO tariffs (
			id, code, name, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, is_public, created_at, updated_at
		) VALUES (
			'`+tariff2+`', 'month-5', 'Month five', 15000, 'RUB', 'month', 1, 5, 3, true,
			transaction_timestamp(), transaction_timestamp()
		)`)
	expectExec(t, conn, "23514", "tariffs.code cannot be changed", `
		UPDATE tariffs SET code = 'year-9', updated_at = transaction_timestamp() WHERE id = '`+tariffID+`'`)
	kept := begin(t, conn)
	mustExecTx(t, kept, `
		UPDATE tariffs
		   SET code = 'month-3',
		       name = 'Month plus',
		       price_minor = 10900,
		       duration_count = 2,
		       max_devices = 4,
		       max_concurrent_connections = 1,
		       is_public = false,
		       updated_at = transaction_timestamp()
		 WHERE id = '`+tariffID+`'`)
	mustExecTx(t, kept, `
		UPDATE tariffs
		   SET name = 'Month', updated_at = transaction_timestamp()
		 WHERE id = '`+tariffID+`'`)
	mustBoolTx(t, kept, `
		SELECT code = 'month-3'
		   AND name = 'Month'
		   AND price_minor = 10900
		   AND duration_count = 2
		   AND max_devices = 4
		   AND max_concurrent_connections = 1
		   AND is_public = false
		  FROM tariffs WHERE id = '`+tariffID+`'`)
	if err := kept.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	expectTx(t, conn, "23503", "subscription_purchases_order_snapshot_fkey",
		orderSQL(order9, user1, "order-before-link"),
		subscriptionSQL(sub1, user1, tariffID, 9900, "month", 1, 3, 2, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		purchaseSQL(buy9, sub1, order9, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
	)

	first := begin(t, conn)
	mustExecTx(t, first, orderSQL(order1, user1, "order-1"))
	mustExecTx(t, first, subscriptionSQL(sub1, user1, tariffID, 9900, "month", 1, 3, 2, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"))
	mustExecTx(t, first, linkOrderSQL(order1, sub1))
	mustExecTx(t, first, purchaseSQL(buy1, sub1, order1, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"))
	mustExecTx(t, first, succeedOrderSQL(order1))
	mustBoolTx(t, first, `
		SELECT period_start = transaction_timestamp()
		   AND period_end = transaction_timestamp() + interval '30 days'
		  FROM subscriptions WHERE id = '`+sub1+`'`)
	commit(t, first)

	expectCommit(t, conn, "23514", "snapshot must match",
		orderSQL(order9, user3, "order-changed-snapshot"),
		subscriptionSQL(sub3, user3, tariffID, 9900, "month", 1, 3, 2, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		linkOrderSQL(order9, sub3),
		purchaseSQL(buy9, sub3, order9, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		succeedOrderSQL(order9),
		`UPDATE subscriptions SET max_devices = 9, updated_at = transaction_timestamp() WHERE id = '`+sub3+`'`,
	)
	expectTx(t, conn, "23503", "payment_orders_subscription_user_fkey",
		orderSQL(bareOrd, user2, "order-other-user"),
		`UPDATE payment_orders SET subscription_id = '`+sub1+`', updated_at = transaction_timestamp() WHERE id = '`+bareOrd+`'`,
	)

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
	mustExecTx(t, extension, orderInsert(order2, user1, "", "order-2", "9900", "month", "1", "5", "3"))
	mustExecTx(t, extension, linkOrderSQL(order2, sub1))
	mustExecTx(t, extension, purchaseCustom(buy2, sub1, order2, tariffID, "month-3", "9900", "RUB", "month", "1", "5", "3",
		"(SELECT period_end FROM subscriptions WHERE id = '"+sub1+"')",
		"(SELECT period_end FROM subscriptions WHERE id = '"+sub1+"') + interval '30 days'"))
	mustExecTx(t, extension, `
		UPDATE subscriptions
		   SET period_end = period_end + interval '30 days',
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	mustExecTx(t, extension, succeedOrderSQL(order2))
	commit(t, extension)
	mustBool(t, conn, `
		SELECT s.period_start = p1.period_start
		   AND s.period_end = p2.period_end
		   AND s.price_minor = 9900
		   AND s.max_devices = 3
		   AND s.max_concurrent_connections = 2
		   AND p2.max_devices = 5
		   AND p2.max_concurrent_connections = 3
		   AND p2.period_start = p1.period_end
		  FROM subscriptions s
		  JOIN subscription_purchases p1 ON p1.id = '`+buy1+`'
		  JOIN subscription_purchases p2 ON p2.id = '`+buy2+`'
		 WHERE s.id = '`+sub1+`'`)

	expectCommit(t, conn, "23514", "last purchase period_end", `
		UPDATE subscriptions
		   SET period_end = period_end + interval '1 day',
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	expectCommit(t, conn, "23514", "continuous purchase chain", `
		UPDATE subscriptions
		   SET period_start = period_start + interval '1 day',
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	for _, stmt := range []string{
		`UPDATE subscriptions SET tariff_id = '` + tariff2 + `', updated_at = transaction_timestamp() WHERE id = '` + sub1 + `'`,
		`UPDATE subscriptions SET price_minor = 100, updated_at = transaction_timestamp() WHERE id = '` + sub1 + `'`,
		`UPDATE subscriptions SET currency = 'USD', updated_at = transaction_timestamp() WHERE id = '` + sub1 + `'`,
		`UPDATE subscriptions SET duration_unit = 'year', updated_at = transaction_timestamp() WHERE id = '` + sub1 + `'`,
		`UPDATE subscriptions SET duration_count = 2, updated_at = transaction_timestamp() WHERE id = '` + sub1 + `'`,
		`UPDATE subscriptions SET max_devices = 9, updated_at = transaction_timestamp() WHERE id = '` + sub1 + `'`,
		`UPDATE subscriptions SET max_concurrent_connections = 9, updated_at = transaction_timestamp() WHERE id = '` + sub1 + `'`,
	} {
		expectCommit(t, conn, "23514", "snapshot must match", stmt)
	}
	expectCommit(t, conn, "23514", "last purchase period_end", `
		UPDATE subscriptions
		   SET period_start = period_start + interval '1 day',
		       period_end = period_end + interval '1 day',
		       price_minor = 100,
		       max_devices = 9,
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	expectCommit(t, conn, "23514", "last purchase period_end", `
		UPDATE subscriptions
		   SET price_minor = 100, updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`,
		`UPDATE subscriptions
		    SET price_minor = 9900, updated_at = transaction_timestamp()
		  WHERE id = '`+sub1+`'`,
		`UPDATE subscriptions
		    SET period_end = period_end + interval '1 day',
		        updated_at = transaction_timestamp()
		  WHERE id = '`+sub1+`'`,
	)

	var buy1ctid, buy2ctid string
	if err := conn.QueryRow(ctx, `SELECT ctid::text FROM subscription_purchases WHERE id = $1`, buy1).Scan(&buy1ctid); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT ctid::text FROM subscription_purchases WHERE id = $1`, buy2).Scan(&buy2ctid); err != nil {
		t.Fatal(err)
	}
	final := begin(t, conn)
	mustExecTx(t, final, `
		UPDATE subscriptions
		   SET period_end = period_end + interval '1 day',
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	mustExecTx(t, final, `
		UPDATE subscriptions
		   SET price_minor = 100, updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	mustExecTx(t, final, `
		UPDATE subscriptions
		   SET period_start = period_start + interval '1 day',
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	mustExecTx(t, final, `
		UPDATE subscriptions
		   SET period_start = (SELECT period_start FROM subscription_purchases WHERE id = '`+buy1+`'),
		       period_end = (SELECT max(period_end) FROM subscription_purchases WHERE subscription_id = '`+sub1+`'),
		       tariff_id = '`+tariffID+`',
		       price_minor = 9900,
		       currency = 'RUB',
		       duration_unit = 'month',
		       duration_count = 1,
		       max_devices = 3,
		       max_concurrent_connections = 2,
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	commit(t, final)
	mustBool(t, conn, `
		SELECT s.period_start = p1.period_start
		   AND s.period_end = p2.period_end
		   AND s.price_minor = 9900
		   AND s.max_devices = 3
		   AND s.max_concurrent_connections = 2
		   AND s.tariff_id = p1.tariff_id
		   AND (SELECT count(*) FROM subscription_purchases WHERE subscription_id = s.id) = 2
		  FROM subscriptions s
		  JOIN subscription_purchases p1 ON p1.id = '`+buy1+`'
		  JOIN subscription_purchases p2 ON p2.id = '`+buy2+`'
		 WHERE s.id = '`+sub1+`'`)
	var buy1ctidAfter, buy2ctidAfter string
	if err := conn.QueryRow(ctx, `SELECT ctid::text FROM subscription_purchases WHERE id = $1`, buy1).Scan(&buy1ctidAfter); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT ctid::text FROM subscription_purchases WHERE id = $1`, buy2).Scan(&buy2ctidAfter); err != nil {
		t.Fatal(err)
	}
	if buy1ctid != buy1ctidAfter || buy2ctid != buy2ctidAfter {
		t.Fatalf("purchase rows changed: %s %s -> %s %s", buy1ctid, buy2ctid, buy1ctidAfter, buy2ctidAfter)
	}

	coveredStatus := begin(t, conn)
	mustBoolTx(t, coveredStatus, `
		SELECT count(*) = 1
		  FROM subscription_purchases
		 WHERE subscription_id = '`+sub1+`'
		   AND period_start <= transaction_timestamp()
		   AND period_end > transaction_timestamp()`)
	mustExecTx(t, coveredStatus, `
		UPDATE subscriptions
		   SET status = 'expired', updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	mustExecTx(t, coveredStatus, `
		UPDATE subscriptions
		   SET status = 'active', updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	commit(t, coveredStatus)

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
		linkOrderSQL(order9, sub1),
		purchaseFromSubscription(buy9, sub1, order9, "s.period_end", "s.period_end + interval '30 days'"),
		succeedOrderSQL(order9),
	)

	expectTx(t, conn, "23514", "cannot be updated or deleted",
		`UPDATE subscription_purchases SET price_minor = 9900 WHERE id = '`+buy1+`'`)
	expectTx(t, conn, "23514", "cannot be updated or deleted",
		`DELETE FROM subscription_purchases WHERE id = '`+buy1+`'`)

	expectTx(t, conn, "23P01", "subscription_purchases_period_excl",
		`ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_period_bi`,
		orderSQL(order9, user1, "order-exclude"),
		linkOrderSQL(order9, sub1),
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
			'`+sub2+`', '`+user2+`', '`+tariffID+`', 'active', 9900, 'RUB', 'month', 1, 3, 2,
			transaction_timestamp(), transaction_timestamp() + interval '1 second',
			transaction_timestamp(), transaction_timestamp()
		)`)
	mustExecTx(t, short, linkOrderSQL(shortOrd, sub2))
	mustExecTx(t, short, purchaseSQL(shortBuy, sub2, shortOrd, "transaction_timestamp()", "transaction_timestamp() + interval '1 second'"))
	mustExecTx(t, short, succeedOrderSQL(shortOrd))
	commit(t, short)
	time.Sleep(1500 * time.Millisecond)

	atEnd := begin(t, conn)
	mustBoolTx(t, atEnd, `
		SELECT transaction_timestamp() >= s.period_end
		   AND s.period_end = p.period_end
		   AND NOT EXISTS (
		        SELECT 1
		          FROM subscription_purchases c
		         WHERE c.subscription_id = s.id
		           AND c.period_start <= transaction_timestamp()
		           AND c.period_end > transaction_timestamp()
		   )
		  FROM subscriptions s
		  JOIN subscription_purchases p ON p.id = '`+shortBuy+`'
		 WHERE s.id = '`+sub2+`'`)
	mustExecTx(t, atEnd, `
		UPDATE subscriptions
		   SET status = 'expired', updated_at = transaction_timestamp()
		 WHERE id = '`+sub2+`'`)
	mustBoolTx(t, atEnd, `
		SELECT status = 'expired'
		   AND price_minor = 9900
		   AND period_end = (SELECT period_end FROM subscription_purchases WHERE id = '`+shortBuy+`')
		  FROM subscriptions WHERE id = '`+sub2+`'`)
	mustExecTx(t, atEnd, `
		UPDATE subscriptions
		   SET status = 'active', updated_at = transaction_timestamp()
		 WHERE id = '`+sub2+`'`)
	commit(t, atEnd)
	mustBool(t, conn, `
		SELECT status = 'active'
		   AND price_minor = 9900
		   AND (SELECT count(*) FROM subscription_purchases WHERE subscription_id = '`+sub2+`') = 1
		  FROM subscriptions WHERE id = '`+sub2+`'`)

	expectTx(t, conn, "23514", "must not start before",
		orderSQL(order9, user2, "order-early"),
		linkOrderSQL(order9, sub2),
		purchaseSQL(buy9, sub2, order9, "transaction_timestamp() - interval '1 second'", "transaction_timestamp() + interval '30 days'"),
	)
	expectTx(t, conn, "23514", "must not start after",
		orderSQL(order9, user2, "order-late"),
		linkOrderSQL(order9, sub2),
		purchaseSQL(buy9, sub2, order9, "transaction_timestamp() + interval '1 second'", "transaction_timestamp() + interval '30 days'"),
	)
	expectCommit(t, conn, "23514", "continuous purchase chain",
		orderSQL(order9, user2, "order-expire-start"),
		linkOrderSQL(order9, sub2),
		purchaseSQL(buy9, sub2, order9, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		succeedOrderSQL(order9),
		`UPDATE subscriptions
		    SET period_end = transaction_timestamp() + interval '30 days',
		        updated_at = transaction_timestamp()
		  WHERE id = '`+sub2+`'`,
	)
	expectCommit(t, conn, "23514", "snapshot must match",
		orderInsert(order9, user2, "", "order-expire-snapshot", "15000", "month", "1", "5", "3"),
		linkOrderSQL(order9, sub2),
		purchaseCustom(buy9, sub2, order9, tariffID, "month-3", "15000", "RUB", "month", "1", "5", "3",
			"transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		succeedOrderSQL(order9),
		`UPDATE subscriptions
		    SET period_start = transaction_timestamp(),
		        period_end = transaction_timestamp() + interval '30 days',
		        updated_at = transaction_timestamp()
		  WHERE id = '`+sub2+`'`,
	)

	renewed := begin(t, conn)
	mustExecTx(t, renewed, orderInsert(renewOrd, user2, "", "order-renew", "15000", "month", "1", "5", "3"))
	mustExecTx(t, renewed, linkOrderSQL(renewOrd, sub2))
	mustExecTx(t, renewed, purchaseCustom(renewBuy, sub2, renewOrd, tariffID, "month-3", "15000", "RUB", "month", "1", "5", "3",
		"transaction_timestamp()", "transaction_timestamp() + interval '30 days'"))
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
		       price_minor = 15000,
		       max_devices = 5,
		       max_concurrent_connections = 3,
		       updated_at = transaction_timestamp()
		 WHERE id = '`+sub2+`'`)
	mustExecTx(t, renewed, succeedOrderSQL(renewOrd))
	commit(t, renewed)
	mustBool(t, conn, `
		SELECT s.period_start = p.period_start
		   AND s.period_end = p.period_end
		   AND s.price_minor = 15000
		   AND s.max_devices = 5
		   AND s.max_concurrent_connections = 3
		   AND s.tariff_id = p.tariff_id
		  FROM subscriptions s
		  JOIN subscription_purchases p ON p.id = '`+renewBuy+`'
		 WHERE s.id = '`+sub2+`'`)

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
		linkOrderSQL(order9, sub1),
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
	expectTx(t, conn, "23502", "tariff_code",
		orderSQL(order9, user1, "order-null-code"),
		linkOrderSQL(order9, sub1),
		`
		INSERT INTO subscription_purchases (
			id, subscription_id, payment_order_id, tariff_id, tariff_code,
			price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at
		)
		SELECT
			'`+buy9+`', s.id, '`+order9+`', s.tariff_id, NULL,
			9900, 'RUB', 'month', 1, 3, 2,
			s.period_end, s.period_end + interval '30 days', transaction_timestamp()
		FROM subscriptions s
		WHERE s.id = '`+sub1+`'`)
	extensionStart := "(SELECT period_end FROM subscriptions WHERE id = '" + sub1 + "')"
	extensionEnd := extensionStart + " + interval '30 days'"
	expectTx(t, conn, "23503", "subscription_purchases_order_snapshot_fkey",
		orderSQL(order9, user1, "order-bad-tariff"),
		linkOrderSQL(order9, sub1),
		purchaseCustom(buy9, sub1, order9, tariff2, "month-3", "9900", "RUB", "month", "1", "3", "2", extensionStart, extensionEnd),
	)
	expectTx(t, conn, "23503", "subscription_purchases_order_snapshot_fkey",
		orderSQL(order9, user1, "order-bad-code"),
		linkOrderSQL(order9, sub1),
		purchaseCustom(buy9, sub1, order9, tariffID, "other", "9900", "RUB", "month", "1", "3", "2", extensionStart, extensionEnd),
	)
	expectTx(t, conn, "23503", "subscription_purchases_order_snapshot_fkey",
		orderSQL(order9, user1, "order-bad-price"),
		linkOrderSQL(order9, sub1),
		purchaseCustom(buy9, sub1, order9, tariffID, "month-3", "100", "RUB", "month", "1", "3", "2", extensionStart, extensionEnd),
	)
	expectTx(t, conn, "23503", "subscription_purchases_order_snapshot_fkey",
		orderSQL(order9, user1, "order-bad-currency"),
		linkOrderSQL(order9, sub1),
		purchaseCustom(buy9, sub1, order9, tariffID, "month-3", "9900", "USD", "month", "1", "3", "2", extensionStart, extensionEnd),
	)
	expectTx(t, conn, "23503", "subscription_purchases_order_snapshot_fkey",
		orderSQL(order9, user1, "order-bad-duration"),
		linkOrderSQL(order9, sub1),
		purchaseCustom(buy9, sub1, order9, tariffID, "month-3", "9900", "RUB", "year", "1", "3", "2", extensionStart, extensionEnd),
	)
	expectTx(t, conn, "23503", "subscription_purchases_order_snapshot_fkey",
		orderSQL(order9, user1, "order-bad-limit"),
		linkOrderSQL(order9, sub1),
		purchaseCustom(buy9, sub1, order9, tariffID, "month-3", "9900", "RUB", "month", "1", "9", "2", extensionStart, extensionEnd),
	)

	expectCommit(t, conn, "23514", "snapshot must match",
		subscriptionSQL(sub4, user4, tariffID, 9900, "month", 1, 3, 2, "transaction_timestamp() - interval '30 days'", "transaction_timestamp() + interval '30 days'"),
		orderInsert(ordA, user4, sub4, "order-boundary-a", "9900", "month", "1", "3", "2"),
		orderInsert(ordB, user4, sub4, "order-boundary-b", "15000", "month", "1", "5", "3"),
		`ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_period_bi`,
		purchaseCustom(buyA, sub4, ordA, tariffID, "month-3", "9900", "RUB", "month", "1", "3", "2",
			"transaction_timestamp() - interval '30 days'", "transaction_timestamp()"),
		purchaseCustom(buyB, sub4, ordB, tariffID, "month-3", "15000", "RUB", "month", "1", "5", "3",
			"transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		succeedOrderSQL(ordA),
		succeedOrderSQL(ordB),
	)
	expectCommit(t, conn, "23514", "continuous purchase chain",
		subscriptionSQL(sub4, user4, tariffID, 15000, "month", 1, 5, 3, "transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		orderInsert(ordA, user4, sub4, "order-boundary-a", "9900", "month", "1", "3", "2"),
		orderInsert(ordB, user4, sub4, "order-boundary-b", "15000", "month", "1", "5", "3"),
		`ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_period_bi`,
		purchaseCustom(buyA, sub4, ordA, tariffID, "month-3", "9900", "RUB", "month", "1", "3", "2",
			"transaction_timestamp() - interval '30 days'", "transaction_timestamp()"),
		purchaseCustom(buyB, sub4, ordB, tariffID, "month-3", "15000", "RUB", "month", "1", "5", "3",
			"transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
		succeedOrderSQL(ordA),
		succeedOrderSQL(ordB),
	)
	boundary := begin(t, conn)
	mustExecTx(t, boundary, subscriptionSQL(sub4, user4, tariffID, 15000, "month", 1, 5, 3,
		"transaction_timestamp() - interval '30 days'", "transaction_timestamp() + interval '30 days'"))
	mustExecTx(t, boundary, orderInsert(ordA, user4, sub4, "order-boundary-a", "9900", "month", "1", "3", "2"))
	mustExecTx(t, boundary, orderInsert(ordB, user4, sub4, "order-boundary-b", "15000", "month", "1", "5", "3"))
	mustExecTx(t, boundary, `ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_period_bi`)
	mustExecTx(t, boundary, purchaseCustom(buyA, sub4, ordA, tariffID, "month-3", "9900", "RUB", "month", "1", "3", "2",
		"transaction_timestamp() - interval '30 days'", "transaction_timestamp()"))
	mustExecTx(t, boundary, purchaseCustom(buyB, sub4, ordB, tariffID, "month-3", "15000", "RUB", "month", "1", "5", "3",
		"transaction_timestamp()", "transaction_timestamp() + interval '30 days'"))
	mustBoolTx(t, boundary, `
		SELECT period_start = transaction_timestamp()
		   AND period_end > transaction_timestamp()
		  FROM subscription_purchases WHERE id = '`+buyB+`'`)
	mustBoolTx(t, boundary, `
		SELECT NOT (period_start <= transaction_timestamp() AND period_end > transaction_timestamp())
		  FROM subscription_purchases WHERE id = '`+buyA+`'`)
	mustBoolTx(t, boundary, `
		SELECT count(*) = 1
		  FROM subscription_purchases
		 WHERE subscription_id = '`+sub4+`'
		   AND period_start <= transaction_timestamp()
		   AND period_end > transaction_timestamp()
		   AND id = '`+buyB+`'`)
	mustExecTx(t, boundary, succeedOrderSQL(ordA))
	mustExecTx(t, boundary, succeedOrderSQL(ordB))
	commit(t, boundary)
	mustExec(t, conn, `ALTER TABLE subscription_purchases ENABLE TRIGGER subscription_purchases_period_bi`)
	mustBool(t, conn, `
		SELECT s.period_start = a.period_start
		   AND s.period_end = b.period_end
		   AND s.price_minor = b.price_minor
		   AND s.max_devices = b.max_devices
		   AND s.max_concurrent_connections = b.max_concurrent_connections
		   AND a.period_end = b.period_start
		  FROM subscriptions s
		  JOIN subscription_purchases a ON a.id = '`+buyA+`'
		  JOIN subscription_purchases b ON b.id = '`+buyB+`'
		 WHERE s.id = '`+sub4+`'`)
	mustBool(t, conn, `
		SELECT tgenabled = 'O'
		  FROM pg_trigger
		 WHERE tgname = 'subscription_purchases_period_bi'`)

	mustExec(t, conn, orderSQL(bareOrd, user3, "order-no-sub"))
	expectExec(t, conn, "23514", "payment_orders_succeeded_subscription_chk", `
		UPDATE payment_orders
		   SET status = 'succeeded', updated_at = transaction_timestamp()
		 WHERE id = '`+bareOrd+`'`)
	mustExec(t, conn, `
		UPDATE payment_orders
		   SET status = 'succeeded', updated_at = transaction_timestamp()
		 WHERE id = '`+order1+`'`)
	mustBool(t, conn, `SELECT status = 'succeeded' AND subscription_id = '`+sub1+`' FROM payment_orders WHERE id = '`+order1+`'`)
	mustBool(t, conn, `SELECT count(*) = 2 FROM subscription_purchases WHERE subscription_id = '`+sub1+`'`)
	mustBool(t, conn, `SELECT count(*) = 2 FROM subscription_purchases WHERE subscription_id = '`+sub2+`'`)

	expectCommit(t, conn, "23514", "last purchase period_end",
		subscriptionSQL("00000000-0000-4000-8000-000000000199", user5, tariffID, 9900, "month", 1, 3, 2,
			"transaction_timestamp()", "transaction_timestamp() + interval '30 days'"),
	)
	expectCommit(t, conn, "23514", "payment_orders_purchase_status",
		orderInsert("00000000-0000-4000-8000-000000000230", user1, sub1, "order-paid-without-purchase", "9900", "month", "1", "3", "2"),
		`UPDATE payment_orders SET status = 'succeeded', updated_at = transaction_timestamp() WHERE id = '00000000-0000-4000-8000-000000000230'`,
	)
	expectExec(t, conn, "23514", "payment_orders_purchase_status", `
		INSERT INTO payment_orders (
			id, user_id, subscription_id, tariff_id, tariff_code, provider, idempotency_key, request_hash,
			price_minor, currency, duration_unit, duration_count, max_devices,
			max_concurrent_connections, status, created_at, updated_at
		) VALUES (
			'00000000-0000-4000-8000-000000000231', '`+user1+`', '`+sub1+`', '`+tariffID+`', 'month-3',
			'test', 'order-inserted-succeeded', decode(repeat('ab', 32), 'hex'),
			9900, 'RUB', 'month', 1, 3, 2, 'succeeded',
			transaction_timestamp(), transaction_timestamp()
		)`)
	expectCommit(t, conn, "23514", "payment_orders_purchase_status",
		orderSQL(order9, user1, "order-purchase-without-succeeded"),
		linkOrderSQL(order9, sub1),
		purchaseFromSubscription(buy9, sub1, order9, "s.period_end", "s.period_end + interval '30 days'"),
		`UPDATE subscriptions
		    SET period_end = period_end + interval '30 days',
		        updated_at = transaction_timestamp()
		  WHERE id = '`+sub1+`'`,
	)
	expectExec(t, conn, "23514", "payment_orders_purchase_status_au", `
		UPDATE payment_orders
		   SET status = 'canceled', updated_at = transaction_timestamp()
		 WHERE id = '`+order1+`'`)
	expectExec(t, conn, "23514", "payment_orders_purchase_status_au", `
		UPDATE payment_orders
		   SET status = 'mismatch', updated_at = transaction_timestamp()
		 WHERE id = '`+order1+`'`)
	finalStatus := begin(t, conn)
	mustExecTx(t, finalStatus, `
		UPDATE payment_orders
		   SET status = 'canceled', updated_at = transaction_timestamp()
		 WHERE id = '`+order1+`'`)
	mustExecTx(t, finalStatus, succeedOrderSQL(order1))
	commit(t, finalStatus)
	mustBool(t, conn, `SELECT status = 'succeeded' FROM payment_orders WHERE id = '`+order1+`'`)

	mustExec(t, conn, `
		UPDATE subscriptions
		   SET user_id = '`+user1+`', updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	expectExec(t, conn, "23514", "subscriptions_user_id_immutable_bu", `
		UPDATE subscriptions
		   SET user_id = '`+user5+`', updated_at = transaction_timestamp()
		 WHERE id = '`+sub1+`'`)
	expectExec(t, conn, "23514", "subscriptions_user_id_immutable_bu", `
		WITH moved AS (
			UPDATE subscriptions
			   SET user_id = '`+user5+`', updated_at = transaction_timestamp()
			 WHERE id = '`+sub1+`'
			RETURNING id
		)
		UPDATE payment_orders
		   SET user_id = '`+user5+`', updated_at = transaction_timestamp()
		 WHERE subscription_id IN (SELECT id FROM moved)`)
	mustBool(t, conn, `SELECT user_id = '`+user1+`' FROM subscriptions WHERE id = '`+sub1+`'`)

	expectExec(t, conn, "23514", "subscription_purchases_immutable", `TRUNCATE subscription_purchases`)
	expectExec(t, conn, "23514", "subscription_purchases_immutable", `TRUNCATE subscription_purchases CASCADE`)
	expectExec(t, conn, "23514", "subscription_purchases_immutable", `TRUNCATE subscriptions CASCADE`)
	expectExec(t, conn, "23514", "subscription_purchases_immutable", `TRUNCATE payment_orders CASCADE`)
	mustBool(t, conn, `SELECT count(*) = 2 FROM subscription_purchases WHERE subscription_id = '`+sub1+`'`)

	assertCommitWaitsForKeyShare(t, conn, dsn, sub1, user1)
}

func userSQL(id, email string) string {
	return `
		INSERT INTO users (id, email, password_hash, status, created_at, updated_at)
		VALUES ('` + id + `', '` + email + `', 'hash', 'active', transaction_timestamp(), transaction_timestamp())`
}

func orderSQL(id, userID, key string) string {
	return orderInsert(id, userID, "", key, "9900", "month", "1", "3", "2")
}

func orderInsert(id, userID, subID, key, price, unit, count, devices, connections string) string {
	sub := "NULL"
	if subID != "" {
		sub = "'" + subID + "'"
	}
	return `
		INSERT INTO payment_orders (
			id, user_id, subscription_id, tariff_id, tariff_code, provider, idempotency_key, request_hash,
			price_minor, currency, duration_unit, duration_count, max_devices,
			max_concurrent_connections, status, created_at, updated_at
		) VALUES (
			'` + id + `', '` + userID + `', ` + sub + `, '00000000-0000-4000-8000-000000000010', 'month-3', 'test', '` + key + `',
			decode(repeat('ab', 32), 'hex'), ` + price + `, 'RUB', '` + unit + `', ` + count + `, ` + devices + `, ` + connections + `, 'created',
			transaction_timestamp(), transaction_timestamp()
		)`
}

func linkOrderSQL(orderID, subID string) string {
	return `UPDATE payment_orders SET subscription_id = '` + subID + `', updated_at = transaction_timestamp() WHERE id = '` + orderID + `'`
}

func succeedOrderSQL(orderID string) string {
	return `UPDATE payment_orders SET status = 'succeeded', updated_at = transaction_timestamp() WHERE id = '` + orderID + `'`
}

func assertCommitWaitsForKeyShare(t *testing.T, observe *pgx.Conn, dsn, subID, userID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	holder, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	waiter, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer waiter.Close(context.Background())
	requireMigrateDatabase(t, holder)
	requireMigrateDatabase(t, waiter)

	var holderPID, waiterPID int
	if err := holder.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	if err := waiter.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&waiterPID); err != nil {
		t.Fatal(err)
	}

	txH, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer txH.Rollback(context.Background())
	if _, err := txH.Exec(ctx, orderInsert(
		"00000000-0000-4000-8000-000000000240", userID, subID,
		"order-lock-hold", "9900", "month", "1", "3", "2",
	)); err != nil {
		t.Fatal(err)
	}

	updated := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		txW, err := waiter.Begin(ctx)
		if err != nil {
			updated <- err
			return
		}
		_, err = txW.Exec(ctx, `UPDATE subscriptions SET price_minor = price_minor WHERE id = $1`, subID)
		updated <- err
		if err != nil {
			_ = txW.Rollback(context.Background())
			return
		}
		done <- txW.Commit(ctx)
	}()

	select {
	case err := <-updated:
		if err != nil {
			t.Fatalf("subscription update while order holds the row: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	var waiting bool
	var modes string
	for !waiting {
		if err := observe.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 AND NOT granted),
			       coalesce((
			           SELECT string_agg(mode, ',')
			             FROM pg_locks
			            WHERE pid = $1 AND NOT granted
			       ), '')`, waiterPID).Scan(&waiting, &modes); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("commit finished without an ungranted lock: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := txH.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("commit after the order lock was released (%s): %v", modes, err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Logf("two-connection: waiter %d blocked on %s while holder %d kept the order, then commit succeeded", waiterPID, modes, holderPID)
}

func subscriptionSQL(id, userID, tariffID string, price int, unit string, count, devices, connections int, startExpr, endExpr string) string {
	return `
		INSERT INTO subscriptions (
			id, user_id, tariff_id, status, price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at, updated_at
		) VALUES (
			'` + id + `', '` + userID + `', '` + tariffID + `', 'active', ` + itoa(price) + `, 'RUB', '` + unit + `', ` + itoa(count) + `, ` + itoa(devices) + `, ` + itoa(connections) + `,
			` + startExpr + `, ` + endExpr + `, transaction_timestamp(), transaction_timestamp()
		)`
}

func itoa(value int) string {
	return fmt.Sprintf("%d", value)
}

func purchaseSQL(id, subscriptionID, orderID, startExpr, endExpr string) string {
	return purchaseCustom(id, subscriptionID, orderID, "00000000-0000-4000-8000-000000000010", "month-3", "9900", "RUB", "month", "1", "3", "2", startExpr, endExpr)
}

func purchaseCustom(id, subscriptionID, orderID, tariffID, code, price, currency, unit, count, devices, connections, startExpr, endExpr string) string {
	return `
		INSERT INTO subscription_purchases (
			id, subscription_id, payment_order_id, tariff_id, tariff_code,
			price_minor, currency, duration_unit, duration_count,
			max_devices, max_concurrent_connections, period_start, period_end, created_at
		) VALUES (
			'` + id + `', '` + subscriptionID + `', '` + orderID + `',
			'` + tariffID + `', '` + code + `',
			` + price + `, '` + currency + `', '` + unit + `', ` + count + `, ` + devices + `, ` + connections + `,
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
	name, err := testdb.Name(dsn)
	if err != nil || name != testdb.Migrate {
		fmt.Fprintf(os.Stderr, "refusing migrate test database %q\n", dsn)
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
	if name != testdb.Migrate {
		fmt.Fprintf(os.Stderr, "refusing tests: current_database() = %q\n", name)
		os.Exit(1)
	}
	t.Logf("current_database=%s", name)
}

func migrationsDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "migrations"))
}
