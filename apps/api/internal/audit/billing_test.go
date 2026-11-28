package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/aexva/vpn/apps/api/internal/platform/migrate"
	"github.com/aexva/vpn/apps/api/internal/platform/testdb"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMain(m *testing.M) {
	if os.Getenv("DATABASE_URL") == "" {
		os.Exit(m.Run())
	}
	ctx := context.Background()
	dsn, lease, err := testdb.Recreate(ctx, os.Getenv("DATABASE_URL"), testdb.Billing)
	if err != nil {
		fmt.Fprintf(os.Stderr, "billing database: %v\n", err)
		os.Exit(1)
	}
	if err := migrate.Run(ctx, dsn, migrationsDir(), []string{"up"}); err != nil {
		lease.Unlock()
		fmt.Fprintf(os.Stderr, "billing migrate: %v\n", err)
		os.Exit(1)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		lease.Unlock()
		fmt.Fprintf(os.Stderr, "billing pool: %v\n", err)
		os.Exit(1)
	}
	testPool = pool
	code := m.Run()
	pool.Close()
	lease.Unlock()
	os.Exit(code)
}

var testPool *pgxpool.Pool

type denyExec struct{}

func (denyExec) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, fmt.Errorf("exec called")
}

func TestWriteRejectsBillingField(t *testing.T) {
	err := Write(context.Background(), denyExec{}, Event{
		ActorType: "system", Action: "order_created", EntityType: "payment_order",
		Fields: map[string]string{"tariff_code": "month"},
	})
	if err == nil || err.Error() != `audit field "tariff_code" is not allowed` {
		t.Fatalf("write: %v", err)
	}
}

func TestWriteBillingRejectsUnknownField(t *testing.T) {
	err := WriteBilling(context.Background(), denyExec{}, Change{
		ActorType: "system", Action: "order_created", EntityType: "payment_order",
		After: map[string]string{"client_type": "web"},
	})
	if err == nil || err.Error() != `audit field "client_type" is not allowed` {
		t.Fatalf("billing: %v", err)
	}
}

func TestWriteBillingCommitsAndRollsBackWithCaller(t *testing.T) {
	if testPool == nil {
		t.Skip("DATABASE_URL is not set")
	}
	ctx := context.Background()
	var dbName string
	if err := testPool.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatal(err)
	}
	if dbName != testdb.Billing {
		t.Fatalf("connected to %s", dbName)
	}
	actor := "00000000-0000-4000-8000-0000000000aa"
	entity := "00000000-0000-4000-8000-0000000000bb"
	tx, err := testPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := WriteBilling(ctx, tx, Change{
		ActorType: "user", ActorID: &actor, Action: "order_created",
		EntityType: "payment_order", EntityID: &entity, IP: "127.0.0.1",
		After: map[string]string{
			"tariff_code": "month", "order_status": "created", "currency": "RUB",
			"price_minor": "9900", "duration_unit": "month", "duration_count": "1",
			"max_devices": "3", "max_concurrent_connections": "2",
		},
	}); err != nil {
		t.Fatal(err)
	}
	var before []byte
	var after []byte
	var same bool
	var ip string
	if err := tx.QueryRow(ctx, `
		SELECT before, after, created_at = transaction_timestamp(), ip::text
		  FROM audit_log
		 WHERE entity_id = $1
	`, entity).Scan(&before, &after, &same, &ip); err != nil {
		t.Fatal(err)
	}
	if before != nil {
		t.Fatalf("before = %s", before)
	}
	if !same {
		t.Fatal("created_at is not transaction_timestamp()")
	}
	if ip != "127.0.0.1" && ip != "127.0.0.1/32" {
		t.Fatalf("ip %s", ip)
	}
	var fields map[string]string
	if err := json.Unmarshal(after, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["order_status"] != "created" || fields["price_minor"] != "9900" || fields["tariff_code"] != "month" {
		t.Fatalf("after %#v", fields)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := testPool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE entity_id = $1`, entity).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("rolled back rows = %d", n)
	}

	tx, err = testPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := WriteBilling(ctx, tx, Change{
		ActorType: "system", Action: "payment_credited", EntityType: "payment_order", EntityID: &entity,
		Before: map[string]string{"order_status": "created"},
		After:  map[string]string{"order_status": "succeeded", "reason": "amount"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := testPool.QueryRow(ctx, `SELECT before, after FROM audit_log WHERE entity_id = $1`, entity).Scan(&before, &after); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(before, &fields); err != nil || fields["order_status"] != "created" {
		t.Fatalf("before %#v %v", fields, err)
	}
	if err := json.Unmarshal(after, &fields); err != nil || fields["order_status"] != "succeeded" || fields["reason"] != "amount" {
		t.Fatalf("committed after %#v %v", fields, err)
	}
}

func migrationsDir() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "migrations"
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "migrations"))
}
