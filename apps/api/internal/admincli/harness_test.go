package admincli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/aexva/vpn/apps/api/internal/agent"
	"github.com/aexva/vpn/apps/api/internal/nodes"
	"github.com/aexva/vpn/apps/api/internal/platform/migrate"
	"github.com/aexva/vpn/apps/api/internal/platform/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

var testPool *pgxpool.Pool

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

func migrationsDir() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "migrations"
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "migrations"))
}

func requirePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if testPool == nil {
		t.Skip("DATABASE_URL is not set")
	}
	var name string
	if err := testPool.QueryRow(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != testdb.Billing {
		t.Fatalf("connected to %s", name)
	}
	return testPool
}

func testApp(t *testing.T) (*App, *bytes.Buffer, *agent.Service) {
	t.Helper()
	pool := requirePool(t)
	var out bytes.Buffer
	agents := agent.NewService(pool)
	app := &App{
		Nodes:  nodes.NewService(pool),
		Agent:  agents,
		Stdout: &out,
	}
	return app, &out, agents
}

func newNode(t *testing.T, code string) nodes.Node {
	t.Helper()
	pool := requirePool(t)
	catalog := nodes.NewService(pool)
	ctx := context.Background()
	if _, err := catalog.CreateCountry(ctx, nodes.CreateCountryInput{Code: "JP", Name: "Japan", AcceptsNodes: true}); err != nil && !errors.Is(err, nodes.ErrCountryCodeTaken) {
		t.Fatal(err)
	}
	node, err := catalog.CreateNode(ctx, nodes.CreateNodeInput{
		Code: code, Name: code, CountryCode: "JP", Region: "Kanto", City: "Tokyo",
		AdminStatus: nodes.AdminEnabled, Addresses: []string{code + ".example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return node
}
