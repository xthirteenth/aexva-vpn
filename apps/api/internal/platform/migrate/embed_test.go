package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/aexva/vpn/apps/api/internal/platform/testdb"
	"github.com/aexva/vpn/apps/api/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
)

func TestEmbeddedMigrationsApplyFromAnotherDirectory(t *testing.T) {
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

	away := t.TempDir()
	t.Chdir(away)
	if _, err := os.Stat("migrations"); !os.IsNotExist(err) {
		t.Fatal("the other directory unexpectedly contains migrations")
	}
	goose.SetBaseFS(fstest.MapFS{})
	t.Cleanup(func() { goose.SetBaseFS(nil) })

	if err := RunFS(ctx, dsn, migrations.FS, ".", []string{"up"}); err != nil {
		t.Fatal(err)
	}
	if err := RunFS(ctx, dsn, migrations.FS, ".", []string{"up"}); err != nil {
		t.Fatal(err)
	}
	assertAgent(t, dsn, true)
	assertGooseVersion(t, dsn, 6)

	goose.SetBaseFS(nil)
	if err := Run(ctx, dsn, migrationsDir(t), []string{"status"}); err != nil {
		t.Fatal(err)
	}
}

func TestProvidersKeepTheirOwnFilesystem(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://aexva:aexva@127.0.0.1:1/aexva_migrate_test?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	const body = "-- +goose Up\nSELECT 1;\n-- +goose Down\nSELECT 1;\n"
	var group sync.WaitGroup
	start := make(chan struct{})
	errCh := make(chan error, 8)
	for n := 1; n <= 8; n++ {
		group.Add(1)
		go func(n int) {
			defer group.Done()
			name := fmt.Sprintf("%04d_isolated.sql", n)
			fsys := fstest.MapFS{name: {Data: []byte(body)}}
			<-start
			provider, err := goose.NewProvider(goose.DialectPostgres, db, fsys)
			if err != nil {
				errCh <- err
				return
			}
			sources := provider.ListSources()
			if len(sources) != 1 || sources[0].Version != int64(n) {
				errCh <- fmt.Errorf("provider %d saw %d sources", n, len(sources))
			}
		}(n)
	}
	close(start)
	group.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestRunFSRejectsANilFilesystem(t *testing.T) {
	err := RunFS(context.Background(), "postgres://aexva:aexva@127.0.0.1:1/aexva_migrate_test?sslmode=disable", nil, ".", []string{"up"})
	if err == nil {
		t.Fatal("nil filesystem was accepted")
	}
}

func assertGooseVersion(t *testing.T, dsn string, want int64) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	requireMigrateDatabase(t, conn)
	var version int64
	if err := conn.QueryRow(t.Context(), `SELECT max(version_id) FROM goose_db_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != want {
		t.Fatalf("goose version %d, want %d", version, want)
	}
}
