package migrate

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jackc/pgx/v5"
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
	dir := migrationsDir(t)
	if err := Run(ctx, dsn, dir, []string{"up"}); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, dsn, dir, []string{"up"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"down"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, false)

	if err := Run(ctx, dsn, dir, []string{"up"}); err != nil {
		t.Fatal(err)
	}
	assertTables(t, dsn, true)
	assertReplayColumns(t, dsn, true)
}

func assertTables(t *testing.T, dsn string, want bool) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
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
