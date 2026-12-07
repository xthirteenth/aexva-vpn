package check

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/testdb"
	"github.com/jackc/pgx/v5"
)

func TestCheckSucceedsWithoutListeningOrMigrating(t *testing.T) {
	dsn := migrateDatabase(t)
	away := t.TempDir()
	t.Chdir(away)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	tcp, ok := listener.(*net.TCPListener)
	if !ok {
		t.Fatal("expected a TCP listener")
	}
	setReadyEnv(t, dsn, listener.Addr().String())

	out, err := runCheck(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"configuration: ok",
		"database url: ok",
		"http address: ok",
		"encryption key: ok",
		"encryption key version: ok",
		"postgres: ok",
	} {
		if !strings.Contains(out, line) {
			t.Fatalf("missing %q in %s", line, out)
		}
	}
	assertNoSecrets(t, out)
	assertEmptyPublicSchema(t, dsn)
	if err := tcp.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := tcp.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("check accepted an HTTP connection")
	}
}

func TestCheckRejectsMissingDatabaseURL(t *testing.T) {
	setReadyEnv(t, "postgres://aexva:super-secret-password@127.0.0.1:1/aexva_migrate_test?sslmode=disable", "127.0.0.1:8080")
	t.Setenv("DATABASE_URL", "")

	out, err := runCheck(t)
	if err == nil || !strings.Contains(out, "database url: DATABASE_URL is required") {
		t.Fatalf("err %v output %s", err, out)
	}
	if strings.Contains(out, "postgres: ok") || strings.Contains(out, "postgres: unreachable") {
		t.Fatalf("database was contacted: %s", out)
	}
	assertNoSecrets(t, out)
}

func TestCheckRejectsMissingHTTPAddress(t *testing.T) {
	setReadyEnv(t, "postgres://aexva:super-secret-password@127.0.0.1:1/aexva_migrate_test?sslmode=disable", "127.0.0.1:8080")
	t.Setenv("API_HTTP_ADDR", "")

	out, err := runCheck(t)
	if err == nil || !strings.Contains(out, "http address: API_HTTP_ADDR is required") {
		t.Fatalf("err %v output %s", err, out)
	}
	if strings.Contains(out, "postgres: unreachable") {
		t.Fatalf("database was contacted: %s", out)
	}
	assertNoSecrets(t, out)
}

func TestCheckRejectsEncryptionKey(t *testing.T) {
	setReadyEnv(t, "postgres://aexva:super-secret-password@127.0.0.1:1/aexva_migrate_test?sslmode=disable", "127.0.0.1:8080")
	for _, key := range []struct{ name, value string }{
		{"missing", ""},
		{"symbols", "%%%"},
		{"short", "YQ=="},
	} {
		t.Run(key.name, func(t *testing.T) {
			t.Setenv("DATA_ENCRYPTION_KEY", key.value)
			out, err := runCheck(t)
			if err == nil || !strings.Contains(out, "encryption key: DATA_ENCRYPTION_KEY") {
				t.Fatalf("err %v output %s", err, out)
			}
			if strings.Contains(out, "postgres: unreachable") || (key.value != "" && strings.Contains(out, key.value)) {
				t.Fatalf("output leaked the key or contacted the database: %s", out)
			}
		})
	}
}

func TestCheckRejectsKeyVersion(t *testing.T) {
	setReadyEnv(t, "postgres://aexva:super-secret-password@127.0.0.1:1/aexva_migrate_test?sslmode=disable", "127.0.0.1:8080")
	for _, version := range []string{"0", "nope"} {
		t.Run(version, func(t *testing.T) {
			t.Setenv("DATA_ENCRYPTION_KEY_VERSION", version)
			out, err := runCheck(t)
			if err == nil || !strings.Contains(out, "encryption key version: DATA_ENCRYPTION_KEY_VERSION must be a positive integer") {
				t.Fatalf("err %v output %s", err, out)
			}
			if !strings.Contains(out, "encryption key: not checked") || strings.Contains(out, "postgres: unreachable") {
				t.Fatalf("output %s", out)
			}
		})
	}
}

func TestCheckRejectsPreviousKey(t *testing.T) {
	setReadyEnv(t, "postgres://aexva:super-secret-password@127.0.0.1:1/aexva_migrate_test?sslmode=disable", "127.0.0.1:8080")
	previous := base64.StdEncoding.EncodeToString(bytesRepeat(9))

	t.Run("missing version", func(t *testing.T) {
		t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", previous)
		t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS_VERSION", "")
		out, err := runCheck(t)
		if err == nil || !strings.Contains(out, "encryption key version: DATA_ENCRYPTION_KEY_PREVIOUS_VERSION is required") {
			t.Fatalf("err %v output %s", err, out)
		}
		if !strings.Contains(out, "encryption key: ok") || strings.Contains(out, "postgres: unreachable") || strings.Contains(out, previous) {
			t.Fatalf("output %s", out)
		}
	})

	t.Run("same version", func(t *testing.T) {
		t.Setenv("DATA_ENCRYPTION_KEY_VERSION", "2")
		t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", previous)
		t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS_VERSION", "2")
		out, err := runCheck(t)
		if err == nil || !strings.Contains(out, "encryption key version: previous encryption key version must differ from the current version") {
			t.Fatalf("err %v output %s", err, out)
		}
		if strings.Contains(out, "postgres: unreachable") {
			t.Fatalf("database was contacted: %s", out)
		}
	})
}

func TestCheckReportsUnreachablePostgres(t *testing.T) {
	setReadyEnv(t, "postgres://aexva:super-secret-password@127.0.0.1:1/aexva_migrate_test?sslmode=disable", "127.0.0.1:8080")

	out, err := runCheck(t)
	if err == nil || !strings.Contains(out, "postgres: unreachable") {
		t.Fatalf("err %v output %s", err, out)
	}
	assertNoSecrets(t, out)
}

func TestCheckRejectsInvalidListenAddressWithoutBinding(t *testing.T) {
	setReadyEnv(t, "postgres://aexva:super-secret-password@127.0.0.1:1/aexva_migrate_test?sslmode=disable", "not-an-address")

	out, err := runCheck(t)
	if err == nil || !strings.Contains(out, "http address: API_HTTP_ADDR is invalid") {
		t.Fatalf("err %v output %s", err, out)
	}
	if strings.Contains(out, "postgres: unreachable") {
		t.Fatalf("database was contacted: %s", out)
	}
}

func TestValidateListenAddrRejectsBadShapes(t *testing.T) {
	rejected := []string{
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:99999",
		"[::1]:0",
		"[::1]:65536",
		"127.0.0.1:http",
		"127.0.0.1:80a",
		"127.0.0.1:-1",
		":8080",
		"127.0.0.1:",
		"[::1]:",
		"[gggg::1]:8080",
		"[::1::2]:8080",
		"::1:8080",
		"127.0.0.1",
		"not-an-address",
		"http://127.0.0.1:8080",
		"[::1",
		"999.1.1.1:8080",
		"!!!:8080",
		"bad..host:8080",
		"-invalid-host:8080",
		"invalid-.example:8080",
		"[::1%bad/zone]:8080",
		"[::1%]:8080",
		"[::1%bad zone]:8080",
	}
	for _, addr := range rejected {
		t.Run(addr, func(t *testing.T) {
			if err := validateListenAddr(addr); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestValidateListenAddrAcceptsUsableShapes(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:1",
		"127.0.0.1:8080",
		"127.0.0.1:65535",
		"localhost:8080",
		"api.example.com:443",
		"my-host:8080",
		"[::1]:8080",
		"[::]:8080",
		"[fe80::1%eth0]:8080",
		"[fe80::1%en0]:8080",
		"[::1%1]:8080",
	} {
		t.Run(addr, func(t *testing.T) {
			if err := validateListenAddr(addr); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func runCheck(t *testing.T) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	err := Run(t.Context(), &buf)
	return buf.String(), err
}

func setReadyEnv(t *testing.T, dsn, addr string) {
	t.Helper()
	t.Setenv("DATABASE_URL", dsn)
	t.Setenv("API_HTTP_ADDR", addr)
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("ACCESS_TTL", "")
	t.Setenv("REFRESH_TTL", "")
	t.Setenv("REFRESH_REUSE_GRACE", "")
	t.Setenv("LOGIN_WINDOW", "")
	t.Setenv("LOGIN_PAIR_LIMIT", "")
	t.Setenv("LOGIN_IP_LIMIT", "")
	t.Setenv("WEB_ORIGINS", "")
	t.Setenv("COOKIE_SECURE", "")
	t.Setenv("DATA_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytesRepeat(7)))
	t.Setenv("DATA_ENCRYPTION_KEY_VERSION", "1")
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", "")
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS_VERSION", "")
}

func bytesRepeat(b byte) []byte {
	return bytes.Repeat([]byte{b}, 32)
}

func assertNoSecrets(t *testing.T, out string) {
	t.Helper()
	for _, secret := range []string{
		"super-secret-password",
		"postgres://",
		base64.StdEncoding.EncodeToString(bytesRepeat(7)),
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("output contains %q", secret)
		}
	}
}

func migrateDatabase(t *testing.T) string {
	t.Helper()
	raw := os.Getenv("DATABASE_URL")
	if raw == "" {
		t.Skip("DATABASE_URL is not set")
	}
	dsn, lease, err := testdb.Recreate(t.Context(), raw, testdb.Migrate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer lease.Unlock()
		_ = lease.Drop(context.Background())
	})
	name, err := testdb.Name(dsn)
	if err != nil || name != testdb.Migrate {
		t.Fatalf("refusing database %q", dsn)
	}
	return dsn
}

func assertEmptyPublicSchema(t *testing.T, dsn string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	var name string
	if err := conn.QueryRow(t.Context(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != testdb.Migrate {
		t.Fatalf("current_database %q", name)
	}
	var relations int
	err = conn.QueryRow(t.Context(), `
		SELECT count(*)
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')`).Scan(&relations)
	if err != nil {
		t.Fatal(err)
	}
	if relations != 0 {
		t.Fatalf("public relations %d", relations)
	}
}
