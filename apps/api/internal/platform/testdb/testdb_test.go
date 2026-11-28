package testdb

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAllowedNames(t *testing.T) {
	raw := "postgres://aexva:aexva@127.0.0.1:1/aexva?sslmode=disable"
	for _, name := range []string{Migrate, Billing, Users} {
		if err := Check(name); err != nil {
			t.Fatalf("check %s: %v", name, err)
		}
		dsn, err := DSN(raw, name)
		if err != nil {
			t.Fatalf("dsn %s: %v", name, err)
		}
		got, err := Name(dsn)
		if err != nil {
			t.Fatalf("name %s: %v", name, err)
		}
		if got != name || strings.Contains(dsn, "/aexva?") || strings.Contains(dsn, "/aexva_auth_test") {
			t.Fatalf("dsn %s -> %s (%s)", name, dsn, got)
		}
	}
}

func TestTemplateRewritesOnlyToAllowed(t *testing.T) {
	raw := os.Getenv("DATABASE_URL")
	if raw == "" {
		t.Skip("DATABASE_URL is not set")
	}
	for _, name := range []string{Migrate, Billing, Users} {
		dsn, err := DSN(raw, name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Name(dsn)
		if err != nil || got != name {
			t.Fatalf("template %s -> %s (%v)", name, dsn, err)
		}
		t.Logf("dsn %s", dsn)
	}
	for _, name := range []string{"aexva", "aexva_auth_test", "postgres"} {
		if _, err := DSN(raw, name); err == nil {
			t.Fatalf("template allowed %s", name)
		}
	}
}

func TestRefusedNamesDoNotConnect(t *testing.T) {
	raw := "postgres://aexva:aexva@127.0.0.1:1/aexva?sslmode=disable"
	for _, name := range []string{"aexva", "aexva_auth_test", "postgres", "other_db", "", "aexva_users_test ", "AEXVA_USERS_TEST"} {
		if err := Check(name); err == nil || !strings.Contains(err.Error(), "refusing database") {
			t.Fatalf("check %q: %v", name, err)
		}
		if _, err := DSN(raw, name); err == nil || !strings.Contains(err.Error(), "refusing database") {
			t.Fatalf("dsn %q: %v", name, err)
		}
		_, _, err := Recreate(context.Background(), raw, name)
		if err == nil || !strings.Contains(err.Error(), "refusing database") {
			t.Fatalf("recreate %q: %v", name, err)
		}
		if strings.Contains(err.Error(), "connect") || strings.Contains(err.Error(), "dial") {
			t.Fatalf("recreate %q connected: %v", name, err)
		}
	}
}

func TestRecreateErrorsReleaseLock(t *testing.T) {
	isolateLocks(t)
	for _, name := range []string{Migrate, Billing, Users} {
		_, lease, err := Recreate(context.Background(), "", name)
		if err == nil || lease != nil {
			t.Fatalf("empty url %s returned a lease", name)
		}
		release := mustLock(t, name)
		release()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, lease, err = Recreate(ctx, "postgres://aexva:aexva@127.0.0.1:1/ignored?sslmode=disable", name)
		cancel()
		if err == nil || lease != nil || strings.Contains(err.Error(), "refusing database") {
			t.Fatalf("unreachable %s: lease=%v err=%v", name, lease != nil, err)
		}
		release = mustLock(t, name)
		release()
	}
}

func TestDropRequiresHeldLease(t *testing.T) {
	isolateLocks(t)
	raw := "postgres://aexva:aexva@127.0.0.1:1/ignored?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := (*Lease)(nil).Drop(ctx); err == nil || !strings.Contains(err.Error(), "database lock is not held") {
		t.Fatalf("nil lease: %v", err)
	}
	unlock, err := lock(Users)
	if err != nil {
		t.Fatal(err)
	}
	lease := &Lease{raw: raw, name: "aexva", unlock: unlock}
	err = lease.Drop(ctx)
	if err == nil || !strings.Contains(err.Error(), "refusing database") || strings.Contains(err.Error(), "dial") {
		lease.Unlock()
		t.Fatalf("forbidden drop: %v", err)
	}
	lease.name = Users
	err = lease.Drop(ctx)
	if err == nil || strings.Contains(err.Error(), "database lock is not held") {
		lease.Unlock()
		t.Fatalf("held lease did not attempt drop: %v", err)
	}
	lease.Unlock()
	err = lease.Drop(ctx)
	if err == nil || !strings.Contains(err.Error(), "database lock is not held") || strings.Contains(err.Error(), "dial") {
		t.Fatalf("drop after unlock: %v", err)
	}
	lease.Unlock()
	release := mustLock(t, Users)
	release()
}

func TestCleanupUnlocksWhenDropFails(t *testing.T) {
	isolateLocks(t)
	raw := "postgres://aexva:aexva@127.0.0.1:1/ignored?sslmode=disable"
	unlock, err := lock(Migrate)
	if err != nil {
		t.Fatal(err)
	}
	lease := &Lease{raw: raw, name: Migrate, unlock: unlock}
	if unlock, err := tryLock(Migrate); err == nil {
		unlock()
		t.Fatal("lock was not held before cleanup")
	}
	func() {
		defer lease.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := lease.Drop(ctx); err == nil {
			t.Fatal("drop reached a database")
		}
	}()
	release := mustLock(t, Migrate)
	release()
}

func isolateLocks(t *testing.T) {
	t.Helper()
	previous := lockDirectory
	lockDirectory = t.TempDir()
	t.Cleanup(func() { lockDirectory = previous })
}

func mustLock(t *testing.T, name string) func() {
	t.Helper()
	unlock, err := tryLock(name)
	if err != nil {
		t.Fatalf("lock %s: %v", name, err)
	}
	return unlock
}

func tryLock(name string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(lockDirectory, name+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, err
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}
