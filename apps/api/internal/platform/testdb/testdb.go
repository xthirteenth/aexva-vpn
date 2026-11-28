// Package testdb recreates only the disposable test databases.
// The name is checked before any connection and before DROP or CREATE.
package testdb

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"github.com/jackc/pgx/v5"
)

const (
	Migrate = "aexva_migrate_test"
	Billing = "aexva_billing_test"
	Users   = "aexva_users_test"
)

var allowed = map[string]struct{}{
	Migrate: {},
	Billing: {},
	Users:   {},
}

// Check rejects every name except the three disposable test databases.
func Check(name string) error {
	if _, ok := allowed[name]; !ok {
		return fmt.Errorf("refusing database %q", name)
	}
	return nil
}

// DSN copies raw and sets the path to an allowed test database.
// It does not connect.
func DSN(raw, name string) (string, error) {
	if err := Check(name); err != nil {
		return "", err
	}
	return replacePath(raw, name)
}

// Name returns the database path when it is an allowed test database.
func Name(dsn string) (string, error) {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	name := parsed.Path
	if len(name) > 0 && name[0] == '/' {
		name = name[1:]
	}
	if err := Check(name); err != nil {
		return "", err
	}
	return name, nil
}

// Lease holds the file lock taken by a successful Recreate.
// Drop is available only while that lock is held.
type Lease struct {
	raw    string
	name   string
	unlock func()
}

// Recreate locks the named test database, then drops and creates it.
// The returned lease keeps the lock until Unlock. A refused name never opens
// a connection and does not return a lease.
func Recreate(ctx context.Context, raw, name string) (string, *Lease, error) {
	if err := Check(name); err != nil {
		return "", nil, err
	}
	dsn, err := replacePath(raw, name)
	if err != nil {
		return "", nil, err
	}
	unlock, err := lock(name)
	if err != nil {
		return "", nil, err
	}
	if err := reset(ctx, raw, name); err != nil {
		unlock()
		return "", nil, err
	}
	return dsn, &Lease{raw: raw, name: name, unlock: unlock}, nil
}

// Drop removes the database protected by this lease.
// After Unlock, or without a lease, it returns before opening a connection.
func (l *Lease) Drop(ctx context.Context) error {
	if l == nil || l.unlock == nil {
		return fmt.Errorf("database lock is not held")
	}
	if err := Check(l.name); err != nil {
		return err
	}
	admin, err := replacePath(l.raw, "postgres")
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+l.name+" WITH (FORCE)")
	return err
}

// Unlock releases the file lock. A second call does nothing.
func (l *Lease) Unlock() {
	if l == nil || l.unlock == nil {
		return
	}
	l.unlock()
	l.unlock = nil
}

func reset(ctx context.Context, raw, name string) error {
	admin, err := replacePath(raw, "postgres")
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); err != nil {
		return err
	}
	_, err = conn.Exec(ctx, "CREATE DATABASE "+name)
	return err
}

func replacePath(raw, name string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("DATABASE_URL is not set")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	parsed.Path = "/" + name
	return parsed.String(), nil
}

var lockDirectory = os.TempDir()

func lock(name string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(lockDirectory, name+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}
