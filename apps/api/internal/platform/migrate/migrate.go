package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// Run applies Goose commands from a directory on disk.
// An empty migrations directory still opens the database and ensures the Goose
// version table. It does not create product tables.
func Run(ctx context.Context, databaseURL, dir string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: migrate up|down|status")
	}
	command := args[0]

	db, err := openDB(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}

	hasFiles, err := hasDiskMigrations(dir)
	if err != nil {
		return err
	}
	if !hasFiles {
		return emptyVersion(ctx, db, command)
	}

	switch command {
	case "up":
		return goose.UpContext(ctx, db, dir)
	case "down":
		return goose.DownContext(ctx, db, dir)
	case "status":
		return goose.Status(db, dir)
	default:
		return fmt.Errorf("unknown migrate command %q", command)
	}
}

// RunFS applies Goose commands from fsys. dir is a directory inside that
// filesystem; "." is its root. The provider keeps this filesystem to itself.
func RunFS(ctx context.Context, databaseURL string, fsys fs.FS, dir string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: migrate up|down|status")
	}
	if fsys == nil {
		return fmt.Errorf("migrations filesystem is not set")
	}
	command := args[0]
	if dir == "" {
		dir = "."
	}
	target := fsys
	if dir != "." {
		sub, err := fs.Sub(fsys, dir)
		if err != nil {
			return err
		}
		target = sub
	}

	db, err := openDB(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer db.Close()

	hasFiles, err := hasFSMigrations(target)
	if err != nil {
		return err
	}
	if !hasFiles {
		return emptyVersion(ctx, db, command)
	}

	provider, err := goose.NewProvider(goose.DialectPostgres, db, target)
	if err != nil {
		return err
	}
	switch command {
	case "up":
		_, err = provider.Up(ctx)
		return err
	case "down":
		_, err = provider.Down(ctx)
		return err
	case "status":
		return printStatus(ctx, provider)
	default:
		return fmt.Errorf("unknown migrate command %q", command)
	}
}

func openDB(ctx context.Context, databaseURL string) (*sql.DB, error) {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	pingCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return db, nil
}

func emptyVersion(ctx context.Context, db *sql.DB, command string) error {
	switch command {
	case "up", "down", "status":
		version, err := goose.EnsureDBVersionContext(ctx, db)
		if err != nil {
			return fmt.Errorf("ensure goose version: %w", err)
		}
		fmt.Printf("goose: no migration files, version %d\n", version)
		return nil
	default:
		return fmt.Errorf("unknown migrate command %q", command)
	}
}

func printStatus(ctx context.Context, provider *goose.Provider) error {
	rows, err := provider.Status(ctx)
	if err != nil {
		return err
	}
	version, err := provider.GetDBVersion(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("goose: database version %d\n", version)
	for _, row := range rows {
		name := ""
		if row.Source != nil {
			name = row.Source.Path
		}
		fmt.Printf("%s %s\n", row.State, name)
	}
	return nil
}

func hasDiskMigrations(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("migrations directory %s: %w", dir, err)
		}
		return false, fmt.Errorf("read migrations: %w", err)
	}
	return migrationEntries(entries), nil
}

func hasFSMigrations(fsys fs.FS) (bool, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("migrations directory .: %w", err)
		}
		return false, fmt.Errorf("read migrations: %w", err)
	}
	return migrationEntries(entries), nil
}

func migrationEntries(entries []fs.DirEntry) bool {
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if len(name) > 4 && (name[len(name)-4:] == ".sql" || name[len(name)-3:] == ".go") {
			return true
		}
	}
	return false
}
