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

// Run applies Goose commands. An empty migrations directory still opens the
// database and ensures the Goose version table. It does not create product tables.
func Run(ctx context.Context, databaseURL, dir string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: migrate up|down|status")
	}
	command := args[0]

	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}

	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}

	hasFiles, err := hasMigrationFiles(dir)
	if err != nil {
		return err
	}

	if !hasFiles {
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

func hasMigrationFiles(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("migrations directory %s: %w", dir, err)
		}
		return false, fmt.Errorf("read migrations: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if len(name) > 4 && (name[len(name)-4:] == ".sql" || name[len(name)-3:] == ".go") {
			return true, nil
		}
	}
	return false, nil
}
