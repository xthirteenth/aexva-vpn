package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/admincli"
	"github.com/aexva/vpn/apps/api/internal/agent"
	"github.com/aexva/vpn/apps/api/internal/nodes"
	"github.com/aexva/vpn/apps/api/internal/platform/postgres"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "aexva-admin: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		return (&admincli.App{Stdout: os.Stdout}).Run(context.Background(), args)
	}
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if databaseURL == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	ctx := context.Background()
	pool, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	app := admincli.App{
		Nodes:  nodes.NewService(pool),
		Agent:  agent.NewService(pool),
		Now:    time.Now,
		Stdout: os.Stdout,
	}
	return app.Run(ctx, args)
}
