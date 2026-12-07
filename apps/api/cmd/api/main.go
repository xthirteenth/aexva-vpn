package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agent"
	"github.com/aexva/vpn/apps/api/internal/payments"
	"github.com/aexva/vpn/apps/api/internal/platform/config"
	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
	"github.com/aexva/vpn/apps/api/internal/platform/httpserver"
	applog "github.com/aexva/vpn/apps/api/internal/platform/log"
	"github.com/aexva/vpn/apps/api/internal/platform/migrate"
	"github.com/aexva/vpn/apps/api/internal/platform/postgres"
	"github.com/aexva/vpn/apps/api/internal/subscriptions"
	"github.com/aexva/vpn/apps/api/internal/tariffs"
	"github.com/aexva/vpn/apps/api/internal/users"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "api: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger, err := applog.New(cfg.LogLevel)
	if err != nil {
		return err
	}

	if len(os.Args) > 1 {
		if os.Args[1] != "migrate" {
			return fmt.Errorf("unknown command %q", os.Args[1])
		}
		return migrate.Run(context.Background(), cfg.DatabaseURL, "migrations", os.Args[2:])
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := postgres.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	keys, err := crypto.FromEnv()
	if err != nil {
		return err
	}
	auth := users.NewService(users.NewStore(pool), logger, users.Options{
		Keys:           keys,
		AccessTTL:      cfg.AccessTTL,
		RefreshTTL:     cfg.RefreshTTL,
		ReuseGrace:     cfg.RefreshReuseGrace,
		PairLimit:      cfg.LoginPairLimit,
		IPLimit:        cfg.LoginIPLimit,
		LimitWindow:    cfg.LoginWindow,
		AllowedOrigins: originSet(cfg.WebOrigins),
		CookieSecure:   cfg.CookieSecure,
	})
	tariffService := tariffs.NewService(pool)
	subscriptionService := subscriptions.NewService(pool)
	catalog := tariffs.NewHandler(tariffService)
	account := subscriptions.NewHandler(subscriptionService, auth.AuthenticateAccess)
	agentAPI := agent.NewHandler(agent.NewService(pool))
	orders := payments.NewHandler(
		payments.NewService(pool, users.NewStore(pool), tariffService, subscriptionService),
		auth.AuthenticateAccess,
	)
	srv := httpserver.New(cfg.HTTPAddr, pool, logger, func(mux *http.ServeMux) {
		users.NewHandler(auth, cfg.CookieSecure).Mount(mux)
		catalog.Mount(mux)
		account.Mount(mux)
		orders.Mount(mux)
		agentAPI.Mount(mux)
	})
	errCh := make(chan error, 1)
	go func() {
		logger.Info("http server listening", "addr", cfg.HTTPAddr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown requested")
	case err := <-errCh:
		if err != nil {
			return err
		}
		return nil
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	err = <-errCh
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	logger.Info("shutdown complete")
	return nil
}

func originSet(origins []string) map[string]struct{} {
	set := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		set[origin] = struct{}{}
	}
	return set
}
