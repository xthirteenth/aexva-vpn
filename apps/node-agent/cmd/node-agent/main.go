package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/aexva/vpn/apps/node-agent/internal/auth"
	"github.com/aexva/vpn/apps/node-agent/internal/client"
	"github.com/aexva/vpn/apps/node-agent/internal/config"
	"github.com/aexva/vpn/apps/node-agent/internal/executor"
	"github.com/aexva/vpn/apps/node-agent/internal/logging"
	"github.com/aexva/vpn/apps/node-agent/internal/naive"
	"github.com/aexva/vpn/apps/node-agent/internal/runtime"
	"github.com/aexva/vpn/apps/node-agent/internal/state"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "node-agent: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger, err := logging.New(cfg.LogLevel)
	if err != nil {
		return err
	}
	if len(args) > 0 {
		if args[0] != "enroll" {
			return fmt.Errorf("unknown command %q", args[0])
		}
		return enroll(cfg)
	}
	credential, err := auth.Load(cfg.CredentialFile)
	if err != nil {
		return err
	}
	handler, err := commandHandler(cfg)
	if err != nil {
		return err
	}
	store, err := state.Open(cfg.StateFile)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger.Info("agent started", "node_id", cfg.NodeID)
	loop := &runtime.Runtime{
		API:          client.New(cfg.BackendURL, cfg.NodeID, credential.Secret),
		Exec:         handler,
		State:        store,
		NodeID:       cfg.NodeID,
		AgentVersion: cfg.AgentVersion,
		Log:          logger,
	}
	err = loop.Run(ctx, cfg.HeartbeatEvery, cfg.PollEvery)
	logger.Info("agent stopped", "node_id", cfg.NodeID)
	return err
}

func commandHandler(cfg config.Config) (executor.Handler, error) {
	if cfg.NaiveConfig == "" && cfg.CommandKeyFile == "" {
		return executor.Dispatch{}, nil
	}
	if cfg.NaiveConfig == "" || cfg.CommandKeyFile == "" {
		return nil, fmt.Errorf("AGENT_NAIVE_CONFIG and AGENT_COMMAND_KEY_FILE are set together")
	}
	engine, err := naive.Open(cfg.CommandKeyFile, cfg.NaiveConfig)
	if err != nil {
		return nil, err
	}
	return executor.Dispatch{Naive: engine}, nil
}

func enroll(cfg config.Config) error {
	if cfg.EnrollmentToken == "" {
		return fmt.Errorf("AGENT_ENROLLMENT_TOKEN is required")
	}
	response, err := client.New(cfg.BackendURL, cfg.NodeID, "").Enroll(context.Background(), cfg.EnrollmentToken)
	if err != nil {
		return err
	}
	if response.NodeID != cfg.NodeID || response.CredentialID == "" || response.Credential == "" {
		return fmt.Errorf("enrollment response is incomplete")
	}
	return auth.Save(cfg.CredentialFile, auth.Credential{CredentialID: response.CredentialID, Secret: response.Credential})
}
