// Package runtime is the agent loop. It reports local status and command
// results. It does not decide subscriptions, leases, or node administration.
package runtime

import (
	"context"
	"log/slog"
	"time"

	"github.com/aexva/vpn/apps/node-agent/internal/client"
	"github.com/aexva/vpn/apps/node-agent/internal/executor"
	"github.com/aexva/vpn/apps/node-agent/internal/state"
)

// API is the outbound contract the loop needs. Tests supply a fake.
type API interface {
	Heartbeat(ctx context.Context, beat client.Heartbeat) (client.HeartbeatResponse, error)
	Commands(ctx context.Context) ([]client.Command, error)
	Receipt(ctx context.Context, commandID string) (client.CommandState, error)
	Progress(ctx context.Context, commandID string) (client.CommandState, error)
	Result(ctx context.Context, commandID string, result client.Result) (client.CommandState, error)
}

// Runtime polls and reports until the process context is cancelled.
type Runtime struct {
	API          API
	Exec         executor.Handler
	State        *state.Store
	NodeID       string
	AgentVersion string
	Log          *slog.Logger
	Now          func() time.Time
}

// Run sends a heartbeat on one interval and polls commands on another.
func (r *Runtime) Run(ctx context.Context, heartbeatEvery, pollEvery time.Duration) error {
	if err := r.Heartbeat(ctx); err != nil && ctx.Err() == nil {
		r.logError("heartbeat", "err", err.Error())
	}
	if err := r.Poll(ctx); err != nil && ctx.Err() == nil {
		r.logError("commands", "err", err.Error())
	}
	heartbeats := time.NewTicker(heartbeatEvery)
	polls := time.NewTicker(pollEvery)
	defer heartbeats.Stop()
	defer polls.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-heartbeats.C:
			if err := r.Heartbeat(ctx); err != nil && ctx.Err() == nil {
				r.logError("heartbeat", "err", err.Error())
			}
		case <-polls.C:
			if err := r.Poll(ctx); err != nil && ctx.Err() == nil {
				r.logError("commands", "err", err.Error())
			}
		}
	}
}

// Heartbeat tells the backend this process is up. Reachability of a VPN
// listener is unreachable until an executor has one to report.
func (r *Runtime) Heartbeat(ctx context.Context) error {
	_, err := r.API.Heartbeat(ctx, client.Heartbeat{
		NodeID:               r.NodeID,
		ObservedAt:           r.now().UTC().Format(time.RFC3339),
		AgentVersion:         r.AgentVersion,
		ReportedAvailability: "unreachable",
	})
	return err
}

// Poll offers each open command again without treating the poll as a receipt.
func (r *Runtime) Poll(ctx context.Context) error {
	commands, err := r.API.Commands(ctx)
	if err != nil {
		return err
	}
	for _, command := range commands {
		if err := r.reconcile(ctx, command); err != nil {
			r.logError("command", "id", command.ID, "err", err.Error())
		}
	}
	return nil
}

func (r *Runtime) reconcile(ctx context.Context, command client.Command) error {
	record, _ := r.State.Get(command.ID)
	record.ID = command.ID
	if record.Phase == state.PhaseDone {
		_, err := r.API.Result(ctx, command.ID, client.Result{Outcome: record.Outcome, ErrorCode: record.ErrorCode, Digest: record.Digest})
		return err
	}
	if record.Phase == "" {
		if _, err := r.API.Receipt(ctx, command.ID); err != nil {
			return err
		}
		record.Phase = state.PhaseDelivered
		if err := r.State.Put(record); err != nil {
			return err
		}
	}
	if record.Phase == state.PhaseDelivered {
		if _, err := r.API.Progress(ctx, command.ID); err != nil {
			return err
		}
		record.Phase = state.PhaseRunning
		if err := r.State.Put(record); err != nil {
			return err
		}
	}
	result, err := r.Exec.Execute(ctx, executor.Command{ID: command.ID, Type: command.Type})
	if err != nil {
		return err
	}
	if _, err := r.API.Result(ctx, command.ID, client.Result{Outcome: result.Outcome, ErrorCode: result.ErrorCode, Digest: result.Digest}); err != nil {
		return err
	}
	record.Phase = state.PhaseDone
	record.Outcome = result.Outcome
	record.ErrorCode = result.ErrorCode
	record.Digest = result.Digest
	return r.State.Put(record)
}

func (r *Runtime) logError(msg string, args ...any) {
	if r.Log != nil {
		r.Log.Error(msg, args...)
	}
}

func (r *Runtime) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}
