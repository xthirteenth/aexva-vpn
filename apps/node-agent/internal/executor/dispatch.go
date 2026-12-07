package executor

import (
	"context"
	"strings"
)

const naiveUnconfigured = "naive_unconfigured"

// Dispatch sends NaiveProxy commands to Naive and every other type to Unsupported.
// A nil Naive refuses naive.* without inspecting the machine.
type Dispatch struct {
	Naive Handler
}

func (d Dispatch) Execute(ctx context.Context, command Command) (Result, error) {
	if strings.HasPrefix(command.Type, "naive.") {
		if d.Naive == nil {
			return Result{Outcome: "failed", ErrorCode: naiveUnconfigured}, nil
		}
		return d.Naive.Execute(ctx, command)
	}
	return Unsupported{}.Execute(ctx, command)
}

func (d Dispatch) Reconcile(ctx context.Context, command Command) (Observation, error) {
	if strings.HasPrefix(command.Type, "naive.") {
		if d.Naive == nil {
			return Observation{Status: EffectApplied, Result: Result{Outcome: "failed", ErrorCode: naiveUnconfigured}}, nil
		}
		return d.Naive.Reconcile(ctx, command)
	}
	return Unsupported{}.Reconcile(ctx, command)
}
