// Package executor runs a command on this machine.
// The only implementation here reports that no protocol executor is installed.
package executor

import "context"

const UnsupportedType = "unsupported_type"

// Command is the local view of work. It carries no backend business rules.
type Command struct {
	ID   string
	Type string
}

// Result is what the agent will report. Handlers must be safe to run again
// after a restart, because an expired command does not prove the effect is absent.
type Result struct {
	Outcome   string
	ErrorCode string
	Digest    string
}

// Handler executes one command type.
type Handler interface {
	Execute(ctx context.Context, command Command) (Result, error)
}

// Unsupported refuses every type. A protocol package can replace it later.
type Unsupported struct{}

func (Unsupported) Execute(context.Context, Command) (Result, error) {
	return Result{Outcome: "failed", ErrorCode: UnsupportedType}, nil
}
