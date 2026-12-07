// Package executor runs a command on this machine.
// Unsupported reports that no protocol executor is installed.
// A protocol executor is optional and is selected by Dispatch.
package executor

import (
	"context"
	"time"
)

const UnsupportedType = "unsupported_type"

// EffectStatus is what an inspection of the node established.
// EffectUnknown is not a successful observation.
type EffectStatus string

const (
	EffectUnknown EffectStatus = "unknown"
	EffectAbsent  EffectStatus = "absent"
	EffectApplied EffectStatus = "applied"
)

// Secret is ciphertext. The executor decrypts it. The journal does not store it.
type Secret struct {
	Nonce      []byte
	Ciphertext []byte
	KEKVersion int
}

// Command is the local view of one backend command.
// PublicPayload and Secret stay in memory for this call. They are not part of
// the state journal.
type Command struct {
	ID            string
	NodeID        string
	Type          string
	Deadline      time.Time
	State         string
	PublicPayload []byte
	Secret        *Secret
}

// Result is what the agent will report.
type Result struct {
	Outcome   string
	ErrorCode string
	Digest    string
}

// Observation is the outcome of looking at the node.
// Status Applied is valid only together with the result that was actually seen.
// Status Absent is valid only after this executor inspected the node and showed
// that the effect is not present. It is the only status that allows Execute.
// Status Unknown means the inspection could not decide. Embedding Unsupported
// yields Unknown and does not authorize another Execute.
type Observation struct {
	Status EffectStatus
	Result Result
}

// Handler applies a command and can inspect the machine after an ambiguous crash.
// Execute is not a promise of exactly-once.
type Handler interface {
	Execute(ctx context.Context, command Command) (Result, error)
	Reconcile(ctx context.Context, command Command) (Observation, error)
}

// Reachable reports whether this machine can serve VPN traffic.
type Reachable interface {
	Reachable(ctx context.Context) bool
}

// Unsupported refuses every type. It does not change the machine.
type Unsupported struct{}

func (Unsupported) Execute(context.Context, Command) (Result, error) {
	return Result{Outcome: "failed", ErrorCode: UnsupportedType}, nil
}

// Reconcile reports EffectUnknown. This handler cannot see the machine, so it
// must not authorize Execute. A concrete executor returns EffectAbsent only
// after its own inspection.
func (Unsupported) Reconcile(context.Context, Command) (Observation, error) {
	return Observation{Status: EffectUnknown}, nil
}

func (Unsupported) Reachable(context.Context) bool { return false }
