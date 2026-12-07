// Package runtime is the agent loop. It reports local status and command
// results. It does not decide subscriptions, leases, or node administration.
package runtime

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"github.com/aexva/vpn/apps/node-agent/internal/client"
	"github.com/aexva/vpn/apps/node-agent/internal/executor"
	"github.com/aexva/vpn/apps/node-agent/internal/state"
)

const (
	maxBackoff           = 5 * time.Minute
	maxClockAhead        = 30 * time.Second
	maxServerSkew        = 30 * time.Second
	defaultShutdownGrace = 5 * time.Second
	codeConflict         = "command_conflict"
	codeInvalid          = "invalid_transition"
)

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// errAbandoned means Execute ignored cancellation until the shutdown grace elapsed.
	// The caller must not touch the journal on behalf of that call.
	errAbandoned = errors.New("executor did not stop")
	// errStopped means Run has detached the journal. The caller must not use it.
	errStopped = errors.New("runtime stopped")
	// errInvalidCommand means the poll body is not usable. The text is a code.
	errInvalidCommand = errors.New("invalid_command")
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
	API           API
	Exec          executor.Handler
	State         *state.Store
	NodeID        string
	AgentVersion  string
	Log           *slog.Logger
	Now           func() time.Time
	ShutdownGrace time.Duration

	clockMu sync.Mutex
	lastAt  time.Time
	offset  time.Duration

	lifeMu   sync.Mutex
	idle     *sync.Cond
	closed   bool
	inflight int
}

// Run reports heartbeats and commands on independent loops until ctx is cancelled.
// It returns only after every goroutine that may use the journal has left it.
// Heartbeat, polling, and Execute may ignore cancellation. Execute keeps running
// without a Runtime or Store reference. A blocked heartbeat or poll is released
// from the journal after ShutdownGrace and cannot touch it once it resumes.
func (r *Runtime) Run(ctx context.Context, heartbeatEvery, pollEvery time.Duration) error {
	r.lifeMu.Lock()
	if r.idle == nil {
		r.idle = sync.NewCond(&r.lifeMu)
	}
	r.lifeMu.Unlock()
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		r.heartbeatLoop(ctx, heartbeatEvery)
	}()
	go func() {
		defer group.Done()
		r.commandLoop(ctx, pollEvery)
	}()
	<-ctx.Done()
	stopped := make(chan struct{})
	go func() {
		group.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
		return nil
	case <-time.After(r.grace() + time.Second):
		r.seal()
		return errAbandoned
	}
}

func (r *Runtime) heartbeatLoop(ctx context.Context, fallback time.Duration) {
	delay := time.Duration(0)
	failures := 0
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		resp, err := r.Heartbeat(ctx)
		if ctx.Err() != nil || errors.Is(err, errStopped) || r.isClosed() {
			return
		}
		if err != nil {
			failures++
			delay = backoff(failures, fallback)
			r.logError("heartbeat", "err", err.Error())
		} else {
			failures = 0
			r.noteServer(resp.ServerTime)
			delay = fallback
			if resp.NextHeartbeatAfter > 0 {
				delay = time.Duration(resp.NextHeartbeatAfter) * time.Second
			}
		}
		timer.Reset(delay)
	}
}

func (r *Runtime) commandLoop(ctx context.Context, fallback time.Duration) {
	delay := time.Duration(0)
	failures := 0
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		err := r.Poll(ctx)
		if ctx.Err() != nil || errors.Is(err, errStopped) || r.isClosed() {
			return
		}
		if err != nil {
			failures++
			delay = backoff(failures, fallback)
			r.logError("commands", "err", err.Error())
		} else {
			failures = 0
			delay = fallback
		}
		timer.Reset(delay)
	}
}

// Heartbeat tells the backend this process is up. The timestamp moves forward
// even when the local clock does not, and stops short of the allowed skew.
func (r *Runtime) Heartbeat(ctx context.Context) (client.HeartbeatResponse, error) {
	if err := ctx.Err(); err != nil {
		return client.HeartbeatResponse{}, err
	}
	if r.isClosed() {
		return client.HeartbeatResponse{}, errStopped
	}
	observed, ok := r.observe()
	if !ok {
		return client.HeartbeatResponse{}, errors.New("local clock is stuck")
	}
	api := r.API
	resp, err := api.Heartbeat(ctx, client.Heartbeat{
		NodeID:               r.NodeID,
		ObservedAt:           observed,
		AgentVersion:         r.AgentVersion,
		ReportedAvailability: r.availability(ctx),
	})
	if err != nil {
		return resp, err
	}
	if r.isClosed() {
		return resp, errStopped
	}
	r.noteServer(resp.ServerTime)
	return resp, nil
}

// Poll offers each open command again without treating the poll as a receipt.
func (r *Runtime) Poll(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.isClosed() {
		return errStopped
	}
	api := r.API
	commands, err := api.Commands(ctx)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || r.isClosed() {
		return errStopped
	}
	var first error
	open := make(map[string]struct{}, len(commands))
	for _, command := range commands {
		open[command.ID] = struct{}{}
		if err := r.reconcile(ctx, command); err != nil {
			r.logError("command", "id", command.ID, "err", err.Error())
			if first == nil {
				first = err
			}
			if errors.Is(err, errStopped) {
				return err
			}
		}
	}
	if err := r.prune(open); err != nil {
		r.logError("state", "err", err.Error())
		if errors.Is(err, errStopped) {
			return err
		}
	}
	return first
}

func (r *Runtime) reconcile(ctx context.Context, command client.Command) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validCommand(command, r.NodeID) {
		r.logError("command rejected", "id", command.ID, "node_id", command.NodeID)
		return nil
	}
	record, _, err := r.lookup(command.ID)
	if err != nil {
		return err
	}
	record.ID = command.ID
	switch record.Phase {
	case state.PhaseConflict, state.PhaseClosed:
		return nil
	case state.PhaseUncertain, state.PhaseRunning:
		return r.recover(ctx, command, record)
	case state.PhaseResult, state.PhaseDone:
		if record.Outcome == "" {
			return nil
		}
		return r.finish(ctx, record)
	}
	if terminalState(command.State) || r.deadlinePassed(command) {
		return r.close(record, state.PhaseClosed)
	}
	switch command.State {
	case "pending", "delivered":
		// Progress has not been accepted, so Execute has not run.
		return r.begin(ctx, command, record)
	case "running":
		// The effect may already exist. Inspect it; do not execute blindly.
		return r.recover(ctx, command, record)
	default:
		return r.close(record, state.PhaseClosed)
	}
}

func (r *Runtime) begin(ctx context.Context, command client.Command, record state.Record) error {
	if r.isClosed() {
		return errStopped
	}
	api := r.API
	receipt, err := api.Receipt(ctx, command.ID)
	if r.isClosed() {
		return errStopped
	}
	if err != nil {
		return r.stopOnConflict(err, record)
	}
	if terminalState(receipt.State) {
		return r.close(record, state.PhaseClosed)
	}
	if receipt.State != "delivered" && receipt.State != "running" {
		return errors.New("receipt was not accepted")
	}
	progress, err := api.Progress(ctx, command.ID)
	if r.isClosed() {
		return errStopped
	}
	if err != nil {
		return r.stopOnConflict(err, record)
	}
	if terminalState(progress.State) {
		return r.close(record, state.PhaseClosed)
	}
	if progress.State != "running" {
		return errors.New("progress was not accepted")
	}
	return r.executeSaved(ctx, command, record)
}

func (r *Runtime) recover(ctx context.Context, command client.Command, record state.Record) error {
	if terminalState(command.State) {
		return r.close(record, state.PhaseClosed)
	}
	request, err := execCommand(command)
	if err != nil {
		return r.persistAndSend(ctx, record, executor.Result{Outcome: "failed", ErrorCode: "invalid_command"})
	}
	handler := r.Exec
	obs, err := handler.Reconcile(ctx, request)
	if err != nil {
		return err
	}
	if r.isClosed() {
		return errStopped
	}
	switch obs.Status {
	case executor.EffectApplied:
		if obs.Result.Outcome != "succeeded" && obs.Result.Outcome != "failed" {
			return r.markUncertain(record)
		}
		return r.persistAndSend(ctx, record, obs.Result)
	case executor.EffectAbsent:
		return r.executeSaved(ctx, command, record)
	default:
		return r.markUncertain(record)
	}
}

func (r *Runtime) executeSaved(ctx context.Context, command client.Command, record state.Record) error {
	record.Phase = state.PhaseRunning
	record.Outcome = ""
	record.ErrorCode = ""
	record.Digest = ""
	record.UpdatedAt = r.now()
	if err := r.put(record); err != nil && !errors.Is(err, state.ErrCommitted) {
		return err
	}
	result, err := r.execute(ctx, command)
	if err != nil {
		return err
	}
	if r.isClosed() {
		return errStopped
	}
	return r.persistAndSend(ctx, record, result)
}

func (r *Runtime) execute(ctx context.Context, command client.Command) (executor.Result, error) {
	handler := r.Exec
	request, err := execCommand(command)
	if err != nil {
		return executor.Result{Outcome: "failed", ErrorCode: "invalid_command"}, nil
	}
	done := make(chan executor.Result, 1)
	failed := make(chan error, 1)
	go func() {
		result, err := handler.Execute(ctx, request)
		if err != nil {
			failed <- err
			return
		}
		done <- result
	}()
	select {
	case result := <-done:
		return result, nil
	case err := <-failed:
		return executor.Result{}, err
	case <-ctx.Done():
		select {
		case result := <-done:
			return result, nil
		case err := <-failed:
			return executor.Result{}, err
		case <-time.After(r.grace()):
			return executor.Result{}, errAbandoned
		}
	}
}

func (r *Runtime) persistAndSend(ctx context.Context, record state.Record, result executor.Result) error {
	record.Phase = state.PhaseResult
	record.Outcome = result.Outcome
	record.ErrorCode = result.ErrorCode
	record.Digest = result.Digest
	record.UpdatedAt = r.now()
	if err := r.put(record); err != nil && !errors.Is(err, state.ErrCommitted) {
		return err
	}
	return r.finish(ctx, record)
}

func (r *Runtime) finish(ctx context.Context, record state.Record) error {
	if r.isClosed() {
		return errStopped
	}
	api := r.API
	resp, err := api.Result(ctx, record.ID, client.Result{
		Outcome:   record.Outcome,
		ErrorCode: record.ErrorCode,
		Digest:    record.Digest,
	})
	if r.isClosed() {
		return errStopped
	}
	if err != nil {
		if code(err) == codeConflict || code(err) == codeInvalid {
			record.Phase = state.PhaseConflict
			record.UpdatedAt = r.now()
			return r.put(record)
		}
		return err
	}
	phase, accept := acceptedResult(record, resp)
	if !accept {
		return errors.New("result was not accepted")
	}
	if record.Phase == phase {
		return nil
	}
	record.Phase = phase
	record.UpdatedAt = r.now()
	return r.put(record)
}

func acceptedResult(record state.Record, resp client.CommandState) (string, bool) {
	if resp.ID != "" && resp.ID != record.ID {
		return "", false
	}
	switch resp.State {
	case "succeeded":
		if record.Outcome != "succeeded" {
			return state.PhaseConflict, true
		}
		if resp.Certainty != "succeeded" {
			return "", false
		}
		return state.PhaseDone, true
	case "failed":
		if record.Outcome != "failed" {
			return state.PhaseConflict, true
		}
		if resp.Certainty != "failed" {
			return "", false
		}
		return state.PhaseDone, true
	case "expired":
		if resp.Certainty != "uncertain" {
			return state.PhaseConflict, true
		}
		return state.PhaseClosed, true
	case "cancelled":
		if resp.Certainty != "withdrawn" {
			return state.PhaseConflict, true
		}
		return state.PhaseClosed, true
	default:
		return "", false
	}
}

func (r *Runtime) markUncertain(record state.Record) error {
	if record.Phase == state.PhaseUncertain {
		return nil
	}
	record.Phase = state.PhaseUncertain
	record.UpdatedAt = r.now()
	r.logError("command outcome uncertain", "id", record.ID)
	return r.put(record)
}

func (r *Runtime) stopOnConflict(err error, record state.Record) error {
	switch code(err) {
	case codeConflict:
		return r.close(record, state.PhaseConflict)
	case codeInvalid:
		return r.close(record, state.PhaseClosed)
	default:
		return err
	}
}

func (r *Runtime) close(record state.Record, phase string) error {
	if record.Phase == phase {
		return nil
	}
	record.Phase = phase
	record.UpdatedAt = r.now()
	return r.put(record)
}

func (r *Runtime) availability(ctx context.Context) string {
	if probe, ok := r.Exec.(executor.Reachable); ok && probe.Reachable(ctx) {
		return "reachable"
	}
	return "unreachable"
}

func (r *Runtime) observe() (string, bool) {
	r.clockMu.Lock()
	defer r.clockMu.Unlock()
	local := r.baseNow().Add(r.offset)
	if r.lastAt.After(local.Add(maxClockAhead)) {
		r.lastAt = time.Time{}
	}
	candidate := local
	if !candidate.After(r.lastAt) {
		candidate = r.lastAt.Add(time.Second)
	}
	if candidate.Sub(local) > maxClockAhead {
		return "", false
	}
	r.lastAt = candidate
	return candidate.Format(time.RFC3339Nano), true
}

func (r *Runtime) noteServer(raw string) {
	if raw == "" || r.isClosed() {
		return
	}
	server, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return
	}
	offset := server.Sub(r.baseNow())
	if offset > maxServerSkew || offset < -maxServerSkew {
		return
	}
	r.clockMu.Lock()
	r.offset = offset
	r.clockMu.Unlock()
}

func (r *Runtime) deadlinePassed(command client.Command) bool {
	deadline, err := time.Parse(time.RFC3339Nano, command.Deadline)
	if err != nil {
		return true
	}
	local := r.baseNow()
	corrected := local.Add(r.clockOffset())
	return !deadline.After(local) || !deadline.After(corrected)
}

func (r *Runtime) baseNow() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runtime) now() time.Time {
	return r.baseNow().Add(r.clockOffset())
}

func (r *Runtime) clockOffset() time.Duration {
	r.clockMu.Lock()
	defer r.clockMu.Unlock()
	return r.offset
}

func (r *Runtime) put(record state.Record) error {
	store, ok := r.acquire()
	if !ok {
		return errStopped
	}
	defer r.release()
	return store.Put(record)
}

func (r *Runtime) lookup(id string) (state.Record, bool, error) {
	store, ok := r.acquire()
	if !ok {
		return state.Record{}, false, errStopped
	}
	defer r.release()
	record, found := store.Get(id)
	return record, found, nil
}

func (r *Runtime) prune(open map[string]struct{}) error {
	store, ok := r.acquire()
	if !ok {
		return errStopped
	}
	defer r.release()
	return store.Prune(open, state.MaxHistory)
}

func (r *Runtime) acquire() (*state.Store, bool) {
	r.lifeMu.Lock()
	defer r.lifeMu.Unlock()
	if r.closed || r.State == nil {
		return nil, false
	}
	r.inflight++
	return r.State, true
}

func (r *Runtime) release() {
	r.lifeMu.Lock()
	defer r.lifeMu.Unlock()
	if r.inflight > 0 {
		r.inflight--
	}
	if r.inflight == 0 && r.idle != nil {
		r.idle.Broadcast()
	}
}

func (r *Runtime) seal() {
	r.lifeMu.Lock()
	defer r.lifeMu.Unlock()
	if r.idle == nil {
		r.idle = sync.NewCond(&r.lifeMu)
	}
	r.closed = true
	for r.inflight > 0 {
		r.idle.Wait()
	}
}

func (r *Runtime) isClosed() bool {
	r.lifeMu.Lock()
	defer r.lifeMu.Unlock()
	return r.closed
}

func (r *Runtime) grace() time.Duration {
	if r.ShutdownGrace > 0 {
		return r.ShutdownGrace
	}
	return defaultShutdownGrace
}

func (r *Runtime) logError(msg string, args ...any) {
	if r.Log != nil {
		r.Log.Error(msg, args...)
	}
}

func execCommand(command client.Command) (executor.Command, error) {
	deadline, _ := time.Parse(time.RFC3339Nano, command.Deadline)
	out := executor.Command{
		ID:       command.ID,
		NodeID:   command.NodeID,
		Type:     command.Type,
		Deadline: deadline,
		State:    command.State,
	}
	if command.PublicPayload != "" {
		payload, err := base64.StdEncoding.DecodeString(command.PublicPayload)
		if err != nil || len(payload) > 64<<10 {
			return executor.Command{}, errInvalidCommand
		}
		out.PublicPayload = payload
	}
	if command.Secret != nil {
		nonce, err := base64.StdEncoding.DecodeString(command.Secret.Nonce)
		if err != nil || len(nonce) != 12 {
			return executor.Command{}, errInvalidCommand
		}
		ciphertext, err := base64.StdEncoding.DecodeString(command.Secret.Ciphertext)
		if err != nil || len(ciphertext) == 0 || len(ciphertext) > 64<<10 {
			return executor.Command{}, errInvalidCommand
		}
		if command.Secret.KEKVersion < 1 {
			return executor.Command{}, errInvalidCommand
		}
		out.Secret = &executor.Secret{Nonce: nonce, Ciphertext: ciphertext, KEKVersion: command.Secret.KEKVersion}
	}
	return out, nil
}

func validCommand(command client.Command, nodeID string) bool {
	return uuidPattern.MatchString(command.ID) && uuidPattern.MatchString(command.NodeID) && command.NodeID == nodeID && command.Type != ""
}

func terminalState(value string) bool {
	switch value {
	case "succeeded", "failed", "expired", "cancelled":
		return true
	default:
		return false
	}
}

func code(err error) string {
	var apiErr *client.Error
	if errors.As(err, &apiErr) {
		return apiErr.Code
	}
	return ""
}

func backoff(failures int, base time.Duration) time.Duration {
	if failures < 1 {
		failures = 1
	}
	delay := base
	for i := 1; i < failures && i < 8; i++ {
		delay *= 2
	}
	if delay > maxBackoff {
		return maxBackoff
	}
	return delay
}
