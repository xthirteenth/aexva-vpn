package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/node-agent/internal/client"
	"github.com/aexva/vpn/apps/node-agent/internal/executor"
	"github.com/aexva/vpn/apps/node-agent/internal/state"
)

const (
	nodeID    = "11111111-1111-4111-8111-111111111111"
	commandID = "33333333-3333-4333-8333-333333333333"
	digest    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestRestartFromRunningReconcilesWithoutExecute(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	seed(t, path, state.Record{ID: commandID, Phase: state.PhaseRunning})
	exec := &script{applied: "applied", result: failedResult()}
	api := newAPI(t, path)
	api.commands[0].State = "running"
	if err := poll(t, path, api, exec); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 || exec.recons() != 1 {
		t.Fatalf("execute=%d reconcile=%d", exec.execs(), exec.recons())
	}
	if len(api.sent()) != 1 || api.sent()[0].result.ErrorCode != executor.UnsupportedType {
		t.Fatalf("result %#v", api.sent())
	}
}

func TestResultIsDurableBeforeHTTP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.onResult = func() {
		body, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(body), `"phase": "result"`) || !strings.Contains(string(body), digest) {
			t.Errorf("journal before HTTP: %v %s", err, body)
		}
	}
	if err := poll(t, path, api, exec); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 1 {
		t.Fatalf("execute=%d", exec.execs())
	}
}

func TestLostResultResponseDoesNotExecuteAgain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.failResults = 1
	loop := newLoop(t, path, api, exec)
	if err := loop.Poll(context.Background()); err == nil {
		t.Fatal("lost response was treated as success")
	}
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertResentOnce(t, api, exec)
}

func TestRestartResendsSavedResultWithoutExecute(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.failResults = 1
	loop := newLoop(t, path, api, exec)
	if err := loop.Poll(context.Background()); err == nil {
		t.Fatal("lost response was treated as success")
	}
	if err := loop.State.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := &script{result: failedResult()}
	if err := poll(t, path, api, restarted); err != nil {
		t.Fatal(err)
	}
	sent := api.sent()
	if exec.execs() != 1 || restarted.execs() != 0 || len(sent) != 2 || sent[0].id != sent[1].id || sent[0].result != sent[1].result {
		t.Fatalf("execute=%d restarted=%d %#v", exec.execs(), restarted.execs(), sent)
	}
}

func TestExpiredCommandIsNotExecuted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.commands[0].State = "expired"
	loop := newLoop(t, path, api, exec)
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 || len(api.sent()) != 0 {
		t.Fatalf("execute=%d results=%d", exec.execs(), len(api.sent()))
	}
	record, ok := loop.State.Get(commandID)
	if !ok || record.Phase != state.PhaseClosed {
		t.Fatalf("record %#v", record)
	}
}

func TestCancelledReceiptIsNotExecuted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	receiptExec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.receipt = client.CommandState{State: "cancelled"}
	if err := poll(t, path, api, receiptExec); err != nil {
		t.Fatal(err)
	}
	if receiptExec.execs() != 0 {
		t.Fatalf("receipt execute=%d", receiptExec.execs())
	}
	api.receipt = client.CommandState{State: "delivered"}
	api.progress = client.CommandState{State: "cancelled"}
	exec := &script{result: failedResult()}
	path = filepath.Join(dir, "progress.json")
	api.statePath = path
	if err := poll(t, path, api, exec); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 || len(api.sent()) != 0 {
		t.Fatalf("execute=%d results=%d", exec.execs(), len(api.sent()))
	}
}

func TestConflictDoesNotExecuteAgain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.resultErr = &client.Error{Code: "command_conflict"}
	loop := newLoop(t, path, api, exec)
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 1 || len(api.sent()) != 1 {
		t.Fatalf("execute=%d results=%d", exec.execs(), len(api.sent()))
	}
	record, _ := loop.State.Get(commandID)
	if record.Phase != state.PhaseConflict {
		t.Fatalf("phase %s", record.Phase)
	}
}

func TestMissingJournalDoesNotExecuteRunningCommand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{hidden: true, result: failedResult()}
	api := newAPI(t, path)
	api.commands[0].State = "running"
	loop := newLoop(t, path, api, exec)
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 || exec.recons() != 1 || len(api.sent()) != 0 {
		t.Fatalf("execute=%d reconcile=%d results=%d", exec.execs(), exec.recons(), len(api.sent()))
	}
	record, ok := loop.State.Get(commandID)
	if !ok || record.Phase != state.PhaseUncertain {
		t.Fatalf("record %#v", record)
	}
}

func TestAmbiguousCrashReconcilesFromObservedState(t *testing.T) {
	t.Run("known", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "state.json")
		exec := &script{crash: true, result: failedResult()}
		api := newAPI(t, path)
		loop := newLoop(t, path, api, exec)
		if err := loop.Poll(context.Background()); err == nil {
			t.Fatal("crash was ignored")
		}
		if exec.execs() != 1 || exec.external() != "applied" || len(api.sent()) != 0 {
			t.Fatalf("execute=%d external=%s results=%d", exec.execs(), exec.external(), len(api.sent()))
		}
		if err := loop.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if exec.execs() != 1 || exec.recons() != 1 || len(api.sent()) != 1 {
			t.Fatalf("execute=%d reconcile=%d results=%d", exec.execs(), exec.recons(), len(api.sent()))
		}
	})
	t.Run("unknown", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "state.json")
		exec := &script{crash: true, hidden: true, result: failedResult()}
		api := newAPI(t, path)
		loop := newLoop(t, path, api, exec)
		if err := loop.Poll(context.Background()); err == nil {
			t.Fatal("crash was ignored")
		}
		if err := loop.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if exec.execs() != 1 || len(api.sent()) != 0 {
			t.Fatalf("execute=%d results=%d", exec.execs(), len(api.sent()))
		}
		record, _ := loop.State.Get(commandID)
		if record.Phase != state.PhaseUncertain {
			t.Fatalf("phase %s", record.Phase)
		}
	})
}

func TestProcessStopsWhenContextIsCancelled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{block: make(chan struct{}), result: failedResult()}
	api := newAPI(t, path)
	loop := newLoop(t, path, api, exec)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		if err := loop.Run(ctx, time.Hour, time.Hour); err != nil {
			t.Errorf("run: %v", err)
		}
		close(done)
	}()
	waitUntil(t, func() bool { return exec.execs() >= 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("process did not stop")
	}
	if exec.execs() != 1 {
		t.Fatalf("execute=%d", exec.execs())
	}
}

func TestHeartbeatMovesDuringLongCommand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{block: make(chan struct{}), reachable: true, result: failedResult()}
	api := newAPI(t, path)
	api.nextAfter = 1
	loop := newLoop(t, path, api, exec)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = loop.Run(ctx, time.Hour, time.Hour)
		close(done)
	}()
	waitUntil(t, func() bool { return len(api.beats()) >= 2 && exec.execs() >= 1 })
	beats := api.beats()
	if beats[0].at == beats[1].at {
		t.Fatalf("repeated observed_at %s", beats[0].at)
	}
	if beats[0].availability != "reachable" {
		t.Fatalf("availability %s", beats[0].availability)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop timed out")
	}
}

func TestObservedAtDoesNotStayOnAStuckClock(t *testing.T) {
	loop := &Runtime{Now: func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) }}
	api := &fakeAPI{}
	loop.API = api
	loop.Exec = executor.Unsupported{}
	var first, second string
	for i := 0; i < 31; i++ {
		if _, err := loop.Heartbeat(context.Background()); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = api.beats()[0].at
		}
		if i == 1 {
			second = api.beats()[1].at
		}
	}
	if first == second || second != "2026-11-29T12:00:01Z" {
		t.Fatalf("timestamps %s %s", first, second)
	}
	if _, err := loop.Heartbeat(context.Background()); err == nil {
		t.Fatal("clock ran more than 30s ahead")
	}
}

func TestDeadlineAndForeignNodeAreNotExecuted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.commands[0].Deadline = "2026-11-29T11:00:00Z"
	loop := newLoop(t, path, api, exec)
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	api.commands[0].ID = "44444444-4444-4444-8444-444444444444"
	api.commands[0].Deadline = "2026-11-29T12:02:00Z"
	api.commands[0].NodeID = "22222222-2222-4222-8222-222222222222"
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 {
		t.Fatalf("execute=%d", exec.execs())
	}
}

func TestMissingJournalPendingAndDeliveredStartOnce(t *testing.T) {
	for _, backendState := range []string{"pending", "delivered"} {
		t.Run(backendState, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "state.json")
			exec := &script{result: failedResult()}
			api := newAPI(t, path)
			api.commands[0].State = backendState
			if err := poll(t, path, api, exec); err != nil {
				t.Fatal(err)
			}
			if exec.execs() != 1 || exec.recons() != 0 {
				t.Fatalf("execute=%d reconcile=%d", exec.execs(), exec.recons())
			}
			if exec.saw.ID != commandID || exec.saw.Type != "catalog.sync" || exec.saw.State != backendState {
				t.Fatalf("command passed to executor: %#v", exec.saw)
			}
		})
	}
}

func TestUncertainIsRecheckedWithoutExecute(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{hidden: true, applied: "applied", result: failedResult()}
	api := newAPI(t, path)
	api.commands[0].State = "running"
	loop := newLoop(t, path, api, exec)
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	record, _ := loop.State.Get(commandID)
	if record.Phase != state.PhaseUncertain || exec.execs() != 0 || exec.recons() != 1 {
		t.Fatalf("phase=%s execute=%d reconcile=%d", record.Phase, exec.execs(), exec.recons())
	}
	exec.mu.Lock()
	exec.hidden = false
	exec.mu.Unlock()
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 || exec.recons() != 2 || len(api.sent()) != 1 {
		t.Fatalf("execute=%d reconcile=%d results=%d", exec.execs(), exec.recons(), len(api.sent()))
	}
	exec.mu.Lock()
	exec.hidden = true
	exec.applied = ""
	exec.mu.Unlock()
	fresh := filepath.Join(dir, "unknown.json")
	unknownExec := &script{hidden: true, result: failedResult()}
	unknownAPI := newAPI(t, fresh)
	unknownAPI.commands[0].State = "running"
	unknownLoop := newLoop(t, fresh, unknownAPI, unknownExec)
	if err := unknownLoop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := unknownLoop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if unknownExec.execs() != 0 || unknownExec.recons() != 2 {
		t.Fatalf("unknown execute=%d reconcile=%d", unknownExec.execs(), unknownExec.recons())
	}
}

func TestReconcileDistinguishesAppliedAndAbsent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "applied.json")
	applied := &script{applied: "applied", result: failedResult()}
	api := newAPI(t, path)
	api.commands[0].State = "running"
	if err := poll(t, path, api, applied); err != nil {
		t.Fatal(err)
	}
	if applied.execs() != 0 || len(api.sent()) != 1 || api.sent()[0].result.ErrorCode != executor.UnsupportedType {
		t.Fatalf("applied execute=%d %#v", applied.execs(), api.sent())
	}
	absentPath := filepath.Join(dir, "absent.json")
	absent := &script{result: failedResult()}
	absentAPI := newAPI(t, absentPath)
	absentAPI.commands[0].State = "running"
	if err := poll(t, absentPath, absentAPI, absent); err != nil {
		t.Fatal(err)
	}
	if absent.execs() != 1 || absent.recons() != 1 {
		t.Fatalf("absent execute=%d reconcile=%d", absent.execs(), absent.recons())
	}
}

func TestResultBodyDecidesTheLocalPhase(t *testing.T) {
	dir := t.TempDir()
	expired := client.CommandState{ID: commandID, State: "expired", Certainty: "uncertain"}
	mismatch := client.CommandState{ID: commandID, State: "succeeded", Certainty: "succeeded"}
	accepted := client.CommandState{ID: commandID, State: "failed", Certainty: "failed"}
	empty := client.CommandState{ID: commandID, State: "failed"}
	unknownState := client.CommandState{ID: commandID, State: "running", Certainty: "open"}
	blank := client.CommandState{ID: commandID}
	foreign := client.CommandState{ID: "44444444-4444-4444-8444-444444444444", State: "failed", Certainty: "failed"}
	cancelled := client.CommandState{ID: commandID, State: "cancelled", Certainty: "withdrawn"}
	cancelledBad := client.CommandState{ID: commandID, State: "cancelled", Certainty: "uncertain"}
	badCertainty := client.CommandState{ID: commandID, State: "failed", Certainty: "succeeded"}
	expiredBad := client.CommandState{ID: commandID, State: "expired", Certainty: "succeeded"}
	for _, tc := range []struct {
		name  string
		body  client.CommandState
		phase string
	}{
		{name: "expired", body: expired, phase: state.PhaseClosed},
		{name: "contradiction", body: mismatch, phase: state.PhaseConflict},
		{name: "accepted", body: accepted, phase: state.PhaseDone},
		{name: "missing certainty", body: empty, phase: state.PhaseResult},
		{name: "unknown state", body: unknownState, phase: state.PhaseResult},
		{name: "empty body", body: blank, phase: state.PhaseResult},
		{name: "foreign id", body: foreign, phase: state.PhaseResult},
		{name: "cancelled", body: cancelled, phase: state.PhaseClosed},
		{name: "cancelled certainty", body: cancelledBad, phase: state.PhaseConflict},
		{name: "contradictory certainty", body: badCertainty, phase: state.PhaseResult},
		{name: "expired certainty", body: expiredBad, phase: state.PhaseConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".json")
			exec := &script{result: failedResult()}
			api := newAPI(t, path)
			api.resultBody = &tc.body
			loop := newLoop(t, path, api, exec)
			err := loop.Poll(context.Background())
			if tc.phase == state.PhaseResult && err == nil {
				t.Fatal("incomplete result was accepted")
			}
			if tc.phase != state.PhaseResult && err != nil {
				t.Fatal(err)
			}
			if err := loop.Poll(context.Background()); tc.phase != state.PhaseResult && err != nil {
				t.Fatal(err)
			}
			record, _ := loop.State.Get(commandID)
			if record.Phase != tc.phase || exec.execs() != 1 {
				t.Fatalf("phase=%s execute=%d results=%d", record.Phase, exec.execs(), len(api.sent()))
			}
			if tc.phase != state.PhaseDone && record.Phase == state.PhaseDone {
				t.Fatalf("incorrect result became done: %s", tc.name)
			}
		})
	}
}

func TestHungExecutorDoesNotBlockShutdown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	hold := make(chan struct{})
	exec := &script{ignore: true, hold: hold, result: failedResult()}
	api := newAPI(t, path)
	loop := newLoop(t, path, api, exec)
	loop.ShutdownGrace = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx, time.Hour, time.Hour) }()
	waitUntil(t, func() bool { return exec.execs() >= 1 })
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown waited on the executor")
	}
	if _, ok := loop.State.Get("missing"); ok {
		t.Fatal("lookup failed")
	}
	before := journal(t, path)
	if !strings.Contains(before, `"phase": "running"`) {
		t.Fatalf("intent was not saved: %s", before)
	}
	if err := loop.State.Close(); err != nil {
		t.Fatal(err)
	}
	close(hold)
	waitUntil(t, func() bool { return exec.finished() >= 1 })
	time.Sleep(50 * time.Millisecond)
	if got := journal(t, path); got != before {
		t.Fatalf("journal changed after stop:\n%s", got)
	}
}

func TestHungHeartbeatDoesNotTouchStoreAfterRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	hold := make(chan struct{})
	api := newAPI(t, path)
	api.commands = nil
	api.holdHeartbeat = hold
	loop := newLoop(t, path, api, &script{result: failedResult()})
	loop.ShutdownGrace = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx, time.Hour, time.Hour) }()
	waitUntil(t, func() bool { return api.heartbeatCalls() >= 1 })
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, errAbandoned) {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown waited on heartbeat")
	}
	before := journal(t, path)
	if err := loop.State.Close(); err != nil {
		t.Fatal(err)
	}
	close(hold)
	waitUntil(t, func() bool { return api.heartbeatDone() >= 1 })
	time.Sleep(50 * time.Millisecond)
	if got := journal(t, path); got != before {
		t.Fatalf("journal changed after stop: %s", got)
	}
}

func TestHungPollDoesNotTouchStoreAfterRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	hold := make(chan struct{})
	api := newAPI(t, path)
	api.holdCommands = hold
	loop := newLoop(t, path, api, &script{result: failedResult()})
	loop.ShutdownGrace = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx, time.Hour, time.Hour) }()
	waitUntil(t, func() bool { return api.pollCalls() >= 1 })
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, errAbandoned) {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown waited on polling")
	}
	before := journal(t, path)
	if err := loop.State.Close(); err != nil {
		t.Fatal(err)
	}
	close(hold)
	waitUntil(t, func() bool { return api.pollDone() >= 1 })
	time.Sleep(50 * time.Millisecond)
	if got := journal(t, path); got != before || api.receiptCalls() != 0 {
		t.Fatalf("poll resumed: receipts=%d journal=%s", api.receiptCalls(), got)
	}
}

func TestServerTimeDoesNotExtendDeadline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.serverTime = "2026-11-29T11:59:40Z"
	loop := newLoop(t, path, api, exec)
	if _, err := loop.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	api.commands[0].Deadline = "2026-11-29T11:59:50Z"
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 {
		t.Fatal("server lag extended the deadline")
	}
	api.serverTime = "2026-11-29T12:00:20Z"
	if _, err := loop.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	api.commands[0].ID = "44444444-4444-4444-8444-444444444444"
	api.commands[0].Deadline = "2026-11-29T12:00:10Z"
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 {
		t.Fatal("deadline stayed open after the server clock passed it")
	}
}

func TestLargeServerOffsetIsIgnored(t *testing.T) {
	dir := t.TempDir()
	positivePath := filepath.Join(dir, "positive.json")
	positiveExec := &script{result: failedResult()}
	positiveAPI := newAPI(t, positivePath)
	positiveAPI.serverTime = "2026-11-30T12:00:00Z"
	positive := newLoop(t, positivePath, positiveAPI, positiveExec)
	if _, err := positive.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := positive.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	beats := positiveAPI.beats()
	if len(beats) < 2 || beats[0].at != "2026-11-29T12:00:00Z" || beats[1].at != "2026-11-29T12:00:01Z" {
		t.Fatalf("positive observed %#v", beats)
	}
	if err := positive.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if positiveExec.execs() != 1 {
		t.Fatal("large positive offset closed a live deadline")
	}

	negativePath := filepath.Join(dir, "negative.json")
	negativeAPI := newAPI(t, negativePath)
	negativeAPI.serverTime = "2026-11-28T12:00:00Z"
	negative := newLoop(t, negativePath, negativeAPI, &script{result: failedResult()})
	if _, err := negative.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := negative.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	beats = negativeAPI.beats()
	if len(beats) < 2 || beats[1].at != "2026-11-29T12:00:01Z" {
		t.Fatalf("negative observed %#v", beats)
	}

	aheadPath := filepath.Join(dir, "ahead.json")
	aheadExec := &script{result: failedResult()}
	aheadAPI := newAPI(t, aheadPath)
	aheadAPI.serverTime = "2026-11-29T12:00:30Z"
	aheadAPI.commands[0].Deadline = "2026-11-29T12:00:10Z"
	ahead := newLoop(t, aheadPath, aheadAPI, aheadExec)
	if _, err := ahead.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := ahead.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if aheadExec.execs() != 0 {
		t.Fatal("30s offset was ignored")
	}

	beyondPath := filepath.Join(dir, "beyond.json")
	beyondExec := &script{result: failedResult()}
	beyondAPI := newAPI(t, beyondPath)
	beyondAPI.serverTime = "2026-11-29T12:00:31Z"
	beyondAPI.commands[0].Deadline = "2026-11-29T12:00:10Z"
	beyond := newLoop(t, beyondPath, beyondAPI, beyondExec)
	if _, err := beyond.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := beyond.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if beyondExec.execs() != 1 {
		t.Fatal("offset past 30s closed a live deadline")
	}
}

func TestUnsupportedReconcileDoesNotExecute(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	api := newAPI(t, path)
	api.commands[0].State = "running"
	var embedded struct{ executor.Unsupported }
	loop := newLoop(t, path, api, embedded)
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	record, _ := loop.State.Get(commandID)
	if record.Phase != state.PhaseUncertain || len(api.sent()) != 0 {
		t.Fatalf("phase=%s results=%d", record.Phase, len(api.sent()))
	}
}

func failedResult() executor.Result {
	return executor.Result{Outcome: "failed", ErrorCode: executor.UnsupportedType, Digest: digest}
}

func assertResentOnce(t *testing.T, api *fakeAPI, exec *script) {
	t.Helper()
	sent := api.sent()
	if exec.execs() != 1 || len(sent) != 2 {
		t.Fatalf("execute=%d results=%d", exec.execs(), len(sent))
	}
	if sent[0].id != commandID || sent[1].id != commandID || sent[0].result != sent[1].result {
		t.Fatalf("resent payload %#v", sent)
	}
}

func poll(t *testing.T, path string, api *fakeAPI, exec *script) error {
	t.Helper()
	return newLoop(t, path, api, exec).Poll(context.Background())
}

func newLoop(t *testing.T, path string, api *fakeAPI, exec executor.Handler) *Runtime {
	t.Helper()
	return &Runtime{
		API: api, Exec: exec, State: openStore(t, path), NodeID: nodeID, AgentVersion: "0.1.0",
		Now: func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) },
	}
}

func seed(t *testing.T, path string, record state.Record) {
	t.Helper()
	store := openStore(t, path)
	if err := store.Put(record); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func openStore(t *testing.T, path string) *state.Store {
	t.Helper()
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func journal(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func waitUntil(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting")
}

type sentResult struct {
	id     string
	result client.Result
}

type seenBeat struct {
	at           string
	availability string
}

type fakeAPI struct {
	mu             sync.Mutex
	commands       []client.Command
	results        []sentResult
	beatsSeen      []seenBeat
	receipt        client.CommandState
	progress       client.CommandState
	resultErr      error
	resultBody     *client.CommandState
	failResults    int
	nextAfter      int
	serverTime     string
	statePath      string
	onResult       func()
	holdHeartbeat  chan struct{}
	holdCommands   chan struct{}
	heartbeats     int
	heartbeatsDone int
	polls          int
	pollsDone      int
	receipts       int
}

func newAPI(t *testing.T, path string) *fakeAPI {
	t.Helper()
	return &fakeAPI{
		statePath: path,
		nextAfter: 30,
		receipt:   client.CommandState{ID: commandID, State: "delivered"},
		progress:  client.CommandState{ID: commandID, State: "running"},
		commands: []client.Command{{
			ID: commandID, NodeID: nodeID, Type: "catalog.sync",
			Deadline: "2026-11-29T12:02:00Z", State: "pending",
		}},
	}
}

func (f *fakeAPI) Heartbeat(_ context.Context, report client.Heartbeat) (client.HeartbeatResponse, error) {
	f.mu.Lock()
	f.beatsSeen = append(f.beatsSeen, seenBeat{at: report.ObservedAt, availability: report.ReportedAvailability})
	f.heartbeats++
	next := f.nextAfter
	server := f.serverTime
	hold := f.holdHeartbeat
	f.mu.Unlock()
	if hold != nil {
		<-hold
	}
	f.mu.Lock()
	f.heartbeatsDone++
	f.mu.Unlock()
	return client.HeartbeatResponse{ServerTime: server, NextHeartbeatAfter: next}, nil
}

func (f *fakeAPI) Commands(context.Context) ([]client.Command, error) {
	f.mu.Lock()
	f.polls++
	commands := f.commands
	hold := f.holdCommands
	f.mu.Unlock()
	if hold != nil {
		<-hold
	}
	f.mu.Lock()
	f.pollsDone++
	f.mu.Unlock()
	return commands, nil
}

func (f *fakeAPI) Receipt(context.Context, string) (client.CommandState, error) {
	f.mu.Lock()
	f.receipts++
	receipt := f.receipt
	f.mu.Unlock()
	return receipt, nil
}

func (f *fakeAPI) Progress(context.Context, string) (client.CommandState, error) {
	return f.progress, nil
}

func (f *fakeAPI) Result(_ context.Context, id string, result client.Result) (client.CommandState, error) {
	if f.onResult != nil {
		f.onResult()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results = append(f.results, sentResult{id: id, result: result})
	if f.failResults > 0 {
		f.failResults--
		return client.CommandState{}, errors.New("response lost")
	}
	if f.resultErr != nil {
		return client.CommandState{}, f.resultErr
	}
	if f.resultBody != nil {
		return *f.resultBody, nil
	}
	return client.CommandState{ID: id, State: "failed", Certainty: "failed"}, nil
}

func (f *fakeAPI) sent() []sentResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sentResult, len(f.results))
	copy(out, f.results)
	return out
}

func (f *fakeAPI) heartbeatCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heartbeats
}

func (f *fakeAPI) heartbeatDone() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heartbeatsDone
}

func (f *fakeAPI) pollCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
}

func (f *fakeAPI) pollDone() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pollsDone
}

func (f *fakeAPI) receiptCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.receipts
}

func (f *fakeAPI) beats() []seenBeat {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]seenBeat, len(f.beatsSeen))
	copy(out, f.beatsSeen)
	return out
}

type script struct {
	mu         sync.Mutex
	execCount  int
	reconCount int
	applied    string
	crash      bool
	hidden     bool
	ignore     bool
	reachable  bool
	block      chan struct{}
	hold       chan struct{}
	result     executor.Result
	saw        executor.Command
	doneCount  int
}

func (s *script) Execute(ctx context.Context, command executor.Command) (executor.Result, error) {
	s.mu.Lock()
	s.execCount++
	s.applied = "applied"
	s.saw = command
	crash := s.crash
	block := s.block
	hold := s.hold
	ignore := s.ignore
	result := s.result
	s.mu.Unlock()
	if ignore {
		if hold != nil {
			<-hold
		}
		s.mu.Lock()
		s.doneCount++
		s.mu.Unlock()
		return result, nil
	}
	if block != nil {
		select {
		case <-ctx.Done():
			return executor.Result{}, ctx.Err()
		case <-block:
		}
	}
	if crash {
		return executor.Result{}, errors.New("crashed after effect")
	}
	return result, nil
}

func (s *script) Reconcile(_ context.Context, command executor.Command) (executor.Observation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconCount++
	s.saw = command
	if s.hidden || command.ID == "" || command.Type == "" {
		return executor.Observation{Status: executor.EffectUnknown}, nil
	}
	if s.applied == "applied" {
		return executor.Observation{Status: executor.EffectApplied, Result: s.result}, nil
	}
	return executor.Observation{Status: executor.EffectAbsent}, nil
}

func (s *script) Reachable(context.Context) bool { return s.reachable }

func (s *script) finished() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doneCount
}

func (s *script) execs() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execCount
}

func (s *script) recons() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reconCount
}

func (s *script) external() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applied
}
