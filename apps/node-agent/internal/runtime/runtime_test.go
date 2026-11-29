package runtime

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/node-agent/internal/client"
	"github.com/aexva/vpn/apps/node-agent/internal/executor"
	"github.com/aexva/vpn/apps/node-agent/internal/state"
)

type fakeAPI struct {
	commands []client.Command
	results  []client.Result
}

func (f *fakeAPI) Heartbeat(context.Context, client.Heartbeat) (client.HeartbeatResponse, error) {
	return client.HeartbeatResponse{NextHeartbeatAfter: 30}, nil
}

func (f *fakeAPI) Commands(context.Context) ([]client.Command, error) {
	return f.commands, nil
}

func (f *fakeAPI) Receipt(context.Context, string) (client.CommandState, error) {
	return client.CommandState{State: "delivered"}, nil
}

func (f *fakeAPI) Progress(context.Context, string) (client.CommandState, error) {
	return client.CommandState{State: "running"}, nil
}

func (f *fakeAPI) Result(_ context.Context, _ string, result client.Result) (client.CommandState, error) {
	f.results = append(f.results, result)
	return client.CommandState{State: "failed", Certainty: "failed"}, nil
}

func TestPollReportsUnsupportedOnceAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{commands: []client.Command{{
		ID: "33333333-3333-4333-8333-333333333333", Type: "wireguard.install", State: "pending",
	}}}
	loop := &Runtime{
		API: api, Exec: executor.Unsupported{}, State: store, NodeID: "11111111-1111-4111-8111-111111111111",
		AgentVersion: "0.1.0", Now: func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) },
	}
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.results) != 1 || api.results[0].ErrorCode != executor.UnsupportedType {
		t.Fatalf("result %#v", api.results)
	}
	restarted, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	loop.State = restarted
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.results) != 2 || api.results[1].ErrorCode != api.results[0].ErrorCode {
		t.Fatalf("restart sent a different result %#v", api.results)
	}
}
