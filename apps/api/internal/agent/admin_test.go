package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
)

func TestAdminReadsStaySealedAndUnchanged(t *testing.T) {
	svc := NewService(requirePool(t))
	ctx := context.Background()
	nodeID := newNode(t, "jp-adm-read")
	status, err := svc.CredentialStatus(ctx, nodeID)
	if err != nil || status != CredentialNone {
		t.Fatalf("status %q err %v", status, err)
	}
	if _, err := svc.CommandHistory(ctx, nodeID, 0); !errors.Is(err, agentcontract.ErrValidation) {
		t.Fatal(err)
	}
	command, err := svc.ScheduleNaiveRevoke(ctx, nodeID, "alice", 1, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var events int
	var updated time.Time
	var state string
	if err := requirePool(t).QueryRow(ctx, `
		SELECT state, updated_at, (SELECT count(*) FROM node_command_events WHERE command_id = node_commands.id)
		  FROM node_commands WHERE id = $1
	`, command.ID).Scan(&state, &updated, &events); err != nil {
		t.Fatal(err)
	}
	first, err := svc.CommandHistory(ctx, nodeID, 20)
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.CommandHistory(ctx, nodeID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 || first[0].ID != command.ID || first[0].Type != naiveRevoke || first[0].State != "pending" {
		t.Fatalf("history %#v", first)
	}
	if first[0].ErrorCode != "" || first[0].Digest != "" || !first[0].UpdatedAt.Equal(second[0].UpdatedAt) {
		t.Fatal("history changed or exposed a result")
	}
	var againState string
	var againUpdated time.Time
	var againEvents int
	if err := requirePool(t).QueryRow(ctx, `
		SELECT state, updated_at, (SELECT count(*) FROM node_command_events WHERE command_id = node_commands.id)
		  FROM node_commands WHERE id = $1
	`, command.ID).Scan(&againState, &againUpdated, &againEvents); err != nil {
		t.Fatal(err)
	}
	if againState != state || !againUpdated.Equal(updated) || againEvents != events {
		t.Fatal("reading the history wrote the command")
	}
}
