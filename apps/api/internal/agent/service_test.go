package agent

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
	"github.com/aexva/vpn/apps/api/internal/nodes"
)

func TestEnrollIsSingleUse(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-tyo-1")
	ctx := context.Background()
	issued, err := svc.IssueEnrollment(ctx, nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	first, err := svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: nodeID, Token: issued.Token})
	if err != nil {
		t.Fatal(err)
	}
	if first.Credential == "" || first.Credential == issued.Token || first.NodeID != nodeID {
		t.Fatalf("response %#v", first)
	}
	var hash []byte
	var status string
	var confirmed bool
	if err := requirePool(t).QueryRow(ctx, `SELECT secret_hash, status, confirmed FROM node_credentials WHERE id = $1`, first.CredentialID).Scan(&hash, &status, &confirmed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash, agentcontract.HashSecret(first.Credential)) || status != "active" || confirmed {
		t.Fatalf("stored credential status=%s confirmed=%v", status, confirmed)
	}
	var leaked int
	if err := requirePool(t).QueryRow(ctx, `
		SELECT count(*) FROM (
		    SELECT id::text AS value FROM node_credentials
		    UNION ALL SELECT status FROM node_credentials
		    UNION ALL SELECT node_id::text FROM node_enrollment_tokens
		) rows
		WHERE value LIKE '%' || $1 || '%'
	`, first.Credential).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatal("plaintext credential was stored")
	}
	_, err = svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: nodeID, Token: issued.Token})
	if !errors.Is(err, agentcontract.ErrEnrollmentUsed) {
		t.Fatalf("reuse: %v", err)
	}
}

func TestEnrollMismatchAndExpiry(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-osa-1")
	otherID := newNode(t, "jp-osa-2")
	ctx := context.Background()
	issued, err := svc.IssueEnrollment(ctx, nodeID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: otherID, Token: issued.Token})
	if !errors.Is(err, agentcontract.ErrNodeMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	svc.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	_, err = svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: nodeID, Token: issued.Token})
	if !errors.Is(err, agentcontract.ErrEnrollmentExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestConcurrentEnrollUsesTokenOnce(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-fuk-1")
	ctx := context.Background()
	issued, err := svc.IssueEnrollment(ctx, nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]agentcontract.EnrollmentResponse, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: nodeID, Token: issued.Token})
		}(i)
	}
	wg.Wait()
	var secret string
	used := 0
	for i := range results {
		switch {
		case errs[i] == nil:
			secret = results[i].Credential
		case errors.Is(errs[i], agentcontract.ErrEnrollmentUsed):
			used++
		default:
			t.Fatalf("call %d: %v", i, errs[i])
		}
	}
	if secret == "" || used != 1 {
		t.Fatalf("secret empty=%v used=%d", secret == "", used)
	}
	var count int
	if err := requirePool(t).QueryRow(ctx, `SELECT count(*) FROM node_credentials WHERE node_id = $1`, nodeID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("credentials %d", count)
	}
}

func TestLostEnrollmentResponseIsNotReplayed(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-spk-1")
	ctx := context.Background()
	issued, err := svc.IssueEnrollment(ctx, nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	lost, err := svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: nodeID, Token: issued.Token})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: nodeID, Token: issued.Token})
	if !errors.Is(err, agentcontract.ErrEnrollmentUsed) {
		t.Fatalf("replay: %v", err)
	}
	replacement, err := svc.ReplaceEnrollment(ctx, issued.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if replacement.Token == "" || replacement.Token == lost.Credential || replacement.ID == issued.ID {
		t.Fatal("replacement repeated the lost secret or token")
	}
	var status string
	if err := requirePool(t).QueryRow(ctx, `SELECT status FROM node_credentials WHERE id = $1`, lost.CredentialID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" {
		t.Fatalf("lost credential status %s", status)
	}
	fresh, err := svc.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: nodeID, Token: replacement.Token})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Credential == lost.Credential || fresh.CredentialID == lost.CredentialID {
		t.Fatal("replacement enrollment returned the lost credential")
	}
}

func TestRotationAndRevokedCredential(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-ngo-1")
	ctx := context.Background()
	enrolled := enroll(t, svc, nodeID)
	if _, err := svc.Heartbeat(ctx, enrolled.Credential, beat(nodeID)); err != nil {
		t.Fatal(err)
	}
	rotated, err := svc.BeginRotation(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Heartbeat(ctx, enrolled.Credential, beat(nodeID)); err != nil {
		t.Fatalf("retiring secret: %v", err)
	}
	err = svc.ConfirmCredential(ctx, enrolled.Credential, agentcontract.CredentialConfirmation{NodeID: nodeID, CredentialID: rotated.ID})
	if !errors.Is(err, agentcontract.ErrUnauthenticated) {
		t.Fatalf("old secret confirm: %v", err)
	}
	if err := svc.ConfirmCredential(ctx, rotated.Credential, agentcontract.CredentialConfirmation{NodeID: nodeID, CredentialID: rotated.ID}); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfirmCredential(ctx, rotated.Credential, agentcontract.CredentialConfirmation{NodeID: nodeID, CredentialID: rotated.ID}); err != nil {
		t.Fatalf("repeat confirm: %v", err)
	}
	_, err = svc.Heartbeat(ctx, enrolled.Credential, beat(nodeID))
	if !errors.Is(err, agentcontract.ErrCredentialRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := svc.Heartbeat(ctx, rotated.Credential, beat(nodeID)); err != nil {
		t.Fatalf("new secret: %v", err)
	}
}

func TestHeartbeatDoesNotChangeCatalogStatus(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-kix-1")
	ctx := context.Background()
	enrolled := enroll(t, svc, nodeID)
	beforeAdmin, beforeAvailability, err := svc.CatalogStatus(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	report := beat(nodeID)
	report.Addresses = []string{"203.0.113.10"}
	report.Engines = []agentcontract.EngineReport{{Name: "catalog", Version: "1.2.0"}}
	report.Diagnostics = []agentcontract.Diagnostic{{Code: "load", Message: "steady"}}
	response, err := svc.Heartbeat(ctx, enrolled.Credential, report)
	if err != nil {
		t.Fatal(err)
	}
	if response.NextHeartbeatAfter != agentcontract.HeartbeatInterval || response.ServerTime.IsZero() {
		t.Fatalf("response %#v", response)
	}
	stored, _, err := svc.Report(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AgentVersion != "0.1.0" || stored.ReportedAvailability != agentcontract.ReportedReachable || len(stored.Addresses) != 1 || len(stored.Engines) != 1 || len(stored.Diagnostics) != 1 {
		t.Fatalf("report %#v", stored)
	}
	afterAdmin, afterAvailability, err := svc.CatalogStatus(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if afterAdmin != beforeAdmin || afterAvailability != beforeAvailability || afterAdmin != nodes.AdminEnabled || afterAvailability != nodes.AvailabilityUnknown {
		t.Fatalf("catalog changed %s/%s -> %s/%s", beforeAdmin, beforeAvailability, afterAdmin, afterAvailability)
	}
	report.Diagnostics[0].Message = enrolled.Credential
	if _, err := svc.Heartbeat(ctx, enrolled.Credential, report); !errors.Is(err, agentcontract.ErrValidation) {
		t.Fatalf("secret diagnostic: %v", err)
	}
}

func TestCommandsStayIsolatedAndRecover(t *testing.T) {
	svc := NewService(requirePool(t))
	first := newNode(t, "jp-sdj-1")
	second := newNode(t, "jp-sdj-2")
	ctx := context.Background()
	agentA := enroll(t, svc, first)
	agentB := enroll(t, svc, second)
	command, err := svc.ScheduleCommand(ctx, agentcontract.Command{NodeID: first, Type: "catalog.sync", PublicPayload: []byte("left")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ScheduleCommand(ctx, agentcontract.Command{NodeID: second, Type: "catalog.sync"}); err != nil {
		t.Fatal(err)
	}
	listed, err := svc.ListCommands(ctx, agentA.Credential)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != command.ID || listed[0].State != agentcontract.StatePending {
		t.Fatalf("poll %#v", listed)
	}
	again, err := svc.ListCommands(ctx, agentA.Credential)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 1 || again[0].ID != command.ID || again[0].State != agentcontract.StatePending {
		t.Fatalf("second poll %#v", again)
	}
	events, err := svc.Events(ctx, command.ID, string(agentcontract.EventReceive))
	if err != nil || events != 0 {
		t.Fatalf("poll wrote events: %v %d", err, events)
	}
	state, err := svc.Receive(ctx, agentA.Credential, command.ID)
	if err != nil || state.State != agentcontract.StateDelivered || state.Certainty != agentcontract.CertaintyOpen {
		t.Fatalf("receipt %#v %v", state, err)
	}
	state, err = svc.Receive(ctx, agentA.Credential, command.ID)
	if err != nil || state.State != agentcontract.StateDelivered {
		t.Fatalf("repeat receipt %#v %v", state, err)
	}
	events, err = svc.Events(ctx, command.ID, string(agentcontract.EventReceive))
	if err != nil || events != 1 {
		t.Fatalf("receipt events %d %v", events, err)
	}
	_, err = svc.Receive(ctx, agentB.Credential, command.ID)
	if !errors.Is(err, agentcontract.ErrNodeMismatch) {
		t.Fatalf("foreign receipt: %v", err)
	}
	restarted := NewService(requirePool(t))
	restored, err := restarted.ListCommands(ctx, agentA.Credential)
	if err != nil || len(restored) != 1 || restored[0].ID != command.ID || restored[0].State != agentcontract.StateDelivered {
		t.Fatalf("restart %#v %v", restored, err)
	}
	state, err = restarted.Progress(ctx, agentA.Credential, command.ID)
	if err != nil || state.State != agentcontract.StateRunning {
		t.Fatalf("progress %#v %v", state, err)
	}
	state, err = restarted.Result(ctx, agentA.Credential, agentcontract.CommandResult{CommandID: command.ID, Outcome: "failed", ErrorCode: agentcontract.FailureUnsupportedType})
	if err != nil || state.State != agentcontract.StateFailed || state.Certainty != agentcontract.CertaintyFailed {
		t.Fatalf("result %#v %v", state, err)
	}
	_, err = restarted.Result(ctx, agentA.Credential, agentcontract.CommandResult{CommandID: command.ID, Outcome: "failed", ErrorCode: "other_error"})
	if !errors.Is(err, agentcontract.ErrCommandConflict) {
		t.Fatalf("conflict: %v", err)
	}
	state, err = restarted.Result(ctx, agentA.Credential, agentcontract.CommandResult{CommandID: command.ID, Outcome: "failed", ErrorCode: agentcontract.FailureUnsupportedType})
	if err != nil || state.State != agentcontract.StateFailed {
		t.Fatalf("idempotent result %#v %v", state, err)
	}
	failEvents, err := restarted.Events(ctx, command.ID, string(agentcontract.EventFail))
	if err != nil || failEvents != 1 {
		t.Fatalf("fail events %d %v", failEvents, err)
	}
}

func TestConcurrentReceiptAndResult(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-hij-1")
	ctx := context.Background()
	enrolled := enroll(t, svc, nodeID)
	command, err := svc.ScheduleCommand(ctx, agentcontract.Command{NodeID: nodeID, Type: "catalog.sync"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = svc.Receive(ctx, enrolled.Credential, command.ID)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("receipt %d: %v", i, err)
		}
	}
	events, err := svc.Events(ctx, command.ID, string(agentcontract.EventReceive))
	if err != nil || events != 1 {
		t.Fatalf("concurrent receipt events %d %v", events, err)
	}
	if _, err := svc.Progress(ctx, enrolled.Credential, command.ID); err != nil {
		t.Fatal(err)
	}
	outcomes := []agentcontract.CommandResult{
		{CommandID: command.ID, Outcome: "succeeded", Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{CommandID: command.ID, Outcome: "failed", ErrorCode: agentcontract.FailureUnsupportedType},
	}
	errs = make([]error, 2)
	for i := range outcomes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = svc.Result(ctx, enrolled.Credential, outcomes[i])
		}(i)
	}
	wg.Wait()
	conflicts := 0
	accepted := 0
	for _, err := range errs {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, agentcontract.ErrCommandConflict):
			conflicts++
		default:
			t.Fatalf("result: %v", err)
		}
	}
	if accepted != 1 || conflicts != 1 {
		t.Fatalf("accepted=%d conflicts=%d", accepted, conflicts)
	}
}

func TestDeadlineLeavesExpiredUncertain(t *testing.T) {
	svc := NewService(requirePool(t))
	frozen := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }
	nodeID := newNode(t, "jp-oka-1")
	ctx := context.Background()
	enrolled := enroll(t, svc, nodeID)
	command, err := svc.ScheduleCommand(ctx, agentcontract.Command{NodeID: nodeID, Type: "catalog.sync", Deadline: frozen.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return frozen.Add(2 * time.Minute) }
	listed, err := svc.ListCommands(ctx, enrolled.Credential)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 {
		t.Fatalf("expired command was offered %#v", listed)
	}
	state, err := svc.Receive(ctx, enrolled.Credential, command.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.State != agentcontract.StateExpired || state.Certainty != agentcontract.CertaintyUncertain {
		t.Fatalf("state %#v", state)
	}
	_, err = svc.Result(ctx, enrolled.Credential, agentcontract.CommandResult{CommandID: command.ID, Outcome: "succeeded", Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
	if !errors.Is(err, agentcontract.ErrCommandConflict) {
		t.Fatalf("late success: %v", err)
	}
	events, err := svc.Events(ctx, command.ID, string(agentcontract.EventExpire))
	if err != nil || events != 1 {
		t.Fatalf("expire events %d %v", events, err)
	}
}

func enroll(t *testing.T, svc *Service, nodeID string) agentcontract.EnrollmentResponse {
	t.Helper()
	issued, err := svc.IssueEnrollment(context.Background(), nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	response, err := svc.Enroll(context.Background(), agentcontract.EnrollmentRequest{NodeID: nodeID, Token: issued.Token})
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func beat(nodeID string) agentcontract.HeartbeatRequest {
	return agentcontract.HeartbeatRequest{
		NodeID: nodeID, ObservedAt: time.Now().UTC(), AgentVersion: "0.1.0",
		ReportedAvailability: agentcontract.ReportedReachable,
	}
}
