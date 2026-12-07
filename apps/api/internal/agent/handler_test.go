package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
)

func TestAgentHTTP(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-hrm-1")
	otherID := newNode(t, "jp-hrm-2")
	ctx := context.Background()
	issued, err := svc.IssueEnrollment(ctx, nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewHandler(svc).Mount(mux)

	enrollReq := request(t, http.MethodPost, "/agent/v1/enroll", issued.Token, map[string]string{"node_id": nodeID})
	enrollRec := httptest.NewRecorder()
	mux.ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusOK {
		t.Fatalf("enroll %d %s", enrollRec.Code, enrollRec.Body.String())
	}
	var enrolled struct {
		NodeID       string `json:"node_id"`
		CredentialID string `json:"credential_id"`
		Credential   string `json:"credential"`
	}
	if err := json.Unmarshal(enrollRec.Body.Bytes(), &enrolled); err != nil {
		t.Fatal(err)
	}
	reuse := httptest.NewRecorder()
	mux.ServeHTTP(reuse, request(t, http.MethodPost, "/agent/v1/enroll", issued.Token, map[string]string{"node_id": nodeID}))
	if reuse.Code != http.StatusConflict || !bytes.Contains(reuse.Body.Bytes(), []byte(`"enrollment_used"`)) {
		t.Fatalf("reuse %d %s", reuse.Code, reuse.Body.String())
	}
	if bytes.Contains(reuse.Body.Bytes(), []byte(enrolled.Credential)) {
		t.Fatal("reused enrollment returned the secret")
	}

	beatReq := request(t, http.MethodPost, "/agent/v1/heartbeat", enrolled.Credential, map[string]any{
		"node_id": nodeID, "observed_at": time.Now().UTC().Format(time.RFC3339Nano),
		"agent_version": "0.1.0", "reported_availability": "reachable",
	})
	beatRec := httptest.NewRecorder()
	mux.ServeHTTP(beatRec, beatReq)
	if beatRec.Code != http.StatusOK || !bytes.Contains(beatRec.Body.Bytes(), []byte(`"server_time"`)) {
		t.Fatalf("heartbeat %d %s", beatRec.Code, beatRec.Body.String())
	}
	admin, availability, err := svc.CatalogStatus(ctx, nodeID)
	if err != nil || admin != "enabled" || availability != "unknown" {
		t.Fatalf("catalog %s %s %v", admin, availability, err)
	}

	command, err := svc.ScheduleCommand(ctx, agentcontract.Command{NodeID: nodeID, Type: "catalog.sync"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ScheduleCommand(ctx, agentcontract.Command{NodeID: otherID, Type: "catalog.sync"}); err != nil {
		t.Fatal(err)
	}
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, request(t, http.MethodGet, "/agent/v1/commands", enrolled.Credential, nil))
	if listRec.Code != http.StatusOK || listRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("poll %d %s cache %q", listRec.Code, listRec.Body.String(), listRec.Header().Get("Cache-Control"))
	}
	var list struct {
		Commands []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Commands) != 1 || list.Commands[0].ID != command.ID || list.Commands[0].State != "pending" {
		t.Fatalf("commands %#v", list.Commands)
	}

	receiptRec := httptest.NewRecorder()
	mux.ServeHTTP(receiptRec, request(t, http.MethodPost, "/agent/v1/commands/"+command.ID+"/receipt", enrolled.Credential, nil))
	if receiptRec.Code != http.StatusOK || !bytes.Contains(receiptRec.Body.Bytes(), []byte(`"delivered"`)) {
		t.Fatalf("receipt %d %s", receiptRec.Code, receiptRec.Body.String())
	}
	progressRec := httptest.NewRecorder()
	mux.ServeHTTP(progressRec, request(t, http.MethodPost, "/agent/v1/commands/"+command.ID+"/progress", enrolled.Credential, nil))
	if progressRec.Code != http.StatusOK || !bytes.Contains(progressRec.Body.Bytes(), []byte(`"running"`)) {
		t.Fatalf("progress %d %s", progressRec.Code, progressRec.Body.String())
	}
	resultRec := httptest.NewRecorder()
	mux.ServeHTTP(resultRec, request(t, http.MethodPost, "/agent/v1/commands/"+command.ID+"/result", enrolled.Credential, map[string]string{
		"outcome": "failed", "error_code": "unsupported_type",
	}))
	if resultRec.Code != http.StatusOK || !bytes.Contains(resultRec.Body.Bytes(), []byte(`"failed"`)) || !bytes.Contains(resultRec.Body.Bytes(), []byte(`"certainty":"failed"`)) {
		t.Fatalf("result %d %s", resultRec.Code, resultRec.Body.String())
	}
	conflictRec := httptest.NewRecorder()
	mux.ServeHTTP(conflictRec, request(t, http.MethodPost, "/agent/v1/commands/"+command.ID+"/result", enrolled.Credential, map[string]string{
		"outcome": "succeeded",
	}))
	if conflictRec.Code != http.StatusConflict || !bytes.Contains(conflictRec.Body.Bytes(), []byte(`"command_conflict"`)) {
		t.Fatalf("conflict %d %s", conflictRec.Code, conflictRec.Body.String())
	}

	rotated, err := svc.BeginRotation(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	confirmRec := httptest.NewRecorder()
	mux.ServeHTTP(confirmRec, request(t, http.MethodPost, "/agent/v1/credentials/"+rotated.ID+"/confirm", rotated.Credential, map[string]string{
		"node_id": nodeID, "credential_id": rotated.ID,
	}))
	if confirmRec.Code != http.StatusNoContent {
		t.Fatalf("confirm %d %s", confirmRec.Code, confirmRec.Body.String())
	}
	repeat := httptest.NewRecorder()
	mux.ServeHTTP(repeat, request(t, http.MethodPost, "/agent/v1/credentials/"+rotated.ID+"/confirm", rotated.Credential, map[string]string{
		"node_id": nodeID, "credential_id": rotated.ID,
	}))
	if repeat.Code != http.StatusNoContent {
		t.Fatalf("repeat confirm %d %s", repeat.Code, repeat.Body.String())
	}
	revoked := httptest.NewRecorder()
	mux.ServeHTTP(revoked, request(t, http.MethodPost, "/agent/v1/heartbeat", enrolled.Credential, map[string]any{
		"node_id": nodeID, "observed_at": time.Now().UTC().Format(time.RFC3339Nano),
		"agent_version": "0.1.0", "reported_availability": "reachable",
	}))
	if revoked.Code != http.StatusUnauthorized || !bytes.Contains(revoked.Body.Bytes(), []byte(`"credential_revoked"`)) {
		t.Fatalf("revoked %d %s", revoked.Code, revoked.Body.String())
	}
}

func request(t *testing.T, method, path, secret string, body any) *http.Request {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(payload)
	}
	req := httptest.NewRequest(method, path, reader)
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}
