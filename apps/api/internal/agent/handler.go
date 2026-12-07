package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

// Handler maps /agent/v1 onto Service. It does not decide command transitions.
type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("POST /agent/v1/enroll", h.enroll)
	mux.HandleFunc("POST /agent/v1/heartbeat", h.heartbeat)
	mux.HandleFunc("GET /agent/v1/commands", h.commands)
	mux.HandleFunc("POST /agent/v1/commands/{command_id}/receipt", h.receipt)
	mux.HandleFunc("POST /agent/v1/commands/{command_id}/progress", h.progress)
	mux.HandleFunc("POST /agent/v1/commands/{command_id}/result", h.result)
	mux.HandleFunc("POST /agent/v1/credentials/{credential_id}/confirm", h.confirm)
}

func (h *Handler) enroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, agentcontract.ErrValidation)
		return
	}
	response, err := h.svc.Enroll(r.Context(), agentcontract.EnrollmentRequest{NodeID: body.NodeID, Token: bearer(r)})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"node_id":       response.NodeID,
		"credential_id": response.CredentialID,
		"credential":    response.Credential,
	})
}

func (h *Handler) heartbeat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID               string    `json:"node_id"`
		ObservedAt           time.Time `json:"observed_at"`
		AgentVersion         string    `json:"agent_version"`
		ReportedAvailability string    `json:"reported_availability"`
		Addresses            []string  `json:"addresses"`
		Engines              []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"engines"`
		Diagnostics []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"diagnostics"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, agentcontract.ErrValidation)
		return
	}
	report := agentcontract.HeartbeatRequest{
		NodeID: body.NodeID, ObservedAt: body.ObservedAt, AgentVersion: body.AgentVersion,
		ReportedAvailability: body.ReportedAvailability, Addresses: body.Addresses,
	}
	for _, engine := range body.Engines {
		report.Engines = append(report.Engines, agentcontract.EngineReport{Name: engine.Name, Version: engine.Version})
	}
	for _, diagnostic := range body.Diagnostics {
		report.Diagnostics = append(report.Diagnostics, agentcontract.Diagnostic{Code: diagnostic.Code, Message: diagnostic.Message})
	}
	response, err := h.svc.Heartbeat(r.Context(), bearer(r), report)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server_time":                  response.ServerTime,
		"next_heartbeat_after_seconds": int(response.NextHeartbeatAfter / time.Second),
	})
}

func (h *Handler) commands(w http.ResponseWriter, r *http.Request) {
	commands, err := h.svc.ListCommands(r.Context(), bearer(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(commands))
	for _, command := range commands {
		out = append(out, commandJSON(command))
	}
	writeJSON(w, http.StatusOK, map[string]any{"commands": out})
}

func (h *Handler) receipt(w http.ResponseWriter, r *http.Request) {
	h.commandState(w, r, func() (CommandState, error) {
		return h.svc.Receive(r.Context(), bearer(r), r.PathValue("command_id"))
	})
}

func (h *Handler) progress(w http.ResponseWriter, r *http.Request) {
	h.commandState(w, r, func() (CommandState, error) {
		return h.svc.Progress(r.Context(), bearer(r), r.PathValue("command_id"))
	})
}

func (h *Handler) result(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Outcome     string `json:"outcome"`
		Digest      string `json:"digest"`
		ErrorCode   string `json:"error_code"`
		Diagnostics []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"diagnostics"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, agentcontract.ErrValidation)
		return
	}
	result := agentcontract.CommandResult{
		CommandID: r.PathValue("command_id"), Outcome: body.Outcome, Digest: body.Digest, ErrorCode: body.ErrorCode,
	}
	for _, diagnostic := range body.Diagnostics {
		result.Diagnostics = append(result.Diagnostics, agentcontract.Diagnostic{Code: diagnostic.Code, Message: diagnostic.Message})
	}
	h.commandState(w, r, func() (CommandState, error) {
		return h.svc.Result(r.Context(), bearer(r), result)
	})
}

func (h *Handler) confirm(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID       string `json:"node_id"`
		CredentialID string `json:"credential_id"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, agentcontract.ErrValidation)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(body.CredentialID), strings.TrimSpace(r.PathValue("credential_id"))) {
		writeErr(w, agentcontract.ErrValidation)
		return
	}
	if err := h.svc.ConfirmCredential(r.Context(), bearer(r), agentcontract.CredentialConfirmation{
		NodeID: body.NodeID, CredentialID: body.CredentialID,
	}); err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", agentcontract.CommandPollCacheControl)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) commandState(w http.ResponseWriter, _ *http.Request, call func() (CommandState, error)) {
	state, err := call()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":        state.ID,
		"state":     string(state.State),
		"certainty": string(state.Certainty),
	})
}

func commandJSON(command agentcontract.Command) map[string]any {
	out := map[string]any{
		"id":       command.ID,
		"node_id":  command.NodeID,
		"type":     command.Type,
		"deadline": command.Deadline,
		"state":    command.State,
	}
	if len(command.PublicPayload) > 0 {
		out["public_payload"] = base64.StdEncoding.EncodeToString(command.PublicPayload)
	}
	if command.Secret != nil {
		out["secret"] = map[string]any{
			"nonce":       base64.StdEncoding.EncodeToString(command.Secret.Nonce),
			"ciphertext":  base64.StdEncoding.EncodeToString(command.Secret.Ciphertext),
			"kek_version": command.Secret.KEKVersion,
		}
	}
	return out
}

func decode(r *http.Request, dest any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return err
	}
	var extra struct{}
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("trailing json")
	}
	return nil
}

func bearer(r *http.Request) string {
	value := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(value) < len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(value[len(prefix):])
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", agentcontract.CommandPollCacheControl)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, err error) {
	var contractErr *agentcontract.Error
	if errors.As(err, &contractErr) && contractErr != nil {
		w.Header().Set("Cache-Control", agentcontract.CommandPollCacheControl)
		httpapi.Write(w, &httpapi.Error{Code: contractErr.Code, Message: contractErr.Message, Status: contractErr.HTTPStatus()})
		return
	}
	httpapi.Write(w, err)
}
