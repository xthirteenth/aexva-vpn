// Package client calls the node-agent HTTP contract.
// Types in this package are the agent's copy of the wire format.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const pollCacheControl = "no-store"

// Error is a contract failure returned by the backend.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Code
}

// Client is an outbound HTTPS caller. It does not open a listening port.
type Client struct {
	baseURL    string
	nodeID     string
	credential string
	http       *http.Client
}

func New(baseURL, nodeID, credential string) *Client {
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		nodeID:     nodeID,
		credential: credential,
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type EnrollmentResponse struct {
	NodeID       string `json:"node_id"`
	CredentialID string `json:"credential_id"`
	Credential   string `json:"credential"`
}

type Heartbeat struct {
	NodeID               string `json:"node_id"`
	ObservedAt           string `json:"observed_at"`
	AgentVersion         string `json:"agent_version"`
	ReportedAvailability string `json:"reported_availability"`
}

type HeartbeatResponse struct {
	ServerTime         string `json:"server_time"`
	NextHeartbeatAfter int    `json:"next_heartbeat_after_seconds"`
}

// SecretEnvelope is the ciphertext of a command secret.
// Nonce and Ciphertext are standard base64. This type does not decrypt them.
type SecretEnvelope struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	KEKVersion int    `json:"kek_version"`
}

type Command struct {
	ID            string          `json:"id"`
	NodeID        string          `json:"node_id"`
	Type          string          `json:"type"`
	PublicPayload string          `json:"public_payload,omitempty"`
	Secret        *SecretEnvelope `json:"secret,omitempty"`
	Deadline      string          `json:"deadline"`
	State         string          `json:"state"`
}

type CommandState struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Certainty string `json:"certainty"`
}

type Result struct {
	Outcome   string `json:"outcome"`
	Digest    string `json:"digest,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
}

func (c *Client) Enroll(ctx context.Context, token string) (EnrollmentResponse, error) {
	var out EnrollmentResponse
	err := c.do(ctx, http.MethodPost, "/agent/v1/enroll", token, map[string]string{"node_id": c.nodeID}, &out, false)
	return out, err
}

func (c *Client) Heartbeat(ctx context.Context, beat Heartbeat) (HeartbeatResponse, error) {
	var out HeartbeatResponse
	err := c.do(ctx, http.MethodPost, "/agent/v1/heartbeat", c.credential, beat, &out, false)
	return out, err
}

func (c *Client) Commands(ctx context.Context) ([]Command, error) {
	var out struct {
		Commands []Command `json:"commands"`
	}
	if err := c.do(ctx, http.MethodGet, "/agent/v1/commands", c.credential, nil, &out, true); err != nil {
		return nil, err
	}
	return out.Commands, nil
}

func (c *Client) Receipt(ctx context.Context, commandID string) (CommandState, error) {
	return c.postState(ctx, "/agent/v1/commands/"+commandID+"/receipt", nil)
}

func (c *Client) Progress(ctx context.Context, commandID string) (CommandState, error) {
	return c.postState(ctx, "/agent/v1/commands/"+commandID+"/progress", nil)
}

func (c *Client) Result(ctx context.Context, commandID string, result Result) (CommandState, error) {
	return c.postState(ctx, "/agent/v1/commands/"+commandID+"/result", result)
}

func (c *Client) ConfirmCredential(ctx context.Context, credentialID, secret string) error {
	body := map[string]string{"node_id": c.nodeID, "credential_id": credentialID}
	return c.do(ctx, http.MethodPost, "/agent/v1/credentials/"+credentialID+"/confirm", secret, body, nil, false)
}

func (c *Client) postState(ctx context.Context, path string, body any) (CommandState, error) {
	var out CommandState
	err := c.do(ctx, http.MethodPost, path, c.credential, body, &out, false)
	return out, err
}

func (c *Client) do(ctx context.Context, method, path, secret string, body, dest any, requireNoStore bool) error {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(payload)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+secret)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if requireNoStore && !strings.Contains(strings.ToLower(response.Header.Get("Cache-Control")), pollCacheControl) {
		return fmt.Errorf("command poll is missing Cache-Control: no-store")
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return decodeError(response.StatusCode, payload)
	}
	if dest == nil || len(payload) == 0 {
		return nil
	}
	return json.Unmarshal(payload, dest)
}

func decodeError(status int, payload []byte) error {
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(payload, &body); err != nil || body.Error.Code == "" {
		return fmt.Errorf("backend status %d", status)
	}
	return &Error{Status: status, Code: body.Error.Code, Message: body.Error.Message}
}
