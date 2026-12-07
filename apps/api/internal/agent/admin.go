package agent

import (
	"context"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
)

const (
	CredentialNone = "none"
	historyMax     = 100
)

// CommandRecord is one stored command without its payload or secret.
type CommandRecord struct {
	ID        string
	Type      string
	State     string
	ErrorCode string
	Digest    string
	Deadline  time.Time
	UpdatedAt time.Time
}

// CredentialStatus reports none, active, retiring, or revoked.
// An active credential is preferred when rotation has also left a retiring one.
// The hash and the secret are not read. The row is not changed.
func (s *Service) CredentialStatus(ctx context.Context, nodeID string) (string, error) {
	nodeID, err := canonicalID(nodeID)
	if err != nil {
		return "", err
	}
	status, found, err := s.store.credentialStatus(ctx, nodeID)
	if err != nil {
		return "", err
	}
	if !found {
		return CredentialNone, nil
	}
	switch status {
	case string(agentcontract.CredentialActive), string(agentcontract.CredentialRetiring), string(agentcontract.CredentialRevoked):
		return status, nil
	default:
		return "", agentcontract.ErrValidation
	}
}

// CommandHistory returns the newest commands for a node.
// Nonce, ciphertext, and the public payload are not selected. Nothing is updated.
func (s *Service) CommandHistory(ctx context.Context, nodeID string, limit int) ([]CommandRecord, error) {
	nodeID, err := canonicalID(nodeID)
	if err != nil {
		return nil, err
	}
	if limit < 1 || limit > historyMax {
		return nil, agentcontract.ErrValidation
	}
	return s.store.commandHistory(ctx, nodeID, limit)
}
