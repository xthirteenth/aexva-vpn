package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
)

const (
	naiveEnsure    = "naive.access.ensure"
	naiveRevoke    = "naive.access.revoke"
	naiveReconcile = "naive.config.reconcile"
)

var (
	naiveUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	naivePass = regexp.MustCompile(`^[A-Za-z0-9._~-]{8,128}$`)
)

// NaiveCommandAAD is the authenticated data for a NaiveProxy command secret.
// The node opens the ciphertext with the same text and the derived node-secrets key.
func NaiveCommandAAD(nodeID, commandType, username string) []byte {
	return []byte("aexva/node-command/v1\n" + nodeID + "\n" + commandType + "\n" + username)
}

// ScheduleNaiveEnsure stores one access command. The password is sealed before insert.
func (s *Service) ScheduleNaiveEnsure(ctx context.Context, keys crypto.Root, nodeID, username, password string, generation int64, deadline time.Time) (agentcontract.Command, error) {
	if !naiveUser.MatchString(username) || !naivePass.MatchString(password) || generation < 1 {
		return agentcontract.Command{}, agentcontract.ErrValidation
	}
	plain := []byte(password)
	defer wipeBytes(plain)
	payload, err := naivePayload(username, generation)
	if err != nil || bytes.Contains(payload, plain) {
		return agentcontract.Command{}, agentcontract.ErrValidation
	}
	nonce, ciphertext, version, err := keys.Seal(crypto.PurposeNodeSecrets, NaiveCommandAAD(nodeID, naiveEnsure, username), plain)
	if err != nil {
		return agentcontract.Command{}, err
	}
	return s.ScheduleCommand(ctx, agentcontract.Command{
		NodeID: nodeID, Type: naiveEnsure, PublicPayload: payload, Deadline: deadline,
		Secret: &agentcontract.SecretEnvelope{Nonce: nonce, Ciphertext: ciphertext, KEKVersion: version},
	})
}

// ScheduleNaiveRevoke stores a revocation. It carries no secret.
func (s *Service) ScheduleNaiveRevoke(ctx context.Context, nodeID, username string, generation int64, deadline time.Time) (agentcontract.Command, error) {
	if !naiveUser.MatchString(username) || generation < 1 {
		return agentcontract.Command{}, agentcontract.ErrValidation
	}
	payload, err := naivePayload(username, generation)
	if err != nil {
		return agentcontract.Command{}, err
	}
	return s.ScheduleCommand(ctx, agentcontract.Command{
		NodeID: nodeID, Type: naiveRevoke, PublicPayload: payload, Deadline: deadline,
	})
}

// ScheduleNaiveReconcile asks the node to rebuild the Caddyfile from its local set.
func (s *Service) ScheduleNaiveReconcile(ctx context.Context, nodeID string, deadline time.Time) (agentcontract.Command, error) {
	return s.ScheduleCommand(ctx, agentcontract.Command{
		NodeID: nodeID, Type: naiveReconcile, PublicPayload: []byte("{}"), Deadline: deadline,
	})
}

func naivePayload(username string, generation int64) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Username   string `json:"username"`
		Generation int64  `json:"generation"`
	}{username, generation}); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
