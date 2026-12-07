package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// IssuedToken is the one-time plaintext an administrator receives.
// Only its SHA-256 hash is stored.
type IssuedToken struct {
	ID        string
	Token     string
	ExpiresAt time.Time
}

// IssuedCredential is the one-time plaintext of a rotated secret.
type IssuedCredential struct {
	ID         string
	Credential string
}

// CommandState is the state returned to the agent.
type CommandState struct {
	ID        string
	State     agentcontract.State
	Certainty agentcontract.Certainty
}

// Service applies the agent contract to PostgreSQL.
type Service struct {
	store *store
	now   func() time.Time
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{store: newStore(pool)}
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// IssueEnrollment stores a one-time token for a node that has no credential yet.
func (s *Service) IssueEnrollment(ctx context.Context, nodeID string, ttl time.Duration) (IssuedToken, error) {
	now := s.clock()
	if ttl <= 0 {
		ttl = agentcontract.EnrollmentMaxTTL
	}
	expires := now.Add(ttl)
	if err := agentcontract.ValidEnrollmentWindow(now, expires); err != nil {
		return IssuedToken{}, err
	}
	nodeID, err := canonicalID(nodeID)
	if err != nil {
		return IssuedToken{}, err
	}
	plain, hash, err := newSecret()
	if err != nil {
		return IssuedToken{}, err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return IssuedToken{}, err
	}
	defer tx.Rollback(ctx)
	if err := s.store.lockNode(ctx, tx, nodeID); err != nil {
		return IssuedToken{}, err
	}
	if _, found, err := s.store.lockCredentialStatus(ctx, tx, nodeID, string(agentcontract.CredentialActive)); err != nil || found {
		if err != nil {
			return IssuedToken{}, err
		}
		return IssuedToken{}, agentcontract.ErrValidation
	}
	if _, found, err := s.store.lockCredentialStatus(ctx, tx, nodeID, string(agentcontract.CredentialRetiring)); err != nil || found {
		if err != nil {
			return IssuedToken{}, err
		}
		return IssuedToken{}, agentcontract.ErrValidation
	}
	id, err := s.store.insertToken(ctx, tx, nodeID, hash, expires, now)
	if err != nil {
		return IssuedToken{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return IssuedToken{}, err
	}
	return IssuedToken{ID: id, Token: plain, ExpiresAt: expires}, nil
}

// ReplaceEnrollment revokes the unconfirmed credential from a lost response
// and issues a different one-time token. The lost secret is not returned.
func (s *Service) ReplaceEnrollment(ctx context.Context, previousID string, ttl time.Duration) (IssuedToken, error) {
	now := s.clock()
	if ttl <= 0 {
		ttl = agentcontract.EnrollmentMaxTTL
	}
	expires := now.Add(ttl)
	if err := agentcontract.ValidEnrollmentWindow(now, expires); err != nil {
		return IssuedToken{}, err
	}
	previousID, err := canonicalID(previousID)
	if err != nil {
		return IssuedToken{}, err
	}
	plain, hash, err := newSecret()
	if err != nil {
		return IssuedToken{}, err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return IssuedToken{}, err
	}
	defer tx.Rollback(ctx)
	previous, found, err := s.store.lockToken(ctx, tx, previousID)
	if err != nil {
		return IssuedToken{}, err
	}
	if !found {
		return IssuedToken{}, agentcontract.ErrEnrollmentInvalid
	}
	next := agentcontract.EnrollmentToken{ID: "00000000-0000-4000-8000-000000000000", NodeID: previous.NodeID, ExpiresAt: expires}
	if err := agentcontract.AcceptReplacement(previous.contract(), next); err != nil {
		return IssuedToken{}, err
	}
	current, found, err := s.store.lockCredentialStatus(ctx, tx, previous.NodeID, string(agentcontract.CredentialActive))
	if err != nil {
		return IssuedToken{}, err
	}
	if !found {
		return IssuedToken{}, agentcontract.ErrInvalidTransition
	}
	revoked, err := agentcontract.RevokeUnconfirmed(current.contract())
	if err != nil {
		return IssuedToken{}, err
	}
	current.Status = string(revoked.Status)
	revokedAt := now
	if err := s.store.updateCredential(ctx, tx, current, &revokedAt); err != nil {
		return IssuedToken{}, err
	}
	id, err := s.store.insertToken(ctx, tx, previous.NodeID, hash, expires, now)
	if err != nil {
		return IssuedToken{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return IssuedToken{}, err
	}
	return IssuedToken{ID: id, Token: plain, ExpiresAt: expires}, nil
}

// Enroll exchanges a live token for a new unconfirmed credential.
// The plaintext is returned only from this call.
func (s *Service) Enroll(ctx context.Context, in agentcontract.EnrollmentRequest) (agentcontract.EnrollmentResponse, error) {
	in, err := agentcontract.NormalizeEnrollment(in)
	if err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	plain, hash, err := newSecret()
	if err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	defer tx.Rollback(ctx)
	now := s.clock()
	token, found, err := s.store.lockTokenByHash(ctx, tx, agentcontract.HashSecret(in.Token))
	if err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	if !found {
		return agentcontract.EnrollmentResponse{}, agentcontract.ErrEnrollmentInvalid
	}
	if err := agentcontract.AdmitEnrollment(token.contract(), in.NodeID, now); err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	if err := agentcontract.RevealCredential(token.contract()); err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	if _, found, err := s.store.lockCredentialStatus(ctx, tx, token.NodeID, string(agentcontract.CredentialActive)); err != nil || found {
		if err != nil {
			return agentcontract.EnrollmentResponse{}, err
		}
		return agentcontract.EnrollmentResponse{}, agentcontract.ErrInvalidTransition
	}
	id, err := s.store.insertCredential(ctx, tx, token.NodeID, hash, string(agentcontract.CredentialActive), false, now)
	if err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	if err := s.store.markTokenUsed(ctx, tx, token.ID, now); err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	response := agentcontract.EnrollmentResponse{NodeID: token.NodeID, CredentialID: id, Credential: plain}
	if err := agentcontract.ValidateEnrollmentResponse(response); err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return agentcontract.EnrollmentResponse{}, err
	}
	return response, nil
}

// Heartbeat stores the agent's report and confirms an unconfirmed active secret.
// It does not write the node catalog.
func (s *Service) Heartbeat(ctx context.Context, presented string, in agentcontract.HeartbeatRequest) (agentcontract.HeartbeatResponse, error) {
	now := s.clock()
	in, err := agentcontract.NormalizeHeartbeat(in, now)
	if err != nil {
		return agentcontract.HeartbeatResponse{}, err
	}
	if secretInReport(presented, in) {
		return agentcontract.HeartbeatResponse{}, agentcontract.ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return agentcontract.HeartbeatResponse{}, err
	}
	defer tx.Rollback(ctx)
	if _, err := s.authenticate(ctx, tx, presented, in.NodeID); err != nil {
		return agentcontract.HeartbeatResponse{}, err
	}
	if err := s.store.saveReport(ctx, tx, in, now); err != nil {
		return agentcontract.HeartbeatResponse{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return agentcontract.HeartbeatResponse{}, err
	}
	return agentcontract.HeartbeatResponse{ServerTime: now, NextHeartbeatAfter: agentcontract.HeartbeatInterval}, nil
}

// Report returns the last stored heartbeat. The second result is the time the backend stored it.
func (s *Service) Report(ctx context.Context, nodeID string) (agentcontract.HeartbeatRequest, time.Time, error) {
	report, received, found, err := s.store.loadReport(ctx, nodeID)
	if err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, err
	}
	if !found {
		return agentcontract.HeartbeatRequest{}, time.Time{}, agentcontract.ErrValidation
	}
	return report, received, nil
}

// CatalogStatus reads the node catalog. Heartbeat must leave both values unchanged.
func (s *Service) CatalogStatus(ctx context.Context, nodeID string) (string, string, error) {
	return s.store.nodeCatalog(ctx, nodeID)
}

// ListCommands returns the node's open commands. A poll does not mark them delivered.
func (s *Service) ListCommands(ctx context.Context, presented string) ([]agentcontract.Command, error) {
	tx, err := s.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	credential, err := s.authenticate(ctx, tx, presented, "")
	if err != nil {
		return nil, err
	}
	now := s.clock()
	rows, err := s.store.listOpen(ctx, tx, credential.NodeID)
	if err != nil {
		return nil, err
	}
	out := []agentcontract.Command{}
	for _, row := range rows {
		row, err = s.settle(ctx, tx, row, now)
		if err != nil {
			return nil, err
		}
		if !agentcontract.Selectable(agentcontract.State(row.State)) {
			continue
		}
		command := row.contract()
		if _, err := agentcontract.OfferForPoll(command); err != nil {
			return nil, err
		}
		out = append(out, command)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// ScheduleCommand stores one pending command. The agent does not call this.
func (s *Service) ScheduleCommand(ctx context.Context, command agentcontract.Command) (agentcontract.Command, error) {
	now := s.clock()
	if command.Deadline.IsZero() {
		command.Deadline = now.Add(agentcontract.CommandDefaultDeadline)
	}
	command.State = agentcontract.StatePending
	command.ID = "00000000-0000-4000-8000-0000000000aa"
	if err := agentcontract.ValidateCommand(command, now); err != nil {
		return agentcontract.Command{}, err
	}
	row := commandRow{
		NodeID: command.NodeID, Type: command.Type, Payload: command.PublicPayload,
		Deadline: command.Deadline, State: string(agentcontract.StatePending), CreatedAt: now,
	}
	if command.Secret != nil {
		version := int32(command.Secret.KEKVersion)
		row.Nonce = command.Secret.Nonce
		row.Ciphertext = command.Secret.Ciphertext
		row.KEKVersion = &version
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return agentcontract.Command{}, err
	}
	defer tx.Rollback(ctx)
	id, err := s.store.insertCommand(ctx, tx, row)
	if err != nil {
		return agentcontract.Command{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return agentcontract.Command{}, err
	}
	command.ID = id
	return command, nil
}

// Receive applies a receipt.
func (s *Service) Receive(ctx context.Context, presented, commandID string) (CommandState, error) {
	return s.step(ctx, presented, commandID, agentcontract.EventReceive, agentcontract.Outcome{})
}

// Progress applies a start event.
func (s *Service) Progress(ctx context.Context, presented, commandID string) (CommandState, error) {
	return s.step(ctx, presented, commandID, agentcontract.EventStart, agentcontract.Outcome{})
}

// Result applies a terminal agent report.
func (s *Service) Result(ctx context.Context, presented string, in agentcontract.CommandResult) (CommandState, error) {
	event, outcome, err := agentcontract.NormalizeResult(in)
	if err != nil {
		return CommandState{}, err
	}
	for _, diagnostic := range in.Diagnostics {
		if agentcontract.ContainsSecret(diagnostic.Code, presented) || agentcontract.ContainsSecret(diagnostic.Message, presented) {
			return CommandState{}, agentcontract.ErrValidation
		}
	}
	return s.step(ctx, presented, in.CommandID, event, outcome)
}

// Cancel withdraws a command that has not started. The agent does not call this.
func (s *Service) Cancel(ctx context.Context, commandID string) (CommandState, error) {
	commandID, err := canonicalID(commandID)
	if err != nil {
		return CommandState{}, err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return CommandState{}, err
	}
	defer tx.Rollback(ctx)
	row, found, err := s.store.lockCommand(ctx, tx, commandID)
	if err != nil {
		return CommandState{}, err
	}
	if !found {
		return CommandState{}, agentcontract.ErrValidation
	}
	row, err = s.transition(ctx, tx, row, agentcontract.EventCancel, agentcontract.Outcome{}, s.clock())
	if err != nil {
		return CommandState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return CommandState{}, err
	}
	return stateOf(row)
}

// BeginRotation retires the confirmed secret and returns a new unconfirmed one once.
func (s *Service) BeginRotation(ctx context.Context, nodeID string) (IssuedCredential, error) {
	nodeID, err := canonicalID(nodeID)
	if err != nil {
		return IssuedCredential{}, err
	}
	plain, hash, err := newSecret()
	if err != nil {
		return IssuedCredential{}, err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return IssuedCredential{}, err
	}
	defer tx.Rollback(ctx)
	current, found, err := s.store.lockCredentialStatus(ctx, tx, nodeID, string(agentcontract.CredentialActive))
	if err != nil {
		return IssuedCredential{}, err
	}
	if !found {
		return IssuedCredential{}, agentcontract.ErrInvalidTransition
	}
	now := s.clock()
	nextID := "00000000-0000-4000-8000-000000000001"
	retiring, _, err := agentcontract.BeginRotation(current.contract(), agentcontract.Credential{
		ID: nextID, NodeID: nodeID, SecretHash: hash, Status: agentcontract.CredentialActive,
	})
	if err != nil {
		return IssuedCredential{}, err
	}
	current.Status = string(retiring.Status)
	if err := s.store.updateCredential(ctx, tx, current, nil); err != nil {
		return IssuedCredential{}, err
	}
	id, err := s.store.insertCredential(ctx, tx, nodeID, hash, string(agentcontract.CredentialActive), false, now)
	if err != nil {
		return IssuedCredential{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return IssuedCredential{}, err
	}
	return IssuedCredential{ID: id, Credential: plain}, nil
}

// ConfirmCredential revokes the retiring secret after the agent presents the new one.
func (s *Service) ConfirmCredential(ctx context.Context, presented string, in agentcontract.CredentialConfirmation) error {
	in, err := agentcontract.NormalizeConfirmation(in)
	if err != nil {
		return err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	next, found, err := s.store.lockCredentialByHash(ctx, tx, agentcontract.HashSecret(presented))
	if err != nil {
		return err
	}
	if !found || next.ID != in.CredentialID || next.NodeID != in.NodeID {
		return agentcontract.ErrUnauthenticated
	}
	if next.Confirmed && next.Status == string(agentcontract.CredentialActive) {
		if _, retiring, err := s.store.lockCredentialStatus(ctx, tx, next.NodeID, string(agentcontract.CredentialRetiring)); err != nil {
			return err
		} else if !retiring {
			if err := tx.Commit(ctx); err != nil {
				return err
			}
			return nil
		}
	}
	retiring, found, err := s.store.lockCredentialStatus(ctx, tx, next.NodeID, string(agentcontract.CredentialRetiring))
	if err != nil {
		return err
	}
	if !found {
		return agentcontract.ErrInvalidTransition
	}
	revoked, confirmed, err := agentcontract.ConfirmRotation(retiring.contract(), next.contract(), presented, in)
	if err != nil {
		return err
	}
	retiring.Status = string(revoked.Status)
	next.Status = string(confirmed.Status)
	next.Confirmed = confirmed.Confirmed
	now := s.clock()
	if err := s.store.updateCredential(ctx, tx, next, nil); err != nil {
		return err
	}
	if err := s.store.updateCredential(ctx, tx, retiring, &now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Events counts stored transitions of one kind. A repeated request does not add one.
func (s *Service) Events(ctx context.Context, commandID, event string) (int, error) {
	return s.store.countEvents(ctx, commandID, event)
}

func (s *Service) step(ctx context.Context, presented, commandID string, event agentcontract.Event, outcome agentcontract.Outcome) (CommandState, error) {
	commandID, err := canonicalID(commandID)
	if err != nil {
		return CommandState{}, err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return CommandState{}, err
	}
	defer tx.Rollback(ctx)
	credential, err := s.authenticate(ctx, tx, presented, "")
	if err != nil {
		return CommandState{}, err
	}
	row, found, err := s.store.lockCommand(ctx, tx, commandID)
	if err != nil {
		return CommandState{}, err
	}
	if !found {
		return CommandState{}, agentcontract.ErrValidation
	}
	if row.NodeID != credential.NodeID {
		return CommandState{}, agentcontract.ErrNodeMismatch
	}
	now := s.clock()
	row, err = s.settle(ctx, tx, row, now)
	if err != nil {
		return CommandState{}, err
	}
	row, err = s.transition(ctx, tx, row, event, outcome, now)
	if err != nil {
		return CommandState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return CommandState{}, err
	}
	return stateOf(row)
}

func (s *Service) authenticate(ctx context.Context, tx pgx.Tx, presented, nodeID string) (credentialRow, error) {
	if presented == "" {
		return credentialRow{}, agentcontract.ErrUnauthenticated
	}
	credential, found, err := s.store.lockCredentialByHash(ctx, tx, agentcontract.HashSecret(presented))
	if err != nil {
		return credentialRow{}, err
	}
	if !found {
		return credentialRow{}, agentcontract.ErrUnauthenticated
	}
	checkNode := credential.NodeID
	if nodeID != "" {
		checkNode = nodeID
	}
	if err := agentcontract.Authenticate(credential.contract(), presented, checkNode); err != nil {
		return credentialRow{}, err
	}
	if !credential.Confirmed && credential.Status == string(agentcontract.CredentialActive) {
		credential.Confirmed = true
		if err := s.store.updateCredential(ctx, tx, credential, nil); err != nil {
			return credentialRow{}, err
		}
	}
	return credential, nil
}

func (s *Service) settle(ctx context.Context, tx pgx.Tx, row commandRow, now time.Time) (commandRow, error) {
	if agentcontract.Selectable(agentcontract.State(row.State)) && !row.Deadline.After(now) {
		return s.transition(ctx, tx, row, agentcontract.EventExpire, agentcontract.Outcome{}, now)
	}
	return row, nil
}

func (s *Service) transition(ctx context.Context, tx pgx.Tx, row commandRow, event agentcontract.Event, outcome agentcontract.Outcome, now time.Time) (commandRow, error) {
	current := row.snapshot()
	next, err := agentcontract.Apply(current, event, outcome)
	if err != nil {
		return commandRow{}, err
	}
	if next == current {
		return row, nil
	}
	from := row.State
	row.State = string(next.State)
	row.ErrorCode = next.Outcome.ErrorCode
	row.Digest = next.Outcome.Digest
	row.UpdatedAt = now
	if err := s.store.updateCommand(ctx, tx, row); err != nil {
		return commandRow{}, err
	}
	if err := s.store.insertEvent(ctx, tx, row.ID, from, row.State, string(event), now); err != nil {
		return commandRow{}, err
	}
	return row, nil
}

func stateOf(row commandRow) (CommandState, error) {
	certainty, err := agentcontract.CertaintyOf(agentcontract.State(row.State))
	if err != nil {
		return CommandState{}, err
	}
	return CommandState{ID: row.ID, State: agentcontract.State(row.State), Certainty: certainty}, nil
}

func secretInReport(secret string, report agentcontract.HeartbeatRequest) bool {
	if agentcontract.ContainsSecret(report.AgentVersion, secret) {
		return true
	}
	for _, address := range report.Addresses {
		if agentcontract.ContainsSecret(address, secret) {
			return true
		}
	}
	for _, engine := range report.Engines {
		if agentcontract.ContainsSecret(engine.Name, secret) || agentcontract.ContainsSecret(engine.Version, secret) {
			return true
		}
	}
	for _, diagnostic := range report.Diagnostics {
		if agentcontract.ContainsSecret(diagnostic.Code, secret) || agentcontract.ContainsSecret(diagnostic.Message, secret) {
			return true
		}
	}
	return false
}

func newSecret() (string, []byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, err
	}
	plain := hex.EncodeToString(buf)
	return plain, agentcontract.HashSecret(plain), nil
}

func canonicalID(value string) (string, error) {
	out, err := agentcontract.NormalizeConfirmation(agentcontract.CredentialConfirmation{NodeID: value, CredentialID: value})
	if err != nil {
		return "", err
	}
	return out.NodeID, nil
}
