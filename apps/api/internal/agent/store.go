package agent

import (
	"context"
	"errors"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agentcontract"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type tokenRow struct {
	ID        string
	NodeID    string
	ExpiresAt time.Time
	UsedAt    *time.Time
}

func (r tokenRow) contract() agentcontract.EnrollmentToken {
	return agentcontract.EnrollmentToken{
		ID: r.ID, NodeID: r.NodeID, ExpiresAt: r.ExpiresAt, Used: r.UsedAt != nil,
	}
}

type credentialRow struct {
	ID         string
	NodeID     string
	SecretHash []byte
	Status     string
	Confirmed  bool
}

func (r credentialRow) contract() agentcontract.Credential {
	return agentcontract.Credential{
		ID: r.ID, NodeID: r.NodeID, SecretHash: append([]byte(nil), r.SecretHash...),
		Status: agentcontract.CredentialStatus(r.Status), Confirmed: r.Confirmed,
	}
}

type commandRow struct {
	ID         string
	NodeID     string
	Type       string
	Payload    []byte
	Nonce      []byte
	Ciphertext []byte
	KEKVersion *int32
	Deadline   time.Time
	State      string
	ErrorCode  string
	Digest     string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

func (r commandRow) contract() agentcontract.Command {
	command := agentcontract.Command{
		ID: r.ID, NodeID: r.NodeID, Type: r.Type, PublicPayload: append([]byte(nil), r.Payload...),
		Deadline: r.Deadline, State: agentcontract.State(r.State),
	}
	if r.Nonce != nil || r.Ciphertext != nil || r.KEKVersion != nil {
		version := 0
		if r.KEKVersion != nil {
			version = int(*r.KEKVersion)
		}
		command.Secret = &agentcontract.SecretEnvelope{
			Nonce: append([]byte(nil), r.Nonce...), Ciphertext: append([]byte(nil), r.Ciphertext...), KEKVersion: version,
		}
	}
	return command
}

func (r commandRow) snapshot() agentcontract.Snapshot {
	return agentcontract.Snapshot{
		State:   agentcontract.State(r.State),
		Outcome: agentcontract.Outcome{ErrorCode: r.ErrorCode, Digest: r.Digest},
	}
}

type store struct {
	pool *pgxpool.Pool
}

func newStore(pool *pgxpool.Pool) *store {
	return &store{pool: pool}
}

func (s *store) begin(ctx context.Context) (pgx.Tx, error) {
	return s.pool.Begin(ctx)
}

func (s *store) lockNode(ctx context.Context, tx pgx.Tx, id string) error {
	var found string
	err := tx.QueryRow(ctx, `SELECT id::text FROM nodes WHERE id = $1 FOR UPDATE`, id).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentcontract.ErrValidation
	}
	return err
}

func (s *store) insertToken(ctx context.Context, tx pgx.Tx, nodeID string, hash []byte, expires, created time.Time) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `
		INSERT INTO node_enrollment_tokens (id, node_id, secret_hash, expires_at, created_at)
		VALUES (gen_random_uuid(), $1, $2, $3, $4)
		RETURNING id::text
	`, nodeID, hash, expires, created).Scan(&id)
	return id, mapDB(err)
}

func (s *store) lockTokenByHash(ctx context.Context, tx pgx.Tx, hash []byte) (tokenRow, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT id::text, node_id::text, expires_at, used_at
		  FROM node_enrollment_tokens
		 WHERE secret_hash = $1
		 FOR UPDATE
	`, hash)
	return scanToken(row)
}

func (s *store) lockToken(ctx context.Context, tx pgx.Tx, id string) (tokenRow, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT id::text, node_id::text, expires_at, used_at
		  FROM node_enrollment_tokens
		 WHERE id = $1
		 FOR UPDATE
	`, id)
	return scanToken(row)
}

func scanToken(row pgx.Row) (tokenRow, bool, error) {
	var token tokenRow
	err := row.Scan(&token.ID, &token.NodeID, &token.ExpiresAt, &token.UsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return tokenRow{}, false, nil
	}
	if err != nil {
		return tokenRow{}, false, err
	}
	return token, true, nil
}

func (s *store) markTokenUsed(ctx context.Context, tx pgx.Tx, id string, usedAt time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE node_enrollment_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL`, id, usedAt)
	return err
}

func (s *store) insertCredential(ctx context.Context, tx pgx.Tx, nodeID string, hash []byte, status string, confirmed bool, created time.Time) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `
		INSERT INTO node_credentials (id, node_id, secret_hash, status, confirmed, created_at)
		VALUES (gen_random_uuid(), $1, $2, $3, $4, $5)
		RETURNING id::text
	`, nodeID, hash, status, confirmed, created).Scan(&id)
	return id, mapDB(err)
}

func (s *store) lockCredentialByHash(ctx context.Context, tx pgx.Tx, hash []byte) (credentialRow, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT id::text, node_id::text, secret_hash, status, confirmed
		  FROM node_credentials
		 WHERE secret_hash = $1
		 FOR UPDATE
	`, hash)
	return scanCredential(row)
}

func (s *store) lockCredentialStatus(ctx context.Context, tx pgx.Tx, nodeID, status string) (credentialRow, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT id::text, node_id::text, secret_hash, status, confirmed
		  FROM node_credentials
		 WHERE node_id = $1 AND status = $2
		 FOR UPDATE
	`, nodeID, status)
	return scanCredential(row)
}

func scanCredential(row pgx.Row) (credentialRow, bool, error) {
	var credential credentialRow
	err := row.Scan(&credential.ID, &credential.NodeID, &credential.SecretHash, &credential.Status, &credential.Confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return credentialRow{}, false, nil
	}
	if err != nil {
		return credentialRow{}, false, err
	}
	return credential, true, nil
}

func (s *store) updateCredential(ctx context.Context, tx pgx.Tx, credential credentialRow, revokedAt *time.Time) error {
	_, err := tx.Exec(ctx, `
		UPDATE node_credentials
		   SET status = $2, confirmed = $3, revoked_at = $4
		 WHERE id = $1
	`, credential.ID, credential.Status, credential.Confirmed, revokedAt)
	return mapDB(err)
}

func (s *store) saveReport(ctx context.Context, tx pgx.Tx, report agentcontract.HeartbeatRequest, received time.Time) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO node_agent_reports (node_id, observed_at, received_at, agent_version, reported_availability)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (node_id) DO UPDATE
		    SET observed_at = EXCLUDED.observed_at,
		        received_at = EXCLUDED.received_at,
		        agent_version = EXCLUDED.agent_version,
		        reported_availability = EXCLUDED.reported_availability
	`, report.NodeID, report.ObservedAt, received, report.AgentVersion, report.ReportedAvailability); err != nil {
		return mapDB(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM node_agent_report_addresses WHERE node_id = $1`, report.NodeID); err != nil {
		return err
	}
	for i, address := range report.Addresses {
		if _, err := tx.Exec(ctx, `
			INSERT INTO node_agent_report_addresses (node_id, position, address) VALUES ($1, $2, $3)
		`, report.NodeID, i, address); err != nil {
			return mapDB(err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM node_agent_report_engines WHERE node_id = $1`, report.NodeID); err != nil {
		return err
	}
	for i, engine := range report.Engines {
		if _, err := tx.Exec(ctx, `
			INSERT INTO node_agent_report_engines (node_id, position, name, version) VALUES ($1, $2, $3, $4)
		`, report.NodeID, i, engine.Name, engine.Version); err != nil {
			return mapDB(err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM node_agent_report_diagnostics WHERE node_id = $1`, report.NodeID); err != nil {
		return err
	}
	for i, diagnostic := range report.Diagnostics {
		if _, err := tx.Exec(ctx, `
			INSERT INTO node_agent_report_diagnostics (node_id, position, code, message) VALUES ($1, $2, $3, $4)
		`, report.NodeID, i, diagnostic.Code, diagnostic.Message); err != nil {
			return mapDB(err)
		}
	}
	return nil
}

func (s *store) loadReport(ctx context.Context, nodeID string) (agentcontract.HeartbeatRequest, time.Time, bool, error) {
	var report agentcontract.HeartbeatRequest
	var received time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT node_id::text, observed_at, received_at, agent_version, reported_availability
		  FROM node_agent_reports
		 WHERE node_id = $1
	`, nodeID).Scan(&report.NodeID, &report.ObservedAt, &received, &report.AgentVersion, &report.ReportedAvailability)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, nil
	}
	if err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT address FROM node_agent_report_addresses WHERE node_id = $1 ORDER BY position
	`, nodeID)
	if err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
		}
		report.Addresses = append(report.Addresses, address)
	}
	if err := rows.Err(); err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
	}
	engines, err := s.pool.Query(ctx, `
		SELECT name, version FROM node_agent_report_engines WHERE node_id = $1 ORDER BY position
	`, nodeID)
	if err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
	}
	defer engines.Close()
	for engines.Next() {
		var engine agentcontract.EngineReport
		if err := engines.Scan(&engine.Name, &engine.Version); err != nil {
			return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
		}
		report.Engines = append(report.Engines, engine)
	}
	if err := engines.Err(); err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
	}
	diagnostics, err := s.pool.Query(ctx, `
		SELECT code, message FROM node_agent_report_diagnostics WHERE node_id = $1 ORDER BY position
	`, nodeID)
	if err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
	}
	defer diagnostics.Close()
	for diagnostics.Next() {
		var diagnostic agentcontract.Diagnostic
		if err := diagnostics.Scan(&diagnostic.Code, &diagnostic.Message); err != nil {
			return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
		}
		report.Diagnostics = append(report.Diagnostics, diagnostic)
	}
	if err := diagnostics.Err(); err != nil {
		return agentcontract.HeartbeatRequest{}, time.Time{}, false, err
	}
	return report, received, true, nil
}

const commandColumns = `
	id::text, node_id::text, command_type, public_payload, secret_nonce, secret_ciphertext,
	kek_version, deadline, state, error_code, digest, created_at, updated_at`

func (s *store) insertCommand(ctx context.Context, tx pgx.Tx, row commandRow) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `
		INSERT INTO node_commands (
		    id, node_id, command_type, public_payload, secret_nonce, secret_ciphertext,
		    kek_version, deadline, state, error_code, digest, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11
		)
		RETURNING id::text
	`, row.NodeID, row.Type, row.Payload, row.Nonce, row.Ciphertext, row.KEKVersion, row.Deadline, row.State, row.ErrorCode, row.Digest, row.CreatedAt).Scan(&id)
	return id, mapDB(err)
}

func (s *store) lockCommand(ctx context.Context, tx pgx.Tx, id string) (commandRow, bool, error) {
	row := tx.QueryRow(ctx, `SELECT `+commandColumns+` FROM node_commands WHERE id = $1 FOR UPDATE`, id)
	return scanCommand(row)
}

func (s *store) listOpen(ctx context.Context, tx pgx.Tx, nodeID string) ([]commandRow, error) {
	rows, err := tx.Query(ctx, `
		SELECT `+commandColumns+`
		  FROM node_commands
		 WHERE node_id = $1 AND state IN ('pending', 'delivered', 'running')
		 ORDER BY created_at, id
		 FOR UPDATE
	`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []commandRow
	for rows.Next() {
		command, _, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, command)
	}
	return out, rows.Err()
}

func scanCommand(row pgx.Row) (commandRow, bool, error) {
	var command commandRow
	err := row.Scan(
		&command.ID, &command.NodeID, &command.Type, &command.Payload, &command.Nonce, &command.Ciphertext,
		&command.KEKVersion, &command.Deadline, &command.State, &command.ErrorCode, &command.Digest,
		&command.CreatedAt, &command.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return commandRow{}, false, nil
	}
	if err != nil {
		return commandRow{}, false, err
	}
	return command, true, nil
}

func (s *store) updateCommand(ctx context.Context, tx pgx.Tx, row commandRow) error {
	_, err := tx.Exec(ctx, `
		UPDATE node_commands
		   SET state = $2, error_code = $3, digest = $4, updated_at = $5
		 WHERE id = $1
	`, row.ID, row.State, row.ErrorCode, row.Digest, row.UpdatedAt)
	return mapDB(err)
}

func (s *store) insertEvent(ctx context.Context, tx pgx.Tx, commandID, from, to, event string, created time.Time) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO node_command_events (command_id, from_state, to_state, event, created_at)
		VALUES ($1, $2, $3, $4, $5)
	`, commandID, from, to, event, created)
	return err
}

func (s *store) countEvents(ctx context.Context, commandID, event string) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM node_command_events WHERE command_id = $1 AND event = $2
	`, commandID, event).Scan(&count)
	return count, err
}

func (s *store) credentialStatus(ctx context.Context, nodeID string) (string, bool, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback(ctx)
	var status string
	err = tx.QueryRow(ctx, `
		SELECT status
		  FROM node_credentials
		 WHERE node_id = $1
		 ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'retiring' THEN 1 ELSE 2 END, created_at DESC
		 LIMIT 1
	`, nodeID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return status, true, nil
}

func (s *store) commandHistory(ctx context.Context, nodeID string, limit int) ([]CommandRecord, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `
		SELECT id::text, command_type, state, error_code, digest, deadline, updated_at
		  FROM node_commands
		 WHERE node_id = $1
		 ORDER BY updated_at DESC, id DESC
		 LIMIT $2
	`, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CommandRecord{}
	for rows.Next() {
		var record CommandRecord
		if err := rows.Scan(&record.ID, &record.Type, &record.State, &record.ErrorCode, &record.Digest, &record.Deadline, &record.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *store) nodeCatalog(ctx context.Context, nodeID string) (string, string, error) {
	var admin, availability string
	err := s.pool.QueryRow(ctx, `SELECT admin_status, availability FROM nodes WHERE id = $1`, nodeID).Scan(&admin, &availability)
	return admin, availability, err
}

func mapDB(err error) error {
	var pgErr *pgconn.PgError
	if err == nil || !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case "23505", "23514", "23503":
		return agentcontract.ErrValidation
	default:
		return err
	}
}
