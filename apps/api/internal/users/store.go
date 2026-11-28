package users

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type User struct {
	ID           string
	Email        string
	PasswordHash string
	Status       string
}

type Session struct {
	ID               string
	UserID           string
	ClientType       string
	AccessHash       []byte
	RefreshHash      []byte
	PreviousRefresh  []byte
	RefreshRotatedAt *time.Time
	AccessExpires    time.Time
	RefreshExpires   time.Time
	CSRFHash         []byte
	PreviousCSRF     []byte
	ReplayNonce      []byte
	ReplaySecret     []byte
	ReplayKEK        int
	RevokedAt        *time.Time
	UserStatus       string
}

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) Begin(ctx context.Context) (pgx.Tx, error) {
	return s.pool.Begin(ctx)
}

func (s *Store) CreateUser(ctx context.Context, tx pgx.Tx, user User, at time.Time) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO users (id, email, password_hash, status, created_at, updated_at)
		VALUES ($1, $2, $3, 'active', $4, $4)`,
		user.ID, user.Email, user.PasswordHash, at,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return errEmailTaken
		}
		return fmt.Errorf("insert user: %w", err)
	}
	return nil
}

func (s *Store) UserByEmail(ctx context.Context, tx pgx.Tx, email string) (*User, error) {
	row := tx.QueryRow(ctx, `
		SELECT id, email, password_hash, status
		FROM users
		WHERE lower(email) = $1`, email)
	var user User
	if err := row.Scan(&user.ID, &user.Email, &user.PasswordHash, &user.Status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

// LockUser locks the user row. Status changes take this lock before any session row.
func (s *Store) LockUser(ctx context.Context, tx pgx.Tx, userID string) (string, error) {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("user not found")
	}
	return status, err
}

func (s *Store) SetUserStatus(ctx context.Context, tx pgx.Tx, userID, status string, at time.Time) error {
	tag, err := tx.Exec(ctx, `
		UPDATE users SET status = $2, updated_at = $3 WHERE id = $1`,
		userID, status, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// ClearExpiredReplay nulls only the replay envelope after the grace window.
// It does not touch expiry, last_used_at, refresh_rotated_at, or users.updated_at.
func (s *Store) ClearExpiredReplay(ctx context.Context, sessionID string, now time.Time, grace time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE user_sessions SET
			replay_nonce = NULL,
			replay_secret = NULL,
			replay_kek_version = NULL,
			previous_csrf_secret_hash = NULL
		WHERE id = $1
			AND replay_nonce IS NOT NULL
			AND refresh_rotated_at IS NOT NULL
			AND refresh_rotated_at < $2`,
		sessionID, now.Add(-grace))
	return err
}

func (s *Store) CreateSession(ctx context.Context, tx pgx.Tx, session Session, at time.Time) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO user_sessions (
			id, user_id, client_type, access_token_hash, refresh_token_hash,
			access_expires_at, refresh_expires_at, csrf_secret_hash, created_at, last_used_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $9
		)`,
		session.ID, session.UserID, session.ClientType, session.AccessHash, session.RefreshHash,
		session.AccessExpires, session.RefreshExpires, session.CSRFHash, at,
	)
	if err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

func (s *Store) SessionByAccess(ctx context.Context, hash []byte) (*Session, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT s.id, s.user_id, s.client_type, s.access_token_hash, s.refresh_token_hash,
			s.previous_refresh_token_hash, s.refresh_rotated_at, s.access_expires_at,
			s.refresh_expires_at, s.csrf_secret_hash, s.previous_csrf_secret_hash,
			s.replay_nonce, s.replay_secret, s.replay_kek_version, s.revoked_at, u.status
		FROM user_sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.access_token_hash = $1`, hash)
	return scanSession(row)
}

// LockByRefresh locks only the session row. A status change locks users first
// and session rows after, so refresh and blocking cannot deadlock.
func (s *Store) LockByRefresh(ctx context.Context, tx pgx.Tx, hash []byte) (*Session, error) {
	row := tx.QueryRow(ctx, `
		SELECT s.id, s.user_id, s.client_type, s.access_token_hash, s.refresh_token_hash,
			s.previous_refresh_token_hash, s.refresh_rotated_at, s.access_expires_at,
			s.refresh_expires_at, s.csrf_secret_hash, s.previous_csrf_secret_hash,
			s.replay_nonce, s.replay_secret, s.replay_kek_version, s.revoked_at, u.status
		FROM user_sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.refresh_token_hash = $1 OR s.previous_refresh_token_hash = $1
		FOR UPDATE OF s`, hash)
	return scanSession(row)
}

func (s *Store) Rotate(ctx context.Context, tx pgx.Tx, session Session, at time.Time) error {
	tag, err := tx.Exec(ctx, `
		UPDATE user_sessions SET
			previous_refresh_token_hash = refresh_token_hash,
			previous_csrf_secret_hash = csrf_secret_hash,
			refresh_token_hash = $2,
			access_token_hash = $3,
			csrf_secret_hash = $4,
			access_expires_at = $5,
			refresh_expires_at = $6,
			refresh_rotated_at = $7,
			last_used_at = $7,
			replay_nonce = $8,
			replay_secret = $9,
			replay_kek_version = $10
		WHERE id = $1 AND revoked_at IS NULL`,
		session.ID, session.RefreshHash, session.AccessHash, session.CSRFHash,
		session.AccessExpires, session.RefreshExpires, at,
		session.ReplayNonce, session.ReplaySecret, session.ReplayKEK,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errUnauth
	}
	return nil
}

func (s *Store) Revoke(ctx context.Context, tx pgx.Tx, sessionID string, at time.Time) error {
	_, err := tx.Exec(ctx, `
		UPDATE user_sessions SET
			revoked_at = $2,
			replay_nonce = NULL,
			replay_secret = NULL,
			replay_kek_version = NULL,
			previous_csrf_secret_hash = NULL
		WHERE id = $1 AND revoked_at IS NULL`, sessionID, at)
	return err
}

func (s *Store) RevokeAll(ctx context.Context, tx pgx.Tx, userID string, at time.Time) error {
	rows, err := tx.Query(ctx, `
		SELECT id FROM user_sessions
		WHERE user_id = $1 AND revoked_at IS NULL
		ORDER BY id
		FOR UPDATE`, userID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	_, err = tx.Exec(ctx, `
		UPDATE user_sessions SET
			revoked_at = $2,
			replay_nonce = NULL,
			replay_secret = NULL,
			replay_kek_version = NULL,
			previous_csrf_secret_hash = NULL
		WHERE user_id = $1 AND revoked_at IS NULL`, userID, at)
	return err
}

func scanSession(row pgx.Row) (*Session, error) {
	var session Session
	var kek *int16
	if err := row.Scan(
		&session.ID, &session.UserID, &session.ClientType, &session.AccessHash, &session.RefreshHash,
		&session.PreviousRefresh, &session.RefreshRotatedAt, &session.AccessExpires,
		&session.RefreshExpires, &session.CSRFHash, &session.PreviousCSRF,
		&session.ReplayNonce, &session.ReplaySecret, &kek, &session.RevokedAt, &session.UserStatus,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if kek != nil {
		session.ReplayKEK = int(*kek)
	}
	return &session, nil
}
