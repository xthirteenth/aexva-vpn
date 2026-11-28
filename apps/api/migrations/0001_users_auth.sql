-- +goose Up
CREATE TABLE users (
    id uuid PRIMARY KEY,
    email text NOT NULL,
    password_hash text NOT NULL,
    telegram_user_id bigint,
    status text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT users_status_chk CHECK (status IN ('active', 'blocked'))
);

CREATE UNIQUE INDEX users_email_lower_uidx ON users (lower(email));
CREATE UNIQUE INDEX users_telegram_user_id_uidx ON users (telegram_user_id) WHERE telegram_user_id IS NOT NULL;

CREATE TABLE user_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_type text NOT NULL,
    access_token_hash bytea NOT NULL,
    refresh_token_hash bytea NOT NULL,
    previous_refresh_token_hash bytea,
    refresh_rotated_at timestamptz,
    access_expires_at timestamptz NOT NULL,
    refresh_expires_at timestamptz NOT NULL,
    csrf_secret_hash bytea NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL,
    CONSTRAINT user_sessions_client_type_chk CHECK (client_type IN ('web', 'app'))
);

CREATE UNIQUE INDEX user_sessions_access_hash_uidx ON user_sessions (access_token_hash);
CREATE UNIQUE INDEX user_sessions_refresh_hash_uidx ON user_sessions (refresh_token_hash);
CREATE INDEX user_sessions_previous_refresh_idx ON user_sessions (previous_refresh_token_hash) WHERE previous_refresh_token_hash IS NOT NULL;
CREATE INDEX user_sessions_user_active_idx ON user_sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE audit_log (
    id uuid PRIMARY KEY,
    actor_type text NOT NULL,
    actor_id uuid,
    action text NOT NULL,
    entity_type text NOT NULL,
    entity_id uuid,
    before jsonb,
    after jsonb,
    ip inet,
    request_id text,
    created_at timestamptz NOT NULL
);

CREATE INDEX audit_log_action_created_idx ON audit_log (action, created_at);

-- +goose Down
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS user_sessions;
DROP TABLE IF EXISTS users;
