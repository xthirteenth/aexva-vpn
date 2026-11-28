-- +goose Up
ALTER TABLE user_sessions
    ADD COLUMN replay_nonce bytea,
    ADD COLUMN replay_secret bytea,
    ADD COLUMN replay_kek_version smallint,
    ADD COLUMN previous_csrf_secret_hash bytea;

ALTER TABLE user_sessions
    ADD CONSTRAINT user_sessions_replay_chk CHECK (
        (
            replay_nonce IS NULL
            AND replay_secret IS NULL
            AND replay_kek_version IS NULL
            AND previous_csrf_secret_hash IS NULL
        )
        OR
        (
            replay_nonce IS NOT NULL
            AND octet_length(replay_nonce) = 12
            AND replay_secret IS NOT NULL
            AND replay_kek_version IS NOT NULL
            AND replay_kek_version > 0
            AND previous_csrf_secret_hash IS NOT NULL
            AND octet_length(previous_csrf_secret_hash) = 32
        )
    );

CREATE INDEX user_sessions_replay_due_idx
    ON user_sessions (refresh_rotated_at)
    WHERE replay_nonce IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS user_sessions_replay_due_idx;
ALTER TABLE user_sessions DROP CONSTRAINT IF EXISTS user_sessions_replay_chk;
ALTER TABLE user_sessions
    DROP COLUMN IF EXISTS previous_csrf_secret_hash,
    DROP COLUMN IF EXISTS replay_kek_version,
    DROP COLUMN IF EXISTS replay_secret,
    DROP COLUMN IF EXISTS replay_nonce;
