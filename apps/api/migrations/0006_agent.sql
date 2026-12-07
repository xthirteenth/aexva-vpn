-- +goose Up
-- Enrollment tokens, agent credentials, heartbeats, and commands.
-- These rows do not change nodes.admin_status or nodes.availability.

CREATE TABLE node_enrollment_tokens (
    id uuid PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id),
    secret_hash bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL,
    CONSTRAINT node_enrollment_tokens_hash_chk CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT node_enrollment_tokens_window_chk CHECK (
        expires_at > created_at
        AND expires_at <= created_at + interval '15 minutes'
    )
);

CREATE UNIQUE INDEX node_enrollment_tokens_hash_uidx ON node_enrollment_tokens (secret_hash);

CREATE TABLE node_credentials (
    id uuid PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id),
    secret_hash bytea NOT NULL,
    status text NOT NULL,
    confirmed boolean NOT NULL,
    created_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CONSTRAINT node_credentials_hash_chk CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT node_credentials_status_chk CHECK (status IN ('active', 'retiring', 'revoked')),
    CONSTRAINT node_credentials_revoked_chk CHECK (
        (status = 'revoked' AND revoked_at IS NOT NULL)
        OR (status <> 'revoked' AND revoked_at IS NULL)
    )
);

CREATE UNIQUE INDEX node_credentials_hash_uidx ON node_credentials (secret_hash);
CREATE UNIQUE INDEX node_credentials_one_active_uidx ON node_credentials (node_id) WHERE status = 'active';
CREATE UNIQUE INDEX node_credentials_one_retiring_uidx ON node_credentials (node_id) WHERE status = 'retiring';

CREATE TABLE node_agent_reports (
    node_id uuid PRIMARY KEY REFERENCES nodes (id),
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    agent_version text NOT NULL,
    reported_availability text NOT NULL,
    CONSTRAINT node_agent_reports_availability_chk CHECK (reported_availability IN ('reachable', 'unreachable')),
    CONSTRAINT node_agent_reports_version_chk CHECK (
        char_length(agent_version) BETWEEN 1 AND 32
        AND agent_version ~ '^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){0,3}$'
    )
);

CREATE TABLE node_agent_report_addresses (
    node_id uuid NOT NULL REFERENCES node_agent_reports (node_id) ON DELETE CASCADE,
    position integer NOT NULL,
    address text NOT NULL,
    PRIMARY KEY (node_id, position),
    CONSTRAINT node_agent_report_addresses_pos_chk CHECK (position BETWEEN 0 AND 7),
    CONSTRAINT node_agent_report_addresses_value_chk CHECK (
        char_length(address) BETWEEN 1 AND 253
        AND address = lower(address)
        AND address !~ '[[:space:]]'
        AND position('://' IN address) = 0
    )
);

CREATE TABLE node_agent_report_engines (
    node_id uuid NOT NULL REFERENCES node_agent_reports (node_id) ON DELETE CASCADE,
    position integer NOT NULL,
    name text NOT NULL,
    version text NOT NULL,
    PRIMARY KEY (node_id, position),
    CONSTRAINT node_agent_report_engines_pos_chk CHECK (position BETWEEN 0 AND 7),
    CONSTRAINT node_agent_report_engines_name_chk CHECK (
        char_length(name) BETWEEN 1 AND 64
        AND name ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    CONSTRAINT node_agent_report_engines_version_chk CHECK (
        char_length(version) BETWEEN 1 AND 32
        AND version ~ '^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){0,3}$'
    )
);

CREATE TABLE node_agent_report_diagnostics (
    node_id uuid NOT NULL REFERENCES node_agent_reports (node_id) ON DELETE CASCADE,
    position integer NOT NULL,
    code text NOT NULL,
    message text NOT NULL,
    PRIMARY KEY (node_id, position),
    CONSTRAINT node_agent_report_diagnostics_pos_chk CHECK (position BETWEEN 0 AND 7),
    CONSTRAINT node_agent_report_diagnostics_code_chk CHECK (
        char_length(code) BETWEEN 1 AND 64
        AND code ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    CONSTRAINT node_agent_report_diagnostics_message_chk CHECK (char_length(message) BETWEEN 1 AND 512)
);

CREATE TABLE node_commands (
    id uuid PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id),
    command_type text NOT NULL,
    public_payload bytea,
    secret_nonce bytea,
    secret_ciphertext bytea,
    kek_version integer,
    deadline timestamptz NOT NULL,
    state text NOT NULL,
    error_code text NOT NULL DEFAULT '',
    digest text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT node_commands_type_chk CHECK (
        char_length(command_type) BETWEEN 1 AND 64
        AND command_type ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    CONSTRAINT node_commands_state_chk CHECK (
        state IN ('pending', 'delivered', 'running', 'succeeded', 'failed', 'expired', 'cancelled')
    ),
    CONSTRAINT node_commands_payload_chk CHECK (public_payload IS NULL OR octet_length(public_payload) <= 65536),
    CONSTRAINT node_commands_secret_chk CHECK (
        (secret_nonce IS NULL AND secret_ciphertext IS NULL AND kek_version IS NULL)
        OR (
            octet_length(secret_nonce) = 12
            AND octet_length(secret_ciphertext) BETWEEN 1 AND 65536
            AND kek_version >= 1
        )
    ),
    CONSTRAINT node_commands_digest_chk CHECK (digest = '' OR digest ~ '^[a-f0-9]{64}$'),
    CONSTRAINT node_commands_error_chk CHECK (
        char_length(error_code) <= 64
        AND (error_code = '' OR error_code ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$')
    ),
    CONSTRAINT node_commands_deadline_chk CHECK (
        deadline > created_at
        AND deadline <= created_at + interval '24 hours'
    )
);

CREATE INDEX node_commands_node_open_idx ON node_commands (node_id, created_at, id)
    WHERE state IN ('pending', 'delivered', 'running');

CREATE TABLE node_command_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    command_id uuid NOT NULL REFERENCES node_commands (id),
    from_state text NOT NULL,
    to_state text NOT NULL,
    event text NOT NULL,
    created_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE node_command_events;
DROP TABLE node_commands;
DROP TABLE node_agent_report_diagnostics;
DROP TABLE node_agent_report_engines;
DROP TABLE node_agent_report_addresses;
DROP TABLE node_agent_reports;
DROP TABLE node_credentials;
DROP TABLE node_enrollment_tokens;
