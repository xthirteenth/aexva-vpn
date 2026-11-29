-- +goose Up
CREATE TABLE devices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id),
    app_instance_id text NOT NULL,
    platform text NOT NULL,
    name text NOT NULL,
    status text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    unbound_at timestamptz,
    CONSTRAINT devices_status_chk CHECK (status IN ('active', 'unbound')),
    CONSTRAINT devices_app_instance_id_chk CHECK (char_length(app_instance_id) BETWEEN 1 AND 200),
    CONSTRAINT devices_platform_chk CHECK (char_length(platform) BETWEEN 1 AND 32),
    CONSTRAINT devices_name_chk CHECK (char_length(name) <= 100),
    CONSTRAINT devices_unbound_at_chk CHECK (
        (status = 'active' AND unbound_at IS NULL)
        OR (status = 'unbound' AND unbound_at IS NOT NULL)
    )
);

-- One live installation per user. Another user may have the same instance id.
CREATE UNIQUE INDEX devices_user_instance_active_uidx
    ON devices (user_id, app_instance_id)
    WHERE status = 'active';

CREATE INDEX devices_user_id_idx
    ON devices (user_id, created_at, id);

-- Activation locks the user before the subscription, matching Block and Register.
-- A non-active status returns immediately, so unbind still works after expiry.
-- +goose StatementBegin
CREATE FUNCTION devices_active_limit()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    user_status text;
    allowed integer;
    in_force boolean;
    occupied integer;
BEGIN
    IF NEW.status IS DISTINCT FROM 'active' THEN
        -- Raw unbind must drop live sessions in this transaction, before commit.
        IF TG_OP = 'UPDATE' AND NEW.status = 'unbound' AND OLD.status IS DISTINCT FROM 'unbound' THEN
            UPDATE user_sessions
               SET revoked_at = transaction_timestamp(),
                   replay_nonce = NULL,
                   replay_secret = NULL,
                   replay_kek_version = NULL,
                   previous_csrf_secret_hash = NULL
             WHERE device_id = NEW.id
               AND revoked_at IS NULL;
        END IF;
        RETURN NULL;
    END IF;

    SELECT status
      INTO user_status
      FROM users
     WHERE id = NEW.user_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'device user is missing'
            USING ERRCODE = '23503', CONSTRAINT = 'devices_user_present';
    END IF;
    IF user_status = 'blocked' THEN
        RAISE EXCEPTION 'blocked user cannot activate a device'
            USING ERRCODE = '23514', CONSTRAINT = 'devices_user_blocked';
    END IF;

    SELECT s.max_devices,
           s.status = 'active'
           AND s.period_start <= transaction_timestamp()
           AND transaction_timestamp() < s.period_end
      INTO allowed, in_force
      FROM subscriptions s
     WHERE s.user_id = NEW.user_id
     FOR UPDATE;

    IF NOT FOUND OR NOT in_force THEN
        RAISE EXCEPTION 'active device requires a current subscription'
            USING ERRCODE = '23514', CONSTRAINT = 'devices_subscription_required';
    END IF;

    SELECT count(*)
      INTO occupied
      FROM devices d
     WHERE d.user_id = NEW.user_id
       AND d.status = 'active';

    IF occupied > allowed THEN
        RAISE EXCEPTION 'device limit reached'
            USING ERRCODE = '23514', CONSTRAINT = 'devices_active_limit';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER devices_active_limit_aiu
    AFTER INSERT OR UPDATE OF status ON devices
    FOR EACH ROW
    EXECUTE FUNCTION devices_active_limit();

CREATE TRIGGER devices_user_id_immutable_bu
    BEFORE UPDATE OF user_id ON devices
    FOR EACH ROW
    EXECUTE FUNCTION billing_user_id_immutable();

ALTER TABLE user_sessions
    ADD COLUMN device_id uuid REFERENCES devices (id);

CREATE INDEX user_sessions_device_active_idx
    ON user_sessions (device_id)
    WHERE device_id IS NOT NULL AND revoked_at IS NULL;

-- Binding checks the owner. A later update that keeps device_id must do it again
-- when the session would stay live. Revocation itself stays allowed after unbind.
-- Inserts lock the device row so they wait out an in-flight unbind.
-- +goose StatementBegin
CREATE FUNCTION user_sessions_device_active()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    device_ok boolean;
BEGIN
    -- A revoked device session stays revoked. Clearing device_id first would
    -- otherwise make the next update look like a session that never had a device.
    IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NOT NULL THEN
        IF OLD.device_id IS NOT NULL AND NEW.device_id IS DISTINCT FROM OLD.device_id THEN
            RAISE EXCEPTION 'revoked session cannot be restored'
                USING ERRCODE = '23514', CONSTRAINT = 'user_sessions_revoked';
        END IF;
        IF NEW.revoked_at IS NULL
           AND (OLD.device_id IS NOT NULL OR NEW.device_id IS NOT NULL) THEN
            RAISE EXCEPTION 'revoked session cannot be restored'
                USING ERRCODE = '23514', CONSTRAINT = 'user_sessions_revoked';
        END IF;
    END IF;

    IF NEW.device_id IS NULL THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE'
       AND NEW.device_id IS NOT DISTINCT FROM OLD.device_id
       AND NEW.revoked_at IS NOT NULL THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'INSERT' OR NEW.device_id IS DISTINCT FROM OLD.device_id THEN
        PERFORM 1
           FROM devices
          WHERE id = NEW.device_id
            AND user_id = NEW.user_id
            AND status = 'active'
          FOR UPDATE;
        device_ok := FOUND;
    ELSE
        SELECT EXISTS (
            SELECT 1
              FROM devices
             WHERE id = NEW.device_id
               AND user_id = NEW.user_id
               AND status = 'active'
        )
          INTO device_ok;
    END IF;

    IF NOT device_ok THEN
        RAISE EXCEPTION 'device is not active for this user'
            USING ERRCODE = '23514', CONSTRAINT = 'user_sessions_device_active';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER user_sessions_device_active_biu
    BEFORE INSERT OR UPDATE ON user_sessions
    FOR EACH ROW
    EXECUTE FUNCTION user_sessions_device_active();

-- +goose Down
DROP TRIGGER IF EXISTS user_sessions_device_active_biu ON user_sessions;
DROP FUNCTION IF EXISTS user_sessions_device_active();
DROP INDEX IF EXISTS user_sessions_device_active_idx;
ALTER TABLE user_sessions DROP COLUMN IF EXISTS device_id;
DROP TRIGGER IF EXISTS devices_user_id_immutable_bu ON devices;
DROP TRIGGER IF EXISTS devices_active_limit_aiu ON devices;
DROP FUNCTION IF EXISTS devices_active_limit();
DROP TABLE IF EXISTS devices;
