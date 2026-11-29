-- +goose Up
CREATE TABLE countries (
    code text PRIMARY KEY,
    name text NOT NULL,
    accepts_nodes boolean NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT countries_code_chk CHECK (code ~ '^[A-Z]{2}$'),
    CONSTRAINT countries_name_chk CHECK (char_length(name) BETWEEN 1 AND 80)
);

CREATE TABLE nodes (
    id uuid PRIMARY KEY,
    code text NOT NULL,
    name text NOT NULL,
    country_code text NOT NULL REFERENCES countries (code),
    region text NOT NULL,
    city text NOT NULL,
    admin_status text NOT NULL,
    availability text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT nodes_code_chk CHECK (
        char_length(code) BETWEEN 1 AND 64
        AND code ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    CONSTRAINT nodes_name_chk CHECK (char_length(name) BETWEEN 1 AND 100),
    CONSTRAINT nodes_region_chk CHECK (char_length(region) <= 80),
    CONSTRAINT nodes_city_chk CHECK (char_length(city) <= 80),
    CONSTRAINT nodes_admin_status_chk CHECK (admin_status IN ('enabled', 'disabled')),
    CONSTRAINT nodes_availability_chk CHECK (availability IN ('unknown', 'reachable', 'unreachable'))
);

CREATE UNIQUE INDEX nodes_code_uidx ON nodes (code);
CREATE INDEX nodes_country_code_idx ON nodes (country_code, code);

-- A node keeps at least one address. The check is deferred so a replacement
-- can delete the old set and insert the new one in the same transaction.
CREATE TABLE node_addresses (
    id uuid PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    address text NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT node_addresses_value_chk CHECK (
        char_length(address) BETWEEN 1 AND 253
        AND address = lower(address)
        AND address !~ '[[:space:]]'
        AND position('://' IN address) = 0
    )
);

CREATE UNIQUE INDEX node_addresses_node_value_uidx ON node_addresses (node_id, address);

-- Numeric versions only: one to four components, no prerelease or build metadata.
-- +goose StatementBegin
CREATE FUNCTION node_version_lte(left_version text, right_version text)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog, public
AS $$
DECLARE
    left_parts text[];
    right_parts text[];
    i integer;
    lv integer;
    rv integer;
BEGIN
    IF left_version IS NULL OR right_version IS NULL
       OR char_length(left_version) > 32 OR char_length(right_version) > 32 THEN
        RETURN false;
    END IF;
    IF left_version !~ '^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){0,3}$'
       OR right_version !~ '^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){0,3}$' THEN
        RETURN false;
    END IF;
    left_parts := string_to_array(left_version, '.');
    right_parts := string_to_array(right_version, '.');
    FOR i IN 1..4 LOOP
        lv := 0;
        rv := 0;
        IF i <= cardinality(left_parts) THEN
            lv := left_parts[i]::integer;
        END IF;
        IF i <= cardinality(right_parts) THEN
            rv := right_parts[i]::integer;
        END IF;
        IF lv < rv THEN
            RETURN true;
        END IF;
        IF lv > rv THEN
            RETURN false;
        END IF;
    END LOOP;
    RETURN true;
END;
$$;
-- +goose StatementEnd

-- adapter_id is one registry implementation. protocol is the product protocol,
-- so two adapters of one protocol can both be attached to the same node.
CREATE TABLE node_protocols (
    id uuid PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    adapter_id text NOT NULL,
    protocol text NOT NULL,
    admin_status text NOT NULL,
    availability text NOT NULL,
    engine_name text NOT NULL,
    engine_min_version text,
    engine_max_version text,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT node_protocols_adapter_chk CHECK (
        char_length(adapter_id) BETWEEN 1 AND 64
        AND adapter_id ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    CONSTRAINT node_protocols_protocol_chk CHECK (
        char_length(protocol) BETWEEN 1 AND 64
        AND protocol ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    CONSTRAINT node_protocols_admin_status_chk CHECK (admin_status IN ('enabled', 'disabled')),
    CONSTRAINT node_protocols_availability_chk CHECK (availability IN ('unknown', 'reachable', 'unreachable')),
    CONSTRAINT node_protocols_engine_chk CHECK (
        char_length(engine_name) BETWEEN 1 AND 64
        AND engine_name ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    CONSTRAINT node_protocols_min_chk CHECK (
        engine_min_version IS NULL
        OR (
            char_length(engine_min_version) <= 32
            AND engine_min_version ~ '^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){0,3}$'
        )
    ),
    CONSTRAINT node_protocols_max_chk CHECK (
        engine_max_version IS NULL
        OR (
            char_length(engine_max_version) <= 32
            AND engine_max_version ~ '^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){0,3}$'
        )
    ),
    CONSTRAINT node_protocols_range_chk CHECK (
        engine_min_version IS NULL
        OR engine_max_version IS NULL
        OR node_version_lte(engine_min_version, engine_max_version)
    )
);

CREATE UNIQUE INDEX node_protocols_node_adapter_uidx ON node_protocols (node_id, adapter_id);
CREATE INDEX node_protocols_protocol_idx ON node_protocols (node_id, protocol, adapter_id);

-- Closing a country keeps nodes already stored there and rejects a new one.
-- +goose StatementBegin
CREATE FUNCTION nodes_country_open()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    open boolean;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.country_code IS NOT DISTINCT FROM OLD.country_code THEN
        RETURN NEW;
    END IF;

    -- The node row is already locked by this INSERT or UPDATE. Waiting for the
    -- country would deadlock with a transaction that locked the country first.
    BEGIN
        SELECT accepts_nodes
          INTO open
          FROM countries
         WHERE code = NEW.country_code
         FOR UPDATE NOWAIT;
    EXCEPTION
        WHEN lock_not_available THEN
            RAISE EXCEPTION 'country row is already locked'
                USING ERRCODE = '55P03', CONSTRAINT = 'nodes_country_lock';
    END;

    IF NOT FOUND OR NOT open THEN
        RAISE EXCEPTION 'country does not accept nodes'
            USING ERRCODE = '23514', CONSTRAINT = 'nodes_country_open';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER nodes_country_open_biu
    BEFORE INSERT OR UPDATE OF country_code ON nodes
    FOR EACH ROW
    EXECUTE FUNCTION nodes_country_open();

-- +goose StatementBegin
CREATE FUNCTION nodes_address_required()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM node_addresses WHERE node_id = NEW.id) THEN
        RAISE EXCEPTION 'node requires an address'
            USING ERRCODE = '23514', CONSTRAINT = 'nodes_address_required';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER nodes_address_required_ai
    AFTER INSERT ON nodes
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION nodes_address_required();

-- INSERT locks the node before the new address row exists.
-- DELETE already holds the address row, so waiting here for the node deadlocks
-- with a transaction that locked the node first. NOWAIT takes a free node and
-- fails immediately when that node lock is held elsewhere.
-- +goose StatementBegin
CREATE FUNCTION node_addresses_lock_node()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    target uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        target := OLD.node_id;
        BEGIN
            PERFORM 1
               FROM nodes
              WHERE id = target
              FOR UPDATE NOWAIT;
        EXCEPTION
            WHEN lock_not_available THEN
                RAISE EXCEPTION 'node row is already locked'
                    USING ERRCODE = '55P03', CONSTRAINT = 'node_addresses_node_lock';
        END;
        RETURN OLD;
    END IF;
    PERFORM 1
       FROM nodes
      WHERE id = NEW.node_id
      FOR UPDATE;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER node_addresses_lock_node_bid
    BEFORE INSERT OR DELETE ON node_addresses
    FOR EACH ROW
    EXECUTE FUNCTION node_addresses_lock_node();

-- +goose StatementBegin
CREATE FUNCTION node_addresses_keep_one()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    PERFORM 1
       FROM nodes
      WHERE id = OLD.node_id
      FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM node_addresses WHERE node_id = OLD.node_id) THEN
        RAISE EXCEPTION 'node requires an address'
            USING ERRCODE = '23514', CONSTRAINT = 'nodes_address_required';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER node_addresses_keep_one_ad
    AFTER DELETE ON node_addresses
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION node_addresses_keep_one();

-- +goose Down
DROP TABLE IF EXISTS node_protocols;
DROP TABLE IF EXISTS node_addresses;
DROP TABLE IF EXISTS nodes;
DROP TABLE IF EXISTS countries;
DROP FUNCTION IF EXISTS node_addresses_keep_one();
DROP FUNCTION IF EXISTS node_addresses_lock_node();
DROP FUNCTION IF EXISTS nodes_address_required();
DROP FUNCTION IF EXISTS nodes_country_open();
DROP FUNCTION IF EXISTS node_version_lte(text, text);
