-- +goose Up
CREATE EXTENSION IF NOT EXISTS btree_gist;

CREATE TABLE tariffs (
    id uuid PRIMARY KEY,
    code text NOT NULL,
    name text NOT NULL,
    price_minor bigint NOT NULL,
    currency char(3) NOT NULL,
    duration_unit text NOT NULL,
    duration_count integer NOT NULL,
    max_devices integer NOT NULL,
    max_concurrent_connections integer NOT NULL,
    is_public boolean NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT tariffs_code_chk CHECK (char_length(code) > 0),
    CONSTRAINT tariffs_name_chk CHECK (char_length(name) > 0),
    CONSTRAINT tariffs_price_minor_chk CHECK (price_minor > 0),
    CONSTRAINT tariffs_currency_chk CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT tariffs_duration_unit_chk CHECK (duration_unit IN ('day', 'month', 'year')),
    CONSTRAINT tariffs_duration_count_chk CHECK (duration_count > 0),
    CONSTRAINT tariffs_max_devices_chk CHECK (max_devices > 0),
    CONSTRAINT tariffs_max_concurrent_connections_chk CHECK (max_concurrent_connections > 0)
);

CREATE UNIQUE INDEX tariffs_code_uidx ON tariffs (code);

-- +goose StatementBegin
CREATE FUNCTION tariffs_code_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.code IS DISTINCT FROM OLD.code THEN
        RAISE EXCEPTION 'tariffs.code cannot be changed'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER tariffs_code_immutable_bu
    BEFORE UPDATE OF code ON tariffs
    FOR EACH ROW
    EXECUTE FUNCTION tariffs_code_immutable();

CREATE TABLE subscriptions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id),
    tariff_id uuid NOT NULL REFERENCES tariffs (id),
    status text NOT NULL,
    price_minor bigint NOT NULL,
    currency char(3) NOT NULL,
    duration_unit text NOT NULL,
    duration_count integer NOT NULL,
    max_devices integer NOT NULL,
    max_concurrent_connections integer NOT NULL,
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT subscriptions_status_chk CHECK (status IN ('pending', 'active', 'expired', 'revoked')),
    CONSTRAINT subscriptions_price_minor_chk CHECK (price_minor > 0),
    CONSTRAINT subscriptions_currency_chk CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT subscriptions_duration_unit_chk CHECK (duration_unit IN ('day', 'month', 'year')),
    CONSTRAINT subscriptions_duration_count_chk CHECK (duration_count > 0),
    CONSTRAINT subscriptions_max_devices_chk CHECK (max_devices > 0),
    CONSTRAINT subscriptions_max_concurrent_connections_chk CHECK (max_concurrent_connections > 0),
    CONSTRAINT subscriptions_period_chk CHECK (period_start < period_end)
);

CREATE UNIQUE INDEX subscriptions_user_id_uidx ON subscriptions (user_id);
CREATE INDEX subscriptions_status_period_end_idx ON subscriptions (status, period_end);
CREATE INDEX subscriptions_tariff_id_idx ON subscriptions (tariff_id);
ALTER TABLE subscriptions
    ADD CONSTRAINT subscriptions_id_user_key UNIQUE (id, user_id);

CREATE TABLE payment_orders (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id),
    subscription_id uuid REFERENCES subscriptions (id),
    tariff_id uuid NOT NULL REFERENCES tariffs (id),
    tariff_code text NOT NULL,
    provider text NOT NULL,
    provider_payment_id text,
    idempotency_key text NOT NULL,
    request_hash bytea NOT NULL,
    price_minor bigint NOT NULL,
    currency char(3) NOT NULL,
    duration_unit text NOT NULL,
    duration_count integer NOT NULL,
    max_devices integer NOT NULL,
    max_concurrent_connections integer NOT NULL,
    status text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT payment_orders_tariff_code_chk CHECK (char_length(tariff_code) > 0),
    CONSTRAINT payment_orders_provider_chk CHECK (char_length(provider) > 0),
    CONSTRAINT payment_orders_provider_payment_id_chk CHECK (
        provider_payment_id IS NULL OR char_length(provider_payment_id) > 0
    ),
    CONSTRAINT payment_orders_idempotency_key_chk CHECK (char_length(idempotency_key) > 0),
    CONSTRAINT payment_orders_request_hash_chk CHECK (octet_length(request_hash) = 32),
    CONSTRAINT payment_orders_price_minor_chk CHECK (price_minor > 0),
    CONSTRAINT payment_orders_currency_chk CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT payment_orders_duration_unit_chk CHECK (duration_unit IN ('day', 'month', 'year')),
    CONSTRAINT payment_orders_duration_count_chk CHECK (duration_count > 0),
    CONSTRAINT payment_orders_max_devices_chk CHECK (max_devices > 0),
    CONSTRAINT payment_orders_max_concurrent_connections_chk CHECK (max_concurrent_connections > 0),
    CONSTRAINT payment_orders_status_chk CHECK (
        status IN ('created', 'pending', 'succeeded', 'canceled', 'mismatch')
    ),
    CONSTRAINT payment_orders_succeeded_subscription_chk CHECK (
        status <> 'succeeded' OR subscription_id IS NOT NULL
    ),
    CONSTRAINT payment_orders_subscription_user_fkey
        FOREIGN KEY (subscription_id, user_id) REFERENCES subscriptions (id, user_id),
    CONSTRAINT payment_orders_snapshot_key UNIQUE (
        id, subscription_id, tariff_id, tariff_code, price_minor, currency,
        duration_unit, duration_count, max_devices, max_concurrent_connections
    )
);

CREATE UNIQUE INDEX payment_orders_user_idempotency_uidx
    ON payment_orders (user_id, idempotency_key);
CREATE UNIQUE INDEX payment_orders_provider_payment_uidx
    ON payment_orders (provider, provider_payment_id)
    WHERE provider_payment_id IS NOT NULL;
CREATE INDEX payment_orders_user_status_idx ON payment_orders (user_id, status);
CREATE INDEX payment_orders_subscription_id_idx
    ON payment_orders (subscription_id)
    WHERE subscription_id IS NOT NULL;
CREATE INDEX payment_orders_tariff_id_idx ON payment_orders (tariff_id);

-- Confirmation time is transaction_timestamp() of the inserting transaction.
-- It does not move while the transaction waits, and clock_timestamp() is not used.
-- First purchase: the subscription row already has both bounds, and the start is the confirmation time.
-- Active extension: the start equals subscriptions.period_end, which still equals the previous purchase end.
-- After expiry: the start equals the confirmation time, neither earlier nor later.
-- +goose StatementBegin
CREATE FUNCTION subscription_purchases_before_insert()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    sub_period_start timestamptz;
    sub_period_end timestamptz;
    last_end timestamptz;
    confirmed_at timestamptz;
BEGIN
    confirmed_at := transaction_timestamp();

    SELECT period_start, period_end
      INTO sub_period_start, sub_period_end
      FROM subscriptions
     WHERE id = NEW.subscription_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'subscription not found for purchase'
            USING ERRCODE = '23503';
    END IF;

    SELECT max(period_end)
      INTO last_end
      FROM subscription_purchases
     WHERE subscription_id = NEW.subscription_id;

    IF last_end IS NULL THEN
        IF NEW.period_start IS DISTINCT FROM confirmed_at
           OR NEW.period_start IS DISTINCT FROM sub_period_start
           OR NEW.period_end IS DISTINCT FROM sub_period_end THEN
            RAISE EXCEPTION 'first purchase must start at transaction_timestamp() and match the subscription period'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF sub_period_end IS DISTINCT FROM last_end THEN
        RAISE EXCEPTION 'subscription period_end must equal the last purchase period_end'
            USING ERRCODE = '23514';
    END IF;

    IF confirmed_at < sub_period_end THEN
        IF NEW.period_start > sub_period_end THEN
            RAISE EXCEPTION 'active subscription purchase cannot start after period_end'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.period_start < sub_period_end THEN
            RAISE EXCEPTION 'active subscription purchase cannot start before period_end'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.period_start < confirmed_at THEN
        RAISE EXCEPTION 'purchase after expiry must not start before transaction_timestamp()'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.period_start > confirmed_at THEN
        RAISE EXCEPTION 'purchase after expiry must not start after transaction_timestamp()'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION subscription_purchases_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    RAISE EXCEPTION 'subscription_purchases cannot be updated or deleted'
        USING ERRCODE = '23514', CONSTRAINT = 'subscription_purchases_immutable';
END;
$$;
-- +goose StatementEnd

-- The purchase is inserted before the subscription row is aligned.
-- At COMMIT the subscription matches the purchase that covers this transaction:
-- [period_start, period_end), with the far end equal to max(period_end).
-- An extension leaves the current snapshot and chain start in place.
-- A purchase after expiry becomes the covering purchase, so both must move.
-- The same function also runs for an update of those subscription columns.
-- Deferred NEW keeps the row from the statement that queued the call, so the
-- values are read from subscriptions and every queued call sees the final row.
-- +goose StatementBegin
CREATE FUNCTION subscription_purchases_align_subscription()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sub_id uuid;
    v_confirmed timestamptz;
    v_sub_start timestamptz;
    v_sub_end timestamptz;
    v_sub_tariff uuid;
    v_sub_price bigint;
    v_sub_currency char(3);
    v_sub_unit text;
    v_sub_count integer;
    v_sub_devices integer;
    v_sub_connections integer;
    v_last_end timestamptz;
    v_cover_count integer;
    v_cover_start timestamptz;
    v_tariff uuid;
    v_price bigint;
    v_currency char(3);
    v_unit text;
    v_count integer;
    v_devices integer;
    v_connections integer;
    v_chain_start timestamptz;
BEGIN
    IF TG_TABLE_NAME = 'subscriptions' THEN
        v_sub_id := NEW.id;
    ELSE
        v_sub_id := NEW.subscription_id;
    END IF;
    v_confirmed := transaction_timestamp();

    SELECT period_start, period_end, tariff_id, price_minor, currency,
           duration_unit, duration_count, max_devices, max_concurrent_connections
      INTO v_sub_start, v_sub_end, v_sub_tariff, v_sub_price, v_sub_currency,
           v_sub_unit, v_sub_count, v_sub_devices, v_sub_connections
      FROM subscriptions
     WHERE id = v_sub_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'subscription not found for purchase'
            USING ERRCODE = '23503';
    END IF;

    SELECT max(period_end)
      INTO v_last_end
      FROM subscription_purchases
     WHERE subscription_id = v_sub_id;

    IF v_sub_end IS DISTINCT FROM v_last_end THEN
        RAISE EXCEPTION 'committed subscription period_end must equal the last purchase period_end'
            USING ERRCODE = '23514';
    END IF;

    SELECT count(*)
      INTO v_cover_count
      FROM subscription_purchases
     WHERE subscription_id = v_sub_id
       AND period_start <= v_confirmed
       AND period_end > v_confirmed;

    IF v_cover_count <> 1 THEN
        RAISE EXCEPTION 'subscription must have exactly one purchase covering transaction_timestamp()'
            USING ERRCODE = '23514';
    END IF;

    SELECT period_start, tariff_id, price_minor, currency, duration_unit, duration_count,
           max_devices, max_concurrent_connections
      INTO v_cover_start, v_tariff, v_price, v_currency, v_unit, v_count, v_devices, v_connections
      FROM subscription_purchases
     WHERE subscription_id = v_sub_id
       AND period_start <= v_confirmed
       AND period_end > v_confirmed;

    WITH RECURSIVE chain AS (
        SELECT v_cover_start AS period_start
        UNION ALL
        SELECT p.period_start
          FROM subscription_purchases p
          JOIN chain c ON p.period_end = c.period_start
         WHERE p.subscription_id = v_sub_id
           AND p.period_start < c.period_start
    )
    SELECT min(period_start)
      INTO v_chain_start
      FROM chain;

    IF v_sub_start IS DISTINCT FROM v_chain_start THEN
        RAISE EXCEPTION 'subscription period_start must equal the start of the continuous purchase chain'
            USING ERRCODE = '23514';
    END IF;

    IF v_sub_tariff IS DISTINCT FROM v_tariff
       OR v_sub_price IS DISTINCT FROM v_price
       OR v_sub_currency IS DISTINCT FROM v_currency
       OR v_sub_unit IS DISTINCT FROM v_unit
       OR v_sub_count IS DISTINCT FROM v_count
       OR v_sub_devices IS DISTINCT FROM v_devices
       OR v_sub_connections IS DISTINCT FROM v_connections THEN
        RAISE EXCEPTION 'subscription snapshot must match the purchase covering transaction_timestamp()'
            USING ERRCODE = '23514';
    END IF;

    RETURN NULL;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION billing_user_id_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.user_id IS DISTINCT FROM OLD.user_id THEN
        RAISE EXCEPTION 'user_id cannot be changed by %', TG_NAME
            USING ERRCODE = '23514', CONSTRAINT = 'billing_user_id_immutable';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- Reads the order row at COMMIT. Deferred NEW is only the id of the statement
-- that queued the call, so several status updates are judged by the final row.
-- succeeded matches a purchase of this order, and every other status does not.
-- +goose StatementBegin
CREATE FUNCTION payment_orders_match_purchase()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_order_id uuid;
    v_status text;
    v_has_purchase boolean;
BEGIN
    IF TG_TABLE_NAME = 'payment_orders' THEN
        v_order_id := NEW.id;
    ELSE
        v_order_id := NEW.payment_order_id;
    END IF;

    SELECT status
      INTO v_status
      FROM payment_orders
     WHERE id = v_order_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'payment order not found for purchase'
            USING ERRCODE = '23503', CONSTRAINT = 'payment_orders_purchase_status';
    END IF;

    SELECT EXISTS (
        SELECT 1
          FROM subscription_purchases
         WHERE payment_order_id = v_order_id
    )
      INTO v_has_purchase;

    IF (v_status = 'succeeded') IS DISTINCT FROM v_has_purchase THEN
        RAISE EXCEPTION 'payment order status must match its purchase (%)', TG_NAME
            USING ERRCODE = '23514', CONSTRAINT = 'payment_orders_purchase_status';
    END IF;

    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE TABLE subscription_purchases (
    id uuid PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES subscriptions (id),
    payment_order_id uuid NOT NULL REFERENCES payment_orders (id),
    tariff_id uuid NOT NULL REFERENCES tariffs (id),
    tariff_code text NOT NULL,
    price_minor bigint NOT NULL,
    currency char(3) NOT NULL,
    duration_unit text NOT NULL,
    duration_count integer NOT NULL,
    max_devices integer NOT NULL,
    max_concurrent_connections integer NOT NULL,
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT subscription_purchases_tariff_code_chk CHECK (char_length(tariff_code) > 0),
    CONSTRAINT subscription_purchases_price_minor_chk CHECK (price_minor > 0),
    CONSTRAINT subscription_purchases_currency_chk CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT subscription_purchases_duration_unit_chk CHECK (duration_unit IN ('day', 'month', 'year')),
    CONSTRAINT subscription_purchases_duration_count_chk CHECK (duration_count > 0),
    CONSTRAINT subscription_purchases_max_devices_chk CHECK (max_devices > 0),
    CONSTRAINT subscription_purchases_max_concurrent_connections_chk CHECK (max_concurrent_connections > 0),
    CONSTRAINT subscription_purchases_period_chk CHECK (period_start < period_end),
    -- Every column below is NOT NULL, so MATCH SIMPLE cannot skip this key.
    CONSTRAINT subscription_purchases_order_snapshot_fkey
        FOREIGN KEY (
            payment_order_id, subscription_id, tariff_id, tariff_code, price_minor, currency,
            duration_unit, duration_count, max_devices, max_concurrent_connections
        ) REFERENCES payment_orders (
            id, subscription_id, tariff_id, tariff_code, price_minor, currency,
            duration_unit, duration_count, max_devices, max_concurrent_connections
        ),
    CONSTRAINT subscription_purchases_period_excl EXCLUDE USING gist (
        subscription_id WITH =,
        tstzrange(period_start, period_end) WITH &&
    )
);

CREATE UNIQUE INDEX subscription_purchases_payment_order_id_uidx
    ON subscription_purchases (payment_order_id);
CREATE INDEX subscription_purchases_subscription_period_end_idx
    ON subscription_purchases (subscription_id, period_end);
CREATE INDEX subscription_purchases_tariff_id_idx
    ON subscription_purchases (tariff_id);

CREATE TRIGGER subscription_purchases_period_bi
    BEFORE INSERT ON subscription_purchases
    FOR EACH ROW
    EXECUTE FUNCTION subscription_purchases_before_insert();

CREATE TRIGGER subscription_purchases_immutable_bud
    BEFORE UPDATE OR DELETE ON subscription_purchases
    FOR EACH ROW
    EXECUTE FUNCTION subscription_purchases_immutable();

CREATE TRIGGER subscription_purchases_immutable_trunc
    BEFORE TRUNCATE ON subscription_purchases
    FOR EACH STATEMENT
    EXECUTE FUNCTION subscription_purchases_immutable();

CREATE CONSTRAINT TRIGGER subscription_purchases_align_ai
    AFTER INSERT ON subscription_purchases
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION subscription_purchases_align_subscription();

CREATE CONSTRAINT TRIGGER subscription_purchases_order_status_ai
    AFTER INSERT ON subscription_purchases
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION payment_orders_match_purchase();

-- status and updated_at are not listed: expiry does not insert a purchase.
CREATE CONSTRAINT TRIGGER subscriptions_align_au
    AFTER UPDATE OF
        period_start, period_end, tariff_id, price_minor, currency,
        duration_unit, duration_count, max_devices, max_concurrent_connections
    ON subscriptions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION subscription_purchases_align_subscription();

CREATE CONSTRAINT TRIGGER subscriptions_align_ai
    AFTER INSERT ON subscriptions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION subscription_purchases_align_subscription();

CREATE TRIGGER subscriptions_user_id_immutable_bu
    BEFORE UPDATE OF user_id ON subscriptions
    FOR EACH ROW
    EXECUTE FUNCTION billing_user_id_immutable();

-- INSERT is included so a new succeeded row is checked, not only a later status update.
CREATE CONSTRAINT TRIGGER payment_orders_purchase_status_au
    AFTER INSERT OR UPDATE OF status ON payment_orders
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION payment_orders_match_purchase();

CREATE TRIGGER payment_orders_user_id_immutable_bu
    BEFORE UPDATE OF user_id ON payment_orders
    FOR EACH ROW
    EXECUTE FUNCTION billing_user_id_immutable();

-- +goose Down
DROP TABLE IF EXISTS subscription_purchases;
DROP TRIGGER IF EXISTS subscriptions_align_au ON subscriptions;
DROP TRIGGER IF EXISTS subscriptions_align_ai ON subscriptions;
DROP TRIGGER IF EXISTS subscriptions_user_id_immutable_bu ON subscriptions;
DROP TRIGGER IF EXISTS payment_orders_purchase_status_au ON payment_orders;
DROP TRIGGER IF EXISTS payment_orders_user_id_immutable_bu ON payment_orders;
DROP FUNCTION IF EXISTS subscription_purchases_align_subscription();
DROP FUNCTION IF EXISTS subscription_purchases_immutable();
DROP FUNCTION IF EXISTS subscription_purchases_before_insert();
DROP FUNCTION IF EXISTS payment_orders_match_purchase();
DROP FUNCTION IF EXISTS billing_user_id_immutable();
DROP TABLE IF EXISTS payment_orders;
DROP TABLE IF EXISTS subscriptions;
DROP TABLE IF EXISTS tariffs;
DROP FUNCTION IF EXISTS tariffs_code_immutable();
DROP EXTENSION IF EXISTS btree_gist;
