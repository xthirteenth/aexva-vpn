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
        USING ERRCODE = '23514';
END;
$$;
-- +goose StatementEnd

-- The purchase is inserted before subscriptions.period_end moves.
-- At COMMIT the far end must already equal the last purchase.
-- +goose StatementBegin
CREATE FUNCTION subscription_purchases_align_subscription()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    sub_end timestamptz;
    last_end timestamptz;
BEGIN
    SELECT period_end
      INTO sub_end
      FROM subscriptions
     WHERE id = NEW.subscription_id
     FOR UPDATE;

    SELECT max(period_end)
      INTO last_end
      FROM subscription_purchases
     WHERE subscription_id = NEW.subscription_id;

    IF sub_end IS DISTINCT FROM last_end THEN
        RAISE EXCEPTION 'committed subscription period_end must equal the last purchase period_end'
            USING ERRCODE = '23514';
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

CREATE CONSTRAINT TRIGGER subscription_purchases_align_ai
    AFTER INSERT ON subscription_purchases
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION subscription_purchases_align_subscription();

-- +goose Down
DROP TABLE IF EXISTS subscription_purchases;
DROP FUNCTION IF EXISTS subscription_purchases_align_subscription();
DROP FUNCTION IF EXISTS subscription_purchases_immutable();
DROP FUNCTION IF EXISTS subscription_purchases_before_insert();
DROP TABLE IF EXISTS payment_orders;
DROP TABLE IF EXISTS subscriptions;
DROP TABLE IF EXISTS tariffs;
DROP EXTENSION IF EXISTS btree_gist;
