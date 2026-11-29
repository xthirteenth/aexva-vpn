package subscriptions

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/users"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSubscriptionHTTPAuth(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	auth := newAuth(t, pool, users.Options{})
	handler := NewHandler(NewService(pool), auth.AuthenticateAccess)
	paths := []string{"/v1/subscription", "/v1/subscription/purchases"}

	for _, path := range paths {
		missing := requestSubscription(t, handler, path, "")
		assertSubscriptionError(t, missing, http.StatusUnauthorized, "unauthenticated", "authentication required")
		unknown := requestSubscription(t, handler, path, "missing-access-token")
		assertSubscriptionError(t, unknown, http.StatusUnauthorized, "unauthenticated", "authentication required")
	}

	short := newAuth(t, pool, users.Options{AccessTTL: time.Millisecond})
	expiredUser := registerHTTPUser(t, short, "expired")
	time.Sleep(20 * time.Millisecond)
	for _, path := range paths {
		expired := requestSubscription(t, handlerFor(pool, short), path, expiredUser.AccessToken)
		assertSubscriptionError(t, expired, http.StatusUnauthorized, "session_expired", "session expired")
	}

	revoked := registerHTTPUser(t, auth, "revoked")
	if err := auth.Logout(ctx, revoked.AccessToken, "", "", "", false, "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		out := requestSubscription(t, handler, path, revoked.AccessToken)
		assertSubscriptionError(t, out, http.StatusUnauthorized, "unauthenticated", "authentication required")
	}

	blocked := registerHTTPUser(t, auth, "blocked")
	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'blocked' WHERE id = $1`, blocked.UserID); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		out := requestSubscription(t, handler, path, blocked.AccessToken)
		assertSubscriptionError(t, out, http.StatusUnauthorized, "invalid_credentials", "email or password is incorrect")
	}
}

func TestSubscriptionHTTPReads(t *testing.T) {
	pool := requirePool(t)
	auth := newAuth(t, pool, users.Options{})
	handler := NewHandler(NewService(pool), auth.AuthenticateAccess)
	emptyUser := registerHTTPUser(t, auth, "none")

	current := requestSubscription(t, handler, "/v1/subscription", emptyUser.AccessToken)
	if current.Code != http.StatusOK || strings.TrimSpace(current.Body.String()) != `{"status":"none"}` {
		t.Fatalf("none %d %s", current.Code, current.Body.String())
	}
	var none subscriptionNone
	decodeSubscription(t, current.Body.Bytes(), &none)
	if none.Status != "none" {
		t.Fatalf("status %s", none.Status)
	}

	history := requestSubscription(t, handler, "/v1/subscription/purchases", emptyUser.AccessToken)
	if history.Code != http.StatusOK || history.Body.String() != "[]\n" {
		t.Fatalf("empty purchases %d %s", history.Code, history.Body.String())
	}

	paid := registerHTTPUser(t, auth, "paid")
	first, second := creditTwoPurchases(t, pool, paid.UserID)
	got := requestSubscription(t, handler, "/v1/subscription", paid.AccessToken)
	if got.Code != http.StatusOK {
		t.Fatalf("current %d %s", got.Code, got.Body.String())
	}
	assertJSONKeys(t, got.Body.Bytes(), []string{
		"status", "id", "tariff_code", "price_minor", "currency", "duration_unit", "duration_count",
		"max_devices", "max_concurrent_connections", "period_start", "period_end",
	})
	var view subscriptionResponse
	decodeSubscription(t, got.Body.Bytes(), &view)
	if view.Status != "active" || view.ID != first.SubscriptionID || view.TariffCode != first.TariffCode ||
		view.PriceMinor != first.PriceMinor || view.Currency != first.Currency || view.DurationUnit != first.DurationUnit ||
		view.DurationCount != first.DurationCount || view.MaxDevices != first.MaxDevices ||
		view.MaxConcurrentConnections != first.MaxConcurrentConnections ||
		!view.PeriodStart.Equal(first.PeriodStart) || !view.PeriodEnd.Equal(second.PeriodEnd) {
		t.Fatalf("view %+v first %+v second %+v", view, first, second)
	}
	if strings.Contains(got.Body.String(), "user_id") {
		t.Fatalf("user id leaked: %s", got.Body.String())
	}

	list := requestSubscription(t, handler, "/v1/subscription/purchases", paid.AccessToken)
	if list.Code != http.StatusOK {
		t.Fatalf("purchases %d %s", list.Code, list.Body.String())
	}
	var rawPurchases []json.RawMessage
	decodeSubscription(t, list.Body.Bytes(), &rawPurchases)
	if len(rawPurchases) != 2 {
		t.Fatalf("purchases %s", list.Body.String())
	}
	assertJSONKeys(t, rawPurchases[0], []string{
		"id", "subscription_id", "payment_order_id", "tariff_id", "tariff_code", "price_minor", "currency",
		"duration_unit", "duration_count", "max_devices", "max_concurrent_connections", "period_start", "period_end",
	})
	var purchases []purchaseResponse
	decodeSubscription(t, list.Body.Bytes(), &purchases)
	if len(purchases) != 2 || purchases[0].ID != first.ID || purchases[1].ID != second.ID ||
		purchases[0].PaymentOrderID != first.PaymentOrderID || purchases[1].TariffCode != second.TariffCode ||
		!purchases[1].PeriodStart.Equal(first.PeriodEnd) {
		t.Fatalf("purchase fields %+v %+v", purchases[0], purchases[1])
	}
	if strings.Contains(list.Body.String(), "user_id") {
		t.Fatalf("user id leaked: %s", list.Body.String())
	}
}

func TestSubscriptionHTTPInternalError(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	auth := newAuth(t, pool, users.Options{})
	user := registerHTTPUser(t, auth, "broken")
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tariffID := insertTariff(t, ctx, tx, "broken", 9900)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_ai`)
	})
	if _, err := pool.Exec(ctx, `ALTER TABLE subscriptions DISABLE TRIGGER subscriptions_align_ai`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO subscriptions (
		    id, user_id, tariff_id, status, price_minor, currency, duration_unit, duration_count,
		    max_devices, max_concurrent_connections, period_start, period_end, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $2, 'active', 9900, 'RUB', 'month', 1,
		    3, 2, transaction_timestamp(), transaction_timestamp() + interval '1 month',
		    transaction_timestamp(), transaction_timestamp()
		)
	`, user.UserID, tariffID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_ai`); err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(NewService(pool), auth.AuthenticateAccess)
	out := requestSubscription(t, handler, "/v1/subscription", user.AccessToken)
	assertSubscriptionError(t, out, http.StatusInternalServerError, "internal", "internal error")
}

func newAuth(t *testing.T, pool *pgxpool.Pool, opt users.Options) *users.Service {
	t.Helper()
	return users.NewService(users.NewStore(pool), slog.New(slog.DiscardHandler), opt)
}

func handlerFor(pool *pgxpool.Pool, auth *users.Service) *Handler {
	return NewHandler(NewService(pool), auth.AuthenticateAccess)
}

func registerHTTPUser(t *testing.T, auth *users.Service, name string) users.Issued {
	t.Helper()
	email := strings.ReplaceAll(t.Name(), "/", "_") + "-" + name + "@example.com"
	issued, err := auth.Register(context.Background(), email, "correct-horse", "app", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	return issued
}

func creditTwoPurchases(t *testing.T, pool *pgxpool.Pool, userID string) (Purchase, Purchase) {
	t.Helper()
	ctx := context.Background()
	svc := NewService(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tariffID := insertTariff(t, ctx, tx, "http-a", 9900)
	orderID := insertOrder(t, ctx, tx, userID, tariffID, "http-a", 9900, "RUB", "month", 1, 3, 2, "http-a-"+userID)
	lockOrder(t, ctx, tx, orderID)
	first, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: userID, OrderID: orderID, TariffID: tariffID, TariffCode: "http-a",
		PriceMinor: 9900, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 3, MaxConcurrentConnections: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, orderID)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	secondTariff := insertTariff(t, ctx, tx, "http-b", 1500)
	secondOrder := insertOrder(t, ctx, tx, userID, secondTariff, "http-b", 1500, "RUB", "month", 1, 1, 1, "http-b-"+userID)
	lockOrder(t, ctx, tx, secondOrder)
	second, err := svc.Apply(ctx, tx, ApplyInput{
		UserID: userID, OrderID: secondOrder, TariffID: secondTariff, TariffCode: "http-b",
		PriceMinor: 1500, Currency: "RUB", DurationUnit: "month", DurationCount: 1,
		MaxDevices: 1, MaxConcurrentConnections: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	succeed(t, ctx, tx, secondOrder)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return first, second
}

func requestSubscription(t *testing.T, handler *Handler, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	handler.Mount(mux)
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func decodeSubscription(t *testing.T, raw []byte, dst any) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		t.Fatalf("json %s: %v", raw, err)
	}
}

func assertJSONKeys(t *testing.T, raw []byte, keys []string) {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	if len(obj) != len(keys) {
		t.Fatalf("keys %v", obj)
	}
	for _, key := range keys {
		if _, ok := obj[key]; !ok {
			t.Fatalf("missing %s in %s", key, raw)
		}
	}
}

func assertSubscriptionError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	decodeSubscription(t, rec.Body.Bytes(), &body)
	if rec.Code != status || body.Error.Code != code || body.Error.Message != message {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}
