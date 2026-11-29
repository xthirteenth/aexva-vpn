package payments

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/subscriptions"
	"github.com/aexva/vpn/apps/api/internal/tariffs"
	"github.com/aexva/vpn/apps/api/internal/users"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPaymentOrderHTTPAuth(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	auth := newOrderAuth(t, pool, users.Options{})
	handler := newOrderHandler(pool, auth)
	path := "/v1/payment-orders/00000000-0000-4000-8000-000000000001"

	missing := requestOrder(t, handler, path, "")
	assertOrderError(t, missing, http.StatusUnauthorized, "unauthenticated", "authentication required")
	unknown := requestOrder(t, handler, path, "missing-access-token")
	assertOrderError(t, unknown, http.StatusUnauthorized, "unauthenticated", "authentication required")

	short := newOrderAuth(t, pool, users.Options{AccessTTL: time.Millisecond})
	expiredUser := registerOrderUser(t, short, "expired")
	time.Sleep(20 * time.Millisecond)
	expired := requestOrder(t, newOrderHandler(pool, short), path, expiredUser.AccessToken)
	assertOrderError(t, expired, http.StatusUnauthorized, "session_expired", "session expired")

	revoked := registerOrderUser(t, auth, "revoked")
	if err := auth.Logout(ctx, revoked.AccessToken, "", "", "", false, "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	out := requestOrder(t, handler, path, revoked.AccessToken)
	assertOrderError(t, out, http.StatusUnauthorized, "unauthenticated", "authentication required")

	blocked := registerOrderUser(t, auth, "blocked")
	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'blocked' WHERE id = $1`, blocked.UserID); err != nil {
		t.Fatal(err)
	}
	out = requestOrder(t, handler, path, blocked.AccessToken)
	assertOrderError(t, out, http.StatusUnauthorized, "invalid_credentials", "email or password is incorrect")
}

func TestPaymentOrderHTTPReads(t *testing.T) {
	pool := requirePool(t)
	auth := newOrderAuth(t, pool, users.Options{})
	handler := newOrderHandler(pool, auth)
	owner := registerOrderUser(t, auth, "owner")
	other := registerOrderUser(t, auth, "other")
	tariff := makeTariff(t, pool, "order-http", 9900, true)
	order := mustCreate(t, newOrderService(pool), owner.UserID, tariff, "order-http-"+owner.UserID, "desk")

	got := requestOrder(t, handler, "/v1/payment-orders/"+order.ID, owner.AccessToken)
	if got.Code != http.StatusOK {
		t.Fatalf("order %d %s", got.Code, got.Body.String())
	}
	assertOrderKeys(t, got.Body.Bytes())
	var body orderResponse
	decodeOrder(t, got.Body.Bytes(), &body)
	if body.ID != order.ID || body.TariffID != order.TariffID || body.TariffCode != order.TariffCode ||
		body.Provider != order.Provider || body.PriceMinor != order.PriceMinor || body.Currency != order.Currency ||
		body.DurationUnit != order.DurationUnit || body.DurationCount != order.DurationCount ||
		body.MaxDevices != order.MaxDevices || body.MaxConcurrentConnections != order.MaxConcurrentConnections ||
		body.Status != order.Status || !body.CreatedAt.Equal(order.CreatedAt) || !body.UpdatedAt.Equal(order.UpdatedAt) {
		t.Fatalf("body %+v order %+v", body, order)
	}
	for _, forbidden := range []string{"user_id", "request_hash", "provider_payment_id", "subscription_id", "idempotency_key"} {
		if strings.Contains(got.Body.String(), forbidden) {
			t.Fatalf("forbidden %s in %s", forbidden, got.Body.String())
		}
	}

	missing := requestOrder(t, handler, "/v1/payment-orders/00000000-0000-4000-8000-000000000099", owner.AccessToken)
	foreign := requestOrder(t, handler, "/v1/payment-orders/"+order.ID, other.AccessToken)
	assertOrderError(t, missing, http.StatusNotFound, "not_found", "payment order not found")
	if foreign.Code != missing.Code || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("foreign %d %s missing %d %s", foreign.Code, foreign.Body.String(), missing.Code, missing.Body.String())
	}

	invalid := requestOrder(t, handler, "/v1/payment-orders/not-a-uuid", owner.AccessToken)
	assertOrderError(t, invalid, http.StatusBadRequest, "validation_error", "invalid input")
}

func TestPaymentOrderHTTPInternalError(t *testing.T) {
	pool := requirePool(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	handler := NewHandler(newOrderService(pool), func(context.Context, string) (string, error) {
		return "00000000-0000-4000-8000-000000000001", nil
	})
	mux := http.NewServeMux()
	handler.Mount(mux)
	req := httptest.NewRequest(http.MethodGet, "/v1/payment-orders/00000000-0000-4000-8000-000000000099", nil)
	req.Header.Set("Authorization", "Bearer present")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req.WithContext(ctx))
	assertOrderError(t, rec, http.StatusInternalServerError, "internal", "internal error")
}

func newOrderAuth(t *testing.T, pool *pgxpool.Pool, opt users.Options) *users.Service {
	t.Helper()
	return users.NewService(users.NewStore(pool), slog.New(slog.DiscardHandler), opt)
}

func newOrderService(pool *pgxpool.Pool) *Service {
	return NewService(pool, users.NewStore(pool), tariffs.NewService(pool), subscriptions.NewService(pool))
}

func newOrderHandler(pool *pgxpool.Pool, auth *users.Service) *Handler {
	return NewHandler(newOrderService(pool), auth.AuthenticateAccess)
}

func registerOrderUser(t *testing.T, auth *users.Service, name string) users.Issued {
	t.Helper()
	email := strings.ReplaceAll(t.Name(), "/", "_") + "-" + name + "@example.com"
	issued, err := auth.Register(context.Background(), email, "correct-horse", "app", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	return issued
}

func requestOrder(t *testing.T, handler *Handler, path, token string) *httptest.ResponseRecorder {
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

func decodeOrder(t *testing.T, raw []byte, dst any) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		t.Fatalf("json %s: %v", raw, err)
	}
}

func assertOrderKeys(t *testing.T, raw []byte) {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	keys := []string{
		"id", "tariff_id", "tariff_code", "provider", "price_minor", "currency",
		"duration_unit", "duration_count", "max_devices", "max_concurrent_connections",
		"status", "created_at", "updated_at",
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

func assertOrderError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	decodeOrder(t, rec.Body.Bytes(), &body)
	if rec.Code != status || body.Error.Code != code || body.Error.Message != message {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}
