package tariffs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTariffHTTPCatalog(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DELETE FROM tariffs`); err != nil {
		t.Fatal(err)
	}
	svc := NewService(pool)
	handler := mountTariffs(svc)

	empty := requestTariffs(t, handler, http.MethodGet, "/v1/tariffs")
	if empty.Code != http.StatusOK || empty.Body.String() != "[]\n" {
		t.Fatalf("empty catalog %d %s", empty.Code, empty.Body.String())
	}

	code := testCode(t)
	hidden, err := svc.Create(ctx, sample(code+"-hidden", false))
	if err != nil {
		t.Fatal(err)
	}
	visible, err := svc.Create(ctx, sample(code+"-public", true))
	if err != nil {
		t.Fatal(err)
	}
	list := requestTariffs(t, handler, http.MethodGet, "/v1/tariffs")
	if list.Code != http.StatusOK {
		t.Fatalf("list %d %s", list.Code, list.Body.String())
	}
	var catalog []tariffResponse
	decodeTariffs(t, list, &catalog)
	if len(catalog) != 1 || catalog[0].ID != visible.ID {
		t.Fatalf("catalog %+v", catalog)
	}
	assertTariffJSON(t, catalog[0], visible)

	got := requestTariffs(t, handler, http.MethodGet, "/v1/tariffs/"+visible.ID)
	if got.Code != http.StatusOK {
		t.Fatalf("get %d %s", got.Code, got.Body.String())
	}
	var one tariffResponse
	decodeTariffs(t, got, &one)
	assertTariffJSON(t, one, visible)

	missing := requestTariffs(t, handler, http.MethodGet, "/v1/tariffs/"+hidden.ID)
	assertTariffError(t, missing, http.StatusNotFound, "not_found", "tariff not found")
	unknown := requestTariffs(t, handler, http.MethodGet, "/v1/tariffs/00000000-0000-4000-8000-000000000077")
	assertTariffError(t, unknown, http.StatusNotFound, "not_found", "tariff not found")
	bad := requestTariffs(t, handler, http.MethodGet, "/v1/tariffs/not-a-uuid")
	assertTariffError(t, bad, http.StatusBadRequest, "validation_error", "invalid input")
}

func TestTariffHTTPInternalError(t *testing.T) {
	pool := requirePool(t)
	handler := mountTariffs(NewService(pool))
	req := httptest.NewRequest(http.MethodGet, "/v1/tariffs", nil)
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assertTariffError(t, rec, http.StatusInternalServerError, "internal", "internal error")
}

func mountTariffs(svc *Service) http.Handler {
	mux := http.NewServeMux()
	NewHandler(svc).Mount(mux)
	return mux
}

func requestTariffs(t *testing.T, handler http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeTariffs(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		t.Fatalf("json %s: %v", rec.Body.String(), err)
	}
}

func assertTariffJSON(t *testing.T, got tariffResponse, item Tariff) {
	t.Helper()
	if got.ID != item.ID || got.Code != item.Code || got.Name != item.Name || got.PriceMinor != item.PriceMinor ||
		got.Currency != item.Currency || got.DurationUnit != item.DurationUnit || got.DurationCount != item.DurationCount ||
		got.MaxDevices != item.MaxDevices || got.MaxConcurrentConnections != item.MaxConcurrentConnections {
		t.Fatalf("json %+v tariff %+v", got, item)
	}
}

func assertTariffError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	decodeTariffs(t, rec, &body)
	if rec.Code != status || body.Error.Code != code || body.Error.Message != message {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}
