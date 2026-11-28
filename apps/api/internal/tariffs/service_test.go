package tariffs

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCreateRejectsInvalidCatalog(t *testing.T) {
	svc := NewService(nil)
	valid := CreateInput{
		Code: "month", Name: "Month", Currency: "RUB", DurationUnit: "month",
		PriceMinor: 9900, DurationCount: 1, MaxDevices: 3, MaxConcurrentConnections: 2,
		IsPublic: true,
	}
	cases := []CreateInput{
		{Name: valid.Name, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: "  ", Name: valid.Name, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Name: valid.Name, Currency: "rub", DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Name: valid.Name, Currency: "RU", DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Name: valid.Name, Currency: valid.Currency, DurationUnit: "week", PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Name: valid.Name, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: 0, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Name: valid.Name, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: 0, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Name: valid.Name, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: 0, MaxConcurrentConnections: valid.MaxConcurrentConnections},
		{Code: valid.Code, Name: valid.Name, Currency: valid.Currency, DurationUnit: valid.DurationUnit, PriceMinor: valid.PriceMinor, DurationCount: valid.DurationCount, MaxDevices: valid.MaxDevices, MaxConcurrentConnections: 0},
	}
	for _, in := range cases {
		_, err := svc.Create(context.Background(), in)
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("create %#v: got %v", in, err)
		}
	}
	_, err := svc.Update(context.Background(), "", UpdateInput{})
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("empty id: %v", err)
	}
	_, err = svc.GetPublic(context.Background(), "")
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("empty get: %v", err)
	}
}

func TestListPublicEmptyCatalog(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DELETE FROM tariffs`); err != nil {
		t.Fatal(err)
	}
	list, err := NewService(pool).ListPublic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if list == nil || len(list) != 0 {
		t.Fatalf("catalog %#v", list)
	}
	body, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "[]" {
		t.Fatalf("json %s", body)
	}
}

func TestPublicCatalogHidesUnpublishedTariffs(t *testing.T) {
	svc := NewService(requirePool(t))
	ctx := context.Background()
	code := testCode(t)
	hidden, err := svc.Create(ctx, sample(code+"-hidden", false))
	if err != nil {
		t.Fatal(err)
	}
	visible, err := svc.Create(ctx, sample(code+"-public", true))
	if err != nil {
		t.Fatal(err)
	}
	list, err := svc.ListPublic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if containsID(list, hidden.ID) {
		t.Fatal("hidden tariff is in the public list")
	}
	if !containsID(list, visible.ID) {
		t.Fatal("public tariff is missing from the list")
	}
	_, err = svc.GetPublic(ctx, hidden.ID)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden get: %v", err)
	}
	got, err := svc.GetPublic(ctx, visible.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != visible.Code || got.Name != "Month" || got.PriceMinor != 9900 || !got.IsPublic {
		t.Fatalf("public tariff: %+v", got)
	}
	_, err = svc.GetPublic(ctx, "not-a-uuid")
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("bad id: %v", err)
	}
}

func TestUpdateKeepsCodeAndCanHideTariff(t *testing.T) {
	svc := NewService(requirePool(t))
	ctx := context.Background()
	created, err := svc.Create(ctx, sample(testCode(t), true))
	if err != nil {
		t.Fatal(err)
	}
	var createdAt time.Time
	if err := testPool.QueryRow(ctx, `SELECT created_at FROM tariffs WHERE id = $1`, created.ID).Scan(&createdAt); err != nil {
		t.Fatal(err)
	}
	updated, err := svc.Update(ctx, created.ID, UpdateInput{
		Name: "Renamed", Currency: "USD", DurationUnit: "day", PriceMinor: 1500,
		DurationCount: 30, MaxDevices: 1, MaxConcurrentConnections: 1, IsPublic: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Code != created.Code || updated.PriceMinor != 1500 || updated.IsPublic {
		t.Fatalf("updated: %+v", updated)
	}
	var storedCode string
	var storedCreated time.Time
	if err := testPool.QueryRow(ctx, `SELECT code, created_at FROM tariffs WHERE id = $1`, created.ID).Scan(&storedCode, &storedCreated); err != nil {
		t.Fatal(err)
	}
	if storedCode != created.Code || !storedCreated.Equal(createdAt) {
		t.Fatalf("code %s created_at changed", storedCode)
	}
	_, err = svc.GetPublic(ctx, created.ID)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden after update: %v", err)
	}
	_, err = testPool.Exec(ctx, `UPDATE tariffs SET code = code || '-next' WHERE id = $1`, created.ID)
	if err == nil || !strings.Contains(err.Error(), "tariffs.code cannot be changed") {
		t.Fatalf("code update: %v", err)
	}
}

func TestDuplicateCodeIsConflict(t *testing.T) {
	svc := NewService(requirePool(t))
	ctx := context.Background()
	code := testCode(t)
	if _, err := svc.Create(ctx, sample(code, true)); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(ctx, sample(code, false))
	if !errors.Is(err, ErrCodeTaken) {
		t.Fatalf("duplicate: %v", err)
	}
}

func TestPublicForOrderUsesCallerTransaction(t *testing.T) {
	svc := NewService(requirePool(t))
	ctx := context.Background()
	created, err := svc.Create(ctx, sample(testCode(t), true))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := testPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE tariffs SET name = 'Pending' WHERE id = $1`, created.ID); err != nil {
		t.Fatal(err)
	}
	seen, err := svc.PublicForOrder(ctx, tx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if seen.Name != "Pending" {
		t.Fatalf("name in tx: %s", seen.Name)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetPublic(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != created.Name {
		t.Fatalf("rolled back name: %s", got.Name)
	}
	tx, err = testPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	missing := "00000000-0000-4000-8000-000000000099"
	if _, err := svc.PublicForOrder(ctx, tx, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing in tx: %v", err)
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM tariffs WHERE id = $1`, created.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("transaction aborted or row gone: %d", n)
	}
}

func TestUpdateMissingTariff(t *testing.T) {
	svc := NewService(requirePool(t))
	_, err := svc.Update(context.Background(), "00000000-0000-4000-8000-000000000088", UpdateInput{
		Name: "Month", Currency: "RUB", DurationUnit: "month", PriceMinor: 100,
		DurationCount: 1, MaxDevices: 1, MaxConcurrentConnections: 1,
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing update: %v", err)
	}
}

func sample(code string, public bool) CreateInput {
	return CreateInput{
		Code: code, Name: "  Month  ", Currency: "RUB", DurationUnit: "month",
		PriceMinor: 9900, DurationCount: 1, MaxDevices: 3, MaxConcurrentConnections: 2,
		IsPublic: public,
	}
}

func testCode(t *testing.T) string {
	t.Helper()
	return strings.ReplaceAll(t.Name(), "/", "_")
}

func containsID(items []Tariff, id string) bool {
	for _, item := range items {
		if item.ID == id {
			return true
		}
	}
	return false
}
