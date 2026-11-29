package nodes

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/protocols"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCountryAndNodeCatalog(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	de := createCountry(t, svc, "de", "Germany", true)
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "de", Name: "Deutschland", AcceptsNodes: true}); !errors.Is(err, ErrCountryCodeTaken) {
		t.Fatalf("duplicate country: %v", err)
	}
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "D", Name: "Bad", AcceptsNodes: true}); !errors.Is(err, ErrValidation) {
		t.Fatalf("bad country: %v", err)
	}

	node, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "de-fra-1", Name: "Frankfurt 1", CountryCode: "de", Region: "Hesse", City: "Frankfurt",
		AdminStatus: AdminEnabled, Addresses: []string{"VPN.Example.COM", "2001:db8::1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if node.Availability != AvailabilityUnknown || node.AdminStatus != AdminEnabled || node.CountryCode != de.Code {
		t.Fatalf("node %#v", node)
	}
	expectConstraint(t, pool, `
		INSERT INTO nodes (
		    id, code, name, country_code, region, city, admin_status, availability, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), 'de-bare-1', 'Bare', 'DE', '', '', 'enabled', 'unknown',
		    transaction_timestamp(), transaction_timestamp()
		)
	`, "nodes_address_required")
	if len(node.Addresses) != 2 || node.Addresses[0].Address != "2001:db8::1" || node.Addresses[1].Address != "vpn.example.com" {
		t.Fatalf("addresses %#v", node.Addresses)
	}
	expectConstraint(t, pool, `DELETE FROM node_addresses WHERE node_id = $1`, "nodes_address_required", node.ID)
	keptAfterDelete, err := svc.GetNode(ctx, node.ID)
	if err != nil || len(keptAfterDelete.Addresses) != 2 {
		t.Fatalf("addresses after rejected delete: %v %#v", err, keptAfterDelete.Addresses)
	}
	if _, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "de-fra-1", Name: "Again", CountryCode: "DE", AdminStatus: AdminEnabled, Addresses: []string{"other.example"},
	}); !errors.Is(err, ErrNodeCodeTaken) {
		t.Fatalf("duplicate node: %v", err)
	}
	if _, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "de-ber-1", Name: "Berlin", CountryCode: "ZZ", AdminStatus: AdminEnabled, Addresses: []string{"berlin.example"},
	}); !errors.Is(err, ErrCountryNotFound) {
		t.Fatalf("missing country: %v", err)
	}

	closed, err := svc.UpdateCountry(ctx, "DE", "Germany", false)
	if err != nil || closed.AcceptsNodes {
		t.Fatalf("close: %v %#v", err, closed)
	}
	kept, err := svc.GetNode(ctx, node.ID)
	if err != nil || kept.Availability != AvailabilityUnknown {
		t.Fatalf("kept: %v %#v", err, kept)
	}
	if _, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "de-ber-1", Name: "Berlin", CountryCode: "de", AdminStatus: AdminDisabled, Addresses: []string{"berlin.example"},
	}); !errors.Is(err, ErrCountryClosed) {
		t.Fatalf("closed country: %v", err)
	}
	disabled, err := svc.SetNodeAdminStatus(ctx, node.ID, AdminDisabled)
	if err != nil || disabled.AdminStatus != AdminDisabled || disabled.Availability != AvailabilityUnknown {
		t.Fatalf("disable: %v %#v", err, disabled)
	}

	nl, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "nl", Name: "Netherlands", AcceptsNodes: true})
	if err != nil {
		t.Fatal(err)
	}
	moved, err := svc.SetNodeCountry(ctx, node.ID, nl.Code)
	if err != nil || moved.CountryCode != "NL" || moved.Availability != AvailabilityUnknown {
		t.Fatalf("move: %v %#v", err, moved)
	}
	if _, err := svc.UpdateCountry(ctx, "nl", "Netherlands", false); err != nil {
		t.Fatal(err)
	}
	profile, err := svc.UpdateNode(ctx, node.ID, NodeProfile{Name: "Amsterdam 1", Region: "North Holland", City: "Amsterdam"})
	if err != nil || profile.Name != "Amsterdam 1" || profile.CountryCode != "NL" || profile.Availability != AvailabilityUnknown {
		t.Fatalf("profile: %v %#v", err, profile)
	}

	replaced, err := svc.ReplaceAddresses(ctx, node.ID, []string{"ams.example", "::1"})
	if err != nil || len(replaced.Addresses) != 2 || replaced.Addresses[0].Address != "::1" {
		t.Fatalf("replace: %v %#v", err, replaced.Addresses)
	}
	if _, err := svc.ReplaceAddresses(ctx, node.ID, nil); !errors.Is(err, ErrValidation) {
		t.Fatalf("empty addresses: %v", err)
	}
	if _, err := svc.ReplaceAddresses(ctx, node.ID, []string{"AMS.Example", "ams.example"}); !errors.Is(err, ErrAddressTaken) {
		t.Fatalf("duplicate address: %v", err)
	}
	expectConstraint(t, pool, `UPDATE nodes SET availability = 'up' WHERE id = $1`, "nodes_availability_chk", node.ID)

	listed, err := svc.ListNodes(ctx)
	if err != nil || !hasNode(listed, "de-fra-1") {
		t.Fatalf("list: %v %#v", err, listed)
	}
	countries, err := svc.ListCountries(ctx)
	if err != nil || !hasCountry(countries, "DE") || !hasCountry(countries, "NL") {
		t.Fatalf("countries: %v %#v", err, countries)
	}
}

func TestNodeProtocolsStayUnknown(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "fi", Name: "Finland", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	node, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "fi-hel-1", Name: "Helsinki", CountryCode: "fi", AdminStatus: AdminEnabled,
		Addresses: []string{"hel.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := svc.AttachProtocol(ctx, AttachProtocolInput{
		NodeID: node.ID, AdapterID: "wireguard", Protocol: "wireguard", AdminStatus: AdminEnabled,
		Engine: protocols.EngineCompatibility{Name: "wireguard", MinVersion: "1.0.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.AttachProtocol(ctx, AttachProtocolInput{
		NodeID: node.ID, AdapterID: "wireguard.userspace", Protocol: "wireguard", AdminStatus: AdminDisabled,
		Engine: protocols.EngineCompatibility{Name: "wireguard-go", MinVersion: "0.0.1", MaxVersion: "1.2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Availability != AvailabilityUnknown || second.Availability != AvailabilityUnknown || second.Protocol != "wireguard" {
		t.Fatalf("bindings %#v %#v", first, second)
	}
	if _, err := svc.AttachProtocol(ctx, AttachProtocolInput{
		NodeID: node.ID, AdapterID: "wireguard", Protocol: "wireguard", AdminStatus: AdminEnabled,
		Engine: protocols.EngineCompatibility{Name: "wireguard", MinVersion: "1.0.0"},
	}); !errors.Is(err, ErrAdapterAttached) {
		t.Fatalf("duplicate adapter: %v", err)
	}
	if _, err := svc.AttachProtocol(ctx, AttachProtocolInput{
		NodeID: node.ID, AdapterID: "WireGuard", Protocol: "wireguard", AdminStatus: AdminEnabled,
		Engine: protocols.EngineCompatibility{Name: "wireguard"},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("bad adapter: %v", err)
	}
	if _, err := svc.AttachProtocol(ctx, AttachProtocolInput{
		NodeID: node.ID, AdapterID: "vless", Protocol: "vless", AdminStatus: AdminEnabled,
		Engine: protocols.EngineCompatibility{Name: "xray", MinVersion: "2", MaxVersion: "1.0.0"},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("bad range: %v", err)
	}
	changed, err := svc.SetProtocolAdminStatus(ctx, node.ID, second.ID, AdminEnabled)
	if err != nil || changed.AdminStatus != AdminEnabled || changed.Availability != AvailabilityUnknown {
		t.Fatalf("status: %v %#v", err, changed)
	}
	list, err := svc.ListNodeProtocols(ctx, node.ID)
	if err != nil || len(list) != 2 || list[0].AdapterID != "wireguard" || list[1].AdapterID != "wireguard.userspace" {
		t.Fatalf("list: %v %#v", err, list)
	}
	expectConstraint(t, pool, `
		INSERT INTO node_protocols (
		    id, node_id, adapter_id, protocol, admin_status, availability,
		    engine_name, engine_min_version, engine_max_version, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, 'naiveproxy', 'naiveproxy', 'enabled', 'unknown',
		    'naive', '1.2-beta', NULL, transaction_timestamp(), transaction_timestamp()
		)
	`, "node_protocols_min_chk", node.ID)
	_ = pool
}

func TestCreateNodeWaitsForCountryClose(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "se", Name: "Sweden", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var code string
	if err := tx.QueryRow(ctx, `SELECT code FROM countries WHERE code = 'SE' FOR UPDATE`).Scan(&code); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.CreateNode(context.Background(), CreateNodeInput{
			Code: "se-sto-1", Name: "Stockholm", CountryCode: "se", AdminStatus: AdminEnabled,
			Addresses: []string{"sto.example"},
		})
		done <- err
	}()
	waitForUngrantedLock(t, pool, "countries")
	if _, err := tx.Exec(ctx, `UPDATE countries SET accepts_nodes = false, updated_at = transaction_timestamp() WHERE code = 'SE'`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrCountryClosed) {
		t.Fatalf("create: %v", err)
	}
	list, err := svc.ListNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range list {
		if node.Code == "se-sto-1" {
			t.Fatal("node was created after the country closed")
		}
	}
}

func hasNode(list []Node, code string) bool {
	for _, node := range list {
		if node.Code == code {
			return true
		}
	}
	return false
}

func hasCountry(list []Country, code string) bool {
	for _, country := range list {
		if country.Code == code {
			return true
		}
	}
	return false
}

func TestConcurrentAddressDeletesKeepOne(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "pl", Name: "Poland", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	node, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "pl-waw-1", Name: "Warsaw", CountryCode: "pl", AdminStatus: AdminEnabled,
		Addresses: []string{"a.example", "b.example"},
	})
	if err != nil || len(node.Addresses) != 2 {
		t.Fatalf("node: %v %#v", err, node.Addresses)
	}
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM nodes WHERE id = $1 FOR UPDATE`, node.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM node_addresses WHERE id = $1`, node.Addresses[0].ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := pool.Acquire(context.Background())
		if err != nil {
			done <- err
			return
		}
		defer conn.Release()
		other, err := conn.Begin(context.Background())
		if err != nil {
			done <- err
			return
		}
		defer other.Rollback(context.Background())
		if _, err := other.Exec(context.Background(), `SELECT 1 FROM nodes WHERE id = $1 FOR UPDATE`, node.ID); err != nil {
			done <- err
			return
		}
		if _, err := other.Exec(context.Background(), `DELETE FROM node_addresses WHERE id = $1`, node.Addresses[1].ID); err != nil {
			done <- err
			return
		}
		done <- other.Commit(context.Background())
	}()
	waitForUngrantedLock(t, pool, "nodes")
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var pgErr *pgconn.PgError
	if err := <-done; !errors.As(err, &pgErr) || pgErr.ConstraintName != "nodes_address_required" {
		t.Fatalf("second delete: %v", err)
	}
	kept, err := svc.GetNode(ctx, node.ID)
	if err != nil || len(kept.Addresses) != 1 || kept.Addresses[0].Address != "b.example" {
		t.Fatalf("kept: %v %#v", err, kept.Addresses)
	}
}

func TestReplaceAddressesAndAddressDeleteDoNotDeadlock(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "cz", Name: "Czechia", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	node, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "cz-prg-1", Name: "Prague", CountryCode: "cz", AdminStatus: AdminEnabled,
		Addresses: []string{"a.example", "b.example"},
	})
	if err != nil || len(node.Addresses) != 2 {
		t.Fatalf("node: %v %#v", err, node.Addresses)
	}
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT id FROM node_addresses WHERE id = $1 FOR UPDATE`, node.Addresses[1].ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		replaceCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := svc.ReplaceAddresses(replaceCtx, node.ID, []string{"c.example"})
		done <- err
	}()
	waitForUngrantedLock(t, pool, "node_addresses")
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '3s'`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `DELETE FROM node_addresses WHERE id = $1`, node.Addresses[1].ID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" || pgErr.ConstraintName != "node_addresses_node_lock" {
		t.Fatalf("delete: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("replace: %v", err)
	}
	kept, err := svc.GetNode(ctx, node.ID)
	if err != nil || len(kept.Addresses) != 1 || kept.Addresses[0].Address != "c.example" {
		t.Fatalf("kept: %v %#v", err, kept.Addresses)
	}
}

func TestSetNodeCountryAndDirectMoveDoNotDeadlock(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "be", Name: "Belgium", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "lu", Name: "Luxembourg", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	node, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "be-bru-1", Name: "Brussels", CountryCode: "be", AdminStatus: AdminEnabled,
		Addresses: []string{"bru.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM nodes WHERE id = $1 FOR UPDATE`, node.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		moveCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := svc.SetNodeCountry(moveCtx, node.ID, "lu")
		done <- err
	}()
	waitForUngrantedLock(t, pool, "nodes")
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '3s'`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `
		UPDATE nodes
		   SET country_code = 'LU', updated_at = transaction_timestamp()
		 WHERE id = $1
	`, node.ID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" || pgErr.ConstraintName != "nodes_country_lock" {
		t.Fatalf("move: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("service move: %v", err)
	}
	kept, err := svc.GetNode(ctx, node.ID)
	if err != nil || kept.CountryCode != "LU" {
		t.Fatalf("kept: %v %#v", err, kept)
	}
}

func TestMoveWaitsForCountryClose(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "no", Name: "Norway", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "dk", Name: "Denmark", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	node, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "no-osl-1", Name: "Oslo", CountryCode: "no", AdminStatus: AdminEnabled,
		Addresses: []string{"osl.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var code string
	if err := tx.QueryRow(ctx, `SELECT code FROM countries WHERE code = 'DK' FOR UPDATE`).Scan(&code); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.SetNodeCountry(context.Background(), node.ID, "dk")
		done <- err
	}()
	waitForUngrantedLock(t, pool, "countries")
	if _, err := tx.Exec(ctx, `UPDATE countries SET accepts_nodes = false, updated_at = transaction_timestamp() WHERE code = 'DK'`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrCountryClosed) {
		t.Fatalf("move: %v", err)
	}
	kept, err := svc.GetNode(ctx, node.ID)
	if err != nil || kept.CountryCode != "NO" {
		t.Fatalf("kept: %v %#v", err, kept)
	}
}

func TestEngineVersionsMatchGo(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	pairs := [][2]string{
		{"1.2", "1.2.0"},
		{"1.2.0", "1.2"},
		{"1.2", "1.10"},
		{"1.10", "1.2"},
		{"0", "0.0.0"},
		{"0.0.0", "0"},
		{"1.0", "1"},
		{"0.1.0", "0.1"},
		{"1.2.0.0", "1.2"},
		{"99999999", "99999999"},
		{"1.2.3", "1.2.3.0"},
	}
	for _, pair := range pairs {
		var sqlLTE bool
		if err := pool.QueryRow(ctx, `SELECT node_version_lte($1, $2)`, pair[0], pair[1]).Scan(&sqlLTE); err != nil {
			t.Fatal(err)
		}
		goLTE, ok := goVersionLTE(pair[0], pair[1])
		if !ok || sqlLTE != goLTE {
			t.Fatalf("%s <= %s sql=%v go=%v ok=%v", pair[0], pair[1], sqlLTE, goLTE, ok)
		}
	}
	longVersion := "12345678.12345678.12345678.123456"
	var accepted bool
	if err := pool.QueryRow(ctx, `SELECT node_version_lte($1, $1)`, longVersion).Scan(&accepted); err != nil {
		t.Fatal(err)
	}
	if accepted || goVersionAccepted(longVersion) {
		t.Fatalf("long version accepted sql=%v", accepted)
	}
	svc := NewService(pool)
	if _, err := svc.CreateCountry(ctx, CreateCountryInput{Code: "at", Name: "Austria", AcceptsNodes: true}); err != nil {
		t.Fatal(err)
	}
	node, err := svc.CreateNode(ctx, CreateNodeInput{
		Code: "at-vie-1", Name: "Vienna", CountryCode: "at", AdminStatus: AdminEnabled,
		Addresses: []string{"vie.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AttachProtocol(ctx, AttachProtocolInput{
		NodeID: node.ID, AdapterID: "mieru", Protocol: "mieru", AdminStatus: AdminEnabled,
		Engine: protocols.EngineCompatibility{Name: "mieru", MinVersion: "1.10", MaxVersion: "1.2"},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("min above max: %v", err)
	}
}

func TestMapNodeSeparatesUniqueAndValidation(t *testing.T) {
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23505", ConstraintName: "countries_pkey"}), ErrCountryCodeTaken) {
		t.Fatal("country unique")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23514", ConstraintName: "countries_code_chk"}), ErrValidation) {
		t.Fatal("country check")
	}
	if errors.Is(mapNode(&pgconn.PgError{Code: "23505", ConstraintName: "countries_code_chk"}), ErrCountryCodeTaken) ||
		errors.Is(mapNode(&pgconn.PgError{Code: "23505", ConstraintName: "countries_code_chk"}), ErrValidation) {
		t.Fatal("validation name with unique code was folded")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23505", ConstraintName: "nodes_code_uidx"}), ErrNodeCodeTaken) {
		t.Fatal("node unique")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23514", ConstraintName: "nodes_code_chk"}), ErrValidation) {
		t.Fatal("node check")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23514", ConstraintName: "nodes_country_open"}), ErrCountryClosed) {
		t.Fatal("country closed")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23503", ConstraintName: "nodes_country_code_fkey"}), ErrCountryNotFound) {
		t.Fatal("country fk")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23505", ConstraintName: "node_addresses_node_value_uidx"}), ErrAddressTaken) {
		t.Fatal("address unique")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23514", ConstraintName: "node_addresses_value_chk"}), ErrValidation) {
		t.Fatal("address check")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23505", ConstraintName: "node_protocols_node_adapter_uidx"}), ErrAdapterAttached) {
		t.Fatal("adapter unique")
	}
	if !errors.Is(mapNode(&pgconn.PgError{Code: "23514", ConstraintName: "node_protocols_range_chk"}), ErrValidation) {
		t.Fatal("range check")
	}
	locked := mapNode(&pgconn.PgError{Code: "55P03", ConstraintName: "node_addresses_node_lock"})
	if !errors.Is(locked, ErrNodeLocked) || ErrNodeLocked.Status != http.StatusConflict {
		t.Fatalf("node lock: %v", locked)
	}
	countryLocked := mapNode(&pgconn.PgError{Code: "55P03", ConstraintName: "nodes_country_lock"})
	if !errors.Is(countryLocked, ErrCountryLocked) || ErrCountryLocked.Status != http.StatusConflict {
		t.Fatalf("country lock: %v", countryLocked)
	}
	bare := mapNode(&pgconn.PgError{Code: "55P03"})
	if errors.Is(bare, ErrNodeLocked) || errors.Is(bare, ErrCountryLocked) || errors.Is(bare, ErrValidation) {
		t.Fatalf("bare lock: %v", bare)
	}
}

func goVersionLTE(left, right string) (bool, bool) {
	if !goVersionAccepted(left) || !goVersionAccepted(right) {
		return false, false
	}
	bounded := protocols.EngineCompatibility{Name: "engine", MinVersion: left, MaxVersion: right}
	return bounded.Accepts(left) == nil, true
}

func goVersionAccepted(value string) bool {
	return protocols.EngineCompatibility{Name: "engine", MinVersion: value}.Accepts(value) == nil
}

func createCountry(t *testing.T, svc *Service, code, name string, accepts bool) Country {
	t.Helper()
	country, err := svc.CreateCountry(context.Background(), CreateCountryInput{Code: code, Name: name, AcceptsNodes: accepts})
	if err != nil {
		t.Fatal(err)
	}
	return country
}

func expectConstraint(t *testing.T, pool *pgxpool.Pool, sql, constraint string, args ...any) {
	t.Helper()
	_, err := pool.Exec(context.Background(), sql, args...)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != constraint {
		t.Fatalf("constraint %s: %v", constraint, err)
	}
}

func waitForUngrantedLock(t *testing.T, pool *pgxpool.Pool, table string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var count int
		if err := pool.QueryRow(context.Background(), `
			SELECT count(*)
			  FROM pg_locks l
			  JOIN pg_stat_activity a ON a.pid = l.pid
			 WHERE NOT l.granted
			   AND a.datname = current_database()
			   AND a.query ILIKE '%' || $1 || '%'
		`, table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no waiter for %s", table)
}
