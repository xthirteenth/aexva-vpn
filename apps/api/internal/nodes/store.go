package nodes

import (
	"context"
	"errors"
	"fmt"

	"github.com/aexva/vpn/apps/api/internal/protocols"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const countryColumns = `code, name, accepts_nodes, created_at, updated_at`

const nodeColumns = `
	id::text, code, name, country_code, region, city, admin_status, availability,
	created_at, updated_at`

const protocolColumns = `
	id::text, node_id::text, adapter_id, protocol, admin_status, availability,
	engine_name, engine_min_version, engine_max_version, created_at, updated_at`

type store struct {
	pool *pgxpool.Pool
}

func newStore(pool *pgxpool.Pool) *store {
	return &store{pool: pool}
}

func (s *store) begin(ctx context.Context) (pgx.Tx, error) {
	return s.pool.Begin(ctx)
}

func (s *store) lockCountry(ctx context.Context, tx pgx.Tx, code string) (Country, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT `+countryColumns+`
		  FROM countries
		 WHERE code = $1
		 FOR UPDATE
	`, code)
	country, err := scanCountry(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Country{}, false, nil
	}
	if err != nil {
		return Country{}, false, mapNode(err)
	}
	return country, true, nil
}

func (s *store) insertCountry(ctx context.Context, tx pgx.Tx, in CreateCountryInput) (Country, error) {
	row := tx.QueryRow(ctx, `
		INSERT INTO countries (code, name, accepts_nodes, created_at, updated_at)
		VALUES ($1, $2, $3, transaction_timestamp(), transaction_timestamp())
		RETURNING `+countryColumns, in.Code, in.Name, in.AcceptsNodes)
	country, err := scanCountry(row)
	if err != nil {
		return Country{}, mapNode(err)
	}
	return country, nil
}

func (s *store) updateCountry(ctx context.Context, tx pgx.Tx, country Country) (Country, error) {
	row := tx.QueryRow(ctx, `
		UPDATE countries
		   SET name = $2,
		       accepts_nodes = $3,
		       updated_at = transaction_timestamp()
		 WHERE code = $1
		RETURNING `+countryColumns, country.Code, country.Name, country.AcceptsNodes)
	saved, err := scanCountry(row)
	if err != nil {
		return Country{}, mapNode(err)
	}
	return saved, nil
}

func (s *store) listCountries(ctx context.Context) ([]Country, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+countryColumns+`
		  FROM countries
		 ORDER BY code
	`)
	if err != nil {
		return nil, mapNode(err)
	}
	defer rows.Close()
	out := []Country{}
	for rows.Next() {
		country, err := scanCountry(rows)
		if err != nil {
			return nil, mapNode(err)
		}
		out = append(out, country)
	}
	if err := rows.Err(); err != nil {
		return nil, mapNode(err)
	}
	return out, nil
}

func (s *store) insertNode(ctx context.Context, tx pgx.Tx, in CreateNodeInput) (Node, error) {
	row := tx.QueryRow(ctx, `
		INSERT INTO nodes (
		    id, code, name, country_code, region, city, admin_status, availability,
		    created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $2, $3, $4, $5, $6, 'unknown',
		    transaction_timestamp(), transaction_timestamp()
		)
		RETURNING `+nodeColumns,
		in.Code, in.Name, in.CountryCode, in.Region, in.City, in.AdminStatus)
	node, err := scanNode(row)
	if err != nil {
		return Node{}, mapNode(err)
	}
	return node, nil
}

func (s *store) lockNode(ctx context.Context, tx pgx.Tx, id string) (Node, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT `+nodeColumns+`
		  FROM nodes
		 WHERE id = $1
		 FOR UPDATE
	`, id)
	node, err := scanNode(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, false, nil
	}
	if err != nil {
		return Node{}, false, mapNode(err)
	}
	return node, true, nil
}

func (s *store) updateNode(ctx context.Context, tx pgx.Tx, node Node) (Node, error) {
	row := tx.QueryRow(ctx, `
		UPDATE nodes
		   SET name = $2,
		       country_code = $3,
		       region = $4,
		       city = $5,
		       admin_status = $6,
		       updated_at = transaction_timestamp()
		 WHERE id = $1
		RETURNING `+nodeColumns,
		node.ID, node.Name, node.CountryCode, node.Region, node.City, node.AdminStatus)
	saved, err := scanNode(row)
	if err != nil {
		return Node{}, mapNode(err)
	}
	return saved, nil
}

func (s *store) listNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+nodeColumns+`
		  FROM nodes
		 ORDER BY code
	`)
	if err != nil {
		return nil, mapNode(err)
	}
	defer rows.Close()
	out := []Node{}
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return nil, mapNode(err)
		}
		node.Addresses = []Address{}
		out = append(out, node)
	}
	if err := rows.Err(); err != nil {
		return nil, mapNode(err)
	}
	if err := s.attachAddresses(ctx, s.pool, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *store) replaceAddresses(ctx context.Context, tx pgx.Tx, nodeID string, addresses []string) ([]Address, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM node_addresses WHERE node_id = $1`, nodeID); err != nil {
		return nil, mapNode(err)
	}
	for _, address := range addresses {
		if _, err := tx.Exec(ctx, `
			INSERT INTO node_addresses (id, node_id, address, created_at)
			VALUES (gen_random_uuid(), $1, $2, transaction_timestamp())
		`, nodeID, address); err != nil {
			return nil, mapNode(err)
		}
	}
	return s.listAddresses(ctx, tx, nodeID)
}

func (s *store) listAddresses(ctx context.Context, q queryer, nodeID string) ([]Address, error) {
	rows, err := q.Query(ctx, `
		SELECT id::text, address
		  FROM node_addresses
		 WHERE node_id = $1
		 ORDER BY address, id
	`, nodeID)
	if err != nil {
		return nil, mapNode(err)
	}
	defer rows.Close()
	out := []Address{}
	for rows.Next() {
		var address Address
		if err := rows.Scan(&address.ID, &address.Address); err != nil {
			return nil, mapNode(err)
		}
		out = append(out, address)
	}
	if err := rows.Err(); err != nil {
		return nil, mapNode(err)
	}
	return out, nil
}

func (s *store) attachAddresses(ctx context.Context, q queryer, nodesOut []Node) error {
	if len(nodesOut) == 0 {
		return nil
	}
	ids := make([]string, len(nodesOut))
	index := make(map[string]int, len(nodesOut))
	for i := range nodesOut {
		ids[i] = nodesOut[i].ID
		index[nodesOut[i].ID] = i
		nodesOut[i].Addresses = []Address{}
	}
	rows, err := q.Query(ctx, `
		SELECT node_id::text, id::text, address
		  FROM node_addresses
		 WHERE node_id = ANY($1::uuid[])
		 ORDER BY address, id
	`, ids)
	if err != nil {
		return mapNode(err)
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID string
		var address Address
		if err := rows.Scan(&nodeID, &address.ID, &address.Address); err != nil {
			return mapNode(err)
		}
		pos, ok := index[nodeID]
		if !ok {
			continue
		}
		nodesOut[pos].Addresses = append(nodesOut[pos].Addresses, address)
	}
	return mapNode(rows.Err())
}

func (s *store) insertProtocol(ctx context.Context, tx pgx.Tx, in AttachProtocolInput) (NodeProtocol, error) {
	var minVersion, maxVersion *string
	if in.Engine.MinVersion != "" {
		minVersion = &in.Engine.MinVersion
	}
	if in.Engine.MaxVersion != "" {
		maxVersion = &in.Engine.MaxVersion
	}
	row := tx.QueryRow(ctx, `
		INSERT INTO node_protocols (
		    id, node_id, adapter_id, protocol, admin_status, availability,
		    engine_name, engine_min_version, engine_max_version, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $2, $3, $4, 'unknown',
		    $5, $6, $7, transaction_timestamp(), transaction_timestamp()
		)
		RETURNING `+protocolColumns,
		in.NodeID, string(in.AdapterID), string(in.Protocol), in.AdminStatus,
		in.Engine.Name, minVersion, maxVersion)
	binding, err := scanProtocol(row)
	if err != nil {
		return NodeProtocol{}, mapNode(err)
	}
	return binding, nil
}

func (s *store) lockProtocol(ctx context.Context, tx pgx.Tx, nodeID, id string) (NodeProtocol, bool, error) {
	row := tx.QueryRow(ctx, `
		SELECT `+protocolColumns+`
		  FROM node_protocols
		 WHERE id = $1
		   AND node_id = $2
		 FOR UPDATE
	`, id, nodeID)
	binding, err := scanProtocol(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return NodeProtocol{}, false, nil
	}
	if err != nil {
		return NodeProtocol{}, false, mapNode(err)
	}
	return binding, true, nil
}

func (s *store) updateProtocolStatus(ctx context.Context, tx pgx.Tx, binding NodeProtocol) (NodeProtocol, error) {
	row := tx.QueryRow(ctx, `
		UPDATE node_protocols
		   SET admin_status = $3,
		       updated_at = transaction_timestamp()
		 WHERE id = $1
		   AND node_id = $2
		RETURNING `+protocolColumns, binding.ID, binding.NodeID, binding.AdminStatus)
	saved, err := scanProtocol(row)
	if err != nil {
		return NodeProtocol{}, mapNode(err)
	}
	return saved, nil
}

func (s *store) getNode(ctx context.Context, id string) (Node, bool, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+nodeColumns+`
		  FROM nodes
		 WHERE id = $1
	`, id)
	node, err := scanNode(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, false, nil
	}
	if err != nil {
		return Node{}, false, mapNode(err)
	}
	node.Addresses, err = s.listAddresses(ctx, s.pool, node.ID)
	if err != nil {
		return Node{}, false, err
	}
	return node, true, nil
}

func (s *store) listProtocols(ctx context.Context, q queryer, nodeID string) ([]NodeProtocol, error) {
	rows, err := q.Query(ctx, `
		SELECT `+protocolColumns+`
		  FROM node_protocols
		 WHERE node_id = $1
		 ORDER BY adapter_id, id
	`, nodeID)
	if err != nil {
		return nil, mapNode(err)
	}
	defer rows.Close()
	out := []NodeProtocol{}
	for rows.Next() {
		binding, err := scanProtocol(rows)
		if err != nil {
			return nil, mapNode(err)
		}
		out = append(out, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, mapNode(err)
	}
	return out, nil
}

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func scanCountry(row pgx.Row) (Country, error) {
	var country Country
	if err := row.Scan(&country.Code, &country.Name, &country.AcceptsNodes, &country.CreatedAt, &country.UpdatedAt); err != nil {
		return Country{}, err
	}
	return country, nil
}

func scanNode(row pgx.Row) (Node, error) {
	var node Node
	if err := row.Scan(
		&node.ID, &node.Code, &node.Name, &node.CountryCode, &node.Region, &node.City,
		&node.AdminStatus, &node.Availability, &node.CreatedAt, &node.UpdatedAt,
	); err != nil {
		return Node{}, err
	}
	node.Addresses = []Address{}
	return node, nil
}

func scanProtocol(row pgx.Row) (NodeProtocol, error) {
	var binding NodeProtocol
	var adapterID, protocol string
	var minVersion, maxVersion *string
	var min, max string
	if err := row.Scan(
		&binding.ID, &binding.NodeID, &adapterID, &protocol, &binding.AdminStatus, &binding.Availability,
		&binding.Engine.Name, &minVersion, &maxVersion, &binding.CreatedAt, &binding.UpdatedAt,
	); err != nil {
		return NodeProtocol{}, err
	}
	binding.AdapterID = protocols.AdapterID(adapterID)
	binding.Protocol = protocols.Protocol(protocol)
	if minVersion != nil {
		min = *minVersion
	}
	if maxVersion != nil {
		max = *maxVersion
	}
	binding.Engine.MinVersion = min
	binding.Engine.MaxVersion = max
	return binding, nil
}

func mapNode(err error) error {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return fmt.Errorf("node: %v", err)
	}
	switch pgErr.Code {
	case "22P02":
		return ErrValidation
	case "23505":
		switch pgErr.ConstraintName {
		case "countries_pkey":
			return ErrCountryCodeTaken
		case "nodes_code_uidx":
			return ErrNodeCodeTaken
		case "node_protocols_node_adapter_uidx":
			return ErrAdapterAttached
		case "node_addresses_node_value_uidx":
			return ErrAddressTaken
		default:
			return fmt.Errorf("node: %v", err)
		}
	case "23503":
		switch pgErr.ConstraintName {
		case "nodes_country_code_fkey":
			return ErrCountryNotFound
		default:
			return fmt.Errorf("node: %v", err)
		}
	case "55P03":
		switch pgErr.ConstraintName {
		case "node_addresses_node_lock":
			return ErrNodeLocked
		case "nodes_country_lock":
			return ErrCountryLocked
		default:
			return fmt.Errorf("node: %v", err)
		}
	case "23514":
		switch pgErr.ConstraintName {
		case "nodes_country_open":
			return ErrCountryClosed
		case "countries_code_chk", "countries_name_chk",
			"nodes_code_chk", "nodes_name_chk", "nodes_region_chk", "nodes_city_chk",
			"nodes_admin_status_chk", "nodes_availability_chk", "nodes_address_required",
			"node_addresses_value_chk",
			"node_protocols_adapter_chk", "node_protocols_protocol_chk",
			"node_protocols_admin_status_chk", "node_protocols_availability_chk",
			"node_protocols_engine_chk", "node_protocols_min_chk", "node_protocols_max_chk",
			"node_protocols_range_chk":
			return ErrValidation
		default:
			return fmt.Errorf("node: %v", err)
		}
	default:
		return fmt.Errorf("node: %v", err)
	}
}
