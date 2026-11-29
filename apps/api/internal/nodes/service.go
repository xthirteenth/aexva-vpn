package nodes

import (
	"context"
	"net"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/aexva/vpn/apps/api/internal/protocols"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Service keeps the central catalog of countries, nodes, and adapter bindings.
// Lock order is the country, then the node, then its addresses or protocol rows.
// Address changes lock the node before deleting or inserting addresses.
// Availability is never derived from the presence of a row.
type Service struct {
	store *store
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{store: newStore(pool)}
}

func (s *Service) CreateCountry(ctx context.Context, in CreateCountryInput) (Country, error) {
	in.Code = strings.ToUpper(strings.TrimSpace(in.Code))
	in.Name = strings.TrimSpace(in.Name)
	if !countryCode(in.Code) || !textLen(in.Name, 1, 80) {
		return Country{}, ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return Country{}, err
	}
	defer tx.Rollback(ctx)
	saved, err := s.store.insertCountry(ctx, tx, in)
	if err != nil {
		return Country{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Country{}, err
	}
	return saved, nil
}

func (s *Service) UpdateCountry(ctx context.Context, code, name string, acceptsNodes bool) (Country, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	name = strings.TrimSpace(name)
	if !countryCode(code) || !textLen(name, 1, 80) {
		return Country{}, ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return Country{}, err
	}
	defer tx.Rollback(ctx)
	current, found, err := s.store.lockCountry(ctx, tx, code)
	if err != nil {
		return Country{}, err
	}
	if !found {
		return Country{}, ErrCountryNotFound
	}
	current.Name = name
	current.AcceptsNodes = acceptsNodes
	saved, err := s.store.updateCountry(ctx, tx, current)
	if err != nil {
		return Country{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Country{}, err
	}
	return saved, nil
}

func (s *Service) ListCountries(ctx context.Context) ([]Country, error) {
	return s.store.listCountries(ctx)
}

func (s *Service) CreateNode(ctx context.Context, in CreateNodeInput) (Node, error) {
	normalized, err := normalizeNode(in)
	if err != nil {
		return Node{}, err
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback(ctx)
	country, found, err := s.store.lockCountry(ctx, tx, normalized.CountryCode)
	if err != nil {
		return Node{}, err
	}
	if !found {
		return Node{}, ErrCountryNotFound
	}
	if !country.AcceptsNodes {
		return Node{}, ErrCountryClosed
	}
	saved, err := s.store.insertNode(ctx, tx, normalized)
	if err != nil {
		return Node{}, err
	}
	saved.Addresses, err = s.store.replaceAddresses(ctx, tx, saved.ID, normalized.Addresses)
	if err != nil {
		return Node{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Node{}, mapNode(err)
	}
	return saved, nil
}

func (s *Service) UpdateNode(ctx context.Context, id string, profile NodeProfile) (Node, error) {
	id = strings.TrimSpace(id)
	profile.Name = strings.TrimSpace(profile.Name)
	profile.Region = strings.TrimSpace(profile.Region)
	profile.City = strings.TrimSpace(profile.City)
	if id == "" || !textLen(profile.Name, 1, 100) || utf8.RuneCountInString(profile.Region) > 80 || utf8.RuneCountInString(profile.City) > 80 {
		return Node{}, ErrValidation
	}
	return s.editNode(ctx, id, func(node *Node) error {
		node.Name = profile.Name
		node.Region = profile.Region
		node.City = profile.City
		return nil
	})
}

func (s *Service) SetNodeAdminStatus(ctx context.Context, id, status string) (Node, error) {
	id = strings.TrimSpace(id)
	status = strings.TrimSpace(status)
	if id == "" || !adminStatus(status) {
		return Node{}, ErrValidation
	}
	return s.editNode(ctx, id, func(node *Node) error {
		node.AdminStatus = status
		return nil
	})
}

func (s *Service) SetNodeCountry(ctx context.Context, id, code string) (Node, error) {
	id = strings.TrimSpace(id)
	code = strings.ToUpper(strings.TrimSpace(code))
	if id == "" || !countryCode(code) {
		return Node{}, ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback(ctx)
	country, found, err := s.store.lockCountry(ctx, tx, code)
	if err != nil {
		return Node{}, err
	}
	if !found {
		return Node{}, ErrCountryNotFound
	}
	if !country.AcceptsNodes {
		return Node{}, ErrCountryClosed
	}
	node, found, err := s.store.lockNode(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}
	if !found {
		return Node{}, ErrNodeNotFound
	}
	node.CountryCode = code
	saved, err := s.store.updateNode(ctx, tx, node)
	if err != nil {
		return Node{}, err
	}
	saved.Addresses, err = s.store.listAddresses(ctx, tx, saved.ID)
	if err != nil {
		return Node{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Node{}, err
	}
	return saved, nil
}

func (s *Service) ReplaceAddresses(ctx context.Context, id string, addresses []string) (Node, error) {
	id = strings.TrimSpace(id)
	normalized, err := normalizeAddresses(addresses)
	if err != nil {
		return Node{}, err
	}
	if id == "" {
		return Node{}, ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback(ctx)
	node, found, err := s.store.lockNode(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}
	if !found {
		return Node{}, ErrNodeNotFound
	}
	node.Addresses, err = s.store.replaceAddresses(ctx, tx, node.ID, normalized)
	if err != nil {
		return Node{}, err
	}
	saved, err := s.store.updateNode(ctx, tx, node)
	if err != nil {
		return Node{}, err
	}
	saved.Addresses = node.Addresses
	if err := tx.Commit(ctx); err != nil {
		return Node{}, mapNode(err)
	}
	return saved, nil
}

func (s *Service) GetNode(ctx context.Context, id string) (Node, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return Node{}, ErrValidation
	}
	node, found, err := s.store.getNode(ctx, id)
	if err != nil {
		return Node{}, err
	}
	if !found {
		return Node{}, ErrNodeNotFound
	}
	return node, nil
}

func (s *Service) ListNodes(ctx context.Context) ([]Node, error) {
	return s.store.listNodes(ctx)
}

func (s *Service) AttachProtocol(ctx context.Context, in AttachProtocolInput) (NodeProtocol, error) {
	in.NodeID = strings.TrimSpace(in.NodeID)
	in.AdapterID = protocols.AdapterID(strings.TrimSpace(string(in.AdapterID)))
	in.Protocol = protocols.Protocol(strings.TrimSpace(string(in.Protocol)))
	in.AdminStatus = strings.TrimSpace(in.AdminStatus)
	in.Engine.Name = strings.TrimSpace(in.Engine.Name)
	in.Engine.MinVersion = strings.TrimSpace(in.Engine.MinVersion)
	in.Engine.MaxVersion = strings.TrimSpace(in.Engine.MaxVersion)
	// The pair is not matched against a protocol here. The registry in this
	// process is the record of which protocol an adapter implements, and that
	// adapter may not be linked yet. A later connection loads the adapter and
	// requires Descriptor.Protocol to equal the stored protocol before it runs.
	if in.NodeID == "" || !token(string(in.AdapterID)) || !token(string(in.Protocol)) || !adminStatus(in.AdminStatus) || !validEngine(in.Engine) {
		return NodeProtocol{}, ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return NodeProtocol{}, err
	}
	defer tx.Rollback(ctx)
	if _, found, err := s.store.lockNode(ctx, tx, in.NodeID); err != nil {
		return NodeProtocol{}, err
	} else if !found {
		return NodeProtocol{}, ErrNodeNotFound
	}
	saved, err := s.store.insertProtocol(ctx, tx, in)
	if err != nil {
		return NodeProtocol{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return NodeProtocol{}, err
	}
	return saved, nil
}

func (s *Service) SetProtocolAdminStatus(ctx context.Context, nodeID, bindingID, status string) (NodeProtocol, error) {
	nodeID = strings.TrimSpace(nodeID)
	bindingID = strings.TrimSpace(bindingID)
	status = strings.TrimSpace(status)
	if nodeID == "" || bindingID == "" || !adminStatus(status) {
		return NodeProtocol{}, ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return NodeProtocol{}, err
	}
	defer tx.Rollback(ctx)
	if _, found, err := s.store.lockNode(ctx, tx, nodeID); err != nil {
		return NodeProtocol{}, err
	} else if !found {
		return NodeProtocol{}, ErrNodeNotFound
	}
	binding, found, err := s.store.lockProtocol(ctx, tx, nodeID, bindingID)
	if err != nil {
		return NodeProtocol{}, err
	}
	if !found {
		return NodeProtocol{}, ErrNodeNotFound
	}
	binding.AdminStatus = status
	saved, err := s.store.updateProtocolStatus(ctx, tx, binding)
	if err != nil {
		return NodeProtocol{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return NodeProtocol{}, err
	}
	return saved, nil
}

func (s *Service) ListNodeProtocols(ctx context.Context, nodeID string) ([]NodeProtocol, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, ErrValidation
	}
	tx, err := s.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, found, err := s.store.lockNode(ctx, tx, nodeID); err != nil {
		return nil, err
	} else if !found {
		return nil, ErrNodeNotFound
	}
	list, err := s.store.listProtocols(ctx, tx, nodeID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Service) editNode(ctx context.Context, id string, change func(*Node) error) (Node, error) {
	tx, err := s.store.begin(ctx)
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback(ctx)
	node, found, err := s.store.lockNode(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}
	if !found {
		return Node{}, ErrNodeNotFound
	}
	if err := change(&node); err != nil {
		return Node{}, err
	}
	saved, err := s.store.updateNode(ctx, tx, node)
	if err != nil {
		return Node{}, err
	}
	saved.Addresses, err = s.store.listAddresses(ctx, tx, saved.ID)
	if err != nil {
		return Node{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Node{}, err
	}
	return saved, nil
}

func normalizeNode(in CreateNodeInput) (CreateNodeInput, error) {
	in.Code = strings.TrimSpace(in.Code)
	in.Name = strings.TrimSpace(in.Name)
	in.CountryCode = strings.ToUpper(strings.TrimSpace(in.CountryCode))
	in.Region = strings.TrimSpace(in.Region)
	in.City = strings.TrimSpace(in.City)
	in.AdminStatus = strings.TrimSpace(in.AdminStatus)
	addresses, err := normalizeAddresses(in.Addresses)
	if err != nil {
		return CreateNodeInput{}, err
	}
	if !token(in.Code) || !textLen(in.Name, 1, 100) || !countryCode(in.CountryCode) ||
		utf8.RuneCountInString(in.Region) > 80 || utf8.RuneCountInString(in.City) > 80 || !adminStatus(in.AdminStatus) {
		return CreateNodeInput{}, ErrValidation
	}
	in.Addresses = addresses
	return in, nil
}

func normalizeAddresses(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, ErrValidation
	}
	out := make([]string, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		address, err := normalizeAddress(value)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[address]; ok {
			return nil, ErrAddressTaken
		}
		seen[address] = struct{}{}
		out = append(out, address)
	}
	return out, nil
}

func normalizeAddress(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "://") || strings.ContainsAny(value, " \t\r\n") {
		return "", ErrValidation
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String(), nil
	}
	host := strings.ToLower(value)
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return "", ErrValidation
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", ErrValidation
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", ErrValidation
			}
		}
	}
	return host, nil
}

func validEngine(engine protocols.EngineCompatibility) bool {
	if !token(engine.Name) {
		return false
	}
	if engine.MinVersion != "" && engine.Accepts(engine.MinVersion) != nil {
		return false
	}
	if engine.MaxVersion != "" && engine.Accepts(engine.MaxVersion) != nil {
		return false
	}
	return true
}

var tokenPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$`)

func token(value string) bool {
	return len(value) >= 1 && len(value) <= 64 && tokenPattern.MatchString(value)
}

func countryCode(value string) bool {
	if len(value) != 2 {
		return false
	}
	for _, r := range value {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

func adminStatus(value string) bool {
	return value == AdminEnabled || value == AdminDisabled
}

func textLen(value string, min, max int) bool {
	length := utf8.RuneCountInString(value)
	return length >= min && length <= max
}
