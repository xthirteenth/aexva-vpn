package nodes

import (
	"time"

	"github.com/aexva/vpn/apps/api/internal/protocols"
)

const (
	AdminEnabled  = "enabled"
	AdminDisabled = "disabled"

	AvailabilityUnknown     = "unknown"
	AvailabilityReachable   = "reachable"
	AvailabilityUnreachable = "unreachable"
)

// Country is a catalog entry. AcceptsNodes controls new nodes only.
// Nodes already stored in a country stay when the country closes.
type Country struct {
	Code         string
	Name         string
	AcceptsNodes bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// CreateCountryInput adds a country that can receive nodes.
type CreateCountryInput struct {
	Code         string
	Name         string
	AcceptsNodes bool
}

// Node is one VPN server in the central catalog.
// AdminStatus is the operator's decision. Availability is evidence of reachability.
// A newly stored node is unknown: the row itself is not that evidence.
type Node struct {
	ID           string
	Code         string
	Name         string
	CountryCode  string
	Region       string
	City         string
	AdminStatus  string
	Availability string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Addresses    []Address
}

// Address is a hostname or IP of a node. It is not a protocol endpoint.
type Address struct {
	ID      string
	Address string
}

// CreateNodeInput registers a server that already exists as an administrative record.
// Availability is not accepted here.
type CreateNodeInput struct {
	Code        string
	Name        string
	CountryCode string
	Region      string
	City        string
	AdminStatus string
	Addresses   []string
}

// NodeProfile changes the display and place of a node.
type NodeProfile struct {
	Name   string
	Region string
	City   string
}

// NodeProtocol binds one adapter implementation to a node.
// Protocol is the product protocol. Several adapter ids may share it.
// Engine is the compatibility range a future check will use.
type NodeProtocol struct {
	ID           string
	NodeID       string
	AdapterID    protocols.AdapterID
	Protocol     protocols.Protocol
	AdminStatus  string
	Availability string
	Engine       protocols.EngineCompatibility
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// AttachProtocolInput records which adapter a node is intended to run.
// It does not install an engine or claim the protocol is reachable.
type AttachProtocolInput struct {
	NodeID      string
	AdapterID   protocols.AdapterID
	Protocol    protocols.Protocol
	AdminStatus string
	Engine      protocols.EngineCompatibility
}
