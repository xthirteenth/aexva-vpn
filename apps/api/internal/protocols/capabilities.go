package protocols

import "fmt"

// Capability is one operation the core knows how to ask an adapter for.
// A declared capability must have its interface. A method left out of the
// descriptor saved at registration is not part of the contract.
type Capability string

const (
	CapabilityProbeEngine        Capability = "engine.probe"
	CapabilityInstallEngine      Capability = "engine.install"
	CapabilityCheckCompatibility Capability = "engine.compatibility"
	CapabilityStart              Capability = "engine.start"
	CapabilityStop               Capability = "engine.stop"
	CapabilityApplyConfig        Capability = "config.apply"
	CapabilityCreateAccess       Capability = "access.create"
	CapabilityUpdateAccess       Capability = "access.update"
	CapabilityRevokeAccess       Capability = "access.revoke"
	CapabilityStatistics         Capability = "statistics"
)

// orderedCapabilities returns a fresh copy of the fixed capability order.
// Callers may change the returned slice. The next call still has the original order.
func orderedCapabilities() []Capability {
	return []Capability{
		CapabilityProbeEngine,
		CapabilityInstallEngine,
		CapabilityCheckCompatibility,
		CapabilityStart,
		CapabilityStop,
		CapabilityApplyConfig,
		CapabilityCreateAccess,
		CapabilityUpdateAccess,
		CapabilityRevokeAccess,
		CapabilityStatistics,
	}
}

// Capabilities is the set an adapter declares. The zero value supports nothing.
type Capabilities struct {
	set map[Capability]struct{}
}

// NewCapabilities copies the listed capabilities.
// An unknown name is rejected. A repeated name is stored once.
func NewCapabilities(items ...Capability) (Capabilities, error) {
	set := make(map[Capability]struct{}, len(items))
	for _, item := range items {
		if !knownCapability(item) {
			return Capabilities{}, fmt.Errorf("%w: capability %q", ErrInvalidAdapter, item)
		}
		set[item] = struct{}{}
	}
	return Capabilities{set: set}, nil
}

// Has reports whether the set contains the capability.
func (c Capabilities) Has(capability Capability) bool {
	_, ok := c.set[capability]
	return ok
}

// List returns the declared capabilities in a stable order.
func (c Capabilities) List() []Capability {
	out := make([]Capability, 0, len(c.set))
	for _, capability := range orderedCapabilities() {
		if c.Has(capability) {
			out = append(out, capability)
		}
	}
	return out
}

func knownCapability(capability Capability) bool {
	for _, candidate := range orderedCapabilities() {
		if candidate == capability {
			return true
		}
	}
	return false
}

func (c Capabilities) clone() Capabilities {
	if len(c.set) == 0 {
		return Capabilities{}
	}
	set := make(map[Capability]struct{}, len(c.set))
	for capability := range c.set {
		set[capability] = struct{}{}
	}
	return Capabilities{set: set}
}

func cloneDescriptor(desc Descriptor) Descriptor {
	desc.Capabilities = desc.Capabilities.clone()
	return desc
}
