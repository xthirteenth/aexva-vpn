package protocols

import (
	"fmt"
	"reflect"
	"sort"
	"sync"
)

type registration struct {
	adapter Adapter
	desc    Descriptor
}

// Registry stores adapters by adapter id together with the descriptor
// accepted at registration. Register and the lookup methods are safe for
// concurrent use. The registry lock does not cover a call into an adapter.
type Registry struct {
	mu       sync.RWMutex
	adapters map[AdapterID]registration
}

// NewRegistry returns an empty registry.
// There is no package-level registry, so nothing registers itself on import.
func NewRegistry() *Registry {
	return &Registry{adapters: make(map[AdapterID]registration)}
}

// Register adds an adapter. A second registration of the same adapter id
// leaves the first adapter in place and returns ErrAlreadyRegistered.
// A nil registry, a nil interface, and a typed nil are rejected before Descriptor.
func (r *Registry) Register(adapter Adapter) error {
	if r == nil {
		return fmt.Errorf("%w: nil registry", ErrInvalidAdapter)
	}
	if isNilAdapter(adapter) {
		return fmt.Errorf("%w: nil adapter", ErrInvalidAdapter)
	}
	desc := adapter.Descriptor()
	if err := validateDescriptor(desc); err != nil {
		return err
	}
	if err := validateContract(adapter, desc); err != nil {
		return err
	}
	desc = cloneDescriptor(desc)

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.adapters[desc.AdapterID]; exists {
		return fmt.Errorf("%w: %s", ErrAlreadyRegistered, desc.AdapterID)
	}
	r.adapters[desc.AdapterID] = registration{adapter: adapter, desc: desc}
	return nil
}

// Get returns the adapter registered under id.
// It does not read the saved capabilities and does not block a direct method
// call on the concrete value. Core operations go through ProbeEngine, Start,
// CreateAccess, and the other functions in this package.
func (r *Registry) Get(id AdapterID) (Adapter, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil registry", ErrInvalidAdapter)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.adapters[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotRegistered, id)
	}
	return entry.adapter, nil
}

// List returns the descriptors saved at registration, ordered by adapter id.
// A nil registry returns an empty slice.
func (r *Registry) List() []Descriptor {
	if r == nil {
		return []Descriptor{}
	}
	return r.collect("")
}

// Implementations returns saved descriptors of one protocol, ordered by adapter id.
// A nil registry returns an empty slice.
func (r *Registry) Implementations(protocol Protocol) []Descriptor {
	if r == nil {
		return []Descriptor{}
	}
	return r.collect(protocol)
}

// binding copies the saved descriptor and returns the adapter.
// The registry lock is released before the caller invokes an adapter method.
func (r *Registry) binding(id AdapterID) (Adapter, Descriptor, error) {
	if r == nil {
		return nil, Descriptor{}, fmt.Errorf("%w: nil registry", ErrInvalidAdapter)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.adapters[id]
	if !ok {
		return nil, Descriptor{}, fmt.Errorf("%w: %s", ErrNotRegistered, id)
	}
	return entry.adapter, cloneDescriptor(entry.desc), nil
}

func (r *Registry) collect(protocol Protocol) []Descriptor {
	r.mu.RLock()
	out := make([]Descriptor, 0, len(r.adapters))
	for _, entry := range r.adapters {
		if protocol != "" && entry.desc.Protocol != protocol {
			continue
		}
		out = append(out, cloneDescriptor(entry.desc))
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].AdapterID < out[j].AdapterID })
	return out
}

func isNilAdapter(adapter Adapter) bool {
	if adapter == nil {
		return true
	}
	value := reflect.ValueOf(adapter)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice, reflect.UnsafePointer:
		return value.IsNil()
	default:
		return false
	}
}

func validateContract(adapter Adapter, desc Descriptor) error {
	for _, capability := range orderedCapabilities() {
		ok, iface := implements(adapter, capability)
		if desc.Capabilities.Has(capability) && !ok {
			return fmt.Errorf("%w: %s declares %s without %s", ErrInvalidAdapter, desc.AdapterID, capability, iface)
		}
	}
	return nil
}

func implements(adapter Adapter, capability Capability) (bool, string) {
	switch capability {
	case CapabilityProbeEngine:
		_, ok := adapter.(EngineProber)
		return ok, "EngineProber"
	case CapabilityInstallEngine:
		_, ok := adapter.(EngineInstaller)
		return ok, "EngineInstaller"
	case CapabilityCheckCompatibility:
		_, ok := adapter.(CompatibilityChecker)
		return ok, "CompatibilityChecker"
	case CapabilityStart:
		_, ok := adapter.(EngineStarter)
		return ok, "EngineStarter"
	case CapabilityStop:
		_, ok := adapter.(EngineStopper)
		return ok, "EngineStopper"
	case CapabilityApplyConfig:
		_, ok := adapter.(ConfigApplier)
		return ok, "ConfigApplier"
	case CapabilityCreateAccess:
		_, ok := adapter.(AccessCreator)
		return ok, "AccessCreator"
	case CapabilityUpdateAccess:
		_, ok := adapter.(AccessUpdater)
		return ok, "AccessUpdater"
	case CapabilityRevokeAccess:
		_, ok := adapter.(AccessRevoker)
		return ok, "AccessRevoker"
	case CapabilityStatistics:
		_, ok := adapter.(StatisticsSource)
		return ok, "StatisticsSource"
	default:
		return false, ""
	}
}
