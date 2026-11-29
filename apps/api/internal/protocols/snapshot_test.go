package protocols

import (
	"context"
	"errors"
	"testing"
)

func TestNilRegistryBinding(t *testing.T) {
	var registry *Registry
	adapter, desc, err := registry.binding("wireguard")
	if adapter != nil || desc.AdapterID != "" || !errors.Is(err, ErrInvalidAdapter) {
		t.Fatalf("adapter=%v desc=%#v err=%v", adapter, desc, err)
	}
}

func TestCapabilityOrderIsFixed(t *testing.T) {
	order := orderedCapabilities()
	order[0] = Capability("mutated")
	order = order[:1]
	caps, err := NewCapabilities(CapabilityStop, CapabilityProbeEngine, CapabilityProbeEngine)
	if err != nil {
		t.Fatal(err)
	}
	got := caps.List()
	if len(got) != 2 || got[0] != CapabilityProbeEngine || got[1] != CapabilityStop {
		t.Fatalf("%v", got)
	}
	if _, err := NewCapabilities(Capability("mutated")); !errors.Is(err, ErrInvalidAdapter) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestRegisterKeepsAnIndependentCapabilitySet(t *testing.T) {
	caps, err := NewCapabilities(CapabilityStart)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &heldCaps{caps: caps}
	registry := NewRegistry()
	if err := registry.Register(adapter); err != nil {
		t.Fatal(err)
	}
	caps.set[CapabilityStop] = struct{}{}
	listed := registry.List()
	if len(listed) != 1 || !listed[0].Capabilities.Has(CapabilityStart) || listed[0].Capabilities.Has(CapabilityStop) {
		t.Fatalf("saved capabilities %v", listed[0].Capabilities.List())
	}
	listed[0].Capabilities.set[CapabilityStatistics] = struct{}{}
	again := registry.Implementations("held")
	if len(again) != 1 || again[0].Capabilities.Has(CapabilityStatistics) || !again[0].Capabilities.Has(CapabilityStart) {
		t.Fatalf("returned descriptor aliased the registry: %v", again[0].Capabilities.List())
	}
	if err := Start(registry, "held", context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatistics(registry, "held", context.Background()); err == nil {
		t.Fatal("statistics was not in the saved descriptor")
	}
}

type heldCaps struct {
	caps Capabilities
}

func (h *heldCaps) Descriptor() Descriptor {
	return Descriptor{
		AdapterID: "held", Protocol: "held", AdapterVersion: "1.0.0",
		Engine:       EngineCompatibility{Name: "demo"},
		Capabilities: h.caps,
	}
}

func (h *heldCaps) Start(context.Context) error { return nil }

func (h *heldCaps) Statistics(context.Context) (Statistics, error) {
	return Statistics{Counters: map[string]uint64{"sessions": 1}}, nil
}
