package protocols

import (
	"context"
	"fmt"
)

// ProbeEngine calls ProbeEngine when the saved descriptor includes that capability.
func ProbeEngine(registry *Registry, id AdapterID, ctx context.Context) (EngineStatus, error) {
	prober, err := open[EngineProber](registry, id, CapabilityProbeEngine)
	if err != nil {
		return EngineStatus{}, err
	}
	return prober.ProbeEngine(ctx)
}

// InstallEngine calls InstallEngine when the saved descriptor includes that capability.
func InstallEngine(registry *Registry, id AdapterID, ctx context.Context, spec EngineSpec) error {
	installer, err := open[EngineInstaller](registry, id, CapabilityInstallEngine)
	if err != nil {
		return err
	}
	return installer.InstallEngine(ctx, spec)
}

// CheckCompatibility calls CheckCompatibility when the saved descriptor includes that capability.
func CheckCompatibility(registry *Registry, id AdapterID, ctx context.Context, spec EngineSpec) (Compatibility, error) {
	checker, err := open[CompatibilityChecker](registry, id, CapabilityCheckCompatibility)
	if err != nil {
		return Compatibility{}, err
	}
	return checker.CheckCompatibility(ctx, spec)
}

// Start calls Start when the saved descriptor includes that capability.
func Start(registry *Registry, id AdapterID, ctx context.Context) error {
	starter, err := open[EngineStarter](registry, id, CapabilityStart)
	if err != nil {
		return err
	}
	return starter.Start(ctx)
}

// Stop calls Stop when the saved descriptor includes that capability.
func Stop(registry *Registry, id AdapterID, ctx context.Context) error {
	stopper, err := open[EngineStopper](registry, id, CapabilityStop)
	if err != nil {
		return err
	}
	return stopper.Stop(ctx)
}

// ApplyConfig calls ApplyConfig when the saved descriptor includes that capability.
func ApplyConfig(registry *Registry, id AdapterID, ctx context.Context, config Config) error {
	applier, err := open[ConfigApplier](registry, id, CapabilityApplyConfig)
	if err != nil {
		return err
	}
	return applier.ApplyConfig(ctx, config)
}

// CreateAccess calls CreateAccess when the saved descriptor includes that capability.
func CreateAccess(registry *Registry, id AdapterID, ctx context.Context, request AccessRequest) (AccessGrant, error) {
	creator, err := open[AccessCreator](registry, id, CapabilityCreateAccess)
	if err != nil {
		return AccessGrant{}, err
	}
	return creator.CreateAccess(ctx, request)
}

// UpdateAccess calls UpdateAccess when the saved descriptor includes that capability.
func UpdateAccess(registry *Registry, id AdapterID, ctx context.Context, update AccessUpdate) (AccessGrant, error) {
	updater, err := open[AccessUpdater](registry, id, CapabilityUpdateAccess)
	if err != nil {
		return AccessGrant{}, err
	}
	return updater.UpdateAccess(ctx, update)
}

// RevokeAccess calls RevokeAccess when the saved descriptor includes that capability.
func RevokeAccess(registry *Registry, id AdapterID, ctx context.Context, ref AccessRef) error {
	revoker, err := open[AccessRevoker](registry, id, CapabilityRevokeAccess)
	if err != nil {
		return err
	}
	return revoker.RevokeAccess(ctx, ref)
}

// ReadStatistics calls Statistics when the saved descriptor includes that capability.
func ReadStatistics(registry *Registry, id AdapterID, ctx context.Context) (Statistics, error) {
	source, err := open[StatisticsSource](registry, id, CapabilityStatistics)
	if err != nil {
		return Statistics{}, err
	}
	return source.Statistics(ctx)
}

func open[T any](registry *Registry, id AdapterID, capability Capability) (T, error) {
	var zero T
	if registry == nil {
		return zero, fmt.Errorf("%w: nil registry", ErrInvalidAdapter)
	}
	adapter, desc, err := registry.binding(id)
	if err != nil {
		return zero, err
	}
	if !desc.Capabilities.Has(capability) {
		return zero, fmt.Errorf("%w: %s on %s", ErrUnsupported, capability, desc.AdapterID)
	}
	typed, ok := adapter.(T)
	if !ok {
		return zero, fmt.Errorf("%w: %s on %s", ErrUnsupported, capability, desc.AdapterID)
	}
	return typed, nil
}
