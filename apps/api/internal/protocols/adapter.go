package protocols

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// AdapterID is the unique name of one adapter implementation.
// A later catalog stores this name. Two implementations of one protocol
// use two ids, for example "wireguard" and "wireguard.userspace".
type AdapterID string

// Protocol is the product protocol an adapter implements.
// Several adapter ids may share one protocol.
type Protocol string

// Descriptor is the immutable identity and capability declaration of an adapter.
// Descriptor must stay unchanged after Register.
type Descriptor struct {
	AdapterID      AdapterID
	Protocol       Protocol
	AdapterVersion string
	Engine         EngineCompatibility
	Capabilities   Capabilities
}

// EngineCompatibility names the engine family an adapter can supervise
// and the version range it accepts. The name is an opaque family token.
// It does not select a vendor SDK.
type EngineCompatibility struct {
	Name       string
	MinVersion string
	MaxVersion string
}

// EngineSpec is the engine build a caller wants checked or installed.
// How the build is obtained stays inside the adapter.
type EngineSpec struct {
	Version string
}

// EngineState is the coarse state the core understands.
const (
	EngineStateRunning = "running"
	EngineStateStopped = "stopped"
	EngineStateUnknown = "unknown"
)

// EngineStatus is a point-in-time report from the engine.
type EngineStatus struct {
	State         string
	EngineVersion string
	Detail        string
}

// Compatibility is the adapter's answer for one engine build.
type Compatibility struct {
	EngineVersion string
	Detail        string
}

// Config is bytes the adapter itself produced or accepted.
// The core forwards the body and does not parse it.
type Config struct {
	MediaType string
	Body      []byte
}

// AccessRequest asks an adapter to admit a client.
// Fields are public. Private key material does not belong here.
type AccessRequest struct {
	ClientPublicID string
	Parameters     map[string]string
}

// AccessUpdate changes public parameters of an existing client.
type AccessUpdate struct {
	ClientPublicID string
	Parameters     map[string]string
}

// AccessRef names a client the adapter already knows.
type AccessRef struct {
	ClientPublicID string
}

// AccessGrant is the public result of creating or changing client access.
type AccessGrant struct {
	ClientPublicID   string
	PublicParameters map[string]string
}

// Statistics holds counters named by the adapter.
// The core does not assume a counter exists for every protocol.
type Statistics struct {
	Counters map[string]uint64
}

// Adapter is the only interface every implementation must satisfy.
// Operations live on the narrower interfaces below.
type Adapter interface {
	Descriptor() Descriptor
}

// EngineProber reports whether the engine is present and which build it is.
type EngineProber interface {
	ProbeEngine(ctx context.Context) (EngineStatus, error)
}

// EngineInstaller prepares an engine build on a host the adapter controls.
type EngineInstaller interface {
	InstallEngine(ctx context.Context, spec EngineSpec) error
}

// CompatibilityChecker decides whether a build fits this adapter.
type CompatibilityChecker interface {
	CheckCompatibility(ctx context.Context, spec EngineSpec) (Compatibility, error)
}

// EngineStarter starts the engine the adapter supervises.
type EngineStarter interface {
	Start(ctx context.Context) error
}

// EngineStopper stops the engine the adapter supervises.
type EngineStopper interface {
	Stop(ctx context.Context) error
}

// ConfigApplier replaces the engine configuration the adapter owns.
type ConfigApplier interface {
	ApplyConfig(ctx context.Context, config Config) error
}

// AccessCreator admits a client.
type AccessCreator interface {
	CreateAccess(ctx context.Context, request AccessRequest) (AccessGrant, error)
}

// AccessUpdater changes a client the adapter already admitted.
type AccessUpdater interface {
	UpdateAccess(ctx context.Context, update AccessUpdate) (AccessGrant, error)
}

// AccessRevoker removes a client.
type AccessRevoker interface {
	RevokeAccess(ctx context.Context, ref AccessRef) error
}

// StatisticsSource reads the adapter's current counters.
type StatisticsSource interface {
	Statistics(ctx context.Context) (Statistics, error)
}

var tokenPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$`)

func validToken(value string) bool {
	return len(value) >= 1 && len(value) <= 64 && tokenPattern.MatchString(value)
}

// Accepts reports whether version falls inside the declared range.
// An empty bound is open on that side. The version itself must be numeric.
func (e EngineCompatibility) Accepts(version string) error {
	parsed, err := parseVersion(version)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrIncompatibleEngine, version)
	}
	if e.MinVersion != "" {
		minVersion, err := parseVersion(e.MinVersion)
		if err != nil {
			return fmt.Errorf("%w: min %s", ErrIncompatibleEngine, e.MinVersion)
		}
		if compareVersion(parsed, minVersion) < 0 {
			return fmt.Errorf("%w: %s is below %s", ErrIncompatibleEngine, version, e.MinVersion)
		}
	}
	if e.MaxVersion != "" {
		maxVersion, err := parseVersion(e.MaxVersion)
		if err != nil {
			return fmt.Errorf("%w: max %s", ErrIncompatibleEngine, e.MaxVersion)
		}
		if compareVersion(parsed, maxVersion) > 0 {
			return fmt.Errorf("%w: %s is above %s", ErrIncompatibleEngine, version, e.MaxVersion)
		}
	}
	return nil
}

func parseVersion(value string) ([]int, error) {
	if value == "" || len(value) > 32 || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return nil, fmt.Errorf("invalid version %q", value)
	}
	parts := strings.Split(value, ".")
	if len(parts) > 4 {
		return nil, fmt.Errorf("invalid version %q", value)
	}
	parsed := make([]int, len(parts))
	for i, part := range parts {
		if part == "" || len(part) > 8 || (len(part) > 1 && part[0] == '0') {
			return nil, fmt.Errorf("invalid version %q", value)
		}
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 {
			return nil, fmt.Errorf("invalid version %q", value)
		}
		parsed[i] = number
	}
	return parsed, nil
}

func compareVersion(left, right []int) int {
	width := len(left)
	if len(right) > width {
		width = len(right)
	}
	for i := 0; i < width; i++ {
		lv, rv := 0, 0
		if i < len(left) {
			lv = left[i]
		}
		if i < len(right) {
			rv = right[i]
		}
		if lv < rv {
			return -1
		}
		if lv > rv {
			return 1
		}
	}
	return 0
}

func validateDescriptor(desc Descriptor) error {
	if !validToken(string(desc.AdapterID)) {
		return fmt.Errorf("%w: adapter id %q", ErrInvalidAdapter, desc.AdapterID)
	}
	if !validToken(string(desc.Protocol)) {
		return fmt.Errorf("%w: protocol %q", ErrInvalidAdapter, desc.Protocol)
	}
	if _, err := parseVersion(desc.AdapterVersion); err != nil {
		return fmt.Errorf("%w: adapter version %q", ErrInvalidAdapter, desc.AdapterVersion)
	}
	if !validToken(desc.Engine.Name) {
		return fmt.Errorf("%w: engine name %q", ErrInvalidAdapter, desc.Engine.Name)
	}
	var minVersion, maxVersion []int
	var err error
	if desc.Engine.MinVersion != "" {
		minVersion, err = parseVersion(desc.Engine.MinVersion)
		if err != nil {
			return fmt.Errorf("%w: min engine version %q", ErrInvalidAdapter, desc.Engine.MinVersion)
		}
	}
	if desc.Engine.MaxVersion != "" {
		maxVersion, err = parseVersion(desc.Engine.MaxVersion)
		if err != nil {
			return fmt.Errorf("%w: max engine version %q", ErrInvalidAdapter, desc.Engine.MaxVersion)
		}
	}
	if minVersion != nil && maxVersion != nil && compareVersion(minVersion, maxVersion) > 0 {
		return fmt.Errorf("%w: engine range %s..%s", ErrInvalidAdapter, desc.Engine.MinVersion, desc.Engine.MaxVersion)
	}
	needsRange := desc.Capabilities.Has(CapabilityInstallEngine) || desc.Capabilities.Has(CapabilityCheckCompatibility)
	if needsRange && desc.Engine.MinVersion == "" {
		return fmt.Errorf("%w: engine min version is required", ErrInvalidAdapter)
	}
	return nil
}
