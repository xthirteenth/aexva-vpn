package protocols_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/aexva/vpn/apps/api/internal/protocols"
)

func TestRegisterLooksUpAndKeepsTheFirstAdapter(t *testing.T) {
	registry := protocols.NewRegistry()
	first := &probeAdapter{id: "wireguard", protocol: "wireguard", version: "1.0.0"}
	if err := registry.Register(first); err != nil {
		t.Fatal(err)
	}
	second := &probeAdapter{id: "wireguard", protocol: "wireguard", version: "2.0.0"}
	err := registry.Register(second)
	if !errors.Is(err, protocols.ErrAlreadyRegistered) {
		t.Fatalf("second register: %v", err)
	}
	got, err := registry.Get("wireguard")
	if err != nil {
		t.Fatal(err)
	}
	if got.Descriptor().AdapterVersion != "1.0.0" {
		t.Fatalf("version %s", got.Descriptor().AdapterVersion)
	}

	userspace := &probeAdapter{id: "wireguard.userspace", protocol: "wireguard", version: "1.4.0"}
	other := &identityAdapter{id: "mieru", protocol: "mieru", version: "0.1.0"}
	if err := registry.Register(userspace); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(other); err != nil {
		t.Fatal(err)
	}
	listed := registry.List()
	if len(listed) != 3 || listed[0].AdapterID != "mieru" || listed[1].AdapterID != "wireguard" || listed[2].AdapterID != "wireguard.userspace" {
		t.Fatalf("list %#v", listed)
	}
	impls := registry.Implementations("wireguard")
	if len(impls) != 2 || impls[0].AdapterID != "wireguard" || impls[1].AdapterID != "wireguard.userspace" {
		t.Fatalf("implementations %#v", impls)
	}
	if _, err := registry.Get("absent"); !errors.Is(err, protocols.ErrNotRegistered) {
		t.Fatalf("absent: %v", err)
	}
}

func TestRegisterRejectsTypedNil(t *testing.T) {
	registry := protocols.NewRegistry()
	var pointer *identityAdapter
	var slice nilSliceAdapter
	var function nilFuncAdapter
	var mapping nilMapAdapter
	var channel nilChanAdapter
	for _, adapter := range []protocols.Adapter{pointer, slice, function, mapping, channel} {
		err := registry.Register(adapter)
		if !errors.Is(err, protocols.ErrInvalidAdapter) {
			t.Fatalf("%T: %v", adapter, err)
		}
	}
	if registry.List() == nil || len(registry.List()) != 0 {
		t.Fatal("typed nil was stored")
	}
}

func TestNilRegistry(t *testing.T) {
	var registry *protocols.Registry
	ctx := context.Background()
	if err := registry.Register(&identityAdapter{id: "wireguard", protocol: "wireguard", version: "1.0.0"}); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("register: %v", err)
	}
	if _, err := registry.Get("wireguard"); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("get: %v", err)
	}
	if got := registry.List(); got == nil || len(got) != 0 {
		t.Fatalf("list %#v", got)
	}
	if got := registry.Implementations("wireguard"); got == nil || len(got) != 0 {
		t.Fatalf("implementations %#v", got)
	}
	if _, err := protocols.ProbeEngine(registry, "wireguard", ctx); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("probe: %v", err)
	}
	if err := protocols.Start(registry, "wireguard", ctx); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("start: %v", err)
	}
}

func TestRegisterRejectsABrokenDeclaration(t *testing.T) {
	registry := protocols.NewRegistry()
	if err := registry.Register(nil); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("nil: %v", err)
	}
	claimed := &identityAdapter{
		id: "vless", protocol: "vless", version: "1.0.0",
		capabilities: []protocols.Capability{protocols.CapabilityProbeEngine},
	}
	if err := registry.Register(claimed); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("claimed probe: %v", err)
	}
	wide := &probeAdapter{id: "trusttunnel", protocol: "trusttunnel", version: "1.0.0", min: "2.0.0", max: "1.0.0"}
	if err := registry.Register(wide); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("range: %v", err)
	}
	install := &installAdapter{id: "hysteria2", protocol: "hysteria2", version: "1.0.0"}
	if err := registry.Register(install); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("install without min: %v", err)
	}
	if _, err := protocols.NewCapabilities(protocols.Capability("packet.mirror")); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("unknown capability: %v", err)
	}
}

func TestCapabilityGateUsesTheDeclaration(t *testing.T) {
	registry := protocols.NewRegistry()
	full := &fullAdapter{id: "demo", protocol: "demo", version: "1.2.0"}
	if err := registry.Register(full); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Get("demo"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	status, err := protocols.ProbeEngine(registry, "demo", ctx)
	if err != nil || status.State != protocols.EngineStateRunning || status.EngineVersion != "1.2.3" {
		t.Fatalf("probe: %v %#v", err, status)
	}
	if err := protocols.InstallEngine(registry, "demo", ctx, protocols.EngineSpec{Version: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	compat, err := protocols.CheckCompatibility(registry, "demo", ctx, protocols.EngineSpec{Version: "1.2.3"})
	if err != nil || compat.EngineVersion != "1.2.3" {
		t.Fatalf("compat: %v %#v", err, compat)
	}
	if err := protocols.Start(registry, "demo", ctx); err != nil {
		t.Fatal(err)
	}
	if err := protocols.ApplyConfig(registry, "demo", ctx, protocols.Config{MediaType: "application/octet-stream", Body: []byte("cfg")}); err != nil {
		t.Fatal(err)
	}
	grant, err := protocols.CreateAccess(registry, "demo", ctx, protocols.AccessRequest{ClientPublicID: "client-a"})
	if err != nil || grant.ClientPublicID != "client-a" {
		t.Fatalf("create: %v %#v", err, grant)
	}
	grant, err = protocols.UpdateAccess(registry, "demo", ctx, protocols.AccessUpdate{ClientPublicID: "client-a"})
	if err != nil || grant.ClientPublicID != "client-a" {
		t.Fatalf("update: %v %#v", err, grant)
	}
	if err := protocols.RevokeAccess(registry, "demo", ctx, protocols.AccessRef{ClientPublicID: "client-a"}); err != nil {
		t.Fatal(err)
	}
	stats, err := protocols.ReadStatistics(registry, "demo", ctx)
	if err != nil || stats.Counters["sessions"] != 1 {
		t.Fatalf("stats: %v %#v", err, stats)
	}
	if err := protocols.Stop(registry, "demo", ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"probe", "install", "compat", "start", "apply", "create", "update", "revoke", "stats", "stop"}
	if len(full.calls) != len(want) {
		t.Fatalf("calls %v", full.calls)
	}
	for i := range want {
		if full.calls[i] != want[i] {
			t.Fatalf("calls %v", full.calls)
		}
	}

	only := &identityAdapter{id: "reserved", protocol: "reserved", version: "0.0.1"}
	if err := registry.Register(only); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Get("reserved"); err != nil {
		t.Fatal(err)
	}
	if _, err := protocols.ProbeEngine(registry, "reserved", ctx); !errors.Is(err, protocols.ErrUnsupported) {
		t.Fatalf("idle probe: %v", err)
	}
	if err := protocols.Start(registry, "reserved", ctx); !errors.Is(err, protocols.ErrUnsupported) {
		t.Fatalf("idle start: %v", err)
	}
	if _, err := protocols.CreateAccess(registry, "reserved", ctx, protocols.AccessRequest{}); !errors.Is(err, protocols.ErrUnsupported) {
		t.Fatalf("idle access: %v", err)
	}
	if _, err := protocols.ProbeEngine(nil, "demo", ctx); !errors.Is(err, protocols.ErrInvalidAdapter) {
		t.Fatalf("nil probe: %v", err)
	}
}

func TestSavedDescriptorIgnoresLaterAdapterChanges(t *testing.T) {
	registry := protocols.NewRegistry()
	adapter := &shiftingAdapter{}
	if err := registry.Register(adapter); err != nil {
		t.Fatal(err)
	}
	if adapter.hits != 1 {
		t.Fatalf("registration reads: %d", adapter.hits)
	}
	live := adapter.Descriptor()
	if live.AdapterVersion != "9.9.9" || live.Protocol != "other" || !live.Capabilities.Has(protocols.CapabilityProbeEngine) {
		t.Fatalf("live descriptor %#v", live)
	}
	listed := registry.List()
	if len(listed) != 1 {
		t.Fatalf("list %d", len(listed))
	}
	saved := listed[0]
	if saved.AdapterID != "shifting" || saved.Protocol != "shifting" || saved.AdapterVersion != "1.0.0" {
		t.Fatalf("saved %#v", saved)
	}
	if saved.Capabilities.Has(protocols.CapabilityProbeEngine) || len(saved.Capabilities.List()) != 0 {
		t.Fatalf("saved capabilities %v", saved.Capabilities.List())
	}
	impls := registry.Implementations("shifting")
	if len(impls) != 1 || impls[0].AdapterVersion != "1.0.0" || impls[0].Protocol != "shifting" {
		t.Fatalf("implementations %#v", impls)
	}
	if got := registry.Implementations("other"); len(got) != 0 {
		t.Fatalf("other %#v", got)
	}
	ctx := context.Background()
	if _, err := protocols.ProbeEngine(registry, "shifting", ctx); !errors.Is(err, protocols.ErrUnsupported) {
		t.Fatalf("probe: %v", err)
	}
	if adapter.probes != 0 {
		t.Fatalf("probe ran %d times", adapter.probes)
	}
	adapter.items = append(adapter.items, protocols.CapabilityStatistics)
	again := registry.List()
	if again[0].Capabilities.Has(protocols.CapabilityStatistics) || again[0].AdapterVersion != "1.0.0" {
		t.Fatalf("list followed the adapter: %#v", again[0])
	}
}

func TestConcurrentListGetRegister(t *testing.T) {
	registry := protocols.NewRegistry()
	shifting := &shiftingAdapter{}
	if err := registry.Register(shifting); err != nil {
		t.Fatal(err)
	}
	probe := &probeAdapter{id: "steady", protocol: "steady", version: "1.0.0"}
	if err := registry.Register(probe); err != nil {
		t.Fatal(err)
	}
	const workers = 32
	start := make(chan struct{})
	errs := make(chan error, workers*4)
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		<-start
		for range 100 {
			_ = shifting.Descriptor()
		}
	}()
	for i := range workers {
		group.Add(4)
		id := protocols.AdapterID("batch.n" + itoa(i))
		go func() {
			defer group.Done()
			<-start
			errs <- registry.Register(&identityAdapter{id: id, protocol: "batch", version: "1.0.0"})
		}()
		go func() {
			defer group.Done()
			<-start
			for _, desc := range registry.List() {
				if desc.AdapterID == "shifting" && (desc.AdapterVersion != "1.0.0" || desc.Capabilities.Has(protocols.CapabilityProbeEngine)) {
					errs <- errors.New("list returned a live descriptor")
					return
				}
			}
			errs <- nil
		}()
		go func() {
			defer group.Done()
			<-start
			impls := registry.Implementations("shifting")
			if len(impls) != 1 || impls[0].AdapterVersion != "1.0.0" {
				errs <- errors.New("implementations returned a live descriptor")
				return
			}
			if _, err := registry.Get("steady"); err != nil {
				errs <- err
				return
			}
			errs <- nil
		}()
		go func() {
			defer group.Done()
			<-start
			_, err := protocols.ProbeEngine(registry, "shifting", context.Background())
			if err != nil && !errors.Is(err, protocols.ErrUnsupported) {
				errs <- err
				return
			}
			if _, err := protocols.ProbeEngine(registry, "steady", context.Background()); err != nil {
				errs <- err
				return
			}
			errs <- nil
		}()
	}
	close(start)
	group.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if shifting.probes != 0 {
		t.Fatalf("unregistered capability ran %d times", shifting.probes)
	}
	if got := registry.Implementations("batch"); len(got) != workers {
		t.Fatalf("batch %d", len(got))
	}
}

func TestEngineRangeIsNumeric(t *testing.T) {
	engine := protocols.EngineCompatibility{Name: "demo", MinVersion: "1.2", MaxVersion: "1.10.0"}
	for _, version := range []string{"1.2", "1.2.0", "1.9.9", "1.10"} {
		if err := engine.Accepts(version); err != nil {
			t.Fatalf("%s: %v", version, err)
		}
	}
	for _, version := range []string{"1.1.9", "1.10.1", "2", "1.2-beta", "1.2.3+build", "1.2.3-rc.1", ""} {
		if err := engine.Accepts(version); !errors.Is(err, protocols.ErrIncompatibleEngine) {
			t.Fatalf("%s: %v", version, err)
		}
	}
}

func TestConcurrentRegisterKeepsOneWinner(t *testing.T) {
	registry := protocols.NewRegistry()
	const racers = 64
	start := make(chan struct{})
	errs := make(chan error, racers)
	var group sync.WaitGroup
	for range racers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			errs <- registry.Register(&identityAdapter{id: "shared", protocol: "shared", version: "1.0.0"})
		}()
	}
	close(start)
	group.Wait()
	close(errs)
	ok, dup := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, protocols.ErrAlreadyRegistered):
			dup++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || dup != racers-1 {
		t.Fatalf("ok=%d dup=%d", ok, dup)
	}
	if _, err := registry.Get("shared"); err != nil {
		t.Fatal(err)
	}

	distinct := protocols.NewRegistry()
	start = make(chan struct{})
	errs = make(chan error, racers)
	group = sync.WaitGroup{}
	for i := range racers {
		group.Add(1)
		id := protocols.AdapterID("proto.n" + itoa(i))
		go func() {
			defer group.Done()
			<-start
			errs <- distinct.Register(&identityAdapter{id: id, protocol: "proto", version: "1.0.0"})
		}()
	}
	close(start)
	group.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := distinct.Implementations("proto"); len(got) != racers {
		t.Fatalf("implementations %d", len(got))
	}
}

type shiftingAdapter struct {
	hits   int
	probes int
	items  []protocols.Capability
}

func (a *shiftingAdapter) Descriptor() protocols.Descriptor {
	a.hits++
	version := "1.0.0"
	protocol := protocols.Protocol("shifting")
	items := append([]protocols.Capability(nil), a.items...)
	if a.hits > 1 {
		version = "9.9.9"
		protocol = "other"
		items = append(items, protocols.CapabilityProbeEngine)
	}
	caps, err := protocols.NewCapabilities(items...)
	if err != nil {
		panic(err)
	}
	return protocols.Descriptor{
		AdapterID: "shifting", Protocol: protocol, AdapterVersion: version,
		Engine: protocols.EngineCompatibility{Name: "demo"}, Capabilities: caps,
	}
}

func (a *shiftingAdapter) ProbeEngine(context.Context) (protocols.EngineStatus, error) {
	a.probes++
	return protocols.EngineStatus{State: protocols.EngineStateRunning, EngineVersion: "1.0.0"}, nil
}

type nilSliceAdapter []byte

func (nilSliceAdapter) Descriptor() protocols.Descriptor { panic("descriptor") }

type nilFuncAdapter func()

func (nilFuncAdapter) Descriptor() protocols.Descriptor { panic("descriptor") }

type nilMapAdapter map[string]string

func (nilMapAdapter) Descriptor() protocols.Descriptor { panic("descriptor") }

type nilChanAdapter chan struct{}

func (nilChanAdapter) Descriptor() protocols.Descriptor { panic("descriptor") }

type identityAdapter struct {
	id           protocols.AdapterID
	protocol     protocols.Protocol
	version      string
	capabilities []protocols.Capability
}

func (a *identityAdapter) Descriptor() protocols.Descriptor {
	caps, err := protocols.NewCapabilities(a.capabilities...)
	if err != nil {
		panic(err)
	}
	return protocols.Descriptor{
		AdapterID: a.id, Protocol: a.protocol, AdapterVersion: a.version,
		Engine: protocols.EngineCompatibility{Name: "demo"}, Capabilities: caps,
	}
}

type probeAdapter struct {
	id       protocols.AdapterID
	protocol protocols.Protocol
	version  string
	min      string
	max      string
}

func (a *probeAdapter) Descriptor() protocols.Descriptor {
	caps, err := protocols.NewCapabilities(protocols.CapabilityProbeEngine)
	if err != nil {
		panic(err)
	}
	return protocols.Descriptor{
		AdapterID: a.id, Protocol: a.protocol, AdapterVersion: a.version,
		Engine:       protocols.EngineCompatibility{Name: "demo", MinVersion: a.min, MaxVersion: a.max},
		Capabilities: caps,
	}
}

func (a *probeAdapter) ProbeEngine(context.Context) (protocols.EngineStatus, error) {
	return protocols.EngineStatus{State: protocols.EngineStateRunning, EngineVersion: a.version}, nil
}

type installAdapter struct {
	id       protocols.AdapterID
	protocol protocols.Protocol
	version  string
}

func (a *installAdapter) Descriptor() protocols.Descriptor {
	caps, err := protocols.NewCapabilities(protocols.CapabilityInstallEngine)
	if err != nil {
		panic(err)
	}
	return protocols.Descriptor{
		AdapterID: a.id, Protocol: a.protocol, AdapterVersion: a.version,
		Engine: protocols.EngineCompatibility{Name: "demo"}, Capabilities: caps,
	}
}

func (a *installAdapter) InstallEngine(context.Context, protocols.EngineSpec) error { return nil }

type fullAdapter struct {
	id       protocols.AdapterID
	protocol protocols.Protocol
	version  string
	mu       sync.Mutex
	calls    []string
}

func (a *fullAdapter) Descriptor() protocols.Descriptor {
	caps, err := protocols.NewCapabilities(
		protocols.CapabilityProbeEngine,
		protocols.CapabilityInstallEngine,
		protocols.CapabilityCheckCompatibility,
		protocols.CapabilityStart,
		protocols.CapabilityStop,
		protocols.CapabilityApplyConfig,
		protocols.CapabilityCreateAccess,
		protocols.CapabilityUpdateAccess,
		protocols.CapabilityRevokeAccess,
		protocols.CapabilityStatistics,
	)
	if err != nil {
		panic(err)
	}
	return protocols.Descriptor{
		AdapterID: a.id, Protocol: a.protocol, AdapterVersion: a.version,
		Engine: protocols.EngineCompatibility{
			Name: "demo", MinVersion: "1.0.0", MaxVersion: "2.0.0",
		},
		Capabilities: caps,
	}
}

func (a *fullAdapter) note(name string) {
	a.mu.Lock()
	a.calls = append(a.calls, name)
	a.mu.Unlock()
}

func (a *fullAdapter) ProbeEngine(context.Context) (protocols.EngineStatus, error) {
	a.note("probe")
	return protocols.EngineStatus{State: protocols.EngineStateRunning, EngineVersion: "1.2.3"}, nil
}

func (a *fullAdapter) InstallEngine(context.Context, protocols.EngineSpec) error {
	a.note("install")
	return nil
}

func (a *fullAdapter) CheckCompatibility(context.Context, protocols.EngineSpec) (protocols.Compatibility, error) {
	a.note("compat")
	return protocols.Compatibility{EngineVersion: "1.2.3"}, nil
}

func (a *fullAdapter) Start(context.Context) error {
	a.note("start")
	return nil
}

func (a *fullAdapter) Stop(context.Context) error {
	a.note("stop")
	return nil
}

func (a *fullAdapter) ApplyConfig(context.Context, protocols.Config) error {
	a.note("apply")
	return nil
}

func (a *fullAdapter) CreateAccess(context.Context, protocols.AccessRequest) (protocols.AccessGrant, error) {
	a.note("create")
	return protocols.AccessGrant{ClientPublicID: "client-a"}, nil
}

func (a *fullAdapter) UpdateAccess(context.Context, protocols.AccessUpdate) (protocols.AccessGrant, error) {
	a.note("update")
	return protocols.AccessGrant{ClientPublicID: "client-a"}, nil
}

func (a *fullAdapter) RevokeAccess(context.Context, protocols.AccessRef) error {
	a.note("revoke")
	return nil
}

func (a *fullAdapter) Statistics(context.Context) (protocols.Statistics, error) {
	a.note("stats")
	return protocols.Statistics{Counters: map[string]uint64{"sessions": 1}}, nil
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [4]byte
	i := len(digits)
	for value > 0 {
		i--
		digits[i] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[i:])
}
