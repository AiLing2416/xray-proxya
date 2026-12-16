package gatewayfailover

import (
	"path/filepath"
	"testing"
	"xray-proxya/internal/config"
)

func makeGatewaySplitConfig(failoverMode, primary, udpOverride string) *config.UserConfig {
	return &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			RelayAlias:   primary,
			UDPRelay:     udpOverride,
			FailoverMode: failoverMode,
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "vless-main", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "hy2-udp", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
}

func TestShouldActivateAndFailoverOff(t *testing.T) {
	// 1. Default (empty -> passive) with split balancer -> activates with TCP + UDP balancers!
	cfg := makeGatewaySplitConfig("", "vless-main", "hy2-udp")
	specs, ok := ShouldActivate(cfg)
	if !ok || len(specs) != 2 {
		t.Fatalf("expected activation with 2 balancer specs, got ok=%v specs=%+v", ok, specs)
	}
	if specs[0].PrimaryOutbound != "outbound-vless-main" || specs[0].TerminalOutbound != "blocked" {
		t.Fatalf("unexpected TCP spec: %+v", specs[0])
	}
	if specs[1].OverrideOutbound != "outbound-hy2-udp" || specs[1].FallbackOutbound != "outbound-vless-main" {
		t.Fatalf("unexpected UDP spec: %+v", specs[1])
	}
	if ctrl := NewRuntimeController(cfg, 10085, nil); ctrl == nil {
		t.Fatal("expected non-nil runtime controller when passive + balancer configured")
	}

	// 2. set failover off -> must NOT activate!
	offCfg := makeGatewaySplitConfig(config.FailoverModeOff, "vless-main", "hy2-udp")
	if _, ok := ShouldActivate(offCfg); ok {
		t.Fatal("expected ShouldActivate=false when failover_mode=off")
	}
	if ctrl := NewRuntimeController(offCfg, 10085, nil); ctrl != nil {
		t.Fatal("expected nil runtime controller when failover_mode=off")
	}

	// 3. Server role -> must NOT activate!
	srvCfg := makeGatewaySplitConfig("", "vless-main", "hy2-udp")
	srvCfg.Role = config.RoleServer
	if _, ok := ShouldActivate(srvCfg); ok {
		t.Fatal("expected ShouldActivate=false for server role")
	}

	// 4. Gateway without relay (direct-only -> 0 balancers) -> must NOT activate!
	noRelayCfg := makeGatewaySplitConfig("", "direct", "")
	if _, ok := ShouldActivate(noRelayCfg); ok {
		t.Fatal("expected ShouldActivate=false when 0 balancers configured")
	}

	// 4b. Single-protocol relay gateway with passive failover -> activates with fail-closed blocked terminal!
	singleRelayCfg := makeGatewaySplitConfig("", "vless-main", "")
	singleSpecs, ok := ShouldActivate(singleRelayCfg)
	if !ok || len(singleSpecs) != 1 {
		t.Fatalf("expected single-protocol relay to activate with 1 balancer, got ok=%v specs=%+v", ok, singleSpecs)
	}
	if singleSpecs[0].PrimaryAlias != "vless-main" || singleSpecs[0].TerminalOutbound != "blocked" {
		t.Fatalf("unexpected single-protocol spec: %+v", singleSpecs[0])
	}

	// 5. Gateway in forward-only / disabled state -> must NOT activate!
	fwdCfg := makeGatewaySplitConfig("", "vless-main", "hy2-udp")
	fwdCfg.Gateway.State = "forward-only"
	if _, ok := ShouldActivate(fwdCfg); ok {
		t.Fatal("expected ShouldActivate=false when gateway state is forward-only")
	}
}

func TestShouldActivateFailClosedBlockedVsExplicitDirect(t *testing.T) {
	// Fail-closed: block primary with udp=hy2-udp -> FallbackOutbound MUST be "blocked"
	blockCfg := makeGatewaySplitConfig("", "block", "hy2-udp")
	specs, ok := ShouldActivate(blockCfg)
	if !ok || len(specs) != 1 {
		t.Fatalf("expected activation, got ok=%v specs=%+v", ok, specs)
	}
	if specs[0].FallbackTarget != "block" || specs[0].FallbackOutbound != "blocked" {
		t.Fatalf("expected fail-closed fallback blocked, got %+v", specs[0])
	}

	// Explicit direct primary with udp=hy2-udp -> FallbackOutbound MUST be "direct"
	directCfg := makeGatewaySplitConfig("", "direct", "hy2-udp")
	specs, ok = ShouldActivate(directCfg)
	if !ok || len(specs) != 1 {
		t.Fatalf("expected activation, got ok=%v specs=%+v", ok, specs)
	}
	if specs[0].FallbackTarget != "direct" || specs[0].FallbackOutbound != "direct" {
		t.Fatalf("expected explicit direct fallback, got %+v", specs[0])
	}
}

func TestBuildStatusForConfigLiveVsInactive(t *testing.T) {
	cfg := makeGatewaySplitConfig("", "vless-main", "hy2-udp")
	statePath := filepath.Join(t.TempDir(), StateFileName)

	// No snapshot file yet -> inactive snapshot derived from config
	snap := BuildStatusForConfig(cfg, statePath)
	if snap == nil || snap.Running || len(snap.Balancers) != 2 || snap.Balancers[0].State != StateInactive || snap.Balancers[1].State != StateInactive {
		t.Fatalf("expected inactive snapshot from config, got %+v", snap)
	}

	// Write live snapshot (PID 0 accepted as live) -> returns live snapshot
	live := Snapshot{
		PID:     0,
		Running: true,
		Mode:    "passive",
		Balancers: []BalancerStatus{
			{
				BalancerTag:      snap.Balancers[0].BalancerTag,
				OverrideAlias:    "hy2-udp",
				OverrideOutbound: "outbound-hy2-udp",
				FallbackTarget:   "vless-main",
				FallbackOutbound: "outbound-vless-main",
				State:            StateFallback,
				CurrentTarget:    "vless-main",
				CurrentOutbound:  "outbound-vless-main",
				Reason:           "connection refused",
			},
		},
	}
	if err := WriteSnapshot(statePath, live); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	got := BuildStatusForConfig(cfg, statePath)
	if got == nil || !got.Running || len(got.Balancers) != 1 || got.Balancers[0].State != StateFallback {
		t.Fatalf("expected live fallback snapshot, got %+v", got)
	}
}

func TestShouldActivate_MultiCandidateOrderedPrefixAndTerminalDirect(t *testing.T) {
	cfg := &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LANEnabled:   true,
			RelayAlias:   "hk-relay",
			UDPRelay:     "hy2-relay",
			RelayFallback: "random:jp1,jp2,direct",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "hy2-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "jp1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "jp2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	specs, ok := ShouldActivate(cfg)
	if !ok || len(specs) != 2 {
		t.Fatalf("expected 2 specs (tcp hk-relay, udp hy2-relay), got ok=%v specs=%+v", ok, specs)
	}
	var udpSpec *Spec
	for i := range specs {
		if specs[i].PrimaryAlias == "hy2-relay" {
			udpSpec = &specs[i]
		}
	}
	if udpSpec == nil {
		t.Fatalf("missing hy2-relay UDP spec in %+v", specs)
	}
	if udpSpec.Strategy != StrategyRandom || udpSpec.OrderedPrefixLen != 1 || udpSpec.TerminalOutbound != "direct" {
		t.Fatalf("unexpected UDP spec: %+v", *udpSpec)
	}
	if len(udpSpec.Candidates) != 3 || udpSpec.Candidates[0] != "hk-relay" || udpSpec.Candidates[1] != "jp1" || udpSpec.Candidates[2] != "jp2" {
		t.Fatalf("unexpected UDP candidates: %v", udpSpec.Candidates)
	}
}
