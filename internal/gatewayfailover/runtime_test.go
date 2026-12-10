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
	// 1. Default (empty -> passive) with split balancer -> activates!
	cfg := makeGatewaySplitConfig("", "vless-main", "hy2-udp")
	specs, ok := ShouldActivate(cfg)
	if !ok || len(specs) != 1 {
		t.Fatalf("expected activation with 1 balancer spec, got ok=%v specs=%+v", ok, specs)
	}
	if specs[0].OverrideOutbound != "outbound-hy2-udp" || specs[0].FallbackOutbound != "outbound-vless-main" {
		t.Fatalf("unexpected spec: %+v", specs[0])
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

	// 4. Gateway without split/quic override (0 balancers) -> must NOT activate!
	noSplitCfg := makeGatewaySplitConfig("", "vless-main", "")
	if _, ok := ShouldActivate(noSplitCfg); ok {
		t.Fatal("expected ShouldActivate=false when 0 balancers configured")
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
	if snap == nil || snap.Running || len(snap.Balancers) != 1 || snap.Balancers[0].State != StateInactive {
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
