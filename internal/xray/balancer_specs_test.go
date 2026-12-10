package xray

import (
	"reflect"
	"testing"

	"xray-proxya/internal/config"
)

func TestGatewayBalancerSpecs_EmptyCases(t *testing.T) {
	if specs := GatewayBalancerSpecs(nil); len(specs) != 0 {
		t.Fatalf("nil config specs = %+v, want empty", specs)
	}
	serverCfg := &config.UserConfig{
		Role: config.RoleServer,
		Gateway: config.GatewayConfig{
			LocalEnabled: true,
			RelayAlias:   "p1",
			UDPRelay:     "p2",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	if specs := GatewayBalancerSpecs(serverCfg); len(specs) != 0 {
		t.Fatalf("server role specs = %+v, want empty", specs)
	}

	disabledGw := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:        "disabled",
			LocalEnabled: true,
			RelayAlias:   "p1",
			UDPRelay:     "p2",
		},
		CustomOutbounds: serverCfg.CustomOutbounds,
	}
	if specs := GatewayBalancerSpecs(disabledGw); len(specs) != 0 {
		t.Fatalf("disabled gateway specs = %+v, want empty", specs)
	}

	nonSplitGw := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			RelayAlias:   "p1",
		},
		CustomOutbounds: serverCfg.CustomOutbounds,
	}
	if specs := GatewayBalancerSpecs(nonSplitGw); len(specs) != 0 {
		t.Fatalf("non-split gateway specs = %+v, want empty", specs)
	}
}

func TestGatewayBalancerSpecs_FailClosedDeduplicationAndJSONParity(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:      "proxy",
			Mode:       "tproxy",
			LANEnabled: true,
			TProxyPort: 12345,
			RelayAlias: "vless-relay",
			UDPRelay:   "hy2-relay",
			Rules: []config.GatewayRule{
				// Shared (hy2-relay, vless-relay) on TCP and QUIC -> merges protocols to tcp,udp,quic
				{MAC: "52:54:00:83:00:11", Target: "vless-relay", TCPTarget: "hy2-relay"},
				{MAC: "52:54:00:83:00:12", Target: "vless-relay", QUICPolicy: "hy2-relay"},
				// Explicit direct primary -> ONLY case where FallbackOutbound == "direct"
				{MAC: "52:54:00:83:00:13", Target: "direct", QUICPolicy: "hy2-relay"},
				// Block primary with TCP + UDP + quic=tcp -> both fail-closed to "blocked", TCP shares "tcp,quic"
				{MAC: "52:54:00:83:00:14", Target: "block", TCPTarget: "vless-relay", UDPTarget: "hy2-relay", QUICPolicy: config.QUICPolicyTCP},
				// Inactive primary relay -> MUST fail-closed to "blocked", NEVER "direct"
				{MAC: "52:54:00:83:00:15", Target: "dead-primary", UDPTarget: "extra-relay"},
				// Same-as-primary QUIC override -> no self-fallback balancer
				{MAC: "52:54:00:83:00:16", Target: "vless-relay", UDPTarget: "hy2-relay", QUICPolicy: "vless-relay"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "vless-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "hy2-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "extra-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "dead-primary", Enabled: false, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	specs := GatewayBalancerSpecs(cfg)
	parsed := decodeGeneratedXray(t, cfg)
	routing := parsed["routing"].(map[string]interface{})
	rawBalancers, ok := routing["balancers"].([]interface{})
	if !ok {
		t.Fatalf("expected routing.balancers in generated JSON")
	}

	// Verify 1-to-1 parity in exact order with GenerateXrayJSON's routing.balancers.
	if len(specs) != len(rawBalancers) {
		t.Fatalf("GatewayBalancerSpecs len=%d, GenerateXrayJSON balancers len=%d\nspecs=%+v\nbalancers=%+v", len(specs), len(rawBalancers), specs, rawBalancers)
	}
	for i, raw := range rawBalancers {
		bal := raw.(map[string]interface{})
		if bal["tag"] != specs[i].BalancerTag {
			t.Errorf("balancer[%d].tag = %v, spec.BalancerTag = %q", i, bal["tag"], specs[i].BalancerTag)
		}
		sel := toStringSlice(bal["selector"])
		if !reflect.DeepEqual(sel, []string{specs[i].OverrideOutbound}) {
			t.Errorf("balancer[%d].selector = %v, want [%s]", i, sel, specs[i].OverrideOutbound)
		}
	}

	byTag := make(map[string]GatewayBalancerSpec, len(specs))
	for _, s := range specs {
		byTag[s.BalancerTag] = s
	}

	wantSpecs := []GatewayBalancerSpec{
		{
			BalancerTag:      "balancer-hy2-relay-fallback-vless-relay",
			OverrideAlias:    "hy2-relay",
			OverrideOutbound: "outbound-hy2-relay",
			FallbackTarget:   "vless-relay",
			FallbackOutbound: "outbound-vless-relay",
			Protocol:         "tcp,udp,quic",
		},
		{
			BalancerTag:      "balancer-hy2-relay-fallback-direct",
			OverrideAlias:    "hy2-relay",
			OverrideOutbound: "outbound-hy2-relay",
			FallbackTarget:   "direct",
			FallbackOutbound: "direct",
			Protocol:         "quic",
		},
		{
			BalancerTag:      "balancer-vless-relay-fallback-blocked",
			OverrideAlias:    "vless-relay",
			OverrideOutbound: "outbound-vless-relay",
			FallbackTarget:   "block",
			FallbackOutbound: "blocked",
			Protocol:         "tcp,quic",
		},
		{
			BalancerTag:      "balancer-hy2-relay-fallback-blocked",
			OverrideAlias:    "hy2-relay",
			OverrideOutbound: "outbound-hy2-relay",
			FallbackTarget:   "block",
			FallbackOutbound: "blocked",
			Protocol:         "udp",
		},
		{
			BalancerTag:      "balancer-extra-relay-fallback-blocked",
			OverrideAlias:    "extra-relay",
			OverrideOutbound: "outbound-extra-relay",
			FallbackTarget:   "block",
			FallbackOutbound: "blocked",
			Protocol:         "udp",
		},
	}

	if len(specs) != len(wantSpecs) {
		t.Fatalf("got %d specs, want %d:\n got=%+v\nwant=%+v", len(specs), len(wantSpecs), specs, wantSpecs)
	}
	for _, want := range wantSpecs {
		got, exists := byTag[want.BalancerTag]
		if !exists {
			t.Errorf("missing expected balancer spec %q", want.BalancerTag)
			continue
		}
		if got != want {
			t.Errorf("spec %q:\n got=%+v\nwant=%+v", want.BalancerTag, got, want)
		}
	}
}

func TestGenerateXrayJSON_PassiveFailoverLogLevel(t *testing.T) {
	base := func(failoverMode string, withSplit bool) *config.UserConfig {
		gw := config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "p1",
			FailoverMode: failoverMode,
		}
		if withSplit {
			gw.UDPRelay = "p2"
		}
		return &config.UserConfig{
			Role:        config.RoleGateway,
			APIInbound:  10085,
			TestInbound: 10809,
			Gateway:     gw,
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
		}
	}

	// 1. Gateway with balancers + default passive failover -> loglevel=info, access=none.
	parsedPassive := decodeGeneratedXray(t, base("", true))
	logPassive := parsedPassive["log"].(map[string]interface{})
	if logPassive["loglevel"] != "info" || logPassive["access"] != "none" {
		t.Fatalf("passive failover with balancers log = %v, want {loglevel:info, access:none}", logPassive)
	}

	// 2. Gateway with balancers + failover off -> loglevel=warning, no access key.
	parsedOff := decodeGeneratedXray(t, base(config.FailoverModeOff, true))
	logOff := parsedOff["log"].(map[string]interface{})
	if logOff["loglevel"] != "warning" {
		t.Fatalf("failover off log = %v, want {loglevel:warning}", logOff)
	}
	if _, hasAccess := logOff["access"]; hasAccess {
		t.Fatalf("failover off log should omit access, got %v", logOff)
	}

	// 3. Gateway WITHOUT balancers + passive failover -> loglevel=warning.
	parsedNoBal := decodeGeneratedXray(t, base(config.FailoverModePassive, false))
	logNoBal := parsedNoBal["log"].(map[string]interface{})
	if logNoBal["loglevel"] != "warning" {
		t.Fatalf("gateway without balancers log = %v, want {loglevel:warning}", logNoBal)
	}
}
