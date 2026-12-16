package xray

import (
	"reflect"
	"strings"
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

	nonSplitGwOff := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			RelayAlias:   "p1",
			FailoverMode: config.FailoverModeOff,
		},
		CustomOutbounds: serverCfg.CustomOutbounds,
	}
	if specs := GatewayBalancerSpecs(nonSplitGwOff); len(specs) != 0 {
		t.Fatalf("failover-off gateway specs = %+v, want empty", specs)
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
	if specs := GatewayBalancerSpecs(nonSplitGw); len(specs) != 1 || specs[0].BalancerTag != "balancer-p1-fallback-blocked" {
		t.Fatalf("non-split passive gateway specs = %+v, want 1 balancer-p1-fallback-blocked", specs)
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
			BalancerTag:      "balancer-vless-relay-fallback-blocked",
			PrimaryAlias:     "vless-relay",
			PrimaryOutbound:  "outbound-vless-relay",
			Strategy:         "order",
			OrderedPrefixLen: 0,
			TerminalTarget:   "block",
			TerminalOutbound: "blocked",
			OverrideAlias:    "vless-relay",
			OverrideOutbound: "outbound-vless-relay",
			FallbackTarget:   "block",
			FallbackOutbound: "blocked",
			Protocol:         "tcp,udp,quic",
		},
		{
			BalancerTag:      "balancer-hy2-relay-fallback-vless-relay",
			PrimaryAlias:     "hy2-relay",
			PrimaryOutbound:  "outbound-hy2-relay",
			Strategy:         "order",
			Candidates:       []string{"vless-relay"},
			OrderedPrefixLen: 1,
			TerminalTarget:   "block",
			TerminalOutbound: "blocked",
			OverrideAlias:    "hy2-relay",
			OverrideOutbound: "outbound-hy2-relay",
			FallbackTarget:   "vless-relay",
			FallbackOutbound: "outbound-vless-relay",
			Protocol:         "tcp,udp,quic",
		},
		{
			BalancerTag:      "balancer-hy2-relay-fallback-direct",
			PrimaryAlias:     "hy2-relay",
			PrimaryOutbound:  "outbound-hy2-relay",
			Strategy:         "order",
			OrderedPrefixLen: 0,
			TerminalTarget:   "direct",
			TerminalOutbound: "direct",
			OverrideAlias:    "hy2-relay",
			OverrideOutbound: "outbound-hy2-relay",
			FallbackTarget:   "direct",
			FallbackOutbound: "direct",
			Protocol:         "quic",
		},
		{
			BalancerTag:      "balancer-hy2-relay-fallback-blocked",
			PrimaryAlias:     "hy2-relay",
			PrimaryOutbound:  "outbound-hy2-relay",
			Strategy:         "order",
			OrderedPrefixLen: 0,
			TerminalTarget:   "block",
			TerminalOutbound: "blocked",
			OverrideAlias:    "hy2-relay",
			OverrideOutbound: "outbound-hy2-relay",
			FallbackTarget:   "block",
			FallbackOutbound: "blocked",
			Protocol:         "udp",
		},
		{
			BalancerTag:      "balancer-extra-relay-fallback-vless-relay",
			PrimaryAlias:     "extra-relay",
			PrimaryOutbound:  "outbound-extra-relay",
			Strategy:         "order",
			Candidates:       []string{"vless-relay"},
			OrderedPrefixLen: 1,
			TerminalTarget:   "block",
			TerminalOutbound: "blocked",
			OverrideAlias:    "extra-relay",
			OverrideOutbound: "outbound-extra-relay",
			FallbackTarget:   "vless-relay",
			FallbackOutbound: "outbound-vless-relay",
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
		if !reflect.DeepEqual(got, want) {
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

	// 3. Gateway WITHOUT balancers (direct only) + passive failover -> loglevel=warning.
	noBalCfg := base(config.FailoverModePassive, false)
	noBalCfg.Gateway.RelayAlias = "direct"
	parsedNoBal := decodeGeneratedXray(t, noBalCfg)
	logNoBal := parsedNoBal["log"].(map[string]interface{})
	if logNoBal["loglevel"] != "warning" {
		t.Fatalf("gateway without balancers log = %v, want {loglevel:warning}", logNoBal)
	}
}

func TestGatewayBalancerSpecs_FallbackChainsDNSAndDomainDest(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:         "proxy",
			Mode:          "tproxy",
			LANEnabled:    true,
			LocalEnabled:  true,
			TProxyPort:    12345,
			RelayAlias:    "hk-relay",
			RelayFallback: "random:jp1,jp2,direct",
			Rules: []config.GatewayRule{
				// Zone rule with UDP override + explicit fallback: UDP has OrderedPrefixLen=1 (hk-relay) before random [jp1, jp2]
				{Interface: "eth1", Target: "hk-relay", UDPTarget: "hy2-relay", Fallback: "jp1,jp2"},
				// Two clients with same primary (us-relay) but different explicit fallback -> separate TProxy inbounds & balancers
				{MAC: "52:54:00:83:00:11", Target: "us-relay", Fallback: "order:jp1"},
				{MAC: "52:54:00:83:00:12", Target: "us-relay", Fallback: "dead-cand"},
			},
			DomainRules: []config.GatewayDomainRule{
				{Domain: "static.example.com", Target: "us-relay"},                            // no fallback= -> fail-closed outboundTag
				{Domain: "fb.example.com", Target: "us-relay", Fallback: "order:jp1,jp2"},     // with fallback= -> balancerTag
			},
			DestRules: []config.GatewayDestRule{
				{Addr: "1.1.1.1/32", Target: "us-relay"},                                       // no fallback= -> fail-closed outboundTag
				{Addr: "8.8.8.8/32", Target: "us-relay", Fallback: "jp1,direct"},              // with fallback= -> balancerTag
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "hy2-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "us-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "jp1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "jp2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "dead-cand", Enabled: false, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	specs := GatewayBalancerSpecs(cfg)
	parsed := decodeGeneratedXray(t, cfg)
	routing := parsed["routing"].(map[string]interface{})
	rawBalancers := routing["balancers"].([]interface{})
	if len(specs) != len(rawBalancers) {
		t.Fatalf("GatewayBalancerSpecs len=%d, GenerateXrayJSON balancers len=%d", len(specs), len(rawBalancers))
	}

	byTag := make(map[string]GatewayBalancerSpec, len(specs))
	for _, s := range specs {
		byTag[s.BalancerTag] = s
	}

	// Verify hy2-relay UDP spec has OrderedPrefixLen=1 (hk-relay) before random [jp1, jp2]
	var hy2Spec *GatewayBalancerSpec
	var deadCandSpec *GatewayBalancerSpec
	for i := range specs {
		if specs[i].PrimaryAlias == "hy2-relay" {
			hy2Spec = &specs[i]
		}
		if specs[i].PrimaryAlias == "us-relay" && len(specs[i].Candidates) == 0 && specs[i].TerminalOutbound == "blocked" {
			deadCandSpec = &specs[i]
		}
	}
	if hy2Spec == nil {
		t.Fatalf("missing hy2-relay balancer spec in %+v", specs)
	}
	if hy2Spec.Strategy != "random" || hy2Spec.OrderedPrefixLen != 1 || !reflect.DeepEqual(hy2Spec.Candidates, []string{"hk-relay", "jp1", "jp2"}) {
		t.Fatalf("unexpected hy2-relay spec: %+v", *hy2Spec)
	}
	if deadCandSpec == nil {
		t.Fatalf("expected fail-closed us-relay balancer with 0 enabled candidates and TerminalOutbound=blocked, got %+v", specs)
	}

	// Verify DNS :53 atomic follow on tproxy-in routes to the same balancerTag as tproxy-in TCP catch-all,
	// and domain/dest rules without fallback= use outboundTag while those with fallback= use balancerTag.
	rules := routing["rules"].([]interface{})
	var tproxyDNSBal, tproxyTCPBal string
	var staticDomOut, fbDomBal, staticDestOut, fbDestBal string
	for _, raw := range rules {
		r := raw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		if len(inbs) == 1 && inbs[0] == "tproxy-in" {
			if r["port"] == "53" {
				tproxyDNSBal, _ = r["balancerTag"].(string)
			} else if len(toStringSlice(r["ip"])) == 0 && r["network"] == nil && r["port"] == nil {
				tproxyTCPBal, _ = r["balancerTag"].(string)
			}
		}
		if doms := toStringSlice(r["domain"]); len(doms) == 1 && len(toStringSlice(r["ip"])) == 0 {
			if doms[0] == "domain:static.example.com" {
				staticDomOut, _ = r["outboundTag"].(string)
			}
			if doms[0] == "domain:fb.example.com" {
				fbDomBal, _ = r["balancerTag"].(string)
			}
		}
		if ips := toStringSlice(r["ip"]); len(ips) == 1 {
			if ips[0] == "1.1.1.1/32" {
				staticDestOut, _ = r["outboundTag"].(string)
			}
			if ips[0] == "8.8.8.8/32" {
				fbDestBal, _ = r["balancerTag"].(string)
			}
		}
	}
	if tproxyDNSBal == "" || tproxyDNSBal != tproxyTCPBal {
		t.Fatalf("DNS :53 atomic follow mismatch: dnsBal=%q tcpBal=%q", tproxyDNSBal, tproxyTCPBal)
	}
	if staticDomOut != "outbound-us-relay" || fbDomBal == "" {
		t.Fatalf("domain routing mismatch: staticDomOut=%q fbDomBal=%q", staticDomOut, fbDomBal)
	}
	if staticDestOut != "outbound-us-relay" || fbDestBal == "" {
		t.Fatalf("dest routing mismatch: staticDestOut=%q fbDestBal=%q", staticDestOut, fbDestBal)
	}
	if _, ok := byTag[fbDomBal]; !ok {
		t.Fatalf("domain balancer %q not in specs", fbDomBal)
	}
	if s, ok := byTag[fbDestBal]; !ok || s.TerminalOutbound != "direct" {
		t.Fatalf("dest balancer %q missing or wrong terminal: %+v", fbDestBal, s)
	}
}

func TestGatewayBalancerSpecs_DNSInternalFollowsFailoverAndDestWithoutFallbackNoPhantomBalancer(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:         "proxy",
			Mode:          "tproxy",
			LANEnabled:    true,
			LocalEnabled:  true,
			TProxyPort:    12345,
			RelayAlias:    "hk-relay",
			RelayFallback: "jp1",
			DNSMode:       config.DNSModeLocal,
			DNSServers:    []string{"https://1.1.1.1/dns-query"},
			DestRules: []config.GatewayDestRule{
				{Addr: "9.9.9.9/32", Target: "dead1"}, // no fallback= -> must emit NO balancer for dead1
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "jp1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "dead1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	specs := GatewayBalancerSpecs(cfg)
	parsed := decodeGeneratedXray(t, cfg)
	routing := parsed["routing"].(map[string]interface{})
	rawBalancers := routing["balancers"].([]interface{})
	if len(specs) != len(rawBalancers) {
		t.Fatalf("GatewayBalancerSpecs len=%d, GenerateXrayJSON balancers len=%d", len(specs), len(rawBalancers))
	}

	for _, s := range specs {
		if s.PrimaryAlias == "dead1" {
			t.Fatalf("dest rule without fallback= must NOT emit phantom balancer for dead1: %+v", s)
		}
	}

	rules := routing["rules"].([]interface{})
	foundDNSInternalBal := false
	foundDestOutbound := false
	for _, raw := range rules {
		r := raw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		if len(inbs) == 1 && inbs[0] == "dns-internal" {
			if balTag, _ := r["balancerTag"].(string); strings.HasPrefix(balTag, "balancer-hk-relay-fallback-jp1") {
				foundDNSInternalBal = true
			}
			if outTag, _ := r["outboundTag"].(string); outTag != "" {
				t.Fatalf("dns-internal must use balancerTag when failover is enabled, got outboundTag=%q: %v", outTag, r)
			}
		}
		if ips := toStringSlice(r["ip"]); len(ips) == 1 && ips[0] == "9.9.9.9/32" {
			if outTag, _ := r["outboundTag"].(string); outTag == "outbound-dead1" {
				foundDestOutbound = true
			}
		}
	}
	if !foundDNSInternalBal {
		t.Fatalf("expected dns-internal rule to use balancer-hk-relay-fallback-jp1")
	}
	if !foundDestOutbound {
		t.Fatalf("expected dest rule 9.9.9.9/32 without fallback= to route via outbound-dead1")
	}
}
