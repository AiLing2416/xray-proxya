package xray

import (
	"encoding/json"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func decodeXrayJSON(t *testing.T, data []byte) map[string]interface{} {
	t.Helper()
	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("failed to decode generated xray json: %v", err)
	}
	return parsed
}

func findInboundByTag(parsed map[string]interface{}, tag string) map[string]interface{} {
	inbounds, _ := parsed["inbounds"].([]interface{})
	for _, raw := range inbounds {
		inb, _ := raw.(map[string]interface{})
		if inb["tag"] == tag {
			return inb
		}
	}
	return nil
}

func findOutboundTag(parsed map[string]interface{}, tag string) bool {
	outbounds, _ := parsed["outbounds"].([]interface{})
	for _, raw := range outbounds {
		out, _ := raw.(map[string]interface{})
		if out["tag"] == tag {
			return true
		}
	}
	return false
}

func toStringSlice(raw interface{}) []string {
	arr, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func assertGatewayPayloadSniffing(t *testing.T, inb map[string]interface{}, tag string) {
	t.Helper()
	if inb == nil {
		t.Fatalf("expected inbound %q to exist", tag)
	}
	sniff, ok := inb["sniffing"].(map[string]interface{})
	if !ok {
		t.Fatalf("inbound %q missing sniffing block", tag)
	}
	if enabled, _ := sniff["enabled"].(bool); !enabled {
		t.Errorf("inbound %q sniffing.enabled = %v, want true", tag, sniff["enabled"])
	}
	if metaOnly, _ := sniff["metadataOnly"].(bool); metaOnly {
		t.Errorf("inbound %q sniffing.metadataOnly = true, want false", tag)
	}
	if routeOnly, _ := sniff["routeOnly"].(bool); !routeOnly {
		t.Errorf("inbound %q sniffing.routeOnly = %v, want true", tag, sniff["routeOnly"])
	}
	destOverride := toStringSlice(sniff["destOverride"])
	if len(destOverride) != 3 || destOverride[0] != "http" || destOverride[1] != "tls" || destOverride[2] != "quic" {
		t.Errorf("inbound %q sniffing.destOverride = %v, want [http tls quic]", tag, destOverride)
	}
}

func TestGenerateXrayJSON_DomainRules_SniffingOutboundsAndTwoPhaseOrdering(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:               "relay-b",
				Enabled:             true,
				AllowPrivateTargets: true,
				Config:              map[string]interface{}{"protocol": "vless"},
			},
			{
				// Referenced ONLY by a domain rule (AllowPrivateTargets: false)
				Alias:               "relay-c",
				Enabled:             true,
				AllowPrivateTargets: false,
				Config:              map[string]interface{}{"protocol": "vless"},
			},
			{
				// Referenced ONLY by a domain rule (AllowPrivateTargets: true)
				Alias:               "relay-d",
				Enabled:             true,
				AllowPrivateTargets: true,
				Config:              map[string]interface{}{"protocol": "vless"},
			},
			{
				// Referenced by a per-source rule -> gets tproxy-in-relay-src
				Alias:               "relay-src",
				Enabled:             true,
				AllowPrivateTargets: false,
				Config:              map[string]interface{}{"protocol": "vless"},
			},
		},
		Gateway: config.GatewayConfig{
			State:           "proxy",
			Mode:            "tproxy",
			TUNEnabled:      true,
			LocalEnabled:    true,
			LANEnabled:      true,
			RelayAlias:      "relay-b",
			FailoverMode:    config.FailoverModeOff,
			BypassCountries: []string{"CN"},
			Rules: []config.GatewayRule{
				{Interface: "eth2", Target: "relay-src"},
			},
			DomainRules: []config.GatewayDomainRule{
				{Domain: "full:api.example.com", Target: "relay-c"},
				{Domain: "example.com", Target: "relay-d"},
				{Domain: "direct.test", Target: "direct"},
				{Domain: "keyword:ads", Target: "block"},
			},
		},
	}

	raw, err := GenerateXrayJSON(cfg, nil, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON failed: %v", err)
	}
	if strings.Contains(string(raw), "geosite:") {
		t.Fatalf("generated config must never reference geosite:")
	}

	parsed := decodeXrayJSON(t, raw)

	// 1. Sniffing enabled with metadataOnly=false, routeOnly=true on all gateway inbounds
	assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tproxy-in"), "tproxy-in")
	assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tproxy-in-relay-src"), "tproxy-in-relay-src")
	assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tun-in"), "tun-in")

	// Non-gateway inbound test-socks must keep metadataOnly=true
	testSocks := findInboundByTag(parsed, "test-socks")
	if sniff, _ := testSocks["sniffing"].(map[string]interface{}); sniff["metadataOnly"] != true {
		t.Errorf("test-socks must keep metadataOnly=true, got %v", sniff["metadataOnly"])
	}

	// 2. Relays referenced ONLY by domain rules must have outbounds emitted, WITHOUT extra tproxy-in-* ports
	if !findOutboundTag(parsed, "outbound-relay-c") {
		t.Errorf("expected outbound-relay-c to be emitted")
	}
	if !findOutboundTag(parsed, "outbound-relay-d") {
		t.Errorf("expected outbound-relay-d to be emitted")
	}
	if findInboundByTag(parsed, "tproxy-in-relay-c") != nil {
		t.Errorf("relay-c is only used by domain rules and must not allocate tproxy-in-relay-c")
	}
	if findInboundByTag(parsed, "tproxy-in-relay-d") != nil {
		t.Errorf("relay-d is only used by domain rules and must not allocate tproxy-in-relay-d")
	}

	// 3. Verify rule ordering & security invariants
	routing := parsed["routing"].(map[string]interface{})
	rulesRaw := routing["rules"].([]interface{})

	loopbackIdx := -1
	privateGuardIdx := -1
	var phaseADomainIdxs []int
	var phaseATProxyBIdx = -1
	var phaseCDomainIdxs []int
	var phaseCBypassIdx = -1
	var phaseCTProxyBIdx = -1

	for i, rRaw := range rulesRaw {
		r := rRaw.(map[string]interface{})
		ips := toStringSlice(r["ip"])
		doms := toStringSlice(r["domain"])
		inbs := toStringSlice(r["inboundTag"])
		out, _ := r["outboundTag"].(string)

		if len(ips) == 2 && ips[0] == "127.0.0.0/8" && ips[1] == "::1/128" && out == "blocked" {
			loopbackIdx = i
		}
		if len(ips) == len(privateIPCIDRs) && len(doms) == 0 && len(inbs) == 0 && out == "direct" {
			privateGuardIdx = i
		}
		if len(doms) == 1 && len(inbs) == 3 {
			// Ensure domain rules are scoped to all 3 gateway inbounds (tun-in, tproxy-in, tproxy-in-relay-src)
			if len(ips) > 0 {
				phaseADomainIdxs = append(phaseADomainIdxs, i)
			} else {
				phaseCDomainIdxs = append(phaseCDomainIdxs, i)
			}
		}
		if len(inbs) == 1 && inbs[0] == "tproxy-in" && len(doms) == 0 {
			if len(ips) == len(privateIPCIDRs) && out == "outbound-relay-b" {
				phaseATProxyBIdx = i
			} else if len(ips) == 1 && ips[0] == "geoip:cn" && out == "direct" {
				phaseCBypassIdx = i
			} else if len(ips) == 0 && out == "outbound-relay-b" {
				phaseCTProxyBIdx = i
			}
		}
	}

	if loopbackIdx < 0 || privateGuardIdx < 0 {
		t.Fatalf("missing loopback (%d) or private guard (%d)", loopbackIdx, privateGuardIdx)
	}
	if len(phaseADomainIdxs) != 4 || len(phaseCDomainIdxs) != 4 {
		t.Fatalf("expected 4 Phase A and 4 Phase C domain rules, got %d and %d", len(phaseADomainIdxs), len(phaseCDomainIdxs))
	}

	// Loopback guard MUST precede all domain rules
	if !(loopbackIdx < phaseADomainIdxs[0]) {
		t.Errorf("loopback guard (%d) must precede Phase A domain rules (%d)", loopbackIdx, phaseADomainIdxs[0])
	}
	// Phase A domain rules -> Phase A tproxy-in private catch-all -> Private-IP guard
	if !(phaseADomainIdxs[3] < phaseATProxyBIdx && phaseATProxyBIdx < privateGuardIdx) {
		t.Errorf("invalid Phase A order: lastDomain=%d, tproxyBPrivate=%d, privateGuard=%d", phaseADomainIdxs[3], phaseATProxyBIdx, privateGuardIdx)
	}
	// Private-IP guard -> Phase C domain rules -> bypass_countries -> Phase C tproxy-in catch-all
	if !(privateGuardIdx < phaseCDomainIdxs[0] && phaseCDomainIdxs[3] < phaseCBypassIdx && phaseCBypassIdx < phaseCTProxyBIdx) {
		t.Errorf("invalid Phase C order: privateGuard=%d, firstDomain=%d, lastDomain=%d, bypass=%d, tproxyB=%d",
			privateGuardIdx, phaseCDomainIdxs[0], phaseCDomainIdxs[3], phaseCBypassIdx, phaseCTProxyBIdx)
	}

	// Verify exact domain patterns and outbound mappings in Phase A vs Phase C
	wantPhaseA := []struct {
		domain string
		out    string
	}{
		{"full:api.example.com", "direct"}, // relay-c has AllowPrivateTargets=false -> must NOT receive private IPs!
		{"domain:example.com", "outbound-relay-d"}, // relay-d has AllowPrivateTargets=true -> receives private IPs
		{"domain:direct.test", "direct"},
		{"ads", "blocked"},
	}
	for idx, w := range wantPhaseA {
		r := rulesRaw[phaseADomainIdxs[idx]].(map[string]interface{})
		gotDom := toStringSlice(r["domain"])[0]
		gotOut, _ := r["outboundTag"].(string)
		if gotDom != w.domain || gotOut != w.out {
			t.Errorf("Phase A rule %d = (%q -> %q), want (%q -> %q)", idx, gotDom, gotOut, w.domain, w.out)
		}
	}

	wantPhaseC := []struct {
		domain string
		out    string
	}{
		{"full:api.example.com", "outbound-relay-c"}, // public IP goes to relay-c BEFORE example.com!
		{"domain:example.com", "outbound-relay-d"},
		{"domain:direct.test", "direct"},
		{"ads", "blocked"},
	}
	for idx, w := range wantPhaseC {
		r := rulesRaw[phaseCDomainIdxs[idx]].(map[string]interface{})
		gotDom := toStringSlice(r["domain"])[0]
		gotOut, _ := r["outboundTag"].(string)
		if gotDom != w.domain || gotOut != w.out {
			t.Errorf("Phase C rule %d = (%q -> %q), want (%q -> %q)", idx, gotDom, gotOut, w.domain, w.out)
		}
	}
}

func TestGenerateXrayJSON_DomainRules_TunDirectMode(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-c", Enabled: true, Config: map[string]interface{}{"protocol": "vless"}},
		},
		Gateway: config.GatewayConfig{
			State:      "proxy",
			Mode:       "tun",
			TUNEnabled: true,
			RelayAlias: "direct",
			DomainRules: []config.GatewayDomainRule{
				{Domain: "openai.com", Target: "relay-c"},
			},
		},
	}

	raw, err := GenerateXrayJSON(cfg, nil, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON failed: %v", err)
	}
	parsed := decodeXrayJSON(t, raw)

	assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tun-in"), "tun-in")

	// Verify tun-in is included in domain routing rules even when RelayAlias is "direct"
	routing := parsed["routing"].(map[string]interface{})
	foundPublicRule := false
	for _, rRaw := range routing["rules"].([]interface{}) {
		r := rRaw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		doms := toStringSlice(r["domain"])
		ips := toStringSlice(r["ip"])
		if len(inbs) == 1 && inbs[0] == "tun-in" && len(doms) == 1 && doms[0] == "domain:openai.com" && len(ips) == 0 && r["outboundTag"] == "outbound-relay-c" {
			foundPublicRule = true
		}
	}
	if !foundPublicRule {
		t.Fatalf("expected tun-in domain rule routing domain:openai.com -> outbound-relay-c")
	}

	// Verify fallbackGatewayDNSAlias picked up relay-c from DomainRules
	if got := fallbackGatewayDNSAlias(cfg); got != "relay-c" {
		t.Errorf("fallbackGatewayDNSAlias() = %q, want %q", got, "relay-c")
	}
}

func TestGenerateXrayJSON_DomainRules_ValidationUnderGatewayTunDisabled(t *testing.T) {
	base := &config.UserConfig{
		Role:        config.RoleGateway,
		TestInbound: 10809,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-c", Enabled: false, Config: map[string]interface{}{"protocol": "vless"}},
		},
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LANEnabled:   true,
			DomainRules:  []config.GatewayDomainRule{{Domain: "openai.com", Target: "relay-c"}},
		},
	}

	// Disabled relay must be rejected even when gateway-tun-disabled is set!
	if _, err := GenerateXrayJSON(base, map[string]int{"gateway-tun-disabled": 1}, "relay-c"); err == nil {
		t.Fatalf("expected error for disabled domain rule relay under gateway-tun-disabled")
	}

	// Invalid pattern (geosite:) must also be rejected even when gateway-tun-disabled is set!
	base.CustomOutbounds[0].Enabled = true
	base.Gateway.DomainRules = []config.GatewayDomainRule{{Domain: "geosite:cn", Target: "direct"}}
	if _, err := GenerateXrayJSON(base, map[string]int{"gateway-tun-disabled": 1}, ""); err == nil {
		t.Fatalf("expected error for geosite: domain rule under gateway-tun-disabled")
	}

	// Valid domain rule succeeds under gateway-tun-disabled without emitting gateway inbounds or domain rules
	base.Gateway.DomainRules = []config.GatewayDomainRule{{Domain: "openai.com", Target: "relay-c"}}
	raw, err := GenerateXrayJSON(base, map[string]int{"gateway-tun-disabled": 1}, "")
	if err != nil {
		t.Fatalf("unexpected error for valid domain rule under gateway-tun-disabled: %v", err)
	}
	parsed := decodeXrayJSON(t, raw)
	if findInboundByTag(parsed, "tproxy-in") != nil {
		t.Errorf("tproxy-in must not be emitted when gateway-tun-disabled is set")
	}
}
