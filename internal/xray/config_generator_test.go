package xray

import (
	"encoding/json"
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func TestGenerateXrayJSONUsesDefaultDNSConfig(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	dns := getMap(t, parsed, "dns")

	if got := getString(t, dns, "queryStrategy"); got != DefaultDNSQueryStrategy {
		t.Fatalf("queryStrategy = %q, want %q", got, DefaultDNSQueryStrategy)
	}

	servers := getStringSlice(t, dns, "servers")
	want := []string{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"}
	assertStringSliceEqual(t, servers, want)
}

func TestGenerateXrayJSONUsesTestTargetDNSConfig(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:       "relay-a",
				Enabled:     true,
				DNSStrategy: "UseIPv4",
				DNSServers:  []string{"1.1.1.1", " https://dns.google/dns-query ", "1.1.1.1"},
				Config:      map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "relay-a")
	dns := getMap(t, parsed, "dns")

	if got := getString(t, dns, "queryStrategy"); got != "UseIPv4" {
		t.Fatalf("queryStrategy = %q, want %q", got, "UseIPv4")
	}

	servers := getStringSlice(t, dns, "servers")
	want := []string{"1.1.1.1", "https://dns.google/dns-query"}
	assertStringSliceEqual(t, servers, want)
}

func TestGenerateXrayJSONUsesGatewayRelayDNSConfig(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			RelayAlias: "relay-b",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:       "relay-b",
				Enabled:     true,
				DNSStrategy: "UseIPv6",
				DNSServers:  []string{"https://cloudflare-dns.com/dns-query"},
				Config:      map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	dns := getMap(t, parsed, "dns")

	if got := getString(t, dns, "queryStrategy"); got != "UseIPv6" {
		t.Fatalf("queryStrategy = %q, want %q", got, "UseIPv6")
	}

	servers := getStringSlice(t, dns, "servers")
	want := []string{"https://cloudflare-dns.com/dns-query"}
	assertStringSliceEqual(t, servers, want)
}

func TestGenerateXrayJSONOmitsGatewayTunWhenDisabled(t *testing.T) {
	cfg := &config.UserConfig{
		Role:    config.RoleGateway,
		Gateway: config.GatewayConfig{Mode: "tproxy", State: "disabled", LocalEnabled: true},
	}
	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds, ok := parsed["inbounds"].([]interface{})
	if !ok {
		t.Fatal("generated config has no inbounds")
	}
	for _, raw := range inbounds {
		inbound, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if inbound["tag"] == "tun-in" || inbound["tag"] == "tproxy-in" {
			t.Fatal("disabled gateway config must not include tun-in or tproxy-in")
		}
	}
}

func TestGenerateXrayJSONSkipsLegacyDNSInboundRule(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}

	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]interface{})
		if !ok {
			t.Fatalf("rule has type %T, want map[string]interface{}", rawRule)
		}
		if inboundTags, ok := rule["inboundTag"].([]interface{}); ok {
			for _, rawTag := range inboundTags {
				tag, _ := rawTag.(string)
				if tag == "dns-in" {
					t.Fatalf("unexpected legacy dns-in rule present: %#v", rule)
				}
			}
		}
	}
}

func TestGenerateXrayJSONAddsDNSInboundWhenOverridden(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := generateAndDecodeXrayConfigWithOverrides(t, cfg, map[string]int{"dns-in": 5300}, "")
	inbounds, ok := parsed["inbounds"].([]interface{})
	if !ok {
		t.Fatalf("inbounds has type %T, want []interface{}", parsed["inbounds"])
	}

	found := false
	for _, rawInbound := range inbounds {
		inbound, ok := rawInbound.(map[string]interface{})
		if !ok {
			t.Fatalf("inbound has type %T, want map[string]interface{}", rawInbound)
		}
		if inbound["tag"] == "dns-in" {
			found = true
			if got := int(inbound["port"].(float64)); got != 5300 {
				t.Fatalf("dns-in port = %d, want 5300", got)
			}
		}
	}
	if !found {
		t.Fatalf("dns-in inbound not found")
	}

	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}
	if !containsInboundRule(rules, "dns-in", "dns-out") {
		t.Fatalf("dns-in routing rule not found")
	}
}

func TestGenerateXrayJSONRoutesDNSUpstreamsThroughSelectedOutbound(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:       "relay-a",
				Enabled:     true,
				DNSServers:  []string{"1.1.1.1", "https://dns.google/dns-query"},
				DNSStrategy: "UseIPv4",
				Config:      map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "relay-a")
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}
	if !containsDomainRule(rules, "dns.google", "outbound-relay-a") {
		t.Fatalf("dns.google routing rule not found")
	}
	if !containsIPRule(rules, "1.1.1.1", "outbound-relay-a") {
		t.Fatalf("1.1.1.1 routing rule not found")
	}
}

func TestGenerateXrayJSONRoutesDNSPacketsThroughDNSOutInServerMode(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-a",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "relay-a")
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}
	if !containsPortRule(rules, "53", "dns-out") {
		t.Fatalf("port 53 routing rule to dns-out not found")
	}
}

func TestGenerateXrayJSONRoutesDNSPacketsThroughDNSOut(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			RelayAlias: "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-a",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}
	// Currently it fails because it routes to outbound-relay-a instead of dns-out
	if !containsPortRule(rules, "53", "dns-out") {
		t.Fatalf("port 53 routing rule to dns-out not found")
	}
}

func TestGenerateXrayJSONCanDisableGatewayTunForRuntimeTest(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10086,
		Gateway: config.GatewayConfig{
			LocalEnabled: true,
			LANEnabled:   true,
			Mode:         "tun",
			RelayAlias:   "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-a",
				Enabled: true,
				Config: map[string]interface{}{
					"protocol": "freedom",
					"settings": map[string]interface{}{},
				},
			},
		},
	}

	parsed := generateAndDecodeXrayConfigWithOverrides(t, cfg, map[string]int{"gateway-tun-disabled": 1}, "")
	inbounds := parsed["inbounds"].([]interface{})
	for _, rawInbound := range inbounds {
		inbound := rawInbound.(map[string]interface{})
		if inbound["tag"] == "tun-in" || inbound["tag"] == "tproxy-in" {
			t.Fatal("tproxy-in/tun-in inbound should be disabled during runtime isolation tests")
		}
	}
}

func TestGenerateXrayJSONGatewayTProxySettings(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10086,
		Gateway: config.GatewayConfig{
			LocalEnabled: true,
			LANEnabled:   true,
			Mode:         "tproxy",
			TProxyPort:   12345,
			State:        "proxy",
			RelayAlias:   "relay-a",
			FailoverMode: config.FailoverModeOff,
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-a",
				Enabled: true,
				Config: map[string]interface{}{
					"protocol": "freedom",
					"settings": map[string]interface{}{},
				},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds := parsed["inbounds"].([]interface{})
	var tproxyInbound map[string]interface{}
	for _, rawInbound := range inbounds {
		inbound := rawInbound.(map[string]interface{})
		if inbound["tag"] == "tproxy-in" {
			tproxyInbound = inbound
			break
		}
	}
	if tproxyInbound == nil {
		t.Fatal("expected tproxy-in inbound to be generated for active gateway")
	}

	if tproxyInbound["protocol"] != "dokodemo-door" {
		t.Errorf("tproxy-in protocol = %v, want dokodemo-door", tproxyInbound["protocol"])
	}
	if tproxyInbound["listen"] != "::" {
		t.Errorf("tproxy-in listen = %v, want ::", tproxyInbound["listen"])
	}
	portVal := int(tproxyInbound["port"].(float64))
	if portVal != 12345 {
		t.Errorf("tproxy-in port = %d, want 12345", portVal)
	}

	settings, ok := tproxyInbound["settings"].(map[string]interface{})
	if !ok {
		t.Fatalf("tproxy-in settings missing or invalid type: %T", tproxyInbound["settings"])
	}
	if settings["network"] != "tcp,udp" {
		t.Errorf("tproxy-in network = %v, want tcp,udp", settings["network"])
	}
	if settings["followRedirect"] != true {
		t.Errorf("tproxy-in followRedirect = %v, want true", settings["followRedirect"])
	}

	streamSettings, ok := tproxyInbound["streamSettings"].(map[string]interface{})
	if !ok {
		t.Fatalf("tproxy-in streamSettings missing or invalid type: %T", tproxyInbound["streamSettings"])
	}
	sockopt, ok := streamSettings["sockopt"].(map[string]interface{})
	if !ok {
		t.Fatalf("tproxy-in sockopt missing or invalid type: %T", streamSettings["sockopt"])
	}
	if sockopt["tproxy"] != "tproxy" {
		t.Errorf("tproxy-in sockopt.tproxy = %v, want tproxy", sockopt["tproxy"])
	}
	markVal := int(sockopt["mark"].(float64))
	if markVal != 255 {
		t.Errorf("tproxy-in sockopt.mark = %d, want 255", markVal)
	}

	// Verify routing rules route tproxy-in to relay-a
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	if !containsInboundRule(rules, "tproxy-in", "outbound-relay-a") {
		t.Fatal("tproxy-in inbound is not routed to outbound-relay-a")
	}
}

func TestGenerateXrayJSONGatewayTunSettings(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10086,
		Gateway: config.GatewayConfig{
			LocalEnabled: true,
			LANEnabled:   true,
			Mode:         "tun",
			State:        "proxy",
			RelayAlias:   "relay-a",
			FailoverMode: config.FailoverModeOff,
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-a",
				Enabled: true,
				Config: map[string]interface{}{
					"protocol": "freedom",
					"settings": map[string]interface{}{},
				},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds := parsed["inbounds"].([]interface{})
	var tunInbound map[string]interface{}
	for _, rawInbound := range inbounds {
		inbound := rawInbound.(map[string]interface{})
		if inbound["tag"] == "tun-in" {
			tunInbound = inbound
			break
		}
	}
	if tunInbound == nil {
		t.Fatal("expected tun-in inbound to be generated for active tun gateway")
	}

	if tunInbound["protocol"] != "tun" {
		t.Errorf("tun-in protocol = %v, want tun", tunInbound["protocol"])
	}

	settings, ok := tunInbound["settings"].(map[string]interface{})
	if !ok {
		t.Fatalf("tun-in settings missing or invalid type: %T", tunInbound["settings"])
	}

	if settings["name"] != "proxya-tun" {
		t.Errorf("tun-in name = %v, want proxya-tun", settings["name"])
	}
	if settings["mtu"] != float64(1500) && settings["mtu"] != 1500 {
		t.Errorf("tun-in mtu = %v, want 1500", settings["mtu"])
	}

	gatewaysRaw, ok := settings["gateway"].([]interface{})
	if !ok {
		t.Fatalf("tun-in gateway missing or invalid type: %T", settings["gateway"])
	}
	expectedGateways := []string{"172.16.255.1/30", "fd00:eea:ff::1/126"}
	if len(gatewaysRaw) != len(expectedGateways) {
		t.Fatalf("tun-in gateway count = %d, want %d", len(gatewaysRaw), len(expectedGateways))
	}
	for i, g := range gatewaysRaw {
		if g.(string) != expectedGateways[i] {
			t.Errorf("tun-in gateway[%d] = %v, want %v", i, g, expectedGateways[i])
		}
	}

	// Verify routing rules route tun-in to relay-a
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	if !containsInboundRule(rules, "tun-in", "outbound-relay-a") {
		t.Fatal("tun-in inbound is not routed to outbound-relay-a")
	}
}

func TestGenerateXrayJSONUsesConfiguredTestInboundPort(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleServer,
		APIInbound:  10085,
		TestInbound: 23456,
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds := parsed["inbounds"].([]interface{})
	found := false
	for _, rawInbound := range inbounds {
		inbound := rawInbound.(map[string]interface{})
		if inbound["tag"] != "test-socks" {
			continue
		}
		found = true
		if got := int(inbound["port"].(float64)); got != 23456 {
			t.Fatalf("test-socks port = %d, want 23456", got)
		}
		if got := inbound["listen"]; got != "127.0.0.1" {
			t.Fatalf("test-socks listen = %q, want 127.0.0.1", got)
		}
	}
	if !found {
		t.Fatalf("test-socks inbound not found")
	}
}

func TestGenerateXrayJSONBlocksTestSocksBeforeCatchAllRules(t *testing.T) {
	cfg := &config.UserConfig{Role: config.RoleServer, TestInbound: 23456}
	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})

	blockedIndex, directIndex := -1, -1
	for index, rawRule := range rules {
		rule := rawRule.(map[string]interface{})
		if rule["outboundTag"] == "blocked" && containsInboundRule([]interface{}{rule}, "test-socks", "blocked") {
			blockedIndex = index
		}
		if rule["outboundTag"] == "direct" && rule["network"] == "tcp,udp" {
			directIndex = index
		}
	}
	if blockedIndex < 0 {
		t.Fatal("missing test-socks blocked rule")
	}
	if directIndex < 0 || blockedIndex > directIndex {
		t.Fatalf("test-socks blocked rule index = %d, network catch-all index = %d", blockedIndex, directIndex)
	}
}

func TestGenerateXrayJSONRoutesPathdThroughGatewayRelay(t *testing.T) {
	cfg := &config.UserConfig{Role: config.RoleGateway, Gateway: config.GatewayConfig{RelayAlias: "relay-a"}}
	cfg.CustomOutbounds = []config.CustomOutbound{{Alias: "relay-a", Enabled: true, UserUUID: "test", Config: map[string]interface{}{"protocol": "freedom"}}}
	parsed := generateAndDecodeXrayConfigWithOverrides(t, cfg, map[string]int{"pathd-socks": 19192}, "")
	inbounds, _ := parsed["inbounds"].([]interface{})
	found := false
	for _, raw := range inbounds {
		inbound := raw.(map[string]interface{})
		if inbound["tag"] == "pathd-socks" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing pathd SOCKS inbound")
	}
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	if !containsInboundRule(rules, "pathd-socks", "outbound-relay-a") {
		t.Fatal("pathd SOCKS inbound is not pinned to gateway relay")
	}
}

func TestGenerateXrayJSONRoutesRelayPrivateTargetsOnlyWhenAllowed(t *testing.T) {
	for _, test := range []struct {
		name           string
		allowPrivate   bool
		wantRelayFirst bool
	}{
		{name: "blocked by default", wantRelayFirst: false},
		{name: "explicitly allowed", allowPrivate: true, wantRelayFirst: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role: config.RoleServer,
				CustomOutbounds: []config.CustomOutbound{{
					Alias:               "remote",
					Enabled:             true,
					AllowPrivateTargets: test.allowPrivate,
					Config:              map[string]interface{}{"protocol": "freedom"},
				}},
			}
			rules := generateAndDecodeXrayConfig(t, cfg, "")["routing"].(map[string]interface{})["rules"].([]interface{})
			relayIndex, privateIndex := -1, -1
			for index, rawRule := range rules {
				rule := rawRule.(map[string]interface{})
				if relayIndex < 0 && rule["outboundTag"] == "outbound-remote" && containsString(rule["user"], "relay-remote") {
					relayIndex = index
				}
				if rule["outboundTag"] == "direct" && containsString(rule["ip"], "10.0.0.0/8") && containsString(rule["ip"], "192.168.0.0/16") {
					privateIndex = index
				}
			}
			if relayIndex < 0 || privateIndex < 0 {
				t.Fatalf("missing relay or private-IP rule: relay=%d private=%d", relayIndex, privateIndex)
			}
			if got := relayIndex < privateIndex; got != test.wantRelayFirst {
				t.Fatalf("relay user rule before private-IP guard = %t, want %t (relay=%d private=%d)", got, test.wantRelayFirst, relayIndex, privateIndex)
			}
		})
	}
}

func TestGenerateXrayJSONSkipsDisabledGuests(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "www.amazon.com",
				Dest:    "www.amazon.com:443",
				Settings: config.Settings{
					PrivateKey: "priv",
					ShortID:    "abcd",
				},
			},
		},
		Guests: []config.GuestConfig{
			{Alias: "enabled-guest", Enabled: true, UUID: "enabled-uuid"},
			{Alias: "disabled-guest", Enabled: false, UUID: "disabled-uuid"},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds := parsed["inbounds"].([]interface{})
	foundEnabled := false
	foundDisabled := false
	for _, rawInbound := range inbounds {
		inbound := rawInbound.(map[string]interface{})
		settings, ok := inbound["settings"].(map[string]interface{})
		if !ok {
			continue
		}
		clients, ok := settings["clients"].([]interface{})
		if !ok {
			continue
		}
		for _, rawClient := range clients {
			client := rawClient.(map[string]interface{})
			email, _ := client["email"].(string)
			if email == "guest-enabled-guest" {
				foundEnabled = true
			}
			if email == "guest-disabled-guest" {
				foundDisabled = true
			}
		}
	}
	if !foundEnabled {
		t.Fatalf("enabled guest client missing from generated config")
	}
	if foundDisabled {
		t.Fatalf("disabled guest client should not appear in generated config")
	}

	routing := getMap(t, parsed, "routing")
	rules, _ := routing["rules"].([]interface{})
	for _, rawRule := range rules {
		rule := rawRule.(map[string]interface{})
		users, ok := rule["user"].([]interface{})
		if !ok {
			continue
		}
		for _, rawUser := range users {
			user, _ := rawUser.(string)
			if user == "guest-disabled-guest" {
				t.Fatalf("disabled guest routing rule should not appear in generated config")
			}
		}
	}
}

func TestGenerateXrayJSONOutboundSetDNSOverrides(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			RelayAlias: "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:       "relay-a",
				Enabled:     true,
				DNSStrategy: "UseIPv6",
				DNSServers:  []string{"8.8.4.4"},
				Config:      map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	// 1. Verify DNS servers and strategy are overridden
	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	dns := getMap(t, parsed, "dns")
	if got := getString(t, dns, "queryStrategy"); got != "UseIPv6" {
		t.Fatalf("queryStrategy = %q, want %q", got, "UseIPv6")
	}
	servers := getStringSlice(t, dns, "servers")
	// Should be custom server
	want := []string{"8.8.4.4"}
	assertStringSliceEqual(t, servers, want)

	// 2. Verify routing rules for custom DNS servers are added
	routing := getMap(t, parsed, "routing")
	rules, _ := routing["rules"].([]interface{})
	if !containsIPRule(rules, "8.8.4.4", "outbound-relay-a") {
		t.Fatalf("routing rule for custom DNS server 8.8.4.4 to outbound-relay-a not found")
	}
}

func TestGenerateXrayJSONSkinPreservesRealityDestination(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "www.intel.com",
				Dest:    "www.intel.com:443",
				Skin:    "",
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds := parsed["inbounds"].([]interface{})

	found := false
	for _, rawIn := range inbounds {
		in := rawIn.(map[string]interface{})
		if in["tag"] == string(config.ModeVLESSVision) {
			found = true
			ss := in["streamSettings"].(map[string]interface{})
			rs := ss["realitySettings"].(map[string]interface{})
			if got := rs["dest"].(string); got != "www.intel.com:443" {
				t.Fatalf("Vision dest = %q, want original Reality destination", got)
			}
		}
	}
	if !found {
		t.Fatalf("Vision inbound not found")
	}
}

func TestGenerateXrayJSONRejectsMismatchedRealityTarget(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "www.intel.com",
				Dest:    "other.target.com:443",
			},
		},
	}

	_, err := GenerateXrayJSON(cfg, nil, "")
	if err == nil {
		t.Fatalf("GenerateXrayJSON with mismatched SNI/dest expected error, got nil")
	}
}

func TestGenerateXrayJSONIncludesMinClientVerForReality(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "www.intel.com",
				Dest:    "www.intel.com:443",
			},
			{
				Mode:         config.ModeVLESSReality,
				Enabled:      true,
				Port:         8443,
				SNI:          "www.intel.com",
				Dest:         "www.intel.com:443",
				Path:         "/xhttp",
				MinClientVer: "0.0.0",
			},
			{
				Mode:    config.ModeVLESSXHTTP,
				Enabled: true,
				Port:    8080,
				Path:    "/xhttp-direct",
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds := parsed["inbounds"].([]interface{})

	for _, rawIn := range inbounds {
		in := rawIn.(map[string]interface{})
		tag := in["tag"].(string)
		if tag == string(config.ModeVLESSVision) {
			ss, ok := in["streamSettings"].(map[string]interface{})
			if !ok {
				t.Fatalf("inbound %s missing streamSettings", tag)
			}
			rs, ok := ss["realitySettings"].(map[string]interface{})
			if !ok {
				t.Fatalf("inbound %s missing realitySettings", tag)
			}
			ver, ok := rs["minClientVer"].(string)
			if !ok || ver != config.MinRealityClientVersion {
				t.Errorf("inbound %s minClientVer = %q, want %s", tag, ver, config.MinRealityClientVersion)
			}
		} else if tag == string(config.ModeVLESSReality) {
			ss, ok := in["streamSettings"].(map[string]interface{})
			if !ok {
				t.Fatalf("inbound %s missing streamSettings", tag)
			}
			rs, ok := ss["realitySettings"].(map[string]interface{})
			if !ok {
				t.Fatalf("inbound %s missing realitySettings", tag)
			}
			ver, ok := rs["minClientVer"].(string)
			if !ok || ver != "0.0.0" {
				t.Errorf("inbound %s minClientVer = %q, want 0.0.0", tag, ver)
			}
		} else if tag == string(config.ModeVLESSXHTTP) {
			ss, ok := in["streamSettings"].(map[string]interface{})
			if ok {
				if rs, ok := ss["realitySettings"].(map[string]interface{}); ok {
					t.Errorf("non-reality inbound %s has realitySettings: %v", tag, rs)
				}
			}
		}
	}
}

func generateAndDecodeXrayConfig(t *testing.T, cfg *config.UserConfig, testTarget string) map[string]interface{} {
	t.Helper()

	return generateAndDecodeXrayConfigWithOverrides(t, cfg, nil, testTarget)
}

func generateAndDecodeXrayConfigWithOverrides(t *testing.T, cfg *config.UserConfig, overrides map[string]int, testTarget string) map[string]interface{} {
	t.Helper()

	data, err := GenerateXrayJSON(cfg, overrides, testTarget)
	if err != nil {
		t.Fatalf("GenerateXrayJSON() error = %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	return parsed
}

func containsInboundRule(rules []interface{}, inboundTag string, outboundTag string) bool {
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]interface{})
		if !ok {
			continue
		}
		if rule["outboundTag"] != outboundTag {
			continue
		}
		inboundTags, ok := rule["inboundTag"].([]interface{})
		if !ok {
			continue
		}
		for _, rawTag := range inboundTags {
			if tag, _ := rawTag.(string); tag == inboundTag {
				return true
			}
		}
	}
	return false
}

func containsDomainRule(rules []interface{}, domain string, outboundTag string) bool {
	return containsSliceRuleValue(rules, "domain", domain, outboundTag)
}

func containsIPRule(rules []interface{}, ip string, outboundTag string) bool {
	return containsSliceRuleValue(rules, "ip", ip, outboundTag)
}

func containsSliceRuleValue(rules []interface{}, key string, expected string, outboundTag string) bool {
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]interface{})
		if !ok {
			continue
		}
		if rule["outboundTag"] != outboundTag {
			continue
		}
		values, ok := rule[key].([]interface{})
		if !ok {
			continue
		}
		for _, rawValue := range values {
			if value, _ := rawValue.(string); value == expected {
				return true
			}
		}
	}
	return false
}

func containsString(value interface{}, expected string) bool {
	items, ok := value.([]interface{})
	if !ok {
		return false
	}
	for _, rawItem := range items {
		if item, _ := rawItem.(string); item == expected {
			return true
		}
	}
	return false
}

func containsPortRule(rules []interface{}, port string, outboundTag string) bool {
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]interface{})
		if !ok {
			continue
		}
		if rule["outboundTag"] != outboundTag {
			continue
		}
		if rule["port"] == port {
			return true
		}
	}
	return false
}

func getMap(t *testing.T, source map[string]interface{}, key string) map[string]interface{} {
	t.Helper()
	value, ok := source[key].(map[string]interface{})
	if !ok {
		t.Fatalf("%s has type %T, want map[string]interface{}", key, source[key])
	}
	return value
}

func getString(t *testing.T, source map[string]interface{}, key string) string {
	t.Helper()
	value, ok := source[key].(string)
	if !ok {
		t.Fatalf("%s has type %T, want string", key, source[key])
	}
	return value
}

func getStringSlice(t *testing.T, source map[string]interface{}, key string) []string {
	t.Helper()
	rawItems, ok := source[key].([]interface{})
	if !ok {
		t.Fatalf("%s has type %T, want []interface{}", key, source[key])
	}
	items := make([]string, 0, len(rawItems))
	for _, rawItem := range rawItems {
		item, ok := rawItem.(string)
		if !ok {
			t.Fatalf("%s item has type %T, want string", key, rawItem)
		}
		items = append(items, item)
	}
	return items
}

func assertStringSliceEqual(t *testing.T, got []string, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d; got=%v want=%v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d = %q, want %q; got=%v want=%v", i, got[i], want[i], got, want)
		}
	}
}

func TestGenerateXrayJSONBypassCountries(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:            "tproxy",
			State:           "proxy",
			LocalEnabled:    true,
			RelayAlias:      "us-relay",
			BypassCountries: []string{"CN", "US"},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "us-relay", Enabled: true, UserUUID: "some-uuid"},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}

	foundIPRule := false
	for _, ruleRaw := range rules {
		rule, ok := ruleRaw.(map[string]interface{})
		if !ok {
			continue
		}
		if domainsRaw, ok := rule["domain"].([]interface{}); ok {
			for _, d := range domainsRaw {
				if strings.HasPrefix(d.(string), "geosite:") {
					t.Errorf("unexpected geosite domain rule found: %s (pure GeoIP mode must not emit geosite)", d.(string))
				}
			}
		}
		outbound, _ := rule["outboundTag"].(string)
		if outbound != "direct" {
			continue
		}
		inboundsRaw, _ := rule["inboundTag"].([]interface{})
		if len(inboundsRaw) != 1 || inboundsRaw[0] != "tproxy-in" {
			continue
		}

		if ipsRaw, ok := rule["ip"].([]interface{}); ok {
			ips := make([]string, 0, len(ipsRaw))
			for _, ip := range ipsRaw {
				ips = append(ips, ip.(string))
			}
			if len(ips) == 2 && ips[0] == "geoip:cn" && ips[1] == "geoip:us" {
				foundIPRule = true
			}
		}
	}

	if !foundIPRule {
		t.Errorf("expected bypass ip routing rule not found or incorrect")
	}

	// Verify transparent gateway inbounds do not enable sniffing.
	for _, rawInb := range parsed["inbounds"].([]interface{}) {
		inb := rawInb.(map[string]interface{})
		if inb["tag"] == "tproxy-in" {
			if _, hasSniffing := inb["sniffing"]; hasSniffing {
				t.Errorf("tproxy-in must not emit sniffing in pure GeoIP mode")
			}
		}
	}
}

func TestGenerateXrayJSONBypassCountries_Tun(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:            "tun",
			State:           "proxy",
			LocalEnabled:    true,
			RelayAlias:      "us-relay",
			BypassCountries: []string{"CN", "US"},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "us-relay", Enabled: true, UserUUID: "some-uuid"},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}

	foundIPRule := false
	for _, ruleRaw := range rules {
		rule, ok := ruleRaw.(map[string]interface{})
		if !ok {
			continue
		}
		if domainsRaw, ok := rule["domain"].([]interface{}); ok {
			for _, d := range domainsRaw {
				if strings.HasPrefix(d.(string), "geosite:") {
					t.Errorf("unexpected geosite domain rule found: %s (pure GeoIP mode must not emit geosite)", d.(string))
				}
			}
		}
		outbound, _ := rule["outboundTag"].(string)
		if outbound != "direct" {
			continue
		}
		inboundsRaw, _ := rule["inboundTag"].([]interface{})
		if len(inboundsRaw) != 1 || inboundsRaw[0] != "tun-in" {
			continue
		}

		if ipsRaw, ok := rule["ip"].([]interface{}); ok {
			ips := make([]string, 0, len(ipsRaw))
			for _, ip := range ipsRaw {
				ips = append(ips, ip.(string))
			}
			if len(ips) == 2 && ips[0] == "geoip:cn" && ips[1] == "geoip:us" {
				foundIPRule = true
			}
		}
	}

	if !foundIPRule {
		t.Errorf("expected bypass ip routing rule not found or incorrect")
	}

	for _, rawInb := range parsed["inbounds"].([]interface{}) {
		inb := rawInb.(map[string]interface{})
		if inb["tag"] == "tun-in" {
			if _, hasSniffing := inb["sniffing"]; hasSniffing {
				t.Errorf("tun-in must not emit sniffing in pure GeoIP mode")
			}
		}
	}
}

func TestGenerateXrayJSONInternalProxy(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "relay-p",
				Enabled:            true,
				InternalProxyPort:  1080,
				InternalHttpPort:   8080,
				InternalListenAddr: "192.168.1.100",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds, ok := parsed["inbounds"].([]interface{})
	if !ok {
		t.Fatalf("expected inbounds list")
	}

	foundSocks := false
	foundHttp := false
	for _, inbRaw := range inbounds {
		inb, ok := inbRaw.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := inb["tag"].(string)
		portRaw, _ := inb["port"].(float64)
		port := int(portRaw)
		listen, _ := inb["listen"].(string)
		protocol, _ := inb["protocol"].(string)

		if tag == "relay-socks-relay-p" {
			foundSocks = true
			if port != 1080 {
				t.Errorf("socks port = %d, want 1080", port)
			}
			if listen != "192.168.1.100" {
				t.Errorf("socks listen = %q, want 192.168.1.100", listen)
			}
			if protocol != "socks" {
				t.Errorf("socks protocol = %q, want socks", protocol)
			}
		}
		if tag == "relay-http-relay-p" {
			foundHttp = true
			if port != 8080 {
				t.Errorf("http port = %d, want 8080", port)
			}
			if listen != "192.168.1.100" {
				t.Errorf("http listen = %q, want 192.168.1.100", listen)
			}
			if protocol != "http" {
				t.Errorf("http protocol = %q, want http", protocol)
			}
		}
	}

	if !foundSocks {
		t.Errorf("socks inbound not found")
	}
	if !foundHttp {
		t.Errorf("http inbound not found")
	}
}

func TestGenerateXrayJSONInternalProxySingleProtocol(t *testing.T) {
	t.Run("socks-only generates only socks inbound and routing tag without socks+1 fallback", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleServer,
			CustomOutbounds: []config.CustomOutbound{
				{
					Alias:              "relay-s",
					Enabled:            true,
					InternalProxyPort:  10808,
					InternalHttpPort:   0,
					InternalListenAddr: "127.0.0.1",
					Config:             map[string]interface{}{"protocol": "freedom"},
				},
				{
					// Port 10809 must NOT conflict with relay-s (no socks+1 fallback)
					Alias:              "relay-h",
					Enabled:            true,
					InternalProxyPort:  0,
					InternalHttpPort:   10809,
					InternalListenAddr: "127.0.0.1",
					Config:             map[string]interface{}{"protocol": "freedom"},
				},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		inbounds := parsed["inbounds"].([]interface{})
		inbByTag := map[string]map[string]interface{}{}
		for _, raw := range inbounds {
			inb := raw.(map[string]interface{})
			if tag, ok := inb["tag"].(string); ok {
				inbByTag[tag] = inb
			}
		}

		if _, ok := inbByTag["relay-socks-relay-s"]; !ok {
			t.Errorf("expected relay-socks-relay-s inbound")
		}
		if _, ok := inbByTag["relay-http-relay-s"]; ok {
			t.Errorf("did not expect relay-http-relay-s inbound for SOCKS-only relay")
		}
		if _, ok := inbByTag["relay-http-relay-h"]; !ok {
			t.Errorf("expected relay-http-relay-h inbound")
		}
		if _, ok := inbByTag["relay-socks-relay-h"]; ok {
			t.Errorf("did not expect relay-socks-relay-h inbound for HTTP-only relay")
		}

		rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
		foundSocksRule := false
		foundHttpRule := false
		for _, raw := range rules {
			rule := raw.(map[string]interface{})
			if rule["outboundTag"] == "outbound-relay-s" && rule["inboundTag"] != nil {
				tags := rule["inboundTag"].([]interface{})
				if len(tags) != 1 || tags[0] != "relay-socks-relay-s" {
					t.Errorf("relay-s routing inboundTag = %v, want [relay-socks-relay-s]", tags)
				}
				foundSocksRule = true
			}
			if rule["outboundTag"] == "outbound-relay-h" && rule["inboundTag"] != nil {
				tags := rule["inboundTag"].([]interface{})
				if len(tags) != 1 || tags[0] != "relay-http-relay-h" {
					t.Errorf("relay-h routing inboundTag = %v, want [relay-http-relay-h]", tags)
				}
				foundHttpRule = true
			}
		}
		if !foundSocksRule {
			t.Errorf("missing routing rule for relay-s")
		}
		if !foundHttpRule {
			t.Errorf("missing routing rule for relay-h")
		}
	})

	t.Run("http-only with allow_private_targets places routing rule before private-IP guard", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleServer,
			CustomOutbounds: []config.CustomOutbound{
				{
					Alias:               "relay-h",
					Enabled:             true,
					InternalProxyPort:   0,
					InternalHttpPort:    18080,
					AllowPrivateTargets: true,
					Config:              map[string]interface{}{"protocol": "freedom"},
				},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
		inboundIdx, privateIdx := -1, -1
		for idx, raw := range rules {
			rule := raw.(map[string]interface{})
			if inboundIdx < 0 && rule["outboundTag"] == "outbound-relay-h" && containsString(rule["inboundTag"], "relay-http-relay-h") {
				inboundIdx = idx
			}
			if rule["outboundTag"] == "direct" && containsString(rule["ip"], "10.0.0.0/8") {
				privateIdx = idx
			}
		}
		if inboundIdx < 0 || privateIdx < 0 || inboundIdx >= privateIdx {
			t.Fatalf("expected HTTP-only allow_private_targets rule before private-IP guard (inbound=%d private=%d)", inboundIdx, privateIdx)
		}
	})

	t.Run("overridePorts works for http-only relay", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleServer,
			CustomOutbounds: []config.CustomOutbound{
				{
					Alias:            "relay-h",
					Enabled:          true,
					InternalHttpPort: 18080,
					Config:           map[string]interface{}{"protocol": "freedom"},
				},
			},
		}
		raw, err := GenerateXrayJSON(cfg, map[string]int{"outbound-http-relay-h": 28080}, "")
		if err != nil {
			t.Fatalf("GenerateXrayJSON failed: %v", err)
		}
		if !strings.Contains(string(raw), `"port": 28080`) {
			t.Errorf("expected overridden HTTP port 28080 in generated JSON")
		}
	})
}

func TestGenerateXrayJSONInternalProxyAllowPrivateTargets(t *testing.T) {
	for _, test := range []struct {
		name         string
		allowPrivate bool
		wantBefore   bool
	}{
		{name: "blocked by default", allowPrivate: false, wantBefore: false},
		{name: "explicitly allowed", allowPrivate: true, wantBefore: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role: config.RoleServer,
				CustomOutbounds: []config.CustomOutbound{
					{
						Alias:               "relay-p",
						Enabled:             true,
						InternalProxyPort:   1080,
						InternalHttpPort:    8080,
						InternalListenAddr:  "127.0.0.1",
						AllowPrivateTargets: test.allowPrivate,
						Config:              map[string]interface{}{"protocol": "freedom"},
					},
				},
			}

			parsed := generateAndDecodeXrayConfig(t, cfg, "")
			rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
			inboundIndex, privateIndex := -1, -1
			for index, rawRule := range rules {
				rule := rawRule.(map[string]interface{})
				if inboundIndex < 0 && rule["outboundTag"] == "outbound-relay-p" && containsString(rule["inboundTag"], "relay-socks-relay-p") {
					inboundIndex = index
				}
				if rule["outboundTag"] == "direct" && containsString(rule["ip"], "10.0.0.0/8") && containsString(rule["ip"], "192.168.0.0/16") {
					privateIndex = index
				}
			}
			if inboundIndex < 0 || privateIndex < 0 {
				t.Fatalf("missing inboundTag or private-IP rule: inbound=%d private=%d", inboundIndex, privateIndex)
			}
			if got := inboundIndex < privateIndex; got != test.wantBefore {
				t.Fatalf("relay inbound rule before private-IP guard = %t, want %t (inbound=%d private=%d)", got, test.wantBefore, inboundIndex, privateIndex)
			}
		})
	}
}

func TestGenerateXrayJSONInboundPortConflict(t *testing.T) {
	// Outbound proxy port conflicting with another outbound proxy port
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "relay-1",
				Enabled:            true,
				InternalProxyPort:  10808,
				InternalHttpPort:   10809,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:              "relay-2",
				Enabled:            true,
				InternalProxyPort:  10808, // Conflict!
				InternalHttpPort:   10810,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	_, err := GenerateXrayJSON(cfg, nil, "")
	if err == nil {
		t.Fatalf("expected error due to port collision between relay-1 and relay-2")
	}
	if !strings.Contains(err.Error(), "inbound port conflict") {
		t.Fatalf("expected 'inbound port conflict' error, got %v", err)
	}
}

func TestGenerateXrayJSONGatewayDNSConfig(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:        "tproxy",
			State:       "proxy",
			DNSStrategy: "UseIPv4",
			DNSServers:  []string{"8.8.8.8", "tcp://1.1.1.1:53"},
			DNSRecords: map[string][]string{
				"router.lan": {"10.0.82.1"},
				"multi.lan":  {"10.0.82.1", "fd00:82::1"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	dns := getMap(t, parsed, "dns")

	if got := getString(t, dns, "queryStrategy"); got != "UseIPv4" {
		t.Fatalf("queryStrategy = %q, want UseIPv4", got)
	}

	servers := getStringSlice(t, dns, "servers")
	wantServers := []string{"8.8.8.8", "tcp://1.1.1.1:53"}
	assertStringSliceEqual(t, servers, wantServers)

	hosts := getMap(t, dns, "hosts")
	if hosts["router.lan"] != "10.0.82.1" {
		t.Errorf("hosts[router.lan] = %v, want 10.0.82.1", hosts["router.lan"])
	}
	multi, ok := hosts["multi.lan"].([]interface{})
	if !ok || len(multi) != 2 || multi[0] != "10.0.82.1" || multi[1] != "fd00:82::1" {
		t.Errorf("hosts[multi.lan] = %v, want [10.0.82.1, fd00:82::1]", hosts["multi.lan"])
	}
}

func TestGenerateXrayJSONGatewayDNSInbound(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LocalEnabled: true,
			LANEnabled:   true,
			DNSListen:    ":53",
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds, ok := parsed["inbounds"].([]interface{})
	if !ok {
		t.Fatal("inbounds not found")
	}

	var dnsIn map[string]interface{}
	for _, inb := range inbounds {
		m, _ := inb.(map[string]interface{})
		if m["tag"] == "dns-in" {
			dnsIn = m
			break
		}
	}

	if dnsIn == nil {
		t.Fatal("expected dns-in inbound")
	}
	if dnsIn["port"] != float64(53) {
		t.Errorf("dns-in port = %v, want 53", dnsIn["port"])
	}
	if dnsIn["listen"] != "::" {
		t.Errorf("dns-in listen = %v, want ::", dnsIn["listen"])
	}

	// Verify routing rule
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatal("routing rules not found")
	}
	foundDNSInRule := false
	for _, r := range rules {
		ruleMap, _ := r.(map[string]interface{})
		inTags, _ := ruleMap["inboundTag"].([]interface{})
		for _, tag := range inTags {
			if tag == "dns-in" && ruleMap["outboundTag"] == "dns-out" {
				foundDNSInRule = true
				break
			}
		}
	}
	if !foundDNSInRule {
		t.Fatal("expected routing rule for dns-in -> dns-out")
	}
}

func TestGenerateXrayJSONGatewayDNSInboundDisabledWhenTunDisabled(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LocalEnabled: true,
			DNSListen:    ":53",
		},
	}

	raw, err := GenerateXrayJSON(cfg, map[string]int{"gateway-tun-disabled": 1}, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON failed: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}

	inbounds, _ := parsed["inbounds"].([]interface{})
	for _, inb := range inbounds {
		m, _ := inb.(map[string]interface{})
		if m["tag"] == "dns-in" {
			t.Fatal("dns-in should NOT be present when gateway-tun-disabled is set")
		}
	}
}

func TestDNSRoutingTargetsIncludesLocalSchemes(t *testing.T) {
	servers := []string{
		"https+local://1.1.1.1/dns-query",
		"tcp+local://8.8.8.8:53",
		"quic+local://dns.adguard.com:853",
	}

	domains, ips := dnsRoutingTargets(servers)
	hasItem := func(list []string, target string) bool {
		for _, item := range list {
			if item == target {
				return true
			}
		}
		return false
	}
	if !hasItem(ips, "1.1.1.1") {
		t.Errorf("expected 1.1.1.1 in ips, got: %v", ips)
	}
	if !hasItem(ips, "8.8.8.8") {
		t.Errorf("expected 8.8.8.8 in ips, got: %v", ips)
	}
	if !hasItem(domains, "dns.adguard.com") {
		t.Errorf("expected dns.adguard.com in domains, got: %v", domains)
	}
}

func TestMultiRelayTProxyInboundsAndAllowPrivateTargets(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LANEnabled:   true,
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "relay-public",
			FailoverMode: config.FailoverModeOff,
			Rules: []config.GatewayRule{
				{Interface: "eth1", Target: "direct"},
				{MAC: "52:54:00:83:00:11", Target: "relay-private"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:               "relay-public",
				Enabled:             true,
				AllowPrivateTargets: false,
			},
			{
				Alias:               "relay-private",
				Enabled:             true,
				AllowPrivateTargets: true,
			},
		},
	}

	rawJSON, err := GenerateXrayJSON(cfg, nil, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON failed: %v", err)
	}

	var root map[string]interface{}
	if err := json.Unmarshal([]byte(rawJSON), &root); err != nil {
		t.Fatalf("unmarshal xray json failed: %v", err)
	}

	// 1. Inbounds check
	inbounds, ok := root["inbounds"].([]interface{})
	if !ok {
		t.Fatalf("missing inbounds")
	}
	inboundMap := make(map[string]map[string]interface{})
	for _, in := range inbounds {
		m := in.(map[string]interface{})
		tag := m["tag"].(string)
		inboundMap[tag] = m
	}

	tproxyIn, ok := inboundMap["tproxy-in"]
	if !ok {
		t.Fatalf("expected tproxy-in inbound")
	}
	if int(tproxyIn["port"].(float64)) != 12345 {
		t.Errorf("tproxy-in port = %v, want 12345", tproxyIn["port"])
	}

	tproxyExtra, ok := inboundMap["tproxy-in-relay-private"]
	if !ok {
		t.Fatalf("expected tproxy-in-relay-private inbound, got inbounds: %v", inboundMap)
	}
	if int(tproxyExtra["port"].(float64)) != 12346 {
		t.Errorf("tproxy-in-relay-private port = %v, want 12346", tproxyExtra["port"])
	}

	// 2. Routing rules order check
	routing := root["routing"].(map[string]interface{})
	rules := routing["rules"].([]interface{})

	var idxLoopback = -1
	var idxPrivateRelay = -1
	var idxGeoIPPrivate = -1
	var idxPublicRelay = -1

	for i, r := range rules {
		rm := r.(map[string]interface{})
		outTag, _ := rm["outboundTag"].(string)
		inTags, _ := rm["inboundTag"].([]interface{})
		ips, _ := rm["ip"].([]interface{})

		if outTag == "blocked" && len(ips) == 2 {
			if ips[0] == "127.0.0.0/8" && ips[1] == "::1/128" {
				idxLoopback = i
			}
		}
		if outTag == "direct" && len(ips) == len(privateIPCIDRs) && containsString(ips, "10.0.0.0/8") && containsString(ips, "fc00::/7") {
			idxGeoIPPrivate = i
		}
		if outTag == "outbound-relay-private" && len(inTags) == 1 && inTags[0] == "tproxy-in-relay-private" {
			idxPrivateRelay = i
		}
		if outTag == "outbound-relay-public" && len(inTags) == 1 && inTags[0] == "tproxy-in" {
			idxPublicRelay = i
		}
	}

	if idxLoopback == -1 {
		t.Fatal("missing loopback protection rule (127.0.0.0/8, ::1/128 -> blocked)")
	}
	if idxPrivateRelay == -1 {
		t.Fatal("missing relay-private routing rule")
	}
	if idxGeoIPPrivate == -1 {
		t.Fatal("missing private-IP CIDR guard rule")
	}
	if idxPublicRelay == -1 {
		t.Fatal("missing relay-public routing rule")
	}

	// Order asserts:
	// idxLoopback < idxPrivateRelay < idxGeoIPPrivate < idxPublicRelay
	if idxLoopback >= idxPrivateRelay {
		t.Errorf("idxLoopback (%d) should be before idxPrivateRelay (%d)", idxLoopback, idxPrivateRelay)
	}
	if idxPrivateRelay >= idxGeoIPPrivate {
		t.Errorf("idxPrivateRelay (%d) should be BEFORE idxGeoIPPrivate (%d)", idxPrivateRelay, idxGeoIPPrivate)
	}
	if idxGeoIPPrivate >= idxPublicRelay {
		t.Errorf("idxGeoIPPrivate (%d) should be BEFORE idxPublicRelay (%d)", idxGeoIPPrivate, idxPublicRelay)
	}
}

func TestGenerateXrayJSON_Hysteria2AndVisionCoexist(t *testing.T) {
	cfg := &config.UserConfig{
		UUID: "11111111-2222-3333-4444-555555555555",
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "www.microsoft.com",
				Dest:    "www.microsoft.com:443",
				Settings: config.Settings{
					PublicKey:  "pubkey-vision",
					PrivateKey: "privkey-vision",
					ShortID:    "abcd1234",
				},
			},
			{
				Mode:    config.ModeHysteria2,
				Enabled: true,
				Port:    443,
				SNI:     "hy2.example.com",
				Dest:    "hy2.example.com:443",
				Settings: config.Settings{
					CertPEM:    "---BEGIN CERTIFICATE---\nfakecert\n---END CERTIFICATE---",
					PrivateKey: "---BEGIN PRIVATE KEY---\nfakekey\n---END PRIVATE KEY---",
					Password:   "obfs-pass-123",
				},
			},
		},
	}

	// 1. Both vision (443 TCP) and hysteria2 (443 UDP) should coexist without conflict
	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds, ok := parsed["inbounds"].([]interface{})
	if !ok {
		t.Fatalf("expected inbounds slice, got: %v", parsed["inbounds"])
	}

	var hyInbound map[string]interface{}
	var visionInbound map[string]interface{}
	for _, in := range inbounds {
		inb := in.(map[string]interface{})
		if inb["tag"] == string(config.ModeHysteria2) {
			hyInbound = inb
		}
		if inb["tag"] == string(config.ModeVLESSVision) {
			visionInbound = inb
		}
	}

	if visionInbound == nil {
		t.Fatal("missing vless-vision-reality-tcp inbound")
	}
	if hyInbound == nil {
		t.Fatal("missing hysteria2 inbound")
	}

	if hyInbound["protocol"] != "hysteria" {
		t.Errorf("hyInbound protocol = %v, want hysteria", hyInbound["protocol"])
	}
	if int(hyInbound["port"].(float64)) != 443 {
		t.Errorf("hyInbound port = %v, want 443", hyInbound["port"])
	}

	hySettings := hyInbound["settings"].(map[string]interface{})
	if int(hySettings["version"].(float64)) != 2 {
		t.Errorf("hySettings version = %v, want 2", hySettings["version"])
	}
	clients := hySettings["clients"].([]interface{})
	if len(clients) == 0 || clients[0].(map[string]interface{})["auth"] != cfg.UUID {
		t.Errorf("hySettings clients = %v, want auth=%s", clients, cfg.UUID)
	}

	stream := hyInbound["streamSettings"].(map[string]interface{})
	if stream["network"] != "hysteria" || stream["security"] != "tls" {
		t.Errorf("hyInbound streamSettings network/security mismatch: %v", stream)
	}

	streamHy := stream["hysteriaSettings"].(map[string]interface{})
	masq := streamHy["masquerade"].(map[string]interface{})
	if masq["type"] != "proxy" || masq["url"] != "https://hy2.example.com" || masq["rewriteHost"] != true {
		t.Errorf("masquerade without skin = %v", masq)
	}

	finalmask := stream["finalmask"].(map[string]interface{})
	udp := finalmask["udp"].([]interface{})
	salamander := udp[0].(map[string]interface{})
	if salamander["type"] != "salamander" {
		t.Errorf("finalmask type = %v, want salamander", salamander["type"])
	}
	salamanderSettings := salamander["settings"].(map[string]interface{})
	if salamanderSettings["password"] != "obfs-pass-123" {
		t.Errorf("salamander password = %v, want obfs-pass-123", salamanderSettings["password"])
	}

	// 2. Test with Skin
	cfg.Presets[1].Skin = "filebrowser"
	parsedWithSkin := generateAndDecodeXrayConfig(t, cfg, "")
	for _, in := range parsedWithSkin["inbounds"].([]interface{}) {
		inb := in.(map[string]interface{})
		if inb["tag"] == string(config.ModeHysteria2) {
			s := inb["streamSettings"].(map[string]interface{})
			sh := s["hysteriaSettings"].(map[string]interface{})
			m := sh["masquerade"].(map[string]interface{})
			if m["type"] != "proxy" || m["url"] != "https://127.0.0.1:9443" || m["insecure"] != true {
				t.Errorf("masquerade with skin = %v", m)
			}
		}
	}

	// 3. Test self-signed cert generation when CertPEM is empty
	cfg.Presets[1].Settings.CertPEM = ""
	cfg.Presets[1].Settings.PrivateKey = ""
	parsedSelfSigned := generateAndDecodeXrayConfig(t, cfg, "")
	for _, in := range parsedSelfSigned["inbounds"].([]interface{}) {
		inb := in.(map[string]interface{})
		if inb["tag"] == string(config.ModeHysteria2) {
			s := inb["streamSettings"].(map[string]interface{})
			tlsMap := s["tlsSettings"].(map[string]interface{})
			certs := tlsMap["certificates"].([]interface{})
			if len(certs) == 0 {
				t.Fatal("expected certificates in tlsSettings")
			}
			certObj := certs[0].(map[string]interface{})
			certLines := certObj["certificate"].([]interface{})
			keyLines := certObj["key"].([]interface{})
			if len(certLines) == 0 || len(keyLines) == 0 {
				t.Errorf("expected non-empty cert and key lines")
			}
		}
	}

	// 4. Test UDP conflict: Two Hysteria inbounds on port 443 should conflict
	inboundsConflict := []interface{}{
		map[string]interface{}{"tag": "h1", "protocol": "hysteria", "port": 443, "listen": "0.0.0.0"},
		map[string]interface{}{"tag": "h2", "protocol": "hysteria", "port": 443, "listen": "0.0.0.0"},
	}
	if err := validateInboundsPortConflicts(inboundsConflict); err == nil {
		t.Errorf("expected port conflict between two hysteria listeners on 443, got nil")
	}
}

func TestGenerateXrayJSON_ShadowsocksTCPUDP(t *testing.T) {
	cfg := &config.UserConfig{
		Role:       config.RoleServer,
		UUID:       "11111111-2222-3333-4444-555555555555",
		APIInbound: 10085,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeShadowsocks,
				Enabled: true,
				Port:    8082,
				Settings: config.Settings{
					Cipher:   "aes-256-gcm",
					Password: "ss-test-password",
				},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	var ssInb map[string]interface{}
	for _, raw := range parsed["inbounds"].([]interface{}) {
		inb := raw.(map[string]interface{})
		if inb["tag"] == string(config.ModeShadowsocks) {
			ssInb = inb
			break
		}
	}
	if ssInb == nil {
		t.Fatalf("shadowsocks inbound not found in generated config")
	}
	if ssInb["protocol"] != "shadowsocks" {
		t.Errorf("protocol = %v, want shadowsocks", ssInb["protocol"])
	}
	settings := ssInb["settings"].(map[string]interface{})
	if settings["network"] != "tcp,udp" {
		t.Errorf("settings.network = %v, want tcp,udp", settings["network"])
	}
	if settings["method"] != "aes-256-gcm" || settings["password"] != "ss-test-password" {
		t.Errorf("unexpected shadowsocks settings: %+v", settings)
	}

	// Shadowsocks (tcp,udp) must conflict with Hysteria2 (udp) on the same port
	inboundsUDPConflict := []interface{}{
		ssInb,
		map[string]interface{}{"tag": "hysteria2", "protocol": "hysteria", "port": 8082, "listen": "::"},
	}
	if err := validateInboundsPortConflicts(inboundsUDPConflict); err == nil {
		t.Errorf("expected UDP port conflict between shadowsocks(tcp,udp) and hysteria2 on 8082, got nil")
	}

	// Shadowsocks (tcp only) should NOT conflict with Hysteria2 (udp) on the same port
	ssTCPOnly := map[string]interface{}{
		"tag":      "ss-tcp",
		"protocol": "shadowsocks",
		"port":     8082,
		"listen":   "::",
		"settings": map[string]interface{}{"network": "tcp"},
	}
	if err := validateInboundsPortConflicts([]interface{}{
		ssTCPOnly,
		map[string]interface{}{"tag": "hysteria2", "protocol": "hysteria", "port": 8082, "listen": "::"},
	}); err != nil {
		t.Errorf("expected no conflict between shadowsocks(tcp) and hysteria2(udp), got %v", err)
	}
}

func containsInboundPortRule(rules []interface{}, inboundTag string, port string, outboundTag string) bool {
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]interface{})
		if !ok {
			continue
		}
		if rule["outboundTag"] != outboundTag {
			continue
		}
		if rule["port"] != port {
			continue
		}
		tags, ok := rule["inboundTag"].([]interface{})
		if !ok {
			continue
		}
		for _, tag := range tags {
			if tag == inboundTag {
				return true
			}
		}
	}
	return false
}

func TestGenerateXrayJSON_MultiRelayDNSRouting(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LANEnabled:   true,
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "relay-default",
			FailoverMode: config.FailoverModeOff,
			Rules: []config.GatewayRule{
				{Interface: "eth1", Target: "relay-jp"},
				{MAC: "52:54:00:11:22:33", Target: "relay-us"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-default",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:   "relay-jp",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:   "relay-us",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	routing := getMap(t, parsed, "routing")
	rules, ok := routing["rules"].([]interface{})
	if !ok {
		t.Fatalf("routing.rules has type %T, want []interface{}", routing["rules"])
	}

	// 1. Verify specific relay inbounds route DNS to their dedicated dns-out-<alias>
	if !containsInboundPortRule(rules, "tproxy-in-relay-jp", "53", "dns-out-relay-jp") {
		t.Fatalf("port 53 routing rule from tproxy-in-relay-jp to dns-out-relay-jp not found")
	}
	if !containsInboundPortRule(rules, "tproxy-in-relay-us", "53", "dns-out-relay-us") {
		t.Fatalf("port 53 routing rule from tproxy-in-relay-us to dns-out-relay-us not found")
	}

	// Verify dns-out and dns-out-<alias> outbounds configure rules (hijack A/AAAA, direct non-IP) and dialerProxy
	outbounds, _ := parsed["outbounds"].([]interface{})
	dnsOutDialer := make(map[string]string)
	for _, rawOut := range outbounds {
		outMap, _ := rawOut.(map[string]interface{})
		if outMap["protocol"] != "dns" {
			continue
		}
		tag, _ := outMap["tag"].(string)
		settings, _ := outMap["settings"].(map[string]interface{})
		if _, hasLegacy := settings["nonIPQuery"]; hasLegacy {
			t.Fatalf("%s must not emit deprecated nonIPQuery", tag)
		}
		dnsRules, _ := settings["rules"].([]interface{})
		if len(dnsRules) != 2 {
			t.Fatalf("%s settings.rules = %v, want 2 rules", tag, settings["rules"])
		}
		ss, _ := outMap["streamSettings"].(map[string]interface{})
		so, _ := ss["sockopt"].(map[string]interface{})
		dialer, _ := so["dialerProxy"].(string)
		dnsOutDialer[tag] = dialer
	}
	if dnsOutDialer["dns-out"] != "outbound-relay-default" {
		t.Errorf("dns-out dialerProxy = %q, want outbound-relay-default", dnsOutDialer["dns-out"])
	}
	if dnsOutDialer["dns-out-relay-jp"] != "outbound-relay-jp" {
		t.Errorf("dns-out-relay-jp dialerProxy = %q, want outbound-relay-jp", dnsOutDialer["dns-out-relay-jp"])
	}
	if dnsOutDialer["dns-out-relay-us"] != "outbound-relay-us" {
		t.Errorf("dns-out-relay-us dialerProxy = %q, want outbound-relay-us", dnsOutDialer["dns-out-relay-us"])
	}

	// Verify DNS server IP/domain rules are restricted to inboundTag=["dns-internal"]
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]interface{})
		if !ok || rule["outboundTag"] != "outbound-relay-default" {
			continue
		}
		if containsString(rule["ip"], "8.8.8.8") || containsString(rule["domain"], "dns.google") {
			if !containsString(rule["inboundTag"], "dns-internal") {
				t.Fatalf("DNS upstream routing rule %v must restrict inboundTag to dns-internal", rule)
			}
		}
	}

	// 2. Verify fallback port 53 rule to dns-out is present
	if !containsPortRule(rules, "53", "dns-out") {
		t.Fatalf("fallback port 53 routing rule to dns-out not found")
	}

	// 3. Verify order: per-inbound DNS rules must precede fallback dns-out rule
	idxJP := -1
	idxUS := -1
	idxFallback := -1
	for i, rawRule := range rules {
		rule, ok := rawRule.(map[string]interface{})
		if !ok || rule["port"] != "53" {
			continue
		}
		outTag, _ := rule["outboundTag"].(string)
		inTags, _ := rule["inboundTag"].([]interface{})
		if outTag == "dns-out-relay-jp" && len(inTags) == 1 && inTags[0] == "tproxy-in-relay-jp" {
			idxJP = i
		}
		if outTag == "dns-out-relay-us" && len(inTags) == 1 && inTags[0] == "tproxy-in-relay-us" {
			idxUS = i
		}
		if outTag == "dns-out" && len(inTags) == 0 {
			idxFallback = i
		}
	}

	if idxJP == -1 || idxUS == -1 || idxFallback == -1 {
		t.Fatalf("missing DNS rules: idxJP=%d, idxUS=%d, idxFallback=%d", idxJP, idxUS, idxFallback)
	}
	if idxJP >= idxFallback {
		t.Errorf("idxJP (%d) should precede idxFallback (%d)", idxJP, idxFallback)
	}
	if idxUS >= idxFallback {
		t.Errorf("idxUS (%d) should precede idxFallback (%d)", idxUS, idxFallback)
	}

	// 4. Single-relay scenario: verify no per-inbound extra DNS rules are created
	singleCfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LANEnabled:   true,
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "relay-default",
			FailoverMode: config.FailoverModeOff,
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-default",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	singleParsed := generateAndDecodeXrayConfig(t, singleCfg, "")
	singleRouting := getMap(t, singleParsed, "routing")
	singleRules, _ := singleRouting["rules"].([]interface{})

	var port53Count int
	for _, rawRule := range singleRules {
		rule, ok := rawRule.(map[string]interface{})
		if ok && rule["port"] == "53" {
			port53Count++
		}
	}
	if port53Count != 1 {
		t.Errorf("expected exactly 1 port 53 rule (fallback to dns-out) in single-relay mode, got %d", port53Count)
	}
}

func TestGenerateXrayJSON_TunOnlyModeVsHybridMode(t *testing.T) {
	// 1. Mode == "tun": only tun-in should be generated, no tproxy-in
	tunOnlyCfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tun",
			State:        "proxy",
			LANEnabled:   true,
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-a",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	tunParsed := generateAndDecodeXrayConfig(t, tunOnlyCfg, "")
	inbounds, _ := tunParsed["inbounds"].([]interface{})
	hasTunIn := false
	hasTProxyIn := false
	for _, raw := range inbounds {
		inb, _ := raw.(map[string]interface{})
		switch inb["tag"] {
		case "tun-in":
			hasTunIn = true
		case "tproxy-in":
			hasTProxyIn = true
		}
	}
	if !hasTunIn {
		t.Fatal("mode=tun must generate tun-in inbound")
	}
	if hasTProxyIn {
		t.Fatal("mode=tun must NOT generate tproxy-in inbound")
	}

	// 2. Mode == "tproxy" && TUNEnabled == true: both tproxy-in and tun-in should be generated
	hybridCfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			TUNEnabled:   true,
			State:        "proxy",
			LANEnabled:   true,
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-a",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	hybridParsed := generateAndDecodeXrayConfig(t, hybridCfg, "")
	hybridInbounds, _ := hybridParsed["inbounds"].([]interface{})
	hasTunIn = false
	hasTProxyIn = false
	for _, raw := range hybridInbounds {
		inb, _ := raw.(map[string]interface{})
		switch inb["tag"] {
		case "tun-in":
			hasTunIn = true
		case "tproxy-in":
			hasTProxyIn = true
		}
	}
	if !hasTunIn || !hasTProxyIn {
		t.Fatalf("hybrid mode (mode=tproxy, tun=true) must generate both tun-in (%v) and tproxy-in (%v)", hasTunIn, hasTProxyIn)
	}
}

func TestGenerateXrayJSON_GuestPrivateIsolation(t *testing.T) {
	cfg := &config.UserConfig{
		UUID: "11111111-2222-3333-4444-555555555555",
		Role: config.RoleServer,
		Guests: []config.GuestConfig{
			{
				Alias:   "alice",
				UUID:    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				Enabled: true,
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	rules := getMap(t, parsed, "routing")["rules"].([]interface{})

	idxGuestBlock := -1
	idxGuestRoute := -1
	idxGeoPrivate := -1
	for i, raw := range rules {
		rule, _ := raw.(map[string]interface{})
		if rule["outboundTag"] == "blocked" && containsString(rule["user"], "guest-alice") && containsString(rule["ip"], "10.0.0.0/8") && containsString(rule["ip"], "fc00::/7") {
			idxGuestBlock = i
		}
		if rule["outboundTag"] == "direct" && containsString(rule["user"], "guest-alice") && len(rule) == 3 {
			idxGuestRoute = i
		}
		if rule["outboundTag"] == "direct" && containsString(rule["ip"], "10.0.0.0/8") && containsString(rule["ip"], "fc00::/7") {
			idxGeoPrivate = i
		}
	}
	if idxGuestBlock < 0 || idxGuestRoute < 0 || idxGeoPrivate < 0 {
		t.Fatalf("missing guest/private rules: block=%d route=%d private=%d", idxGuestBlock, idxGuestRoute, idxGeoPrivate)
	}
	if !(idxGuestBlock < idxGuestRoute && idxGuestRoute < idxGeoPrivate) {
		t.Fatalf("expected guest block (%d) < guest route (%d) < geoip:private direct (%d)", idxGuestBlock, idxGuestRoute, idxGeoPrivate)
	}
}

func TestGenerateXrayJSON_StaticGatewayPortConflictCheck(t *testing.T) {
	cfg := &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 7893,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LANEnabled:   true,
			TProxyPort:   7893,
			DNSListen:    "127.0.0.1:5353",
			RelayAlias:   "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	// Stage 1 static validation passes gateway-tun-disabled=1 without test-socks override.
	if _, err := GenerateXrayJSON(cfg, map[string]int{"gateway-tun-disabled": 1}, ""); err == nil {
		t.Fatalf("expected port conflict error between APIInbound (7893) and virtual tproxy-in (7893)")
	}

	// Also test conflict with dns-in
	cfg.APIInbound = 5353
	if _, err := GenerateXrayJSON(cfg, map[string]int{"gateway-tun-disabled": 1}, ""); err == nil {
		t.Fatalf("expected port conflict error between APIInbound (5353) and virtual dns-in (5353)")
	}
}


func TestGenerateXrayJSON_NoGeoStringsWithoutBypassCountries(t *testing.T) {
	cfg := &config.UserConfig{
		UUID: "11111111-2222-3333-4444-555555555555",
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:       "tproxy",
			State:      "proxy",
			LANEnabled: true,
			RelayAlias: "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
		Guests: []config.GuestConfig{
			{Alias: "alice", UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Enabled: true},
		},
	}

	raw, err := GenerateXrayJSON(cfg, nil, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON failed: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "geoip:") || strings.Contains(text, "geosite:") {
		t.Fatalf("expected no geoip:/geosite: strings when BypassCountries is empty, got:\n%s", text)
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	rules := getMap(t, parsed, "routing")["rules"].([]interface{})
	foundGuestBlock := false
	foundPrivateDirect := false
	for _, item := range rules {
		rule, _ := item.(map[string]interface{})
		if rule["outboundTag"] == "blocked" && containsString(rule["user"], "guest-alice") {
			for _, cidr := range privateIPCIDRs {
				if !containsString(rule["ip"], cidr) {
					t.Fatalf("guest block rule missing private CIDR %s: %v", cidr, rule["ip"])
				}
			}
			foundGuestBlock = true
		}
		if rule["outboundTag"] == "direct" && rule["user"] == nil && rule["inboundTag"] == nil && rule["network"] == nil {
			if containsString(rule["ip"], "10.0.0.0/8") && containsString(rule["ip"], "100.64.0.0/10") && containsString(rule["ip"], "fc00::/7") {
				foundPrivateDirect = true
			}
		}
	}
	if !foundGuestBlock || !foundPrivateDirect {
		t.Fatalf("expected both guest block (%v) and private direct (%v) CIDR rules", foundGuestBlock, foundPrivateDirect)
	}
}

func TestGenerateXrayJSON_FallbackDNSAliasFromZoneDefaultRelays(t *testing.T) {
	for _, relayAlias := range []string{"", "direct", "block", "disabled-relay"} {
		t.Run("relay="+relayAlias, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role: config.RoleGateway,
				Gateway: config.GatewayConfig{
					Mode:              "tproxy",
					State:             "proxy",
					LANEnabled:        true,
					RelayAlias:        relayAlias,
					FailoverMode:      config.FailoverModeOff,
					ZoneDefaultRelays: map[string]string{"lan1": "relay-jp"},
				},
				CustomOutbounds: []config.CustomOutbound{
					{Alias: "disabled-relay", Enabled: false, Config: map[string]interface{}{"protocol": "freedom"}},
					{Alias: "relay-jp", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				},
			}

			parsed := generateAndDecodeXrayConfig(t, cfg, "")
			outbounds := parsed["outbounds"].([]interface{})
			var dnsDialer string
			for _, raw := range outbounds {
				ob, _ := raw.(map[string]interface{})
				if ob["tag"] == "dns-out" {
					ss, _ := ob["streamSettings"].(map[string]interface{})
					so, _ := ss["sockopt"].(map[string]interface{})
					dnsDialer, _ = so["dialerProxy"].(string)
				}
			}
			if dnsDialer != "outbound-relay-jp" {
				t.Fatalf("dns-out dialerProxy = %q, want outbound-relay-jp", dnsDialer)
			}

			rules := getMap(t, parsed, "routing")["rules"].([]interface{})
			if !containsDomainRule(rules, "dns.google", "outbound-relay-jp") {
				t.Fatalf("expected dns.google routed to outbound-relay-jp")
			}
			if !containsIPRule(rules, "8.8.8.8", "outbound-relay-jp") {
				t.Fatalf("expected 8.8.8.8 routed to outbound-relay-jp")
			}
		})
	}
}

func TestGenerateXrayJSON_NormalizesLocalDoHAndBootstrapsCustomDomainDoH(t *testing.T) {
	t.Run("normalizes_https_plus_local_for_proxy_outbound", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:         "tproxy",
				State:        "proxy",
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				FailoverMode: config.FailoverModeOff,
				DNSServers:   []string{"https+local://1.1.1.1/dns-query"},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		servers := getStringSlice(t, getMap(t, parsed, "dns"), "servers")
		assertStringSliceEqual(t, servers, []string{"https://1.1.1.1/dns-query"})

		rules := getMap(t, parsed, "routing")["rules"].([]interface{})
		if !containsIPRule(rules, "1.1.1.1", "outbound-relay-a") {
			t.Fatalf("expected 1.1.1.1 routed via outbound-relay-a")
		}
	})

	t.Run("bootstraps_custom_domain_doh_without_hosts_entry", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:         "tproxy",
				State:        "proxy",
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				FailoverMode: config.FailoverModeOff,
				DNSServers:   []string{"https://doh.example.com/dns-query"},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		servers := getStringSlice(t, getMap(t, parsed, "dns"), "servers")
		assertStringSliceEqual(t, servers, []string{"https://doh.example.com/dns-query", defaultDoHBootstrapServer})

		rules := getMap(t, parsed, "routing")["rules"].([]interface{})
		if !containsDomainRule(rules, "doh.example.com", "outbound-relay-a") {
			t.Fatalf("expected doh.example.com routed via outbound-relay-a")
		}
		if !containsIPRule(rules, "1.1.1.1", "outbound-relay-a") {
			t.Fatalf("expected bootstrap 1.1.1.1 routed via outbound-relay-a")
		}
	})

	t.Run("uses_dns_records_ip_for_custom_domain_doh", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:         "tproxy",
				State:        "proxy",
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				FailoverMode: config.FailoverModeOff,
				DNSServers:   []string{"https://doh.example.com/dns-query"},
				DNSRecords:   map[string][]string{"doh.example.com": {"9.9.9.9"}},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		servers := getStringSlice(t, getMap(t, parsed, "dns"), "servers")
		assertStringSliceEqual(t, servers, []string{"https://doh.example.com/dns-query"})

		rules := getMap(t, parsed, "routing")["rules"].([]interface{})
		if !containsDomainRule(rules, "doh.example.com", "outbound-relay-a") {
			t.Fatalf("expected doh.example.com routed via outbound-relay-a")
		}
		if !containsIPRule(rules, "9.9.9.9", "outbound-relay-a") {
			t.Fatalf("expected 9.9.9.9 from DNSRecords routed via outbound-relay-a")
		}
	})
}

func TestGenerateXrayJSON_RealityMLDSA65Seed(t *testing.T) {
	cfg := &config.UserConfig{
		Role:       config.RoleServer,
		UUID:       "11111111-2222-3333-4444-555555555555",
		APIInbound: 10085,
		TestInbound: 10086,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "pkg.go.dev",
				Dest:    "pkg.go.dev:443",
				Settings: config.Settings{
					PrivateKey:    "priv-vision",
					PublicKey:     "pub-vision",
					ShortID:       "1234abcd",
					MLDSA65Seed:   "vision-mldsa65-seed",
					MLDSA65Verify: "vision-mldsa65-verify",
				},
			},
			{
				Mode:    config.ModeVLESSReality,
				Enabled: true,
				Port:    8443,
				SNI:     "pkg.go.dev",
				Dest:    "pkg.go.dev:443",
				Path:    "/xhttp",
				Settings: config.Settings{
					PrivateKey: "priv-reality",
					PublicKey:  "pub-reality",
					ShortID:    "5678ef01",
				},
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	inbounds := parsed["inbounds"].([]interface{})
	foundVision := false
	foundReality := false
	for _, raw := range inbounds {
		in := raw.(map[string]interface{})
		tag, _ := in["tag"].(string)
		switch tag {
		case string(config.ModeVLESSVision):
			foundVision = true
			rs := in["streamSettings"].(map[string]interface{})["realitySettings"].(map[string]interface{})
			if got, _ := rs["mldsa65Seed"].(string); got != "vision-mldsa65-seed" {
				t.Errorf("Vision mldsa65Seed = %q, want vision-mldsa65-seed", got)
			}
		case string(config.ModeVLESSReality):
			foundReality = true
			rs := in["streamSettings"].(map[string]interface{})["realitySettings"].(map[string]interface{})
			if _, exists := rs["mldsa65Seed"]; exists {
				t.Errorf("Reality without MLDSA65Seed should not emit mldsa65Seed, got %v", rs["mldsa65Seed"])
			}
		}
	}
	if !foundVision || !foundReality {
		t.Fatalf("expected both vision (%v) and reality (%v) inbounds", foundVision, foundReality)
	}
}

func TestGenerateXrayJSON_RejectsSkinWithMLDSA65(t *testing.T) {
	for _, mode := range []config.PresetMode{config.ModeVLESSVision, config.ModeVLESSReality} {
		cfg := &config.UserConfig{
			Role:        config.RoleServer,
			UUID:        "11111111-2222-3333-4444-555555555555",
			APIInbound:  10085,
			TestInbound: 10086,
			Presets: []config.ModeInfo{
				{
					Mode:       mode,
					Enabled:    true,
					Port:       443,
					SNI:        "skin.example.com",
					Dest:       "127.0.0.1:9443",
					Skin:       "seafile",
					SkinDomain: "skin.example.com",
					Settings: config.Settings{
						PrivateKey:    "priv",
						PublicKey:     "pub",
						ShortID:       "1234abcd",
						MLDSA65Seed:   "seed",
						MLDSA65Verify: "verify",
					},
				},
			},
		}
		_, err := GenerateXrayJSON(cfg, nil, "")
		if err == nil || !strings.Contains(err.Error(), "cannot enable both Web camouflage skin") {
			t.Errorf("mode %s: expected Skin+ML-DSA-65 mutual exclusion error, got: %v", mode, err)
		}
	}
}

func TestGenerateXrayJSONGatewayDNSMode(t *testing.T) {
	baseCfg := func(dnsMode, dnsListen string) *config.UserConfig {
		return &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:         "tproxy",
				State:        "proxy",
				LocalEnabled: true,
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				DNSMode:      dnsMode,
				DNSListen:    dnsListen,
			},
			CustomOutbounds: []config.CustomOutbound{
				{
					Alias:   "relay-a",
					Enabled: true,
					Config: map[string]interface{}{
						"protocol": "freedom",
						"settings": map[string]interface{}{},
					},
				},
			},
		}
	}

	// off: no dns-in inbound (even if DNSListen is set in-memory) and no port 53 -> dns-out rule
	parsedOff := generateAndDecodeXrayConfig(t, baseCfg("off", ":53"), "")
	for _, inb := range parsedOff["inbounds"].([]interface{}) {
		if inb.(map[string]interface{})["tag"] == "dns-in" {
			t.Fatal("dns-in inbound must not be started when dns_mode=off")
		}
	}
	offRules := parsedOff["routing"].(map[string]interface{})["rules"].([]interface{})
	if containsPortRule(offRules, "53", "dns-out") {
		t.Fatal("port 53 must not route to dns-out when dns_mode=off")
	}

	// local: no dns-in inbound, but port 53 -> dns-out rule remains active for non-local queries
	parsedLocal := generateAndDecodeXrayConfig(t, baseCfg("local", ":53"), "")
	for _, inb := range parsedLocal["inbounds"].([]interface{}) {
		if inb.(map[string]interface{})["tag"] == "dns-in" {
			t.Fatal("dns-in inbound must not be started when dns_mode=local")
		}
	}
	localRules := parsedLocal["routing"].(map[string]interface{})["rules"].([]interface{})
	if !containsPortRule(localRules, "53", "dns-out") {
		t.Fatal("port 53 -> dns-out rule must be retained when dns_mode=local")
	}
}

func TestGenerateXrayJSON_ServerPathLinkRoutingPrecedence(t *testing.T) {
	cfg := &config.UserConfig{
		UUID:       "11111111-2222-3333-4444-555555555555",
		Role:       config.RoleServer,
		APIInbound: 10085,
		Path: config.PathConfig{
			Listen: "127.0.0.1:2828",
			Token:  "secret-path-token",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:               "hop-private",
				Enabled:             true,
				UserUUID:            "22222222-3333-4444-5555-666666666666",
				AllowPrivateTargets: true,
				Config:              map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:               "hop-public",
				Enabled:             true,
				UserUUID:            "33333333-4444-5555-6666-777777777777",
				AllowPrivateTargets: false,
				Config:              map[string]interface{}{"protocol": "freedom"},
			},
		},
		Guests: []config.GuestConfig{
			{
				Alias:   "alice",
				UUID:    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				Enabled: true,
			},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	rules := getMap(t, parsed, "routing")["rules"].([]interface{})

	idxGuestBlock := -1
	idxPrivateRelayUser := -1
	idxPathdDirect := -1
	idxLoopbackBlock := -1
	idxGuestRoute := -1
	idxPrivateCIDRDirect := -1
	idxPublicRelayUser := -1

	for i, raw := range rules {
		rule, _ := raw.(map[string]interface{})
		outbound, _ := rule["outboundTag"].(string)
		switch {
		case outbound == "blocked" && containsString(rule["user"], "guest-alice") && containsString(rule["ip"], "127.0.0.0/8"):
			idxGuestBlock = i
		case outbound == "outbound-hop-private" && containsString(rule["user"], "relay-hop-private"):
			idxPrivateRelayUser = i
		case outbound == "direct" && rule["network"] == "tcp" && rule["port"] == "2828" && containsString(rule["ip"], "127.0.0.1"):
			idxPathdDirect = i
		case outbound == "blocked" && rule["user"] == nil && containsString(rule["ip"], "127.0.0.0/8") && containsString(rule["ip"], "::1/128"):
			ips, _ := rule["ip"].([]interface{})
			if len(ips) == 2 {
				idxLoopbackBlock = i
			}
		case outbound == "direct" && containsString(rule["user"], "guest-alice"):
			idxGuestRoute = i
		case outbound == "direct" && rule["user"] == nil && containsString(rule["ip"], "10.0.0.0/8") && containsString(rule["ip"], "127.0.0.0/8"):
			idxPrivateCIDRDirect = i
		case outbound == "outbound-hop-public" && containsString(rule["user"], "relay-hop-public"):
			idxPublicRelayUser = i
		}
	}

	if idxGuestBlock < 0 || idxPrivateRelayUser < 0 || idxPathdDirect < 0 || idxLoopbackBlock < 0 || idxGuestRoute < 0 || idxPrivateCIDRDirect < 0 || idxPublicRelayUser < 0 {
		t.Fatalf("missing expected rules: guestBlock=%d privateRelayUser=%d pathdDirect=%d loopbackBlock=%d guestRoute=%d privateCIDR=%d publicRelayUser=%d",
			idxGuestBlock, idxPrivateRelayUser, idxPathdDirect, idxLoopbackBlock, idxGuestRoute, idxPrivateCIDRDirect, idxPublicRelayUser)
	}
	if !(idxGuestBlock < idxPrivateRelayUser && idxPrivateRelayUser < idxPathdDirect && idxPathdDirect < idxLoopbackBlock && idxLoopbackBlock < idxGuestRoute && idxGuestRoute < idxPrivateCIDRDirect && idxPrivateCIDRDirect < idxPublicRelayUser) {
		t.Fatalf("unexpected rule order: guestBlock=%d < privateRelayUser=%d < pathdDirect=%d < loopbackBlock=%d < guestRoute=%d < privateCIDR=%d < publicRelayUser=%d",
			idxGuestBlock, idxPrivateRelayUser, idxPathdDirect, idxLoopbackBlock, idxGuestRoute, idxPrivateCIDRDirect, idxPublicRelayUser)
	}

	// Custom IPv6 loopback listener and default empty listen address
	cfg.Path = config.PathConfig{Listen: "[::1]:2929", Token: "secret-path-token"}
	parsedV6 := generateAndDecodeXrayConfig(t, cfg, "")
	v6Rules := getMap(t, parsedV6, "routing")["rules"].([]interface{})
	foundV6Pathd := false
	for _, raw := range v6Rules {
		rule, _ := raw.(map[string]interface{})
		if rule["outboundTag"] == "direct" && rule["network"] == "tcp" && rule["port"] == "2929" && containsString(rule["ip"], "::1") {
			foundV6Pathd = true
			break
		}
	}
	if !foundV6Pathd {
		t.Fatal("expected IPv6 pathd direct rule for [::1]:2929")
	}

	// Negative cases: missing token, non-loopback listen, or Gateway role must not emit pathd direct rule
	hasPathdDirectRule := func(c *config.UserConfig) bool {
		p := generateAndDecodeXrayConfig(t, c, "")
		for _, raw := range getMap(t, p, "routing")["rules"].([]interface{}) {
			rule, _ := raw.(map[string]interface{})
			if rule["outboundTag"] == "direct" && rule["network"] == "tcp" && rule["port"] != nil {
				return true
			}
		}
		return false
	}

	cfgNoToken := *cfg
	cfgNoToken.Path = config.PathConfig{Listen: "127.0.0.1:2828"}
	if hasPathdDirectRule(&cfgNoToken) {
		t.Fatal("server without path.token must not emit pathd direct rule")
	}

	cfgNonLoopback := *cfg
	cfgNonLoopback.Path = config.PathConfig{Listen: "192.168.1.10:2828", Token: "secret-path-token"}
	if hasPathdDirectRule(&cfgNonLoopback) {
		t.Fatal("server with non-loopback path.listen must not emit pathd direct rule")
	}

	cfgGateway := &config.UserConfig{
		Role: config.RoleGateway,
		Path: config.PathConfig{Listen: "127.0.0.1:2828", Token: "secret-path-token"},
		Gateway: config.GatewayConfig{
			Mode:  "tproxy",
			State: "proxy",
		},
	}
	if hasPathdDirectRule(cfgGateway) {
		t.Fatal("gateway role must not emit server pathd direct rule")
	}
}

func TestGenerateXrayJSON_BootstrapDNSAndInternalHosts(t *testing.T) {
	makeVLESSOutbound := func(addr string) map[string]interface{} {
		return map[string]interface{}{
			"protocol": "vless",
			"settings": map[string]interface{}{
				"vnext": []interface{}{
					map[string]interface{}{
						"address": addr,
						"port":    443,
					},
				},
			},
		}
	}

	t.Run("plain IP:port bootstrap DNS routes direct before port 53 interception and sets outbound domainStrategy", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:         "tproxy",
				State:        "proxy",
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				BootstrapDNS: "223.5.5.5:5353",
				DNSStrategy:  "UseIPv4",
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "relay-a", Enabled: true, Config: makeVLESSOutbound("node.example.com")},
				{Alias: "relay-ip", Enabled: true, Config: makeVLESSOutbound("198.51.100.10")},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		dnsMap := getMap(t, parsed, "dns")
		servers := dnsMap["servers"].([]interface{})
		if len(servers) < 2 {
			t.Fatalf("expected bootstrap server object + default servers, got %#v", servers)
		}
		bootObj, ok := servers[0].(map[string]interface{})
		if !ok {
			t.Fatalf("expected first dns.servers entry to be bootstrap object, got %T", servers[0])
		}
		if bootObj["address"] != "223.5.5.5" || int(bootObj["port"].(float64)) != 5353 {
			t.Fatalf("unexpected bootstrap address/port: %#v", bootObj)
		}
		if bootObj["skipFallback"] != true {
			t.Fatalf("expected skipFallback=true on bootstrap server, got %#v", bootObj["skipFallback"])
		}
		domains := getStringSlice(t, bootObj, "domains")
		assertStringSliceEqual(t, domains, []string{"full:node.example.com"})

		// Verify routing rule for bootstrap DNS precedes port 53 -> dns-out
		rules := getMap(t, parsed, "routing")["rules"].([]interface{})
		bootIdx, port53Idx := -1, -1
		for i, raw := range rules {
			r, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			if r["outboundTag"] == "direct" && bootIdx == -1 {
				if inTags, ok := r["inboundTag"].([]interface{}); ok && len(inTags) == 1 && inTags[0] == "dns-internal" {
					if ips, ok := r["ip"].([]interface{}); ok && len(ips) == 1 && ips[0] == "223.5.5.5" {
						bootIdx = i
					}
				}
			}
			if r["outboundTag"] == "dns-out" && r["port"] == "53" && port53Idx == -1 {
				port53Idx = i
			}
		}
		if bootIdx == -1 {
			t.Fatalf("missing direct routing rule for bootstrap DNS 223.5.5.5")
		}
		if port53Idx != -1 && bootIdx > port53Idx {
			t.Fatalf("bootstrap DNS direct rule (idx %d) must precede port 53 dns-out rule (idx %d)", bootIdx, port53Idx)
		}

		// Verify domainStrategy set on hostname outbound, not on pure-IP outbound
		outbounds := parsed["outbounds"].([]interface{})
		for _, raw := range outbounds {
			ob := raw.(map[string]interface{})
			tag, _ := ob["tag"].(string)
			if tag == "outbound-relay-a" {
				ds := ob["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})["domainStrategy"]
				if ds != "UseIPv4" {
					t.Fatalf("outbound-relay-a domainStrategy = %v, want UseIPv4", ds)
				}
			}
			if tag == "outbound-relay-ip" {
				if _, exists := ob["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})["domainStrategy"]; exists {
					t.Fatalf("pure-IP outbound-relay-ip should not have domainStrategy injected")
				}
			}
		}
	})

	t.Run("domain DoH bootstrap with internal hosts needs no localhost fallback", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:         "tproxy",
				State:        "proxy",
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				BootstrapDNS: "https+local://dns.alidns.com/dns-query",
				DNSRecords:   map[string][]string{"dns.alidns.com": {"223.5.5.5"}},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "relay-a", Enabled: true, Config: makeVLESSOutbound("node.example.com")},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		servers := getMap(t, parsed, "dns")["servers"].([]interface{})
		bootObj := servers[0].(map[string]interface{})
		// +local must be stripped so queries traverse dns-internal -> direct (mark: 255)
		if bootObj["address"] != "https://dns.alidns.com/dns-query" {
			t.Fatalf("bootstrap address = %v, want https://dns.alidns.com/dns-query", bootObj["address"])
		}
		for _, s := range servers {
			if m, ok := s.(map[string]interface{}); ok && m["address"] == "localhost" {
				t.Fatalf("did not expect localhost fallback when bootstrap host is in internal hosts")
			}
		}
		rules := getMap(t, parsed, "routing")["rules"].([]interface{})
		if !containsDomainRule(rules, "dns.alidns.com", "direct") || !containsIPRule(rules, "223.5.5.5", "direct") {
			t.Fatalf("expected dns.alidns.com and 223.5.5.5 routed to direct")
		}
	})

	t.Run("domain DoH bootstrap without hosts adds localhost fallback for bootstrap host only", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:         "tproxy",
				State:        "proxy",
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				BootstrapDNS: "https://doh.custom.example/dns-query",
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "relay-a", Enabled: true, Config: makeVLESSOutbound("node.example.com")},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		servers := getMap(t, parsed, "dns")["servers"].([]interface{})
		foundLocalhost := false
		for _, s := range servers {
			if m, ok := s.(map[string]interface{}); ok && m["address"] == "localhost" {
				domains := getStringSlice(t, m, "domains")
				assertStringSliceEqual(t, domains, []string{"full:doh.custom.example"})
				foundLocalhost = true
			}
		}
		if !foundLocalhost {
			t.Fatalf("expected localhost fallback for unmapped bootstrap DoH hostname")
		}
	})

	t.Run("internal hosts alone enables domainStrategy for matching proxy outbound", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:       "tproxy",
				State:      "proxy",
				LANEnabled: true,
				RelayAlias: "relay-a",
				DNSRecords: map[string][]string{"node.example.com": {"198.51.100.42"}},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "relay-a", Enabled: true, Config: makeVLESSOutbound("node.example.com")},
				{Alias: "relay-b", Enabled: true, Config: makeVLESSOutbound("other.example.com")},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		for _, raw := range parsed["outbounds"].([]interface{}) {
			ob := raw.(map[string]interface{})
			switch ob["tag"] {
			case "outbound-relay-a":
				so := ob["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
				if so["domainStrategy"] != "UseIP" {
					t.Fatalf("expected outbound-relay-a domainStrategy=UseIP when mapped in internal hosts, got %v", so["domainStrategy"])
				}
			case "outbound-relay-b":
				so := ob["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
				if _, exists := so["domainStrategy"]; exists {
					t.Fatalf("unmapped outbound-relay-b should not get domainStrategy without bootstrap_dns")
				}
			}
		}
	})
}

func TestGenerateXrayJSONMigratesLegacyVLESSDecryptionToUserEncryption(t *testing.T) {
	encKey := "mlkem768x25519plus.native.0rtt.LEGACY_KEY"
	makeLegacyVLESS := func() map[string]interface{} {
		return map[string]interface{}{
			"protocol": "vless",
			"settings": map[string]interface{}{
				"decryption": encKey,
				"vnext": []interface{}{
					map[string]interface{}{
						"address": "203.0.113.207",
						"port":    34035,
						"users": []interface{}{
							map[string]interface{}{
								"id":         "c8abfd6a-bba7-4db9-b43e-82c2beb76049",
								"encryption": "none",
							},
						},
					},
				},
			},
			"streamSettings": map[string]interface{}{
				"network":  "xhttp",
				"security": "none",
			},
		}
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-kem", Enabled: true, Config: makeLegacyVLESS()},
		},
		Guests: []config.GuestConfig{
			{Alias: "guest-kem", Enabled: true, OutboundConf: makeLegacyVLESS()},
		},
	}

	parsed := generateAndDecodeXrayConfig(t, cfg, "")
	outbounds := parsed["outbounds"].([]interface{})
	checked := map[string]bool{}
	for _, raw := range outbounds {
		ob := raw.(map[string]interface{})
		tag, _ := ob["tag"].(string)
		if tag != "outbound-relay-kem" && tag != "guest-outbound-guest-kem" {
			continue
		}
		checked[tag] = true
		settings := ob["settings"].(map[string]interface{})
		if _, hasDec := settings["decryption"]; hasDec {
			t.Fatalf("%s still has settings.decryption: %v", tag, settings["decryption"])
		}
		if _, hasVnext := settings["vnext"]; hasVnext {
			t.Fatalf("%s still has legacy settings.vnext: %v", tag, settings["vnext"])
		}
		if got := settings["encryption"]; got != encKey {
			t.Fatalf("%s settings.encryption = %v, want %q", tag, got, encKey)
		}
	}
	if !checked["outbound-relay-kem"] || !checked["guest-outbound-guest-kem"] {
		t.Fatalf("expected both outbound-relay-kem and guest-outbound-guest-kem in generated config, got %v", checked)
	}
}

func TestGenerateXrayJSONPresetMultiListen(t *testing.T) {
	t.Run("multi-listen expands to mode@ip inbounds and keeps single-listen tag unchanged", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role:        config.RoleServer,
			UUID:        "11111111-1111-1111-1111-111111111111",
			APIInbound:  10085,
			TestInbound: 10086,
			Presets: []config.ModeInfo{
				{
					Mode:    config.ModeVLESSVision,
					Enabled: true,
					Port:    443,
					Listen:  "127.0.0.1,10.10.0.2,fd00:82::20",
					SNI:     "www.example.com",
					Dest:    "www.example.com:443",
					Settings: config.Settings{
						PrivateKey: "priv",
						PublicKey:  "pub",
						ShortID:    "abcd",
					},
				},
				{
					Mode:    config.ModeVMessWS,
					Enabled: true,
					Port:    8081,
					Listen:  "127.0.0.1",
					Path:    "/ws",
				},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		inbounds := parsed["inbounds"].([]interface{})
		got := map[string]string{}
		for _, raw := range inbounds {
			inb := raw.(map[string]interface{})
			tag, _ := inb["tag"].(string)
			listen, _ := inb["listen"].(string)
			got[tag] = listen
		}

		want := map[string]string{
			"vless-vision-reality-tcp@127.0.0.1":   "127.0.0.1",
			"vless-vision-reality-tcp@10.10.0.2":   "10.10.0.2",
			"vless-vision-reality-tcp@fd00:82::20": "fd00:82::20",
			"vmess-ws":                             "127.0.0.1",
		}
		for tag, wantListen := range want {
			if got[tag] != wantListen {
				t.Fatalf("inbound %q listen = %q, want %q (all=%v)", tag, got[tag], wantListen, got)
			}
		}
		if _, exists := got["vless-vision-reality-tcp"]; exists {
			t.Fatalf("unexpected bare tag vless-vision-reality-tcp when multi-listen is set")
		}
	})

	t.Run("two TCP presets share same port on distinct non-overlapping listen IPs", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role:        config.RoleServer,
			UUID:        "11111111-1111-1111-1111-111111111111",
			APIInbound:  10085,
			TestInbound: 10086,
			Presets: []config.ModeInfo{
				{
					Mode:    config.ModeVLESSVision,
					Enabled: true,
					Port:    443,
					Listen:  "10.10.0.1",
					SNI:     "www.example.com",
					Dest:    "www.example.com:443",
					Settings: config.Settings{
						PrivateKey: "priv",
						PublicKey:  "pub",
						ShortID:    "abcd",
					},
				},
				{
					Mode:    config.ModeVMessWS,
					Enabled: true,
					Port:    443,
					Listen:  "10.10.0.2",
					Path:    "/ws",
				},
			},
		}

		if _, err := GenerateXrayJSON(cfg, nil, ""); err != nil {
			t.Fatalf("expected two TCP presets on distinct IPs sharing port 443 to succeed, got: %v", err)
		}
	})

	t.Run("overlapping listen IPs across presets on same port are rejected", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role:        config.RoleServer,
			UUID:        "11111111-1111-1111-1111-111111111111",
			APIInbound:  10085,
			TestInbound: 10086,
			Presets: []config.ModeInfo{
				{
					Mode:    config.ModeVLESSVision,
					Enabled: true,
					Port:    443,
					Listen:  "127.0.0.1,10.10.0.2",
					SNI:     "www.example.com",
					Dest:    "www.example.com:443",
					Settings: config.Settings{
						PrivateKey: "priv",
						PublicKey:  "pub",
						ShortID:    "abcd",
					},
				},
				{
					Mode:    config.ModeVMessWS,
					Enabled: true,
					Port:    443,
					Listen:  "10.10.0.2",
					Path:    "/ws",
				},
			},
		}

		if _, err := GenerateXrayJSON(cfg, nil, ""); err == nil {
			t.Fatalf("expected port conflict when presets overlap on 10.10.0.2:443")
		}
	})

	t.Run("hysteria2 multi-listen shares identical generated certificate across expanded inbounds", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role:        config.RoleServer,
			UUID:        "11111111-1111-1111-1111-111111111111",
			APIInbound:  10085,
			TestInbound: 10086,
			Presets: []config.ModeInfo{
				{
					Mode:    config.ModeHysteria2,
					Enabled: true,
					Port:    8443,
					Listen:  "127.0.0.1,10.10.0.2",
					SNI:     "www.bing.com",
				},
			},
		}

		parsed := generateAndDecodeXrayConfig(t, cfg, "")
		var certs []string
		for _, raw := range parsed["inbounds"].([]interface{}) {
			inb := raw.(map[string]interface{})
			tag, _ := inb["tag"].(string)
			if !strings.HasPrefix(tag, "hysteria2@") {
				continue
			}
			tlsCfg := inb["streamSettings"].(map[string]interface{})["tlsSettings"].(map[string]interface{})
			certObj := tlsCfg["certificates"].([]interface{})[0].(map[string]interface{})
			certLines := certObj["certificate"].([]interface{})
			var sb strings.Builder
			for _, line := range certLines {
				sb.WriteString(line.(string))
			}
			certs = append(certs, sb.String())
		}
		if len(certs) != 2 {
			t.Fatalf("expected 2 expanded hysteria2 inbounds, got %d", len(certs))
		}
		if certs[0] != certs[1] {
			t.Fatalf("expected expanded hysteria2 inbounds to share the exact same certificate")
		}
	})
}
