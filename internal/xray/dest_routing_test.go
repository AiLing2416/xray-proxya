package xray

import (
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func mustGatewayDestRule(t *testing.T, spec, target string) config.GatewayDestRule {
	t.Helper()
	r, err := config.NewGatewayDestRule(spec, target)
	if err != nil {
		t.Fatalf("NewGatewayDestRule(%q, %q): %v", spec, target, err)
	}
	return r
}

func destRoutingRules(t *testing.T, parsed map[string]interface{}) []map[string]interface{} {
	t.Helper()
	routing, ok := parsed["routing"].(map[string]interface{})
	if !ok {
		t.Fatalf("parsed config missing routing object")
	}
	raw, _ := routing["rules"].([]interface{})
	rules := make([]map[string]interface{}, 0, len(raw))
	for _, rRaw := range raw {
		if r, ok := rRaw.(map[string]interface{}); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

// findDestRuleIdx returns the index of the first routing rule matching the
// given destination IP/CIDR and outbound tag, or -1.
func findDestRuleIdx(rules []map[string]interface{}, ip, outbound string) int {
	for i, r := range rules {
		ips := toStringSlice(r["ip"])
		out, _ := r["outboundTag"].(string)
		if len(ips) == 1 && ips[0] == ip && out == outbound {
			return i
		}
	}
	return -1
}

func destTestOutbounds() []config.CustomOutbound {
	return []config.CustomOutbound{
		{Alias: "relay-a", Enabled: true, Config: map[string]interface{}{"protocol": "vless"}},
		{Alias: "relay-b", Enabled: true, Config: map[string]interface{}{"protocol": "vless"}},
	}
}

func TestGenerateXrayJSON_DestRulesTakePrecedenceOverDomainRules(t *testing.T) {
	cfg := &config.UserConfig{
		Role:            config.RoleGateway,
		APIInbound:      10085,
		TestInbound:     10809,
		CustomOutbounds: destTestOutbounds(),
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			LANEnabled:   true,
			RelayAlias:   "relay-a",
			DomainRules: []config.GatewayDomainRule{
				{Domain: "example.com", Target: "relay-a"},
			},
			DestRules: []config.GatewayDestRule{
				mustGatewayDestRule(t, "udp:203.0.113.7:51820", "relay-b"),
				mustGatewayDestRule(t, "198.51.100.9", "relay-b"),
				mustGatewayDestRule(t, "tcp:[2406:da14::1]:443", "direct"),
			},
		},
	}

	raw, err := GenerateXrayJSON(cfg, nil, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON failed: %v", err)
	}
	parsed := decodeXrayJSON(t, raw)
	rules := destRoutingRules(t, parsed)

	// Phase C domain rule: domain condition without an ip condition.
	domainIdx := -1
	loopbackIdx := -1
	for i, r := range rules {
		if len(toStringSlice(r["domain"])) > 0 && len(toStringSlice(r["ip"])) == 0 {
			domainIdx = i
		}
		ips := toStringSlice(r["ip"])
		if len(ips) == 2 && ips[0] == "127.0.0.0/8" && r["outboundTag"] == "blocked" {
			loopbackIdx = i
		}
	}
	if domainIdx < 0 {
		t.Fatalf("expected a Phase C domain routing rule, rules=%v", rules)
	}
	if loopbackIdx < 0 {
		t.Fatalf("expected loopback SSRF guard rule")
	}

	// Explicit udp:51820 dest -> relay-b, placed before the domain rule.
	relayIdx := findDestRuleIdx(rules, "203.0.113.7/32", "outbound-relay-b")
	if relayIdx < 0 {
		t.Fatalf("expected dest rule udp:203.0.113.7:51820 -> outbound-relay-b")
	}
	relayRule := rules[relayIdx]
	if got := relayRule["port"]; got != "51820" {
		t.Errorf("dest relay rule port = %v, want 51820", got)
	}
	if got := relayRule["network"]; got != "udp" {
		t.Errorf("dest relay rule network = %v, want udp", got)
	}
	if relayIdx > domainIdx {
		t.Errorf("dest rule (idx %d) must precede domain rule (idx %d)", relayIdx, domainIdx)
	}
	if relayIdx < loopbackIdx {
		t.Errorf("dest rule (idx %d) must not precede loopback guard (idx %d)", relayIdx, loopbackIdx)
	}

	// No-proto/no-port relay dest: matches tcp+udp on every port except 53.
	var noPortPorts []string
	for _, r := range rules {
		ips := toStringSlice(r["ip"])
		if len(ips) == 1 && ips[0] == "198.51.100.9/32" && r["outboundTag"] == "outbound-relay-b" {
			if got := r["network"]; got != "tcp,udp" {
				t.Errorf("no-port dest relay rule network = %v, want tcp,udp", got)
			}
			if p, ok := r["port"].(string); ok {
				noPortPorts = append(noPortPorts, p)
			}
		}
	}
	if len(noPortPorts) != 2 || noPortPorts[0] != "1-52" || noPortPorts[1] != "54-65535" {
		t.Errorf("no-port dest relay rule ports = %v, want [1-52 54-65535]", noPortPorts)
	}
	noPortIdx := findDestRuleIdx(rules, "198.51.100.9/32", "outbound-relay-b")
	if noPortIdx < 0 || noPortIdx > domainIdx {
		t.Errorf("no-port dest rule (idx %d) must precede domain rule (idx %d)", noPortIdx, domainIdx)
	}

	// IPv6 direct dest.
	directIdx := findDestRuleIdx(rules, "2406:da14::1/128", "direct")
	if directIdx < 0 {
		t.Fatalf("expected dest rule tcp:[2406:da14::1]:443 -> direct")
	}
	if got := rules[directIdx]["port"]; got != "443" {
		t.Errorf("dest direct rule port = %v, want 443", got)
	}
	if directIdx > domainIdx {
		t.Errorf("dest direct rule (idx %d) must precede domain rule (idx %d)", directIdx, domainIdx)
	}
}

func TestGenerateXrayJSON_DestRulesInTunMode(t *testing.T) {
	cfg := &config.UserConfig{
		Role:            config.RoleGateway,
		APIInbound:      10085,
		TestInbound:     10809,
		CustomOutbounds: destTestOutbounds(),
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tun",
			LocalEnabled: true,
			LANEnabled:   true,
			TProxyPort:   12345,
			RelayAlias:   "relay-a",
			DestRules: []config.GatewayDestRule{
				mustGatewayDestRule(t, "udp:203.0.113.7:51820", "relay-b"),
				mustGatewayDestRule(t, "198.51.100.9", "block"),
			},
		},
	}

	raw, err := GenerateXrayJSON(cfg, nil, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON failed: %v", err)
	}
	parsed := decodeXrayJSON(t, raw)
	if findInboundByTag(parsed, "tun-in") == nil {
		t.Fatalf("mode=tun must generate tun-in inbound")
	}
	if findInboundByTag(parsed, "tproxy-in") != nil {
		t.Fatalf("mode=tun must NOT generate tproxy-in inbound")
	}

	rules := destRoutingRules(t, parsed)
	relayIdx := findDestRuleIdx(rules, "203.0.113.7/32", "outbound-relay-b")
	if relayIdx < 0 {
		t.Fatalf("expected TUN dest rule udp:203.0.113.7:51820 -> outbound-relay-b")
	}
	if inbs := toStringSlice(rules[relayIdx]["inboundTag"]); len(inbs) != 1 || inbs[0] != "tun-in" {
		t.Errorf("TUN dest rule inboundTag = %v, want [tun-in]", inbs)
	}
	blockIdx := findDestRuleIdx(rules, "198.51.100.9/32", "blocked")
	if blockIdx < 0 {
		t.Fatalf("expected TUN dest rule 198.51.100.9 -> blocked")
	}
	// Dest rules must precede the tun-in default catch-all / final direct rule.
	for i, r := range rules {
		if r["outboundTag"] == "direct" && r["network"] == "tcp,udp" && len(toStringSlice(r["inboundTag"])) == 0 {
			if relayIdx > i {
				t.Errorf("TUN dest rule (idx %d) must precede final direct rule (idx %d)", relayIdx, i)
			}
			break
		}
	}
}

func TestGenerateXrayJSON_DestRuleValidation(t *testing.T) {
	base := func(dest config.GatewayDestRule) *config.UserConfig {
		return &config.UserConfig{
			Role:            config.RoleGateway,
			CustomOutbounds: destTestOutbounds(),
			Gateway: config.GatewayConfig{
				State:        "proxy",
				Mode:         "tproxy",
				LocalEnabled: true,
				LANEnabled:   true,
				RelayAlias:   "relay-a",
				DestRules:    []config.GatewayDestRule{dest},
			},
		}
	}

	privateDest := config.GatewayDestRule{Proto: "udp", Addr: "10.0.0.5/32", PortStart: 51820, PortEnd: 51820, Target: "relay-b"}
	if _, err := GenerateXrayJSON(base(privateDest), nil, ""); err == nil || !strings.Contains(err.Error(), "invalid gateway dest rule") {
		t.Errorf("private dest must be rejected, err = %v", err)
	}

	ghostDest := mustGatewayDestRule(t, "udp:203.0.113.7:51820", "ghost-relay")
	if _, err := GenerateXrayJSON(base(ghostDest), nil, ""); err == nil || !strings.Contains(err.Error(), "does not exist or is disabled") {
		t.Errorf("dest to missing relay must be rejected, err = %v", err)
	}
}
