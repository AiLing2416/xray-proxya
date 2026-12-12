package gateway

import (
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func destTestConfig() *config.UserConfig {
	cfg := &config.UserConfig{Role: config.RoleGateway}
	cfg.Gateway.LANEnabled = true
	cfg.Gateway.LocalEnabled = true
	cfg.Gateway.RelayAlias = "main"
	cfg.CustomOutbounds = []config.CustomOutbound{
		{Alias: "main", Enabled: true},
		{Alias: "tky", Enabled: true},
	}
	cfg.Gateway.DestRules = []config.GatewayDestRule{
		mustDest("udp:13.192.127.108:51820", "tky"),
		mustDest("tcp:[2406:da14::1]:443", "tky"),
		mustDest("203.0.113.0/24", "direct"),
		mustDest("198.51.100.7", "block"),
	}
	return cfg
}

func mustDest(spec, target string) config.GatewayDestRule {
	r, err := config.NewGatewayDestRule(spec, target)
	if err != nil {
		panic(err)
	}
	return r
}

func TestBuildNFTMulti_DestRules(t *testing.T) {
	cfg := destTestConfig()
	ports := config.GatewayTProxyPorts(cfg)
	tkyPort := ports["tky"]
	if tkyPort <= 0 {
		t.Fatalf("dest relay target must get a TProxy binding, ports=%v", ports)
	}
	out := buildNFTMulti(cfg, []string{"eth1"}, nil, nil, "eth0")

	wants := []string{
		"ip daddr 13.192.127.108 udp dport 51820 tproxy ip to :" + itoa(tkyPort) + " meta mark set",
		"ip6 daddr 2406:da14::1 tcp dport 443 tproxy ip6 to :" + itoa(tkyPort) + " meta mark set",
		"ip daddr 203.0.113.0/24 return",
		"ip daddr 198.51.100.7 drop",
		// forward chain: direct dest leaves via WAN, blocked dest dropped
		"ip daddr 203.0.113.0/24 oifname \"eth0\" accept",
		// local output: relay dest is marked and looped through lo
		"ip daddr 13.192.127.108 udp dport 51820 meta mark set",
		"iifname \"lo\" meta mark",
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in ruleset:\n%s", w, out)
		}
	}

	// Dest rules must precede the per-client/default plans in prerouting.
	destIdx := strings.Index(out, "ip daddr 13.192.127.108 udp dport 51820 tproxy")
	defIdx := strings.Index(out, "meta l4proto { tcp, udp } tproxy to :")
	if destIdx < 0 || defIdx < 0 || destIdx > defIdx {
		t.Errorf("dest rule must come before default tproxy rule (dest=%d default=%d)", destIdx, defIdx)
	}
}

func TestBuildNFTMulti_DestRelayWithoutBindingFailsClosed(t *testing.T) {
	cfg := destTestConfig()
	cfg.CustomOutbounds[1].Enabled = false // tky disabled
	out := buildNFTMulti(cfg, []string{"eth1"}, nil, nil, "eth0")
	if !strings.Contains(out, "ip daddr 13.192.127.108 udp dport 51820 drop") {
		t.Fatalf("dest rule targeting disabled relay must drop:\n%s", out)
	}
	if strings.Contains(out, "13.192.127.108 udp dport 51820 tproxy") {
		t.Fatalf("disabled relay must never be tproxied:\n%s", out)
	}
}

func TestBuildFailClosedNFT_DestRules(t *testing.T) {
	cfg := destTestConfig()
	out := buildFailClosedNFT(cfg, []string{"eth1"}, nil, nil, "eth0")
	if !strings.Contains(out, "ip daddr 13.192.127.108 udp dport 51820 drop") {
		t.Errorf("fail-closed must drop relay dest traffic:\n%s", out)
	}
	if !strings.Contains(out, "ip daddr 203.0.113.0/24 accept") {
		t.Errorf("fail-closed keeps direct dest reachable:\n%s", out)
	}

	// Regression: in the fail-closed prerouting chain the direct dest must
	// return BEFORE the per-client/zone relay profile drop, otherwise LAN
	// traffic to a direct dest is dropped in prerouting and never reaches the
	// forward chain's dest accept rule.
	preStart := strings.Index(out, "chain prerouting")
	preEnd := strings.Index(out, "chain forward")
	if preStart < 0 || preEnd < 0 || preEnd <= preStart {
		t.Fatalf("fail-closed ruleset must contain prerouting before forward:\n%s", out)
	}
	pre := out[preStart:preEnd]
	directIdx := strings.Index(pre, "ip daddr 203.0.113.0/24 return")
	if directIdx < 0 {
		t.Fatalf("fail-closed prerouting must return direct dest traffic:\n%s", pre)
	}
	zoneDropIdx := strings.Index(pre, "iifname \"eth1\"")
	if zoneDropIdx < 0 {
		t.Fatalf("fail-closed prerouting must contain the zone profile rule:\n%s", pre)
	}
	if directIdx > zoneDropIdx {
		t.Errorf("direct dest return (idx %d) must precede zone fail-closed rule (idx %d):\n%s", directIdx, zoneDropIdx, pre)
	}
	if !strings.Contains(pre, "ip daddr 13.192.127.108 udp dport 51820 drop") {
		t.Errorf("fail-closed prerouting must drop relay dest traffic:\n%s", pre)
	}
}

func itoa(n int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + intToStr(n)) }

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
