package gateway

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func checkNFTSyntax(t *testing.T, script string) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		return
	}
	cmd := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft syntax check failed:\n%s\nErr: %v\nOutput:\n%s", script, err, string(out))
	}
}

func TestBuildNFTMulti_AdvancedLocalSplitProfiles(t *testing.T) {
	for _, tc := range []struct {
		name         string
		localPrimary string
		localTCP     string
		localUDP     string
	}{
		{name: "local block primary udp=p1 tcp=p2", localPrimary: "block", localTCP: "p2", localUDP: "p1"},
		{name: "local direct primary udp=p1 tcp=p2", localPrimary: "direct", localTCP: "p2", localUDP: "p1"},
		{name: "local direct primary udp=p1", localPrimary: "direct", localTCP: "", localUDP: "p1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role: config.RoleGateway,
				Gateway: config.GatewayConfig{
					Mode:          "tproxy",
					State:         "proxy",
					LocalEnabled:  true,
					LANEnabled:    false,
					TProxyPort:    12345,
					RelayAlias:    "direct",
					LocalRelay:    tc.localPrimary,
					LocalTCPRelay: tc.localTCP,
					LocalUDPRelay: tc.localUDP,
				},
				CustomOutbounds: []config.CustomOutbound{
					{Alias: "p1", Enabled: true},
					{Alias: "p2", Enabled: true},
				},
			}

			out := buildNFTMulti(cfg, nil, nil, nil, "eth0")
			checkNFTSyntax(t, out)

			// Must intercept local traffic via output + prerouting iifname "lo" on basePort 12345.
			if !strings.Contains(out, `iifname "lo" meta mark 1 meta l4proto { tcp, udp } tproxy to :12345 meta mark set 1 accept`) {
				t.Errorf("missing loopback tproxy rule for local split profile:\n%s", out)
			}
			if !strings.Contains(out, `meta l4proto { tcp, udp } meta mark set 1`) {
				t.Errorf("missing output mark rule for local split profile:\n%s", out)
			}
			if !strings.Contains(out, `tcp sport 22 return`) {
				t.Errorf("missing SSH protection in output chain:\n%s", out)
			}
		})
	}
}

func TestBuildNFTMulti_DistinctSplitProfilesAllocateDistinctTProxyPorts(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LocalEnabled:  true,
			LANEnabled:    true,
			TProxyPort:    12345,
			RelayAlias:    "p1",
			UDPRelay:      "p2", // global default: p1 + udp=p2 -> port 12345
			LANInterfaces: []string{"eth1", "eth2"},
			WANInterface:  "eth0",
			ZoneDefaultRelays: map[string]string{
				"eth1": "p1", // explicit zone: NO global udp_relay inheritance -> pure p1 -> port 12346
			},
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "p1", UDPTarget: "direct"}, // port 12347
				{MAC: "52:54:00:83:00:12", Target: "block", UDPTarget: "p2"},  // port 12348
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true},
			{Alias: "p2", Enabled: true},
		},
	}

	ports := config.GatewayTProxyPorts(cfg)
	defaultPort := ports[cfg.Gateway.EffectiveDefaultProfile().ProfileKey()]
	eth1Port := ports[cfg.Gateway.EffectiveZoneDefaultProfile("eth1").ProfileKey()]
	mac1Port := ports[cfg.Gateway.Rules[0].EffectiveProfile().ProfileKey()]
	mac2Port := ports[cfg.Gateway.Rules[1].EffectiveProfile().ProfileKey()]

	if defaultPort != 12345 || eth1Port != 12346 || mac1Port != 12347 || mac2Port != 12348 {
		t.Fatalf("unexpected port allocation: default=%d eth1=%d mac1=%d mac2=%d (all=%+v)",
			defaultPort, eth1Port, mac1Port, mac2Port, ports)
	}

	out := buildNFTMulti(cfg, []string{"eth1", "eth2"}, []string{"10.0.83.0/24", "10.0.84.0/24"}, []string{"fd00:83::/64", "fd00:84::/64"}, "eth0")
	checkNFTSyntax(t, out)

	// Input chain must protect all 4 TProxy ports.
	if !strings.Contains(out, `meta mark != 1 meta l4proto { tcp, udp } th dport { 12345, 12346, 12347, 12348 } drop`) {
		t.Errorf("input chain must protect all allocated split TProxy ports:\n%s", out)
	}
	// MAC1 (tcp=p1, udp=direct): DNS and traffic routed to mac1Port (12347).
	if !strings.Contains(out, fmt.Sprintf(`ether saddr 52:54:00:83:00:11 meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, mac1Port)) ||
		!strings.Contains(out, fmt.Sprintf(`ether saddr 52:54:00:83:00:11 meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, mac1Port)) {
		t.Errorf("expected MAC1 routed to port %d:\n%s", mac1Port, out)
	}
	// MAC2 (tcp=block, udp=p2): DNS (:53) anchored to TCP=block -> dropped; data routed to mac2Port (12348).
	if !strings.Contains(out, `ether saddr 52:54:00:83:00:12 meta l4proto { tcp, udp } th dport 53 drop`) {
		t.Errorf("expected MAC2 (TCP=block) to drop port 53 DNS:\n%s", out)
	}
	if !strings.Contains(out, fmt.Sprintf(`ether saddr 52:54:00:83:00:12 meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, mac2Port)) {
		t.Errorf("expected MAC2 data routed to port %d:\n%s", mac2Port, out)
	}
	// Zone eth1 (pure p1) vs eth2 (inherits global default p1+udp=p2) get distinct ports.
	if !strings.Contains(out, fmt.Sprintf(`iifname "eth1" meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, eth1Port)) ||
		!strings.Contains(out, fmt.Sprintf(`iifname "eth2" meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, defaultPort)) {
		t.Errorf("expected distinct zone defaults eth1->%d and eth2->%d:\n%s", eth1Port, defaultPort, out)
	}
}

func TestBuildNFTMulti_PureDirectBlockSplitAndFailClosed(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LocalEnabled:  true,
			LANEnabled:    true,
			TProxyPort:    12345,
			RelayAlias:    "p1",
			LocalRelay:    "direct",
			LocalUDPRelay: "p-disabled", // local UDP inactive -> fail-closed!
			LANInterfaces: []string{"eth1"},
			WANInterface:  "eth0",
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "direct", UDPTarget: "block"},
				{MAC: "52:54:00:83:00:12", Target: "block", UDPTarget: "direct"},
				{MAC: "52:54:00:83:00:13", Target: "direct", UDPTarget: "p-disabled"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true},
			{Alias: "p-disabled", Enabled: false},
		},
	}

	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"10.0.83.0/24"}, []string{"fd00:83::/64"}, "eth0")
	checkNFTSyntax(t, out)

	// block_guard should contain partial protocol drops with return, NOT unconditional drop.
	for _, want := range []string{
		`ether saddr 52:54:00:83:00:11 meta l4proto udp drop`,
		`ether saddr 52:54:00:83:00:11 return`,
		`ether saddr 52:54:00:83:00:12 meta l4proto tcp drop`,
		`ether saddr 52:54:00:83:00:12 return`,
		`ether saddr 52:54:00:83:00:13 meta l4proto udp drop`,
		`ether saddr 52:54:00:83:00:13 return`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing expected partial-drop rule %q:\n%s", want, out)
		}
	}

	// Forward chain must allow ONLY the explicitly direct protocol to WAN and drop the other.
	fwdIdx := strings.Index(out, "chain forward {")
	if fwdIdx < 0 {
		t.Fatalf("missing chain forward:\n%s", out)
	}
	fwd := out[fwdIdx:]
	for _, want := range []string{
		`ether saddr 52:54:00:83:00:11 meta l4proto tcp oifname "eth0" accept`,
		`ether saddr 52:54:00:83:00:12 meta l4proto udp oifname "eth0" accept`,
		`ether saddr 52:54:00:83:00:13 meta l4proto tcp oifname "eth0" accept`,
	} {
		if !strings.Contains(fwd, want) {
			t.Errorf("forward chain missing %q:\n%s", want, fwd)
		}
	}

	// Local output chain: TCP is direct, UDP is disabled relay -> fail-closed drops UDP only!
	outIdx := strings.Index(out, "chain output {")
	if outIdx < 0 {
		t.Fatalf("missing chain output:\n%s", out)
	}
	outChain := out[outIdx:fwdIdx]
	if !strings.Contains(outChain, "meta l4proto udp drop") {
		t.Errorf("expected local output chain to fail-closed drop UDP:\n%s", outChain)
	}
	if strings.Contains(outChain, "meta l4proto { tcp, udp } drop") || strings.Contains(outChain, "meta l4proto tcp drop") {
		t.Errorf("local output chain must NOT drop explicitly direct TCP:\n%s", outChain)
	}
}

func TestBuildFailClosedNFT_SplitProfilesOnlyAllowExplicitDirect(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LocalEnabled:  true,
			LANEnabled:    true,
			RelayAlias:    "p1",
			LocalRelay:    "direct",
			LocalUDPRelay: "p2",
			LANInterfaces: []string{"eth1", "eth2"},
			ZoneDefaultRelays: map[string]string{
				"eth1": "p1",
				"eth2": "direct",
			},
			ZoneDefaultUDPRelays: map[string]string{
				"eth2": "p2",
			},
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "p1", TCPTarget: "direct"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true},
			{Alias: "p2", Enabled: true},
		},
	}

	out := buildFailClosedNFT(cfg, []string{"eth1", "eth2"}, []string{"10.0.83.0/24", "10.0.84.0/24"}, []string{"fd00:83::/64", "fd00:84::/64"}, "eth0")
	checkNFTSyntax(t, out)

	// MAC1 has TCP=direct, UDP=p1 -> fail-closed drops UDP, allows TCP.
	if !strings.Contains(out, `ether saddr 52:54:00:83:00:11 meta l4proto udp drop`) ||
		!strings.Contains(out, `ether saddr 52:54:00:83:00:11 meta l4proto tcp return`) {
		t.Errorf("fail-closed prerouting should drop UDP and return TCP for MAC1:\n%s", out)
	}
	// eth2 has TCP=direct, UDP=p2 -> fail-closed drops UDP, allows TCP.
	if !strings.Contains(out, `iifname "eth2" meta l4proto udp drop`) ||
		!strings.Contains(out, `iifname "eth2" meta l4proto tcp accept`) {
		t.Errorf("fail-closed forward should drop UDP and accept TCP for eth2:\n%s", out)
	}
	// Local has TCP=direct, UDP=p2 -> output drops UDP only.
	if !strings.Contains(out, `meta l4proto udp drop`) {
		t.Errorf("fail-closed output should drop UDP for local (TCP=direct, UDP=p2):\n%s", out)
	}
}
