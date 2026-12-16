package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayfailover"
	"xray-proxya/internal/xray"
)

func buildStatusTestConfig() *config.UserConfig {
	return &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway: config.GatewayConfig{
			Mode:               "tproxy",
			TProxyPort:         53905,
			State:              "proxy",
			LocalEnabled:       true,
			LocalRelay:         "sg-relay",
			LocalFallback:      "jp-relay",
			LANEnabled:         true,
			WANInterface:       "eth0",
			LANInterfaces:      []string{"eth1", "eth2"},
			IsolatedInterfaces: []string{"eth2"},
			RelayAlias:         "hk-relay",
			RelayFallback:      "jp-relay,sg-relay,us-relay,tw-relay,de-relay",
			DNSMode:            config.DNSModeIntercept,
			DNSListen:          "127.0.0.1:5353",
			DNSServers:         []string{"1.1.1.1", "8.8.8.8"},
			DNSRecords:         map[string][]string{"router.lan": {"10.0.82.1"}},
			FailoverMode:       config.FailoverModePassive,
			ZoneDefaultRelays:  map[string]string{"eth1": "hk-relay"},
			ZoneDefaultUDPRelays: map[string]string{
				"eth1": "hy2-relay",
			},
			ZoneDefaultQUICPolicies: map[string]string{
				"eth1": config.QUICPolicyBlock,
			},
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Interface: "eth1", Target: "us-relay", Fallback: "jp-relay,direct"},
				{IP: "10.0.84.50/32", Target: "direct"},
				{MAC: "52:54:00:83:00:99", Target: "block"},
			},
			DomainRules: []config.GatewayDomainRule{
				{Domain: "openai.com", Target: "us-relay", Fallback: "sg-relay"},
				{Domain: "geosite:cn", Target: "direct"},
			},
			DestRules: []config.GatewayDestRule{
				{Proto: "udp", Addr: "203.0.113.7/32", PortStart: 51820, PortEnd: 51820, Target: "hy2-relay", Fallback: "sg-relay,direct"},
				{Addr: "198.51.100.9/32", Target: "block"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "hy2-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "jp-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "sg-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "us-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "tw-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "de-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
}

func assertCliStyleHygiene(t *testing.T, out string) {
	t.Helper()
	for _, forbidden := range []string{
		"\x1b[",
		"\033[",
		"->",
		"---",
		"===",
		"🛰️",
		"🚀",
		"✅",
		"❌",
		"⚠️",
		"TProxy Port",
		"Failover Balancers",
		":53905",
		":12345",
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("output contains forbidden string %q:\n%s", forbidden, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		// Disallow ASCII pipe '|' outside of nothing (we only use Unicode '│').
		if strings.Contains(line, "|") {
			t.Errorf("output contains ASCII '|' instead of Unicode '│' on line %q", line)
		}
	}
}

func TestGatewayStatus_RuleToFailoverMappingAndHygiene(t *testing.T) {
	setupTestConfigDir(t)
	cfg := buildStatusTestConfig()

	// Write gateway.conf so AST resolves zone "lan" and device "nas-01".
	confText := `def zone wan eth0
def zone lan eth1
def device nas-01 mac=52:54:00:83:00:11 zone=lan
set state proxy
`
	if err := os.WriteFile(config.GetGatewayConfPathEx(false), []byte(confText), 0600); err != nil {
		t.Fatalf("write gateway.conf: %v", err)
	}

	tagLookup := xray.GatewayBalancerTagLookup(cfg)
	hkTag := tagLookup("hk-relay", cfg.Gateway.ResolveDefaultFallbackChain("tcp"))
	sgTag := tagLookup("sg-relay", cfg.Gateway.ResolveLocalFallbackChain("tcp"))
	hy2Tag := tagLookup("hy2-relay", cfg.Gateway.ResolveZoneDefaultFallbackChain("eth1", "udp"))
	usRuleTag := tagLookup("us-relay", cfg.Gateway.ResolveRuleFallbackChain(cfg.Gateway.Rules[0], "tcp"))
	openaiTag := tagLookup("us-relay", cfg.Gateway.DomainRules[0].ResolveFallbackChain())
	destTag := tagLookup("hy2-relay", cfg.Gateway.DestRules[0].ResolveFallbackChain())

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	snap := &gatewayfailover.Snapshot{
		Running: true,
		Mode:    config.FailoverModePassive,
		Balancers: []gatewayfailover.BalancerStatus{
			{
				BalancerTag:     hkTag,
				PrimaryAlias:    "hk-relay",
				State:           gatewayfailover.StateActive,
				CurrentTarget:   "hk-relay",
				CurrentOutbound: "outbound-hk-relay",
			},
			{
				BalancerTag:     sgTag,
				PrimaryAlias:    "sg-relay",
				State:           gatewayfailover.StateConfirming,
				CurrentTarget:   "sg-relay",
				CurrentOutbound: "outbound-sg-relay",
			},
			{
				BalancerTag:     hy2Tag,
				PrimaryAlias:    "hy2-relay",
				Protocol:        "udp",
				State:           gatewayfailover.StateFallback,
				CurrentTarget:   "jp-relay",
				CurrentOutbound: "outbound-jp-relay",
				Since:           now.Add(-3*time.Minute - 12*time.Second),
			},
			{
				BalancerTag:     usRuleTag,
				PrimaryAlias:    "us-relay",
				State:           gatewayfailover.StateCooldown,
				CurrentTarget:   "direct",
				CurrentOutbound: "direct",
				CooldownUntil:   now.Add(45 * time.Minute),
			},
			{
				BalancerTag:     openaiTag,
				PrimaryAlias:    "us-relay",
				State:           gatewayfailover.StateCooldown,
				CurrentTarget:   "block",
				CurrentOutbound: "blocked",
				CooldownUntil:   now.Add(1*time.Hour + 5*time.Minute),
			},
			{
				BalancerTag:     destTag,
				PrimaryAlias:    "hy2-relay",
				State:           gatewayfailover.StateActive,
				CurrentTarget:   "hy2-relay",
				CurrentOutbound: "outbound-hy2-relay",
			},
		},
	}

	var buf bytes.Buffer
	renderGatewayStatusHuman(&buf, gatewayStatusRenderOpts{
		Cfg:        cfg,
		NFTActive:  true,
		IPForward:  true,
		Failover:   snap,
		HasStagingDiff: false,
		Color:      false,
		Now:        now,
	})
	out := buf.String()
	assertCliStyleHygiene(t, out)

	// Overview checks
	for _, want := range []string{
		"▸ Gateway Overview",
		"● proxy (tproxy) │ nftables: ● active │ IPv4 forward: ON",
		"WAN eth0 (NAT ON) │ Local: ON │ LAN: eth1, eth2 (isolate: eth2)",
		"intercept (127.0.0.1:5353) │ upstream: 1.1.1.1, 8.8.8.8 │ records: 1",
		"passive │ ▲ 1 confirming, 1 fallback, 2 cooldown",
		"✔ OK",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected overview string %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Staging") {
		t.Errorf("Staging line must not appear when HasStagingDiff is false:\n%s", out)
	}
	if strings.Contains(out, "TUN:") {
		t.Errorf("TUN must not appear in tproxy mode when tun is not present:\n%s", out)
	}

	// Routing Rules checks
	for _, want := range []string{
		"▸ Routing Rules",
		"default",
		"local",
		"zone lan",
		"hk-relay (udp: hy2-relay, quic: block)",
		"▲ confirming",
		"→ jp-relay (udp)",
		"▲ fallback (3m12s)",
		"device nas-01",
		"→ direct",
		"▲ cooldown (45m)",
		"ip 10.0.84.50/32",
		"● direct",
		"mac 52:54:00:83:00:99",
		"✖ block",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected routing rule string %q in:\n%s", want, out)
		}
	}

	// Fallback chain must NOT be expanded
	for _, unexpanded := range []string{"tw-relay", "de-relay"} {
		if strings.Contains(out, unexpanded) {
			t.Errorf("fallback chain must not be expanded (%q found):\n%s", unexpanded, out)
		}
	}

	// Domain & Dest Rules checks
	for _, want := range []string{
		"▸ Domain & Dest Rules (2 domain, 2 dest)",
		"domain openai.com",
		"→ block",
		"✖ cooldown (1h5m)",
		"domain geosite:cn",
		"dest udp:203.0.113.7:51820",
		"● active",
		"dest 198.51.100.9",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected domain/dest string %q in:\n%s", want, out)
		}
	}
}

func TestGatewayStatus_OverviewVariantsAndHealthTree(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tun",
			TUNEnabled:   true,
			State:        "forward-only",
			FailoverMode: config.FailoverModeOff,
			NATDisabled:  true,
		},
	}

	var buf bytes.Buffer
	renderGatewayStatusHuman(&buf, gatewayStatusRenderOpts{
		Cfg:            cfg,
		HasStagingDiff: true,
		NFTActive:      false,
		IPForward:      false,
		TunPresent:     true,
		TunUp:          true,
		Problems:       []string{"nftables table missing", "IPv4 forwarding disabled"},
		Color:          false,
	})
	out := buf.String()
	assertCliStyleHygiene(t, out)

	for _, want := range []string{
		"● forward-only │ nftables: ○ inactive │ IPv4 forward: OFF │ TUN: ● UP",
		"WAN auto (NAT OFF) │ Local: OFF │ LAN: OFF",
		"Failover : off",
		"Staging  : ▲ pending changes",
		"Health   : ▲ Issues Found",
		"├─ nftables table missing",
		"└─ IPv4 forwarding disabled",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in:\n%s", want, out)
		}
	}
	// Domain & Dest Rules must NOT be shown when empty
	if strings.Contains(out, "Domain & Dest Rules") {
		t.Errorf("Domain & Dest Rules section must be hidden when empty:\n%s", out)
	}
}

func TestGatewayStatus_DisabledAndServiceStopped(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "disabled",
			RelayAlias:   "hk-relay",
			FailoverMode: config.FailoverModePassive,
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true},
		},
	}
	snap := &gatewayfailover.Snapshot{
		Running: false,
		Mode:    config.FailoverModePassive,
	}

	var buf bytes.Buffer
	renderGatewayStatusHuman(&buf, gatewayStatusRenderOpts{
		Cfg:      cfg,
		Failover: snap,
		Color:    false,
	})
	out := buf.String()
	assertCliStyleHygiene(t, out)

	if !strings.Contains(out, "○ disabled") || !strings.Contains(out, "○ service not running") || !strings.Contains(out, "○ inactive") {
		t.Errorf("expected disabled/inactive markers in:\n%s", out)
	}
}

func TestGatewayStatus_CollapsingAndAllFlag(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LocalEnabled: true,
			LANEnabled:   true,
			RelayAlias:   "hk-relay",
			FailoverMode: config.FailoverModePassive,
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "bad-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	// Add 18 client rules: 17 healthy, 1 abnormal (bad-relay in fallback).
	for i := 1; i <= 17; i++ {
		cfg.Gateway.Rules = append(cfg.Gateway.Rules, config.GatewayRule{
			IP:     fmt.Sprintf("10.0.82.%d/32", 100+i),
			Target: "hk-relay",
		})
	}
	cfg.Gateway.Rules = append(cfg.Gateway.Rules, config.GatewayRule{
		IP:       "10.0.82.250/32",
		Target:   "bad-relay",
		Fallback: "hk-relay",
	})
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("save active config: %v", err)
	}

	tagLookup := xray.GatewayBalancerTagLookup(cfg)
	hkTag := tagLookup("hk-relay", cfg.Gateway.ResolveDefaultFallbackChain("tcp"))
	badTag := tagLookup("bad-relay", cfg.Gateway.ResolveRuleFallbackChain(cfg.Gateway.Rules[17], "tcp"))

	snap := gatewayfailover.Snapshot{
		Running: true,
		Mode:    config.FailoverModePassive,
		Balancers: []gatewayfailover.BalancerStatus{
			{
				BalancerTag:     hkTag,
				PrimaryAlias:    "hk-relay",
				State:           gatewayfailover.StateActive,
				CurrentTarget:   "hk-relay",
				CurrentOutbound: "outbound-hk-relay",
			},
			{
				BalancerTag:     badTag,
				PrimaryAlias:    "bad-relay",
				State:           gatewayfailover.StateFallback,
				CurrentTarget:   "hk-relay",
				CurrentOutbound: "outbound-hk-relay",
				Since:           time.Now().Add(-30 * time.Second),
			},
		},
	}
	if err := gatewayfailover.WriteSnapshot(gatewayfailover.DefaultStatePath(), snap); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	defer func() { _ = os.Remove(gatewayfailover.DefaultStatePath()) }()

	// 1. Collapsed (--all=false): total rows = 20 (default, local, 18 rules).
	// Abnormal row (10.0.82.250/32) must be kept at the top, 14 healthy kept, 5 omitted.
	var collapsedBuf bytes.Buffer
	gatewayStatusCmd.SetOut(&collapsedBuf)
	defer gatewayStatusCmd.SetOut(nil)
	_ = gatewayStatusCmd.Flags().Set("json", "false")
	_ = gatewayStatusCmd.Flags().Set("all", "false")
	if err := gatewayStatusCmd.RunE(gatewayStatusCmd, nil); err != nil {
		t.Fatalf("gateway status collapsed failed: %v", err)
	}
	collapsedOut := collapsedBuf.String()
	assertCliStyleHygiene(t, collapsedOut)

	if !strings.Contains(collapsedOut, "10.0.82.250/32") {
		t.Errorf("abnormal rule must be preserved when collapsed:\n%s", collapsedOut)
	}
	if !strings.Contains(collapsedOut, "… and 5 more healthy rules (use --all to show all)") {
		t.Errorf("expected collapse summary line with 5 omitted healthy rules:\n%s", collapsedOut)
	}
	if strings.Contains(collapsedOut, "10.0.82.117/32") {
		t.Errorf("tail healthy rule 10.0.82.117/32 should have been collapsed:\n%s", collapsedOut)
	}

	// 2. Expanded (--all=true)
	var allBuf bytes.Buffer
	gatewayStatusCmd.SetOut(&allBuf)
	_ = gatewayStatusCmd.Flags().Set("all", "true")
	defer func() { _ = gatewayStatusCmd.Flags().Set("all", "false") }()
	if err := gatewayStatusCmd.RunE(gatewayStatusCmd, nil); err != nil {
		t.Fatalf("gateway status --all failed: %v", err)
	}
	allOut := allBuf.String()
	assertCliStyleHygiene(t, allOut)

	if !strings.Contains(allOut, "10.0.82.117/32") || !strings.Contains(allOut, "10.0.82.250/32") {
		t.Errorf("all rules must be shown with --all:\n%s", allOut)
	}
	if strings.Contains(allOut, "use --all to show all") {
		t.Errorf("collapse summary must not appear with --all:\n%s", allOut)
	}
}

func TestGatewayStatus_EmptyStaticMixedAndMultiProtoDegraded(t *testing.T) {
	// 1. Empty default profile with failover off must render '-' and '○ inactive' (not '● active')
	emptyCfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			FailoverMode: config.FailoverModeOff,
		},
	}
	var emptyBuf bytes.Buffer
	renderGatewayStatusHuman(&emptyBuf, gatewayStatusRenderOpts{
		Cfg:   emptyCfg,
		Color: false,
	})
	emptyOut := emptyBuf.String()
	assertCliStyleHygiene(t, emptyOut)
	if !strings.Contains(emptyOut, "○ inactive") || strings.Contains(emptyOut, "● active") {
		t.Errorf("empty profile with failover off must render ○ inactive, got:\n%s", emptyOut)
	}

	// 2. Static mixed profile (direct with quic: block) under failover passive & service stopped must render ● active
	//    and multi-proto degraded split rule must resolve confirming PrimaryAlias & cooldown blocked consistently.
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LANEnabled:   true,
			RelayAlias:   "hk-relay",
			UDPRelay:     "hy2-relay",
			FailoverMode: config.FailoverModePassive,
			Rules: []config.GatewayRule{
				{IP: "10.0.82.55/32", Target: "direct", QUICPolicy: config.QUICPolicyBlock},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "hy2-relay", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	tagLookup := xray.GatewayBalancerTagLookup(cfg)
	hkTag := tagLookup("hk-relay", cfg.Gateway.ResolveDefaultFallbackChain("tcp"))
	hy2Tag := tagLookup("hy2-relay", cfg.Gateway.ResolveDefaultFallbackChain("udp"))
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	snap := &gatewayfailover.Snapshot{
		Running: true,
		Mode:    config.FailoverModePassive,
		Balancers: []gatewayfailover.BalancerStatus{
			{
				BalancerTag:   hkTag,
				PrimaryAlias:  "hk-relay",
				State:         gatewayfailover.StateConfirming,
				CurrentTarget: "", // intentionally empty to verify PrimaryAlias fallback
			},
			{
				BalancerTag:     hy2Tag,
				PrimaryAlias:    "hy2-relay",
				State:           gatewayfailover.StateCooldown,
				CurrentTarget:   "",
				CurrentOutbound: "blocked",
				CooldownUntil:   now.Add(15 * time.Minute),
			},
		},
	}

	var buf bytes.Buffer
	renderGatewayStatusHuman(&buf, gatewayStatusRenderOpts{
		Cfg:      cfg,
		Failover: snap,
		Color:    false,
		Now:      now,
	})
	out := buf.String()
	assertCliStyleHygiene(t, out)
	for _, want := range []string{
		"direct (quic: block)",
		"● active",
		"→ hk-relay (tcp), block (udp)",
		"✖ cooldown (15m)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in:\n%s", want, out)
		}
	}

	// Also verify static mixed profile remains ● active when failover service is stopped
	snapStopped := &gatewayfailover.Snapshot{Running: false, Mode: config.FailoverModePassive}
	var stoppedBuf bytes.Buffer
	renderGatewayStatusHuman(&stoppedBuf, gatewayStatusRenderOpts{
		Cfg:      cfg,
		Failover: snapStopped,
		Color:    false,
	})
	stoppedOut := stoppedBuf.String()
	for _, line := range strings.Split(stoppedOut, "\n") {
		if strings.Contains(line, "10.0.82.55/32") && !strings.Contains(line, "● active") {
			t.Errorf("static mixed rule must remain ● active when failover service is stopped, got line: %q", line)
		}
	}
}
