package gateway

import (
	"fmt"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xray-proxya/internal/config"
	"xray-proxya/internal/pathd"
)

func TestIsMissingKernelObject(t *testing.T) {
	if !isMissingKernelObject(errors.New("command failed"), []byte("Error: No such chain")) {
		t.Fatal("missing nft chain should be treated as an idempotent cleanup")
	}
	if !isMissingKernelObject(errors.New("command failed"), []byte("Error: FIB table does not exist.")) {
		t.Fatal("missing policy-routing table should be treated as an idempotent cleanup")
	}
	if !isMissingKernelObject(errors.New("command failed"), []byte("Cannot find device \"path-tun\"")) {
		t.Fatal("removed/renamed network interface should be treated as an idempotent cleanup")
	}
	if isMissingKernelObject(errors.New("command failed"), []byte("permission denied")) {
		t.Fatal("permission errors must not be treated as missing objects")
	}
}

func TestPolicyRuleOutputContains(t *testing.T) {
	rule := policyRuleSpec{Args: []string{"fwmark", tunMark, "table", policyTable, "pref", prefTun}}
	if !policyRuleOutputContains("10100: from all fwmark 0x1 lookup 100\n", rule) {
		t.Fatal("expected IPv4 fwmark policy rule to be recognized")
	}
	if policyRuleOutputContains("10100: from all fwmark 0x2 lookup 101\n", rule) {
		t.Fatal("different mark/table must not satisfy policy rule")
	}
}

func TestParseDefaultInterface(t *testing.T) {
	iface, err := ParseDefaultInterface("default via 192.168.1.1 dev ens18 proto dhcp src 192.168.1.10 metric 100\n")
	if err != nil {
		t.Fatalf("ParseDefaultInterface() error = %v", err)
	}
	if iface != "ens18" {
		t.Fatalf("interface = %q, want ens18", iface)
	}
}

func TestParseDefaultInterfaceNoDefault(t *testing.T) {
	if _, err := ParseDefaultInterface("192.168.1.0/24 dev ens18 proto kernel\n"); err == nil {
		t.Fatal("ParseDefaultInterface() error = nil, want error")
	}
}

func TestBuildNFTUsesConfiguredLANInterface(t *testing.T) {
	rules := buildNFT(testGatewayConfig(true, true), "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rules, `iifname "lo" meta mark 1`) || !strings.Contains(rules, `iifname "lo" return`) || !strings.Contains(rules, `iifname != "ens18" return`) {
		t.Fatalf("rules should handle lo separately and filter LAN interface: %s", rules)
	}
	if !strings.Contains(rules, "ip daddr 192.168.50.0/24 return") {
		t.Fatalf("rules should exclude configured LAN subnet: %s", rules)
	}
	if !strings.Contains(rules, `iifname "ens18" ip saddr != 192.168.50.0/24 return`) {
		t.Fatalf("rules should reject spoofed IPv4 LAN sources: %s", rules)
	}

	rulesIPv6 := buildNFT(testGatewayConfig(true, true), "ens18", "192.168.50.0/24", "fd00::/64")
	if !strings.Contains(rulesIPv6, `iifname "ens18" ip6 saddr != fd00::/64 return`) {
		t.Fatalf("rules should reject spoofed IPv6 LAN sources: %s", rulesIPv6)
	}
	if !strings.Contains(rules, `iifname "ens18" ip6 saddr != { ::/128, fe80::/10 } drop`) ||
		!strings.Contains(rules, `iifname "ens18" ip6 saddr { ::/128, fe80::/10 } return`) {
		t.Fatalf("rules should drop non-LL IPv6 forward leaks when LAN lacks IPv6 subnet: %s", rules)
	}

	// LAN only
	rulesLANOnly := buildNFT(testGatewayConfig(false, true), "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rulesLANOnly, `iifname != "ens18" return`) {
		t.Fatalf("LAN-only rules should filter on LAN interface: %s", rulesLANOnly)
	}
	if !strings.Contains(rulesLANOnly, `iifname "ens18" ip saddr != 192.168.50.0/24 return`) {
		t.Fatalf("LAN-only rules should reject spoofed IPv4 sources: %s", rulesLANOnly)
	}

	// Local only
	rulesLocalOnly := buildNFT(testGatewayConfig(true, false), "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rulesLocalOnly, `iifname != "lo" return`) {
		t.Fatalf("local-only rules should filter on lo interface in prerouting: %s", rulesLocalOnly)
	}
}

func TestBuildNFTConditionalChains(t *testing.T) {
	// Both enabled
	rulesBoth := buildNFT(testGatewayConfig(true, true), "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rulesBoth, "chain prerouting") {
		t.Error("rules should contain prerouting chain when LANEnabled is true")
	}
	if !strings.Contains(rulesBoth, "chain output") {
		t.Error("rules should contain output chain when LocalEnabled is true")
	}
	if !strings.Contains(rulesBoth, "chain input") {
		t.Error("rules should contain input chain when gateway is enabled")
	}
	if !strings.Contains(rulesBoth, fmt.Sprintf("meta mark != 1 meta l4proto { tcp, udp } th dport %d drop", config.DefaultTProxyPort)) {
		t.Error("input chain should contain tproxy port guard")
	}
	if !strings.Contains(rulesBoth, "fib daddr type local return") {
		t.Error("output chain should contain fib daddr type local return")
	}
	if !strings.Contains(rulesBoth, fmt.Sprintf("tproxy to :%d meta mark set 1 accept", config.DefaultTProxyPort)) {
		t.Error("prerouting should contain tproxy interception rule")
	}

	// LAN only
	rulesLANOnly := buildNFT(testGatewayConfig(false, true), "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rulesLANOnly, "chain prerouting") {
		t.Error("rules should contain prerouting chain when LANEnabled is true")
	}
	if strings.Contains(rulesLANOnly, "chain output") {
		t.Error("rules should not contain output chain when LocalEnabled is false")
	}

	// Local only: prerouting is required for lo loopback tproxy
	rulesLocalOnly := buildNFT(testGatewayConfig(true, false), "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rulesLocalOnly, "chain prerouting") {
		t.Error("rules must contain prerouting chain for lo redirection when LocalEnabled is true")
	}
	if !strings.Contains(rulesLocalOnly, "chain output") {
		t.Error("rules should contain output chain when LocalEnabled is true")
	}
}

func TestBuildNFT_Proxy_LocalOnly_GeneratesPreroutingAndOutput(t *testing.T) {
	cfg := testGatewayConfig(true, false)
	cfg.Gateway.State = "proxy"
	rules := buildNFT(cfg, "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rules, "chain prerouting") {
		t.Error("rules must contain prerouting chain when LocalEnabled is true in proxy state")
	}
	if !strings.Contains(rules, `iifname != "lo" return`) {
		t.Error("rules must filter on lo in prerouting for local-only")
	}
	if !strings.Contains(rules, "chain output") {
		t.Error("rules must contain output chain when LocalEnabled is true in proxy state")
	}
	if !strings.Contains(rules, fmt.Sprintf("tproxy to :%d meta mark set 1 accept", config.DefaultTProxyPort)) {
		t.Error("rules must contain tproxy rule in prerouting")
	}
}

func TestBuildNFT_Proxy_LANOnly_GeneratesPreroutingOnly(t *testing.T) {
	cfg := testGatewayConfig(false, true)
	cfg.Gateway.State = "proxy"
	rules := buildNFT(cfg, "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rules, "chain prerouting") {
		t.Error("rules must contain prerouting chain when LANEnabled is true in proxy state")
	}
	if strings.Contains(rules, "chain output") {
		t.Error("rules should not contain output chain when LocalEnabled is false in proxy state")
	}
}

func TestBuildNFT_Proxy_TunMode(t *testing.T) {
	// TUN operates purely as an unmanaged/standalone virtual device without nftables rules.
	// Primary interception always uses TProxy rules.
	cfg := testGatewayConfig(true, true)
	cfg.Gateway.TUNEnabled = true
	cfg.Gateway.State = "proxy"
	rules := buildNFT(cfg, "ens18", "192.168.50.0/24", "")

	if !strings.Contains(rules, "chain prerouting") {
		t.Error("rules must contain prerouting chain")
	}
	if !strings.Contains(rules, "chain output") {
		t.Error("rules must contain output chain")
	}
	if !strings.Contains(rules, "tproxy to :") {
		t.Error("primary gateway must use TProxy socket interception even when TUN adapter is enabled")
	}
}

func TestBuildNFTProtectsSSHSourcePortOnly(t *testing.T) {
	rules := buildNFT(testGatewayConfig(true, false), "ens18", "192.168.50.0/24", "")
	for _, port := range getSSHPorts() {
		if !strings.Contains(rules, "tcp sport "+port+" return") {
			t.Fatalf("rules should protect SSH source port %s: %s", port, rules)
		}
		if strings.Contains(rules, "tcp dport "+port+" return") {
			t.Fatalf("rules should not exclude outbound SSH destination port %s: %s", port, rules)
		}
	}
}

func testGatewayConfig(local, lan bool) *config.UserConfig {
	return &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			LocalEnabled: local,
			LANEnabled:   lan,
			Mode:         "tproxy",
			RelayAlias:   "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{{Alias: "relay-a", Enabled: true}},
	}
}

func TestHasDefaultRoute_Parsing(t *testing.T) {
	origExecCombined := execCommandCombinedOutput
	defer func() { execCommandCombinedOutput = origExecCombined }()

	// Case 1: IPv4 local default route via lo
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte("local default dev lo scope host\n"), nil
	}
	ok, err := hasDefaultRoute("100", "lo", false)
	if err != nil || !ok {
		t.Fatalf("expected IPv4 local default route via lo to match: ok=%v, err=%v", ok, err)
	}

	// Case 2: IPv6 local default route via lo
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte("local default dev lo metric 1024 pref medium\n"), nil
	}
	ok, err = hasDefaultRoute("100", "lo", true)
	if err != nil || !ok {
		t.Fatalf("expected IPv6 local default route via lo to match: ok=%v, err=%v", ok, err)
	}

	// Case 3: Path-tun default route
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte("default dev path-tun scope link\n"), nil
	}
	ok, err = hasDefaultRoute("101", "path-tun", false)
	if err != nil || !ok {
		t.Fatalf("expected default dev path-tun to match: ok=%v, err=%v", ok, err)
	}

	// Case 4: Mismatched device
	ok, err = hasDefaultRoute("101", "other-dev", false)
	if err != nil || ok {
		t.Fatalf("expected mismatch for other-dev: ok=%v, err=%v", ok, err)
	}
}

func configurePathRelay(cfg *config.UserConfig) {
	cfg.CustomOutbounds[0].Path = &config.PathConfig{Listen: pathd.DefaultListenAddress, Token: "token", IdleSeconds: 20}
}

func TestBuildNFTWithBypassDNS(t *testing.T) {
	cfg := testGatewayConfig(true, true)
	cfg.Gateway.BypassDNS = []string{"8.8.8.8", "2001:4860:4860::8888"}
	rules := buildNFT(cfg, "ens18", "192.168.50.0/24", "fd00::/64")
	if !strings.Contains(rules, "ip daddr 8.8.8.8 return") {
		t.Fatalf("rules should bypass IPv4 DNS 8.8.8.8: %s", rules)
	}
	if !strings.Contains(rules, "ip6 daddr 2001:4860:4860::8888 return") {
		t.Fatalf("rules should bypass IPv6 DNS 2001:4860:4860::8888: %s", rules)
	}
}

func TestBuildNFTOutboundEndpointsProxyPortOnly(t *testing.T) {
	cfg := testGatewayConfig(true, true)
	cfg.CustomOutbounds = []config.CustomOutbound{
		{
			Alias:   "vless-node",
			Enabled: true,
			Config: map[string]interface{}{
				"settings": map[string]interface{}{
					"vnext": []interface{}{
						map[string]interface{}{
							"address": "87.58.209.196",
							"port":    443,
						},
					},
				},
			},
		},
		{
			Alias:   "ss-node-v6",
			Enabled: true,
			Config: map[string]interface{}{
				"settings": map[string]interface{}{
					"servers": []interface{}{
						map[string]interface{}{
							"address": "2001:db8::1",
							"port":    8388,
						},
					},
				},
			},
		},
		{
			Alias:   "vless-flat",
			Enabled: true,
			Config: map[string]interface{}{
				"settings": map[string]interface{}{
					"address": "203.0.113.55",
					"port":    8443,
				},
			},
		},
		{
			Alias:   "no-port-node",
			Enabled: true,
			Config: map[string]interface{}{
				"settings": map[string]interface{}{
					"servers": []interface{}{
						map[string]interface{}{
							"address": "198.51.100.1",
						},
					},
				},
			},
		},
	}
	rules := buildNFT(cfg, "ens18", "192.168.50.0/24", "fd00::/64")

	expectedFlatV4 := "ip daddr 203.0.113.55 meta l4proto { tcp, udp } th dport 8443 return"
	if !strings.Contains(rules, expectedFlatV4) {
		t.Fatalf("rules should bypass proxy port 8443 for flat outbound 203.0.113.55: %s", rules)
	}

	expectedV4 := "ip daddr 87.58.209.196 meta l4proto { tcp, udp } th dport 443 return"
	if !strings.Contains(rules, expectedV4) {
		t.Fatalf("rules should bypass proxy port 443 for 87.58.209.196: %s", rules)
	}
	if strings.Contains(rules, "ip daddr 87.58.209.196 return") {
		t.Fatalf("rules should not bypass whole IP 87.58.209.196 without port: %s", rules)
	}

	expectedV6 := "ip6 daddr 2001:db8::1 meta l4proto { tcp, udp } th dport 8388 return"
	if !strings.Contains(rules, expectedV6) {
		t.Fatalf("rules should bypass proxy port 8388 for 2001:db8::1: %s", rules)
	}
	if strings.Contains(rules, "ip6 daddr 2001:db8::1 return") {
		t.Fatalf("rules should not bypass whole IPv6 2001:db8::1 without port: %s", rules)
	}

	expectedFallback := "ip daddr 198.51.100.1 return"
	if !strings.Contains(rules, expectedFallback) {
		t.Fatalf("rules should fallback to whole IP bypass for node without port: %s", rules)
	}
}

func TestBuildNFTRoutesPathLinkICMPToDedicatedMark(t *testing.T) {
	cfg := testGatewayConfig(true, true)
	configurePathRelay(cfg)
	rules := buildNFT(cfg, "ens18", "192.168.50.0/24", "fd00::/64")
	for _, expected := range []string{"icmp type echo-request meta mark set " + pathTunMark, "icmpv6 type echo-request meta mark set " + pathTunMark} {
		if !strings.Contains(rules, expected) {
			t.Fatalf("missing %q in %s", expected, rules)
		}
	}
}

func TestPathTunnelEnabledForEitherGatewayMode(t *testing.T) {
	for _, mode := range []struct {
		name  string
		local bool
		lan   bool
	}{
		{name: "local only", local: true},
		{name: "lan only", lan: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cfg := testGatewayConfig(mode.local, mode.lan)
			configurePathRelay(cfg)
			if !pathTunnelEnabled(cfg) {
				t.Fatal("PathLink should be enabled when either gateway mode is enabled")
			}
		})
	}
	neither := testGatewayConfig(false, false)
	configurePathRelay(neither)
	if pathTunnelEnabled(neither) {
		t.Fatal("PathLink should be disabled when both gateway modes are disabled")
	}
	noRelay := testGatewayConfig(true, false)
	noRelay.Gateway.RelayAlias = ""
	configurePathRelay(noRelay)
	if pathTunnelEnabled(noRelay) {
		t.Fatal("PathLink should be disabled when no relay is configured")
	}
}

func TestPolicyRulesUseDedicatedPriorities(t *testing.T) {
	rules := policyRules(testGatewayConfig(true, true), "192.168.50.0/24", "fd00::/64", true)
	if len(rules) != 8 {
		t.Fatalf("policyRules returned %d rules, want 8", len(rules))
	}
	for _, rule := range rules {
		foundDedicatedPriority := false
		for _, arg := range rule.Args {
			if arg == prefXray || arg == prefLAN || arg == prefLoopback || arg == prefTun || arg == prefPathTun {
				foundDedicatedPriority = true
			}
		}
		if !foundDedicatedPriority {
			t.Fatalf("rule %v has no dedicated priority", rule.Args)
		}
	}
	pathCfg := testGatewayConfig(true, true)
	configurePathRelay(pathCfg)
	if got := len(policyRules(pathCfg, "192.168.50.0/24", "fd00::/64", true)); got != 10 {
		t.Fatalf("PathLink policyRules returned %d rules, want 10", got)
	}
}

func TestSaveSysctlState_DoesNotOverwriteExistingBaseline(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	baselinePath := sysctlStatePath()
	initialData := `{"values":{"net.ipv4.ip_forward":"0","custom.test":"baseline"}}`
	if err := os.WriteFile(baselinePath, []byte(initialData), 0600); err != nil {
		t.Fatalf("failed to write initial sysctl baseline: %v", err)
	}

	if err := saveSysctlState(""); err != nil {
		t.Fatalf("saveSysctlState() returned error: %v", err)
	}

	content, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatalf("failed to read baseline: %v", err)
	}
	if string(content) != initialData {
		t.Fatalf("saveSysctlState() overwrote existing baseline; got %s, want %s", string(content), initialData)
	}
}

func TestForwardOnly_LANDisabled_BlocksForwarding(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	var recordedCmds [][]string
	origRun := runCommand
	origExec := execCommandCombinedOutput
	origDetect := detectDefaultInterfaceFn
	defer func() {
		runCommand = origRun
		execCommandCombinedOutput = origExec
		detectDefaultInterfaceFn = origDetect
	}()

	runCommand = func(name string, args ...string) error {
		cmd := append([]string{name}, args...)
		recordedCmds = append(recordedCmds, cmd)
		return nil
	}
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte(""), errors.New("Error: No such chain")
	}
	detectDefaultInterfaceFn = func() (string, error) {
		return "eth0", nil
	}

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tun",
			State:        "forward-only",
			LANInterface: "eth1",
			LocalEnabled: true,
			LANEnabled:   false,
		},
	}

	if err := ApplyFirewall(cfg); err != nil {
		t.Fatalf("ApplyFirewall() error = %v", err)
	}

	hasDropRule := false
	hasIPForwardSysctl := false
	hasAcceptRule := false

	for _, cmd := range recordedCmds {
		cmdStr := strings.Join(cmd, " ")
		if strings.Contains(cmdStr, "sysctl") && strings.Contains(cmdStr, "net.ipv4.ip_forward=1") {
			hasIPForwardSysctl = true
		}
		if strings.Contains(cmdStr, "iifname eth1 drop") {
			hasDropRule = true
		}
		if strings.Contains(cmdStr, "accept") {
			hasAcceptRule = true
		}
	}

	if hasIPForwardSysctl {
		t.Error("expected net.ipv4.ip_forward=1 NOT to be called when LAN is disabled in forward-only")
	}
	if !hasDropRule {
		t.Error("expected drop rule for eth1 in forward chain, but none was recorded")
	}
	if hasAcceptRule {
		t.Error("expected no forward accept rules when LAN is disabled in forward-only")
	}
}

func TestForwardOnly_LANEnabled_EnablesForwarding(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	var recordedCmds [][]string
	origRun := runCommand
	origExec := execCommandCombinedOutput
	origDetect := detectDefaultInterfaceFn
	origReadSysctl := readSysctlFn
	defer func() {
		runCommand = origRun
		execCommandCombinedOutput = origExec
		detectDefaultInterfaceFn = origDetect
		readSysctlFn = origReadSysctl
	}()

	readSysctlFn = func(key string) (string, error) {
		return "0", nil
	}

	runCommand = func(name string, args ...string) error {
		cmd := append([]string{name}, args...)
		recordedCmds = append(recordedCmds, cmd)
		return nil
	}
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte(""), errors.New("Error: No such chain")
	}
	detectDefaultInterfaceFn = func() (string, error) {
		return "eth0", nil
	}

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tun",
			State:        "forward-only",
			LANInterface: "eth1",
			LocalEnabled: false,
			LANEnabled:   true,
		},
	}

	if err := ApplyFirewall(cfg); err != nil {
		t.Fatalf("ApplyFirewall() error = %v", err)
	}

	hasDropRule := false
	hasIPForwardSysctl := false
	hasLANToWANAccept := false
	hasWANToLANAccept := false
	hasMasquerade := false

	for _, cmd := range recordedCmds {
		cmdStr := strings.Join(cmd, " ")
		if strings.Contains(cmdStr, "sysctl") && strings.Contains(cmdStr, "net.ipv4.ip_forward=1") {
			hasIPForwardSysctl = true
		}
		if strings.Contains(cmdStr, "iifname eth1 drop") {
			hasDropRule = true
		}
		if strings.Contains(cmdStr, "iifname eth1 oifname eth0 accept") {
			hasLANToWANAccept = true
		}
		if strings.Contains(cmdStr, "iifname eth0 oifname eth1") && strings.Contains(cmdStr, "ct state established,related accept") {
			hasWANToLANAccept = true
		}
		if strings.Contains(cmdStr, "postrouting") && strings.Contains(cmdStr, "iifname eth1 oifname eth0 masquerade") {
			hasMasquerade = true
		}
	}

	if !hasIPForwardSysctl {
		t.Error("expected net.ipv4.ip_forward=1 to be set when LAN is enabled in forward-only")
	}
	if hasDropRule {
		t.Error("expected NO drop rule when LAN is enabled in forward-only")
	}
	if !hasLANToWANAccept {
		t.Error("expected LAN to WAN accept rule")
	}
	if !hasWANToLANAccept {
		t.Error("expected WAN to LAN established accept rule")
	}
	if !hasMasquerade {
		t.Error("expected postrouting masquerade rule")
	}
}

func TestVerify_StateMatrix(t *testing.T) {
	origForwarding := isIPv4ForwardingEnabledFn
	origExecCombined := execCommandCombinedOutput
	origExecRun := execCommandRun
	defer func() {
		isIPv4ForwardingEnabledFn = origForwarding
		execCommandCombinedOutput = origExecCombined
		execCommandRun = origExecRun
	}()

	execCommandRun = func(name string, args ...string) error {
		// Mock kernel objects: tun/nft table absent for disabled/forward-only
		return errors.New("not found")
	}
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte(""), nil
	}

	tests := []struct {
		name             string
		state            string
		localEnabled     bool
		lanEnabled       bool
		expectForwarding bool
	}{
		{
			name:             "disabled",
			state:            "disabled",
			localEnabled:     false,
			lanEnabled:       false,
			expectForwarding: false,
		},
		{
			name:             "forward-only_local_only",
			state:            "forward-only",
			localEnabled:     true,
			lanEnabled:       false,
			expectForwarding: false,
		},
		{
			name:             "forward-only_lan_only",
			state:            "forward-only",
			localEnabled:     false,
			lanEnabled:       true,
			expectForwarding: true,
		},
		{
			name:             "proxy_local_only",
			state:            "proxy",
			localEnabled:     true,
			lanEnabled:       false,
			expectForwarding: true,
		},
		{
			name:             "proxy_lan_only",
			state:            "proxy",
			localEnabled:     false,
			lanEnabled:       true,
			expectForwarding: true,
		},
		{
			name:             "proxy_both",
			state:            "proxy",
			localEnabled:     true,
			lanEnabled:       true,
			expectForwarding: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role: config.RoleGateway,
				Gateway: config.GatewayConfig{
					Mode:         "tun",
					State:        tc.state,
					LANInterface: "lo",
					LocalEnabled: tc.localEnabled,
					LANEnabled:   tc.lanEnabled,
				},
			}

			// Sub-case 1: Kernel ip_forward is DISABLED (0)
			isIPv4ForwardingEnabledFn = func() bool { return false }
			problems := Verify(cfg)
			hasForwardErr := false
			for _, p := range problems {
				if strings.Contains(p, "net.ipv4.ip_forward is not enabled") {
					hasForwardErr = true
					break
				}
			}
			if tc.expectForwarding && !hasForwardErr {
				t.Errorf("expected forwarding error when ip_forward=0, but got none; problems: %v", problems)
			}
			if !tc.expectForwarding && hasForwardErr {
				t.Errorf("did not expect forwarding error when expectForwarding=false, but got: %v", problems)
			}

			// Sub-case 2: Kernel ip_forward is ENABLED (1)
			isIPv4ForwardingEnabledFn = func() bool { return true }
			problems = Verify(cfg)
			for _, p := range problems {
				if strings.Contains(p, "net.ipv4.ip_forward is not enabled") {
					t.Errorf("unexpected forwarding error when ip_forward=1: %v", p)
				}
			}
		})
	}
}

func TestVerify_DetectsUnauthorizedForwardingRules(t *testing.T) {
	origExecCombined := execCommandCombinedOutput
	origExecRun := execCommandRun
	defer func() {
		execCommandCombinedOutput = origExecCombined
		execCommandRun = origExecRun
	}()

	execCommandRun = func(name string, args ...string) error {
		return errors.New("not found")
	}
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		if name == "nft" && len(args) >= 6 && args[5] == "forward" {
			return []byte("table inet filter {\nchain forward {\niifname \"eth1\" oifname \"eth0\" accept comment \"xray-proxya\"\n}\n}"), nil
		}
		return []byte(""), nil
	}

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tun",
			State:        "forward-only",
			LANInterface: "lo",
			LocalEnabled: true,
			LANEnabled:   false, // expectForwarding = false
		},
	}

	problems := Verify(cfg)
	foundUnauthorized := false
	for _, p := range problems {
		if strings.Contains(p, "unexpected managed forward accept rule exists") {
			foundUnauthorized = true
			break
		}
	}
	if !foundUnauthorized {
		t.Fatalf("expected unauthorized forward rule detection, but got: %v", problems)
	}
}

func TestTProxyPortListening(t *testing.T) {
	origFn := isTProxyPortListeningFn
	defer func() { isTProxyPortListeningFn = origFn }()

	isTProxyPortListeningFn = func(port int) bool {
		return port == 12345
	}

	if !isTProxyPortListening(12345) {
		t.Fatal("expected port 12345 to report listening")
	}
	if isTProxyPortListening(54321) {
		t.Fatal("expected port 54321 to report not listening")
	}
	if err := waitForTProxyListener(12345); err != nil {
		t.Fatalf("waitForTProxyListener(12345) failed: %v", err)
	}
}

func TestBuildNFTWithDNSListen(t *testing.T) {
	// 1. Wildcard listen ":53"
	cfgWildcard := testGatewayConfig(true, true)
	cfgWildcard.Gateway.DNSListen = ":53"
	rules := buildNFT(cfgWildcard, "ens18", "192.168.50.0/24", "")
	expectedRule := `iifname != { "lo", "ens18" } meta l4proto { tcp, udp } th dport 53 drop`
	if !strings.Contains(rules, expectedRule) {
		t.Fatalf("expected wildcard dns drop rule %q, got:\n%s", expectedRule, rules)
	}
	if !strings.Contains(rules, `iifname != "lo" fib daddr type local th dport != 53 return`) {
		t.Fatalf("expected prerouting local fib non-53 return rule even with DNSListen, got:\n%s", rules)
	}

	// 2. Specific LAN IP listen "10.0.82.21:53"
	cfgSpecific := testGatewayConfig(true, true)
	cfgSpecific.Gateway.DNSListen = "10.0.82.21:53"
	rulesSpecific := buildNFT(cfgSpecific, "ens18", "192.168.50.0/24", "")
	if !strings.Contains(rulesSpecific, expectedRule) {
		t.Fatalf("expected specific non-loopback dns drop rule %q, got:\n%s", expectedRule, rulesSpecific)
	}

	// 3. Loopback-only listen "127.0.0.1:5353"
	cfgLoopback := testGatewayConfig(true, true)
	cfgLoopback.Gateway.DNSListen = "127.0.0.1:5353"
	rulesLoopback := buildNFT(cfgLoopback, "ens18", "192.168.50.0/24", "")
	if strings.Contains(rulesLoopback, "th dport 5353 drop") {
		t.Fatalf("unexpected dns drop rule for loopback listen, got:\n%s", rulesLoopback)
	}
}

func TestBuildNFT_LocalLANDNSInterception(t *testing.T) {
	// Case 1: TProxy mode, LANEnabled == true, DNSListen == ""
	// Should allow local port 53 through prerouting and intercept it before LAN source/destination guards
	cfgTProxy := testGatewayConfig(true, true)
	cfgTProxy.Gateway.DNSListen = ""
	rulesTProxy := buildNFT(cfgTProxy, "ens18", "192.168.50.0/24", "")

	if !strings.Contains(rulesTProxy, `iifname != "lo" fib daddr type local meta l4proto != { tcp, udp } return`) {
		t.Fatalf("expected non-tcp/udp local fib return in prerouting, got:\n%s", rulesTProxy)
	}
	if !strings.Contains(rulesTProxy, `iifname != "lo" fib daddr type local th dport != 53 return`) {
		t.Fatalf("expected non-53 local fib return in prerouting, got:\n%s", rulesTProxy)
	}
	if strings.Contains(rulesTProxy, `iifname != "lo" fib daddr type local return`) {
		t.Fatalf("did not expect blanket local return in prerouting when LANEnabled is true, got:\n%s", rulesTProxy)
	}
	expectedTProxyCapture := fmt.Sprintf("meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept", config.DefaultTProxyPort)
	if !strings.Contains(rulesTProxy, expectedTProxyCapture) {
		t.Fatalf("expected DNS tproxy capture rule %q in prerouting, got:\n%s", expectedTProxyCapture, rulesTProxy)
	}
	// Verify capture occurs before LAN source guard and subnet return (supporting fe80:: link-local DNS)
	idxCapture := strings.Index(rulesTProxy, expectedTProxyCapture)
	idxSourceGuard := strings.Index(rulesTProxy, `iifname "ens18" ip saddr != 192.168.50.0/24 return`)
	idxBypass := strings.Index(rulesTProxy, "ip daddr 192.168.50.0/24 return")
	if idxCapture == -1 || idxSourceGuard == -1 || idxBypass == -1 || idxCapture > idxSourceGuard || idxCapture > idxBypass {
		t.Fatalf("DNS capture rule must appear before LAN source guard and subnet bypass, capture=%d, srcGuard=%d, bypass=%d", idxCapture, idxSourceGuard, idxBypass)
	}

	// Case 2: Configured DNSListen != "" (e.g. "127.0.0.1:5353" or ":53") with active relay
	// Still excludes port 53 from fib daddr type local return and routes :53 through active relay tproxy
	cfgDNSListen := testGatewayConfig(true, true)
	cfgDNSListen.Gateway.DNSListen = "127.0.0.1:5353"
	rulesDNSListen := buildNFT(cfgDNSListen, "ens18", "192.168.50.0/24", "")

	if !strings.Contains(rulesDNSListen, `fib daddr type local th dport != 53 return`) {
		t.Fatalf("expected non-53 local fib return even when DNSListen is configured, got:\n%s", rulesDNSListen)
	}
	if !strings.Contains(rulesDNSListen, expectedTProxyCapture) {
		t.Fatalf("expected DNS tproxy capture when active relay exists even with DNSListen configured, got:\n%s", rulesDNSListen)
	}

	// Case 3: When TUN adapter is enabled, primary interception still uses TProxy DNS capture
	cfgTun := testGatewayConfig(true, true)
	cfgTun.Gateway.TUNEnabled = true
	cfgTun.Gateway.DNSListen = ""
	rulesTun := buildNFT(cfgTun, "ens18", "192.168.50.0/24", "")

	if !strings.Contains(rulesTun, expectedTProxyCapture) {
		t.Fatalf("expected DNS tproxy capture rule when TUN adapter is enabled, got:\n%s", rulesTun)
	}

	// Case 4: LANEnabled == false (LocalEnabled only)
	// Should return non-lo packets without LAN DNS capture
	cfgLocalOnly := testGatewayConfig(true, false)
	rulesLocalOnly := buildNFT(cfgLocalOnly, "ens18", "192.168.50.0/24", "")

	if !strings.Contains(rulesLocalOnly, `iifname != "lo" return`) {
		t.Fatalf("expected non-lo return in local-only mode, got:\n%s", rulesLocalOnly)
	}
	if strings.Contains(rulesLocalOnly, `th dport 53 tproxy`) {
		t.Fatalf("unexpected LAN DNS capture in local-only mode, got:\n%s", rulesLocalOnly)
	}
}

func TestVerify_GatewayDNSListening(t *testing.T) {
	origListening := isTProxyPortListeningFn
	origForwarding := isIPv4ForwardingEnabledFn
	origExecCombined := execCommandCombinedOutput
	origExecRun := execCommandRun
	defer func() {
		isTProxyPortListeningFn = origListening
		isIPv4ForwardingEnabledFn = origForwarding
		execCommandCombinedOutput = origExecCombined
		execCommandRun = origExecRun
	}()

	isIPv4ForwardingEnabledFn = func() bool { return true }
	execCommandRun = func(name string, args ...string) error { return nil }
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) { return []byte(""), nil }

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LANInterface: "lo",
			LocalEnabled: true,
			LANEnabled:   true,
			DNSListen:    ":53",
		},
	}

	// Case 1: Port 53 NOT listening
	isTProxyPortListeningFn = func(port int) bool {
		return port == 12345 // only tproxy port listening, not 53
	}
	problems := Verify(cfg)
	foundDNSProblem := false
	for _, p := range problems {
		if strings.Contains(p, "gateway dns port 53 is not listening") {
			foundDNSProblem = true
			break
		}
	}
	if !foundDNSProblem {
		t.Fatalf("expected 'gateway dns port 53 is not listening' problem, got: %v", problems)
	}

	// Case 2: Port 53 listening
	isTProxyPortListeningFn = func(port int) bool {
		return port == 12345 || port == 53
	}
	problems = Verify(cfg)
	for _, p := range problems {
		if strings.Contains(p, "gateway dns port 53 is not listening") {
			t.Fatalf("unexpected dns port 53 problem when listening: %v", problems)
		}
	}
}

func TestBuildNFTMultiRouterCapabilities(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LANEnabled:    true,
			LocalEnabled:  true,
			TProxyPort:    12345,
			RelayAlias:    "relay-default",
			LANInterfaces: []string{"eth1", "eth2"},
			WANInterface:  "eth0",
			NATDisabled:   false,
			Rules: []config.GatewayRule{
				{Interface: "eth1", Target: "direct"},
				{Interface: "eth2", Target: "block"},
				{MAC: "52:54:00:83:00:11", Target: "block"},
				{MAC: "52:54:00:83:00:12", Target: "direct"},
				{MAC: "52:54:00:83:00:13", Target: "relay-extra"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-default", Enabled: true, AllowPrivateTargets: false},
			{Alias: "relay-extra", Enabled: true, AllowPrivateTargets: true},
		},
	}

	lanIfaces := []string{"eth1", "eth2"}
	lanCIDRs := []string{"10.0.83.0/24", "10.0.84.0/24"}
	lanIPv6CIDRs := []string{"fd00:83::/64", "fd00:84::/64"}
	wanIface := "eth0"

	rules := buildNFTMulti(cfg, lanIfaces, lanCIDRs, lanIPv6CIDRs, wanIface)

	// 1. Input chain & block_guard subchain guards
	if !strings.Contains(rules, `th dport { 12345, 12346 } drop`) {
		t.Errorf("expected multi-port tproxy guard in input chain, got:\n%s", rules)
	}
	if !strings.Contains(rules, "chain block_guard {") || !strings.Contains(rules, `jump block_guard`) {
		t.Errorf("expected block_guard subchain and jump in input/prerouting/forward, got:\n%s", rules)
	}
	idxMACDirect := strings.Index(rules, `ether saddr 52:54:00:83:00:12 return`)
	idxMACRelay := strings.Index(rules, `ether saddr 52:54:00:83:00:13 return`)
	idxIfaceBlock := strings.Index(rules, `iifname "eth2" drop`)
	if idxMACDirect < 0 || idxMACRelay < 0 || idxIfaceBlock < 0 || idxMACDirect > idxIfaceBlock || idxMACRelay > idxIfaceBlock {
		t.Errorf("expected MAC return exceptions before eth2 block in block_guard, got:\n%s", rules)
	}
	if !strings.Contains(rules, `ether saddr 52:54:00:83:00:11 drop`) {
		t.Errorf("expected MAC block in block_guard, got:\n%s", rules)
	}

	// 2. Prerouting local fib return & :53 DNS hijacking (including direct device anti-poisoning DNS)
	if !strings.Contains(rules, `iifname != "lo" fib daddr type local meta l4proto != { tcp, udp } return`) ||
		!strings.Contains(rules, `iifname != "lo" fib daddr type local th dport != 53 return`) {
		t.Errorf("expected local fib return for non-DNS in prerouting, got:\n%s", rules)
	}
	if !strings.Contains(rules, `meta l4proto { tcp, udp } th dport 53 tproxy to :12345 meta mark set 1 accept`) {
		t.Errorf("expected default DNS tproxy interception in prerouting, got:\n%s", rules)
	}
	if !strings.Contains(rules, `ether saddr 52:54:00:83:00:12 meta l4proto { tcp, udp } th dport 53 tproxy to :12345 meta mark set 1 accept`) {
		t.Errorf("expected direct MAC DNS to still route via relay tproxy, got:\n%s", rules)
	}

	// 3. Separated lo handling + Multi-LAN interface guards
	if !strings.Contains(rules, `iifname "lo" meta mark 1 meta l4proto { tcp, udp } tproxy to :12345 meta mark set 1 accept`) ||
		!strings.Contains(rules, `iifname "lo" return`) ||
		!strings.Contains(rules, `iifname != { "eth1", "eth2" } return`) {
		t.Errorf("expected separated lo handling and multi-lan guard in prerouting, got:\n%s", rules)
	}
	if !strings.Contains(rules, `iifname "eth1" ip saddr != 10.0.83.0/24 return`) {
		t.Errorf("expected eth1 IPv4 source guard, got:\n%s", rules)
	}
	if !strings.Contains(rules, `iifname "eth2" ip saddr != 10.0.84.0/24 return`) {
		t.Errorf("expected eth2 IPv4 source guard, got:\n%s", rules)
	}

	// 4. Private targets ALWAYS bypassed in prerouting even if AllowPrivateTargets is true (LOW-01)
	if !strings.Contains(rules, "10.0.0.0/8") {
		t.Errorf("RFC1918 10.0.0.0/8 must always be bypassed in nftables, got:\n%s", rules)
	}
	// Local LAN CIDRs are bypassed too
	if !strings.Contains(rules, "ip daddr 10.0.83.0/24 return") {
		t.Errorf("expected eth1 subnet bypass, got:\n%s", rules)
	}
	if !strings.Contains(rules, "ip daddr 10.0.84.0/24 return") {
		t.Errorf("expected eth2 subnet bypass, got:\n%s", rules)
	}

	// 5. Per-MAC rules
	if !strings.Contains(rules, `ether saddr 52:54:00:83:00:12 return`) {
		t.Errorf("expected MAC direct return rule, got:\n%s", rules)
	}
	if !strings.Contains(rules, `ether saddr 52:54:00:83:00:13 meta l4proto { tcp, udp } tproxy to :12346 meta mark set 1 accept`) {
		t.Errorf("expected MAC relay-extra tproxy rule to :12346, got:\n%s", rules)
	}

	// 6. Per-Interface rules
	if !strings.Contains(rules, `iifname "eth1" return`) {
		t.Errorf("expected interface eth1 direct rule, got:\n%s", rules)
	}

	// 7. Default Gateway Policy
	if !strings.Contains(rules, `meta l4proto { tcp, udp } tproxy to :12345 meta mark set 1 accept`) {
		t.Errorf("expected default relay policy to :12345, got:\n%s", rules)
	}

	// 8. Forward and Postrouting NAT chains
	if !strings.Contains(rules, `chain forward {`) {
		t.Errorf("expected chain forward, got:\n%s", rules)
	}
	if strings.Contains(rules, `iifname { "eth1", "eth2" } oifname "eth0" accept`) {
		t.Errorf("must not blanket-accept all LAN to WAN traffic in proxy mode, got:\n%s", rules)
	}
	for _, want := range []string{
		`iifname { "eth1", "eth2" } oifname { "eth1", "eth2" } accept`,
		`iifname "eth0" oifname { "eth1", "eth2" } ct state established,related accept`,
		`ether saddr 52:54:00:83:00:12 oifname "eth0" accept`,
		`ether saddr 52:54:00:83:00:13 drop`,
		`iifname "eth1" oifname "eth0" accept`,
		`iifname { "eth1", "eth2" } drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("expected %q in forward chain, got:\n%s", want, rules)
		}
	}
	if !strings.Contains(rules, `chain postrouting {`) {
		t.Errorf("expected chain postrouting, got:\n%s", rules)
	}
	if !strings.Contains(rules, `iifname { "eth1", "eth2" } oifname "eth0" masquerade`) {
		t.Errorf("expected LAN to WAN masquerade in postrouting chain, got:\n%s", rules)
	}

	// 9. Policy rules check
	policyList := policyRulesMulti(cfg, lanCIDRs, lanIPv6CIDRs, true)
	var foundPref10010, foundPref10011 bool
	for _, pr := range policyList {
		argsStr := strings.Join(pr.Args, " ")
		if strings.Contains(argsStr, "to 10.0.83.0/24 table main pref 10010") {
			foundPref10010 = true
		}
		if strings.Contains(argsStr, "to 10.0.84.0/24 table main pref 10011") {
			foundPref10011 = true
		}
	}
	if !foundPref10010 || !foundPref10011 {
		t.Errorf("expected multi-LAN policy rules with pref 10010 and 10011, got: %v", policyList)
	}

	// 10. managedRuleLine check
	if !managedRuleLine("10010: from all to 10.0.83.0/24 lookup main") {
		t.Error("managedRuleLine should match pref 10010")
	}
	if !managedRuleLine("10015: from all to 10.0.85.0/24 lookup main") {
		t.Error("managedRuleLine should match pref 10015")
	}
	if !managedRuleLine("10029: from all to 10.0.99.0/24 lookup main") {
		t.Error("managedRuleLine should match pref 10029")
	}
	if !managedRuleLine("10030: from all to 127.0.0.0/8 lookup main") {
		t.Error("managedRuleLine should match pref 10030 (prefLoopback)")
	}
	if managedRuleLine("10031: from all to 10.0.99.0/24 lookup main") {
		t.Error("managedRuleLine should NOT match pref 10031")
	}
}

func TestBuildNFTMulti_DanglingRelayRuleFailsClosed(t *testing.T) {
	cfg := &config.UserConfig{Role: config.RoleGateway}
	cfg.Gateway.LANEnabled = true
	cfg.Gateway.RelayAlias = "main"
	cfg.CustomOutbounds = []config.CustomOutbound{
		{Alias: "main", Enabled: true},
		{Alias: "gone", Enabled: false},
	}
	cfg.Gateway.Rules = []config.GatewayRule{
		{Interface: "eth2", Target: "gone"},
		{MAC: "aa:bb:cc:dd:ee:01", Target: "missing"},
	}
	out := buildNFTMulti(cfg, []string{"eth1", "eth2"}, nil, nil, "")
	if !strings.Contains(out, "iifname \"eth2\" drop") {
		t.Fatalf("disabled relay interface rule must drop, got:\n%s", out)
	}
	if !strings.Contains(out, "ether saddr aa:bb:cc:dd:ee:01 drop") {
		t.Fatalf("missing relay MAC rule must drop, got:\n%s", out)
	}
	if strings.Contains(out, "iifname \"eth2\" meta l4proto") || strings.Contains(out, "ether saddr aa:bb:cc:dd:ee:01 meta l4proto") {
		t.Fatalf("dangling rule must not fall back to a tproxy port:\n%s", out)
	}
}

func TestBuildNFTMulti_WANOverlapSkipsMasquerade(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			LANEnabled:   true,
			LANInterface: "eth0",
			WANInterface: "eth0",
		},
	}
	lanIfaces := []string{"eth0"}
	wanIface := "eth0"

	rules := buildNFTMulti(cfg, lanIfaces, []string{"192.168.1.0/24"}, nil, wanIface)
	if strings.Contains(rules, "masquerade") {
		t.Fatalf("expected masquerade to be skipped when WAN interface overlaps with LAN interface, got:\n%s", rules)
	}
	if strings.Contains(rules, "chain postrouting") {
		t.Fatalf("expected postrouting chain to be skipped when WAN interface overlaps with LAN interface, got:\n%s", rules)
	}

	// When distinct, masquerade should be present
	wanDistinct := "eth1"
	rulesDistinct := buildNFTMulti(cfg, lanIfaces, []string{"192.168.1.0/24"}, nil, wanDistinct)
	if !strings.Contains(rulesDistinct, "masquerade") {
		t.Fatalf("expected masquerade to be present when WAN is distinct, got:\n%s", rulesDistinct)
	}
	if !strings.Contains(rulesDistinct, `iifname "eth0" oifname "eth1" masquerade`) {
		t.Fatalf("expected specific masquerade rule, got:\n%s", rulesDistinct)
	}
}

func TestValidateGatewayRuleTargets(t *testing.T) {
	cfg := &config.UserConfig{CustomOutbounds: []config.CustomOutbound{{Alias: "a", Enabled: true}, {Alias: "b"}}}
	cfg.Gateway.Rules = []config.GatewayRule{{Interface: "eth1", Target: "a"}, {Interface: "eth2", Target: "direct"}}
	if err := config.ValidateGatewayRuleTargets(cfg); err != nil {
		t.Fatalf("valid targets rejected: %v", err)
	}
	cfg.Gateway.Rules = append(cfg.Gateway.Rules, config.GatewayRule{Interface: "eth3", Target: "b"})
	if err := config.ValidateGatewayRuleTargets(cfg); err == nil {
		t.Fatal("disabled relay target must be rejected")
	}
}

func TestInsertFilterRulesPreservesOrder(t *testing.T) {
	var calls []string
	orig := runCommand
	runCommand = func(name string, args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}
	defer func() { runCommand = orig }()
	if err := insertFilterRules("forward", []string{"drop1"}, []string{"accept2"}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "accept2") || !strings.Contains(calls[1], "drop1") || !strings.HasPrefix(calls[0], "insert rule inet filter forward") {
		t.Fatalf("rules must be inserted in reverse so first ends on top: %v", calls)
	}
}

func TestRuleSpecificityOrdering(t *testing.T) {
	cfg := &config.UserConfig{Role: config.RoleGateway}
	cfg.Gateway.LANEnabled = true
	cfg.Gateway.RelayAlias = "main"
	cfg.CustomOutbounds = []config.CustomOutbound{{Alias: "main", Enabled: true}, {Alias: "x", Enabled: true}}
	const mac = "aa:bb:cc:dd:ee:01"
	cfg.Gateway.Rules = []config.GatewayRule{
		{Interface: "eth1", Target: "direct"},
		{MAC: mac, Target: "block"},
		{MAC: mac, Interface: "eth1", Target: "x"},
	}
	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"10.0.1.0/24"}, nil, "")
	idxSpecific := strings.Index(out, `iifname "eth1" ether saddr `+mac+` meta l4proto { tcp, udp } tproxy to`)
	idxIface := strings.Index(out, `iifname "eth1" return`)
	if idxSpecific < 0 || idxIface < 0 || idxSpecific > idxIface {
		t.Fatalf("interface+MAC rule must precede interface-only rule:\n%s", out)
	}
	// block_guard must return for eth1+MAC before dropping pure MAC
	idxGuardReturn := strings.Index(out, `iifname "eth1" ether saddr `+mac+` return`)
	idxGuardDrop := strings.Index(out, `ether saddr `+mac+` drop`)
	if idxGuardReturn < 0 || idxGuardDrop < 0 || idxGuardReturn > idxGuardDrop {
		t.Fatalf("block_guard must return for interface+MAC before dropping pure MAC:\n%s", out)
	}
}

func TestBuildNFTMulti_MultiPrefixIPv6(t *testing.T) {
	cfg := &config.UserConfig{Role: config.RoleGateway}
	cfg.Gateway.LANEnabled = true
	cfg.Gateway.RelayAlias = "main"
	cfg.CustomOutbounds = []config.CustomOutbound{{Alias: "main", Enabled: true}}
	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"10.0.1.0/24"}, []string{"fd00:1::/64,2001:db8:1::/64"}, "")
	if !strings.Contains(out, `ip6 saddr != { fd00:1::/64, 2001:db8:1::/64 } return`) {
		t.Fatalf("all IPv6 prefixes must be in the source guard:\n%s", out)
	}
	if !strings.Contains(out, "ip6 daddr fd00:1::/64 return") || !strings.Contains(out, "ip6 daddr 2001:db8:1::/64 return") {
		t.Fatalf("all IPv6 prefixes must bypass:\n%s", out)
	}
	rules := policyRulesMulti(cfg, nil, []string{"fd00:1::/64,2001:db8:1::/64"}, true)
	n := 0
	for _, r := range rules {
		if r.IPv6 && len(r.Args) > 0 && r.Args[0] == "to" && r.Args[1] != "::1/128" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("expected a policy rule per IPv6 prefix, got %d", n)
	}
}

func TestInstallBlockFilterRules(t *testing.T) {
	var calls []string
	orig := runCommand
	runCommand = func(name string, args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}
	defer func() { runCommand = orig }()
	cfg := &config.UserConfig{}
	cfg.Gateway.Rules = []config.GatewayRule{{Interface: "eth2", Target: "block"}, {Interface: "eth1", Target: "direct"}}
	if err := installBlockFilterRules(cfg); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, `add rule inet filter block_guard iifname "eth2" drop`) ||
		!strings.Contains(joined, `insert rule inet filter forward jump block_guard`) ||
		!strings.Contains(joined, `insert rule inet filter input jump block_guard`) {
		t.Fatalf("block_guard must be populated and jumped from forward and input:\n%s", joined)
	}
	calls = nil
	cfg.Gateway.Rules = []config.GatewayRule{{Interface: "eth1", Target: "direct"}}
	_ = installBlockFilterRules(cfg)
	if len(calls) != 0 {
		t.Fatalf("no block rules means no nft calls: %v", calls)
	}
}

func TestValidateInterfaceNameAndPorts(t *testing.T) {
	for _, bad := range []string{"", "a b", `e"th`, "eth0;", "averyveryverylongname", "..", "a\nb"} {
		if config.ValidateInterfaceName(bad) == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	for _, ok := range []string{"eth0", "br-lan", "eth0.10", "wg_0"} {
		if err := config.ValidateInterfaceName(ok); err != nil {
			t.Errorf("%q must be accepted: %v", ok, err)
		}
	}
	if _, err := config.ValidateGatewayRule(config.GatewayRule{Interface: `e"th`, Target: "direct"}); err == nil {
		t.Error("rule with unsafe interface must be rejected")
	}
	cfg := &config.UserConfig{Role: config.RoleGateway, APIInbound: config.DefaultTProxyPort + 1}
	cfg.Gateway.RelayAlias = "a"
	cfg.Gateway.Rules = []config.GatewayRule{{Interface: "eth1", Target: "b"}}
	cfg.CustomOutbounds = []config.CustomOutbound{{Alias: "a", Enabled: true}, {Alias: "b", Enabled: true}}
	if err := config.ValidateGatewayPorts(cfg); err == nil {
		t.Error("tproxy relay port colliding with api inbound must be rejected")
	}
	cfg.APIInbound = 20000
	if err := config.ValidateGatewayPorts(cfg); err != nil {
		t.Errorf("non-conflicting ports rejected: %v", err)
	}
}

func TestBuildNFTMulti_TUNModeDirectRules(t *testing.T) {
	cfg := &config.UserConfig{
		Role:            config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{{Alias: "main", Enabled: true}},
	}
	cfg.Gateway.Mode = "tun"
	cfg.Gateway.LANEnabled = true
	cfg.Gateway.RelayAlias = "main"
	cfg.Gateway.Rules = []config.GatewayRule{
		{Interface: "eth1", Target: "direct"},
		{MAC: "aa:bb:cc:dd:ee:02", Target: "relay-other"},
	}
	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"10.0.1.0/24"}, nil, "")
	if !strings.Contains(out, `iifname "eth1" return`) {
		t.Fatalf("expected direct rule return, got:\n%s", out)
	}
	if !strings.Contains(out, `ether saddr aa:bb:cc:dd:ee:02 drop`) {
		t.Fatalf("expected fail-closed drop for unknown relay rule, got:\n%s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept", config.DefaultTProxyPort)) {
		t.Fatalf("expected standard TProxy rule in nftables, got:\n%s", out)
	}
}

func TestBuildNFTMulti_PortForwarding(t *testing.T) {
	cfg := &config.UserConfig{Role: config.RoleGateway}
	cfg.Gateway.Mode = "tproxy"
	cfg.Gateway.LANEnabled = true
	cfg.Gateway.PortForwards = []config.PortForwardRule{
		{WANPort: 80, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
		{WANPort: 53, TargetIP: "192.168.1.100", TargetPort: 53, Proto: "udp"},
		{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 8080, Proto: "tcp,udp"},
		{WANPort: 8443, TargetIP: "fd00::100", TargetPort: 8443, Proto: "tcp"},
	}

	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"192.168.1.0/24"}, nil, "eth0")

	// 1. Verify nat_prerouting chain and prerouting ct status dnat return guard
	if !strings.Contains(out, "chain nat_prerouting {") {
		t.Fatalf("expected nat_prerouting chain in nftables rules, got:\n%s", out)
	}
	if !strings.Contains(out, "type nat hook prerouting priority dstnat; policy accept;") {
		t.Fatalf("expected nat prerouting hook definition, got:\n%s", out)
	}
	if !strings.Contains(out, "ct status dnat return") {
		t.Fatalf("expected ct status dnat return in prerouting to protect backend reply packets, got:\n%s", out)
	}

	// 2. Verify IPv4 TCP rule uses meta nfproto ipv4 + dnat ip to
	expectedTCP := `iifname "eth0" meta nfproto ipv4 tcp dport 80 dnat ip to 192.168.1.100:80`
	if !strings.Contains(out, expectedTCP) {
		t.Errorf("expected TCP DNAT rule %q, got:\n%s", expectedTCP, out)
	}

	// 3. Verify IPv4 UDP rule
	expectedUDP := `iifname "eth0" meta nfproto ipv4 udp dport 53 dnat ip to 192.168.1.100:53`
	if !strings.Contains(out, expectedUDP) {
		t.Errorf("expected UDP DNAT rule %q, got:\n%s", expectedUDP, out)
	}

	// 4. Verify IPv4 TCP,UDP rule
	expectedBoth := `iifname "eth0" meta nfproto ipv4 meta l4proto { tcp, udp } th dport 8080 dnat ip to 192.168.1.100:8080`
	if !strings.Contains(out, expectedBoth) {
		t.Errorf("expected TCP,UDP DNAT rule %q, got:\n%s", expectedBoth, out)
	}

	// 5. Verify IPv6 target uses meta nfproto ipv6 + dnat ip6 to
	expectedIPv6 := `iifname "eth0" meta nfproto ipv6 tcp dport 8443 dnat ip6 to [fd00::100]:8443`
	if !strings.Contains(out, expectedIPv6) {
		t.Errorf("expected IPv6 DNAT rule %q, got:\n%s", expectedIPv6, out)
	}

	// 6. Verify forward chain accepts DNAT traffic
	if !strings.Contains(out, "ct status dnat accept") {
		t.Errorf("expected forward chain to accept dnat status, got:\n%s", out)
	}

	// 7. Verify generated nftables syntax passes kernel parser in table inet
	if _, err := exec.LookPath("nft"); err == nil {
		if _, err := exec.LookPath("unshare"); err == nil {
			cmd := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(out)
			if outBytes, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft syntax check failed for PortForwarding:\n%s\nError: %v\nOutput: %s", out, err, string(outBytes))
			}
		}
	}
}

func TestBuildNFTMulti_PortForwarding_NoWAN(t *testing.T) {
	cfg := &config.UserConfig{Role: config.RoleGateway}
	cfg.Gateway.Mode = "tun"
	cfg.Gateway.LANEnabled = true
	cfg.Gateway.PortForwards = []config.PortForwardRule{
		{WANPort: 80, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
	}

	// wanIface is empty
	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"192.168.1.0/24"}, nil, "")
	if strings.Contains(out, "chain nat_prerouting") {
		t.Errorf("did not expect nat_prerouting chain when wan interface is empty, got:\n%s", out)
	}
	if strings.Contains(out, "ct status dnat accept") {
		t.Errorf("did not expect ct status dnat accept when wan interface is empty, got:\n%s", out)
	}
}

func TestBuildNFTMulti_ZoneIsolation(t *testing.T) {
	// Case 1: 1 isolated interface with 2 other LAN interfaces
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:               "tproxy",
			LANEnabled:         true,
			LANInterfaces:      []string{"eth1", "vmbr0", "guest0"},
			IsolatedInterfaces: []string{"guest0"},
			RelayAlias:         "relay-main",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-main", Enabled: true},
		},
	}

	lanIfaces := []string{"eth1", "vmbr0", "guest0"}
	lanCIDRs := []string{"192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24"}
	out := buildNFTMulti(cfg, lanIfaces, lanCIDRs, nil, "eth0")

	// 1. Input chain should enforce strict whitelist (TProxy mark, DHCP, DNS, ICMP/ND) then drop all else on guest0
	if !strings.Contains(out, `iifname "guest0" meta mark 1 accept`) ||
		!strings.Contains(out, `iifname "guest0" udp dport { 67, 68, 546, 547 } accept`) ||
		!strings.Contains(out, `iifname "guest0" meta l4proto { tcp, udp } th dport 53 accept`) ||
		!strings.Contains(out, `iifname "guest0" drop`) {
		t.Errorf("expected strict input whitelist + final drop for guest0, got:\n%s", out)
	}

	// 2. Forward chain should allow established/related connections and enforce bidirectional + hairpin drops
	if !strings.Contains(out, "ct state established,related accept") {
		t.Errorf("expected forward chain to accept established/related, got:\n%s", out)
	}
	if !strings.Contains(out, `iifname "guest0" oifname "guest0" drop`) {
		t.Errorf("expected forward chain to drop same-interface hairpin on guest0, got:\n%s", out)
	}
	if !strings.Contains(out, `iifname "guest0" oifname { "eth1", "vmbr0" } drop`) {
		t.Errorf("expected forward chain to drop guest0 forwarding to { eth1, vmbr0 }, got:\n%s", out)
	}
	if !strings.Contains(out, `iifname { "eth1", "vmbr0" } oifname "guest0" ct state new drop`) {
		t.Errorf("expected forward chain to drop new connections from main LAN into guest0, got:\n%s", out)
	}

	// Case 2: 1 isolated interface with exactly 1 other LAN interface
	cfgSingleOther := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:               "tproxy",
			LANEnabled:         true,
			LANInterfaces:      []string{"eth1", "guest0"},
			IsolatedInterfaces: []string{"guest0"},
			RelayAlias:         "relay-main",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-main", Enabled: true},
		},
	}
	outSingle := buildNFTMulti(cfgSingleOther, []string{"eth1", "guest0"}, nil, nil, "eth0")
	if !strings.Contains(outSingle, `iifname "guest0" oifname "eth1" drop`) ||
		!strings.Contains(outSingle, `iifname "eth1" oifname "guest0" ct state new drop`) {
		t.Errorf("expected forward chain to bidirectionally isolate guest0 and eth1, got:\n%s", outSingle)
	}

	// Case 3: Multiple isolated interfaces (guest0 and iot0)
	cfgMultiIso := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:               "tproxy",
			LANEnabled:         true,
			LANInterfaces:      []string{"eth1", "guest0", "iot0"},
			IsolatedInterfaces: []string{"guest0", "iot0"},
			RelayAlias:         "relay-main",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-main", Enabled: true},
		},
	}
	outMulti := buildNFTMulti(cfgMultiIso, []string{"eth1", "guest0", "iot0"}, nil, nil, "eth0")
	if !strings.Contains(outMulti, `iifname "guest0" oifname { "eth1", "iot0" } drop`) {
		t.Errorf("expected guest0 drop to { eth1, iot0 }, got:\n%s", outMulti)
	}
	if !strings.Contains(outMulti, `iifname "iot0" oifname { "eth1", "guest0" } drop`) {
		t.Errorf("expected iot0 drop to { eth1, guest0 }, got:\n%s", outMulti)
	}
	if !strings.Contains(outMulti, `iifname "guest0" drop`) {
		t.Errorf("expected guest0 strict input drop, got:\n%s", outMulti)
	}
	if !strings.Contains(outMulti, `iifname "iot0" drop`) {
		t.Errorf("expected iot0 strict input drop, got:\n%s", outMulti)
	}

	// Verify generated nftables script syntax in an isolated network/user namespace
	if _, err := exec.LookPath("nft"); err == nil {
		if _, err := exec.LookPath("unshare"); err == nil {
			cmd := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(out)
			if outBytes, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft syntax check failed for out:\n%s\nError: %v\nOutput: %s", out, err, string(outBytes))
			}
			cmdMulti := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
			cmdMulti.Stdin = strings.NewReader(outMulti)
			if outBytes, err := cmdMulti.CombinedOutput(); err != nil {
				t.Fatalf("nft syntax check failed for outMulti:\n%s\nError: %v\nOutput: %s", outMulti, err, string(outBytes))
			}
		}
	}
}

func TestBuildRulesPreview_TunOnlyModeReturnsEmpty(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tun",
			State:        "proxy",
			LocalEnabled: true,
			RelayAlias:   "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-a", Enabled: true},
		},
	}
	preview, err := BuildRulesPreview(cfg)
	if err != nil {
		t.Fatalf("BuildRulesPreview() unexpected error: %v", err)
	}
	if preview != "" {
		t.Fatalf("BuildRulesPreview() in mode=tun = %q, want empty string", preview)
	}
}

func TestVerify_TunModeSkipsPolicyRules(t *testing.T) {
	origForwarding := isIPv4ForwardingEnabledFn
	origExecCombined := execCommandCombinedOutput
	origExecRun := execCommandRun
	defer func() {
		isIPv4ForwardingEnabledFn = origForwarding
		execCommandCombinedOutput = origExecCombined
		execCommandRun = origExecRun
	}()

	isIPv4ForwardingEnabledFn = func() bool { return true }
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte(""), nil
	}
	execCommandRun = func(name string, args ...string) error {
		return errors.New("nft table should not be checked in mode=tun")
	}

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tun",
			State:        "proxy",
			LANInterface: "lo",
			LocalEnabled: false,
			LANEnabled:   true,
			TUNEnabled:   false,
		},
	}
	for _, p := range Verify(cfg) {
		if strings.Contains(p, "policy table") || strings.Contains(p, "LAN CIDR for policy rules") || strings.Contains(p, "nft table") {
			t.Fatalf("Verify() in mode=tun must skip policy rules and nftables checks, got problem: %q", p)
		}
	}
}

func TestBuildNFTMulti_LocalEnabledWithoutRelayDoesNotBlackhole(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LocalEnabled: true,
			LANEnabled:   false,
			RelayAlias:   "",
		},
	}
	out := buildNFTMulti(cfg, nil, nil, nil, "")
	if strings.Contains(out, "meta l4proto { tcp, udp } meta mark set 1") {
		t.Fatalf("chain output must NOT mark packets when no active local relay is configured:\n%s", out)
	}
	if strings.Contains(out, `iifname "lo" meta mark 1`) {
		t.Fatalf("chain prerouting must NOT tproxy loopback without active local relay:\n%s", out)
	}
}

func TestBuildNFTMulti_LocalRelayAndZoneDefaults(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LocalEnabled:  true,
			LANEnabled:    true,
			LocalRelay:    "r2",
			RelayAlias:    "r1",
			LANInterfaces: []string{"eth1", "eth2"},
			ZoneDefaultRelays: map[string]string{
				"eth1": "r1",
				"eth2": "r2",
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "r1", Enabled: true},
			{Alias: "r2", Enabled: true},
		},
	}
	tproxyPorts := config.GatewayTProxyPorts(cfg)
	r1Port := tproxyPorts["r1"]
	r2Port := tproxyPorts["r2"]
	if r1Port == 0 || r2Port == 0 || r1Port == r2Port {
		t.Fatalf("expected distinct TProxy ports for r1 (%d) and r2 (%d)", r1Port, r2Port)
	}

	out := buildNFTMulti(cfg, []string{"eth1", "eth2"}, []string{"10.0.83.0/24", "10.0.84.0/24"}, []string{"fd00:83::/64", "fd00:84::/64"}, "eth0")
	wantLo := fmt.Sprintf(`iifname "lo" meta mark 1 meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, r2Port)
	if !strings.Contains(out, wantLo) {
		t.Fatalf("expected loopback tproxy to r2Port (%d), got:\n%s", r2Port, out)
	}
	if !strings.Contains(out, fmt.Sprintf(`iifname "eth1" meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, r1Port)) ||
		!strings.Contains(out, fmt.Sprintf(`iifname "eth2" meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, r2Port)) ||
		!strings.Contains(out, fmt.Sprintf(`iifname "eth1" meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, r1Port)) ||
		!strings.Contains(out, fmt.Sprintf(`iifname "eth2" meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, r2Port)) {
		t.Fatalf("expected per-zone relay defaults r1=%d and r2=%d, got:\n%s", r1Port, r2Port, out)
	}
	if _, err := exec.LookPath("nft"); err == nil {
		if _, err := exec.LookPath("unshare"); err == nil {
			cmd := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(out)
			if outBytes, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft syntax check failed:\n%s\nErr: %v\nOut: %s", out, err, string(outBytes))
			}
		}
	}
}

func TestBuildFailClosedNFT_ProtectsWithoutLeakAndValidSyntax(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:               "tproxy",
			State:              "proxy",
			LocalEnabled:       true,
			LANEnabled:         true,
			RelayAlias:         "r1",
			LANInterfaces:      []string{"eth1", "guest0"},
			IsolatedInterfaces: []string{"guest0"},
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "block"},
				{MAC: "52:54:00:83:00:12", Target: "direct"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "r1", Enabled: true},
		},
	}
	out := buildFailClosedNFT(cfg, []string{"eth1", "guest0"}, []string{"10.0.83.0/24", "10.0.84.0/24"}, []string{"fd00:83::/64", ""}, "eth0")
	if !strings.Contains(out, "chain block_guard") ||
		!strings.Contains(out, `ether saddr 52:54:00:83:00:11 drop`) ||
		!strings.Contains(out, `iifname "guest0" drop`) ||
		!strings.Contains(out, `tcp sport 22 return`) ||
		!strings.Contains(out, `meta l4proto { tcp, udp } drop`) ||
		!strings.Contains(out, `iifname "eth1" drop`) {
		t.Fatalf("fail-closed rules missing expected protections:\n%s", out)
	}
	if _, err := exec.LookPath("nft"); err == nil {
		if _, err := exec.LookPath("unshare"); err == nil {
			cmd := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(out)
			if outBytes, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft syntax check failed for fail-closed table:\n%s\nErr: %v\nOut: %s", out, err, string(outBytes))
			}
		}
	}
}

func TestBuildNFTMulti_BlockedClientDroppedBeforeDNSAndDirectUsesRelayDNS(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LANEnabled:    true,
			RelayAlias:    "r1",
			LANInterfaces: []string{"eth1"},
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "block"},
				{MAC: "52:54:00:83:00:12", Target: "direct"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{{Alias: "r1", Enabled: true}},
	}
	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"10.0.83.0/24"}, nil, "eth0")
	idxGuardJump := strings.Index(out, "jump block_guard")
	idxDNS := strings.Index(out, "th dport 53 tproxy")
	if idxGuardJump < 0 || idxDNS < 0 || idxGuardJump > idxDNS {
		t.Fatalf("jump block_guard must run before :53 DNS hijacking:\n%s", out)
	}
	wantDirectDNS := fmt.Sprintf(`ether saddr 52:54:00:83:00:12 meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, config.DefaultTProxyPort)
	if !strings.Contains(out, wantDirectDNS) {
		t.Fatalf("direct device must still route :53 DNS via relay tproxy (%q), got:\n%s", wantDirectDNS, out)
	}
}

func TestBuildNFTMulti_MultiSubnetLANGuard(t *testing.T) {
	cfg := testGatewayConfig(false, true)
	cfg.Gateway.LANInterfaces = []string{"eth1"}
	out := buildNFTMulti(cfg, []string{"eth1"}, []string{"10.0.83.0/24,10.99.83.0/24"}, []string{"fd00:83::/64,2001:db8:83::/64"}, "eth0")
	if !strings.Contains(out, `iifname "eth1" ip saddr != { 10.0.83.0/24, 10.99.83.0/24 } return`) {
		t.Fatalf("expected multi-subnet IPv4 guard, got:\n%s", out)
	}
	if !strings.Contains(out, `ip daddr 10.0.83.0/24 return`) || !strings.Contains(out, `ip daddr 10.99.83.0/24 return`) {
		t.Fatalf("expected all IPv4 LAN CIDRs in destination bypasses, got:\n%s", out)
	}
	if _, err := exec.LookPath("nft"); err == nil {
		if _, err := exec.LookPath("unshare"); err == nil {
			cmd := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(out)
			if outBytes, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft syntax check failed:\n%s\nErr: %v\nOut: %s", out, err, string(outBytes))
			}
		}
	}
}

func TestGetSSHPorts_ParsesSSHDConfigsAndSorts(t *testing.T) {
	tmp := t.TempDir()
	mainConf := filepath.Join(tmp, "sshd_config")
	confDir := filepath.Join(tmp, "sshd_config.d")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainConf, []byte("# comment\nPort 2222\nPort 2200 # inline comment\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "10-custom.conf"), []byte("port 3322\n"), 0644); err != nil {
		t.Fatal(err)
	}

	origMain, origDir := sshdConfigMainPath, sshdConfigDirPath
	defer func() {
		sshdConfigMainPath = origMain
		sshdConfigDirPath = origDir
	}()
	sshdConfigMainPath = mainConf
	sshdConfigDirPath = confDir
	t.Setenv("SSH_CONNECTION", "10.0.82.1 55555 10.0.82.21 4422")

	ports := getSSHPorts()
	got := strings.Join(ports, ",")
	if got != "22,2200,2222,3322,4422" {
		t.Fatalf("getSSHPorts() = %q, want sorted %q", got, "22,2200,2222,3322,4422")
	}
}

func TestForwardOnly_RespectsNATDisabledAndIsolatedInterfaces(t *testing.T) {
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", t.TempDir())
	var recordedCmds [][]string
	origRun := runCommand
	origExec := execCommandCombinedOutput
	origDetect := detectDefaultInterfaceFn
	origReadSysctl := readSysctlFn
	defer func() {
		runCommand = origRun
		execCommandCombinedOutput = origExec
		detectDefaultInterfaceFn = origDetect
		readSysctlFn = origReadSysctl
	}()
	readSysctlFn = func(key string) (string, error) { return "0", nil }
	runCommand = func(name string, args ...string) error {
		recordedCmds = append(recordedCmds, append([]string{name}, args...))
		return nil
	}
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte(""), errors.New("Error: No such chain")
	}
	detectDefaultInterfaceFn = func() (string, error) { return "wan0", nil }

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:               "tproxy",
			State:              "forward-only",
			LANInterfaces:      []string{"eth1", "guest0"},
			WANInterface:       "wan1",
			NATDisabled:        true,
			LANEnabled:         true,
			IsolatedInterfaces: []string{"guest0"},
		},
	}
	if err := ApplyFirewall(cfg); err != nil {
		t.Fatalf("ApplyFirewall() error = %v", err)
	}
	var joined []string
	for _, cmd := range recordedCmds {
		joined = append(joined, strings.Join(cmd, " "))
	}
	all := strings.Join(joined, "\n")
	if strings.Contains(all, "masquerade") {
		t.Fatalf("expected no masquerade when NATDisabled=true, got:\n%s", all)
	}
	if !strings.Contains(all, "oifname wan1 accept") {
		t.Fatalf("expected configured WAN interface wan1 in forward rules, got:\n%s", all)
	}
	if !strings.Contains(all, "iifname guest0 drop") || !strings.Contains(all, "iifname guest0 oifname eth1 drop") {
		t.Fatalf("expected isolated guest0 rules in forward-only mode, got:\n%s", all)
	}
}

func TestBuildNFT_LANPreroutingDoesNotBypassOutboundOrBypassDNS(t *testing.T) {
	cfg := testGatewayConfig(true, true)
	cfg.Gateway.BypassDNS = []string{"8.8.8.8", "2001:4860:4860::8888"}
	cfg.CustomOutbounds = []config.CustomOutbound{
		{
			Alias:   "proxy",
			Enabled: true,
			Config: map[string]interface{}{
				"settings": map[string]interface{}{
					"vnext": []interface{}{
						map[string]interface{}{
							"address": "87.58.209.196",
							"port":    443,
						},
					},
				},
			},
		},
	}

	rules := buildNFT(cfg, "eth1", "10.0.83.0/24", "fd00:83::/64")
	preIdx := strings.Index(rules, "chain prerouting {")
	outIdx := strings.Index(rules, "chain output {")
	if preIdx < 0 || outIdx < 0 || preIdx >= outIdx {
		t.Fatalf("unexpected chain layout:\n%s", rules)
	}
	preroutingSection := rules[preIdx:outIdx]
	outputSection := rules[outIdx:]

	for _, forbidden := range []string{"8.8.8.8", "2001:4860:4860::8888", "87.58.209.196"} {
		if strings.Contains(preroutingSection, forbidden) {
			t.Fatalf("LAN prerouting must not bypass %s:\n%s", forbidden, preroutingSection)
		}
		if !strings.Contains(outputSection, forbidden) {
			t.Fatalf("host output chain should still bypass %s:\n%s", forbidden, outputSection)
		}
	}
}

func TestBuildNFTMulti_ForwardBlocksNonProxiedLANTrafficAndPreservesDirectAndPathLink(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "hk-node",
				Enabled: true,
				Path:    &config.PathConfig{Listen: pathd.DefaultListenAddress, Token: "tok", IdleSeconds: 20},
			},
		},
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LANEnabled:    true,
			LANInterfaces: []string{"eth1", "eth2"},
			WANInterface:  "eth0",
			RelayAlias:    "hk-node",
			ZoneDefaultRelays: map[string]string{
				"eth1": "hk-node",
				"eth2": "direct",
			},
			Rules: []config.GatewayRule{
				{IP: "10.0.83.50", Target: "direct"},
				{IP: "10.0.84.50", Target: "hk-node"},
			},
		},
	}

	rules := buildNFTMulti(cfg, []string{"eth1", "eth2"}, []string{"10.0.83.0/24", "10.0.84.0/24"}, []string{"fd00:83::/64", "fd00:84::/64"}, "eth0")
	fwdIdx := strings.Index(rules, "chain forward {")
	if fwdIdx < 0 {
		t.Fatalf("expected chain forward in:\n%s", rules)
	}
	fwdSection := rules[fwdIdx:]
	for _, want := range []string{
		`iifname { "eth1", "eth2" } oifname { "eth1", "eth2" } accept`,
		`iifname "eth0" oifname { "eth1", "eth2" } ct state established,related accept`,
		`iifname "path-tun" accept`,
		`oifname "path-tun" accept`,
		`ip saddr 10.0.83.50 oifname "eth0" accept`,
		`ip saddr 10.0.84.50 drop`,
		`iifname "eth1" drop`,
		`iifname "eth2" oifname "eth0" accept`,
	} {
		if !strings.Contains(fwdSection, want) {
			t.Errorf("expected %q in forward chain, got:\n%s", want, fwdSection)
		}
	}

	// Verify kernel nft syntax check if available.
	cmd := exec.Command("unshare", "-r", "-n", "bash", "-c", "printf '%s' \"$1\" | nft -c -f -", "_", rules)
	if outBytes, err := cmd.CombinedOutput(); err != nil {
		t.Logf("unshare nft syntax check skipped/failed: %v: %s", err, string(outBytes))
	}
}

func TestApplyFirewall_SkipsManagedNATWhenOpenWrtFW4Active(t *testing.T) {
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", t.TempDir())
	var recordedCmds [][]string
	var appliedNFTContent string
	origRun := runCommand
	origExec := execCommandCombinedOutput
	origDetect := detectDefaultInterfaceFn
	origCollectLAN := collectLANCIDRsFn
	origReadSysctl := readSysctlFn
	origTProxyListening := isTProxyPortListeningFn
	defer func() {
		runCommand = origRun
		execCommandCombinedOutput = origExec
		detectDefaultInterfaceFn = origDetect
		collectLANCIDRsFn = origCollectLAN
		readSysctlFn = origReadSysctl
		isTProxyPortListeningFn = origTProxyListening
	}()
	readSysctlFn = func(key string) (string, error) { return "0", nil }
	isTProxyPortListeningFn = func(port int) bool { return true }
	detectDefaultInterfaceFn = func() (string, error) { return "eth0", nil }
	collectLANCIDRsFn = func(lanIfaces []string, lanEnabled bool) ([]string, []string, error) {
		return []string{"10.0.87.0/24"}, []string{""}, nil
	}
	runCommand = func(name string, args ...string) error {
		recordedCmds = append(recordedCmds, append([]string{name}, args...))
		if name == "nft" && len(args) == 2 && args[0] == "-f" {
			data, err := os.ReadFile(args[1])
			if err == nil {
				appliedNFTContent = string(data)
			}
		}
		return nil
	}
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		if name == "nft" && len(args) == 4 && args[0] == "list" && args[1] == "table" && args[2] == "inet" && args[3] == "fw4" {
			return []byte("table inet fw4 {\n  chain srcnat {\n    oifname \"eth0\" masquerade\n  }\n}\n"), nil
		}
		return []byte(""), errors.New("Error: No such chain")
	}

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "proxy", Enabled: true},
		},
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LANEnabled:    true,
			LANInterfaces: []string{"eth1"},
			WANInterface:  "eth0",
			RelayAlias:    "proxy",
			NATDisabled:   false,
		},
	}
	if err := ApplyFirewall(cfg); err != nil {
		t.Fatalf("ApplyFirewall() error = %v", err)
	}
	if strings.Contains(appliedNFTContent, "masquerade") {
		t.Fatalf("expected no masquerade in xray_proxya when fw4 manages NAT, got:\n%s", appliedNFTContent)
	}
	if !strings.Contains(appliedNFTContent, `iifname "eth1" drop`) {
		t.Fatalf("expected forward drop for proxy LAN interface even when fw4 manages NAT, got:\n%s", appliedNFTContent)
	}
	for _, cmd := range recordedCmds {
		joined := strings.Join(cmd, " ")
		if strings.Contains(joined, "oifname eth0 accept") || strings.Contains(joined, "masquerade") {
			t.Fatalf("expected no redundant inet filter WAN accept or masquerade when fw4 manages NAT, got command: %s", joined)
		}
	}
}

func TestBuildNFT_DNSMode(t *testing.T) {
	makeCfg := func(dnsMode string) *config.UserConfig {
		return &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:               "tproxy",
				State:              "proxy",
				LocalEnabled:       true,
				LANEnabled:         true,
				RelayAlias:         "r1",
				LANInterfaces:      []string{"eth1", "guest0"},
				IsolatedInterfaces: []string{"guest0"},
				DNSMode:            dnsMode,
				Rules: []config.GatewayRule{
					{MAC: "52:54:00:83:00:11", Target: "block"},
					{MAC: "52:54:00:83:00:12", Target: "direct"},
					{MAC: "52:54:00:83:00:13", Target: "r2"},
				},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "r1", Enabled: true},
				{Alias: "r2", Enabled: true},
			},
		}
	}
	lanIfaces := []string{"eth1", "guest0"}
	lanCIDRs := []string{"10.0.83.0/24", "10.0.84.0/24"}
	lanIPv6CIDRs := []string{"fd00:83::/64", ""}

	// 1. Regression: unset and explicit "intercept" must produce byte-identical nftables output.
	unsetNFT := buildNFTMulti(makeCfg(""), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	interceptNFT := buildNFTMulti(makeCfg("intercept"), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	if unsetNFT != interceptNFT {
		t.Fatalf("unset and explicit intercept DNSMode diverged:\n--- unset ---\n%s\n--- intercept ---\n%s", unsetNFT, interceptNFT)
	}
	unsetFailClosed := buildFailClosedNFT(makeCfg(""), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	interceptFailClosed := buildFailClosedNFT(makeCfg("intercept"), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	if unsetFailClosed != interceptFailClosed {
		t.Fatalf("unset and explicit intercept fail-closed diverged:\n--- unset ---\n%s\n--- intercept ---\n%s", unsetFailClosed, interceptFailClosed)
	}
	p1 := config.DefaultTProxyPort
	p2 := config.DefaultTProxyPort + 1
	for _, want := range []string{
		`iifname "guest0" meta l4proto { tcp, udp } th dport 53 accept`,
		`iifname != "lo" fib daddr type local meta l4proto != { tcp, udp } return`,
		`iifname != "lo" fib daddr type local th dport != 53 return`,
		fmt.Sprintf(`ether saddr 52:54:00:83:00:12 meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, p1),
		fmt.Sprintf(`ether saddr 52:54:00:83:00:13 meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, p2),
		fmt.Sprintf(`meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, p1),
	} {
		if !strings.Contains(interceptNFT, want) {
			t.Errorf("intercept NFT missing %q:\n%s", want, interceptNFT)
		}
	}

	// 2. "local": gateway-destined :53 returns (left for local resolver e.g. dnsmasq),
	//    while external :53 queries remain hijacked and isolated guest :53 input is still accepted.
	localNFT := buildNFTMulti(makeCfg("local"), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	if !strings.Contains(localNFT, `iifname != "lo" fib daddr type local return`) {
		t.Errorf("local NFT missing blanket local fib return:\n%s", localNFT)
	}
	if strings.Contains(localNFT, `fib daddr type local th dport != 53 return`) {
		t.Errorf("local NFT must not bypass local fib return for :53:\n%s", localNFT)
	}
	for _, want := range []string{
		`iifname "guest0" meta l4proto { tcp, udp } th dport 53 accept`,
		fmt.Sprintf(`ether saddr 52:54:00:83:00:12 meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, p1),
		fmt.Sprintf(`ether saddr 52:54:00:83:00:13 meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, p2),
		fmt.Sprintf(`meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set 1 accept`, p1),
	} {
		if !strings.Contains(localNFT, want) {
			t.Errorf("local NFT missing non-local :53 rule %q:\n%s", want, localNFT)
		}
	}
	localFailClosed := buildFailClosedNFT(makeCfg("local"), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	if !strings.Contains(localFailClosed, `iifname != "lo" fib daddr type local return`) {
		t.Errorf("local fail-closed missing local fib return:\n%s", localFailClosed)
	}
	if !strings.Contains(localFailClosed, `meta l4proto { tcp, udp } th dport 53 drop`) {
		t.Errorf("local fail-closed should still drop non-local :53:\n%s", localFailClosed)
	}

	// 3. "off": no :53 hijacking, no :53 special-case drop/accept rules.
	offNFT := buildNFTMulti(makeCfg("off"), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	if !strings.Contains(offNFT, `iifname != "lo" fib daddr type local return`) {
		t.Errorf("off NFT missing blanket local fib return:\n%s", offNFT)
	}
	for _, forbidden := range []string{
		"th dport 53 tproxy",
		"th dport != 53",
		"th dport 53 return",
		"th dport 53 drop",
		"th dport 53 accept",
	} {
		if strings.Contains(offNFT, forbidden) {
			t.Errorf("off NFT must not contain %q:\n%s", forbidden, offNFT)
		}
	}
	// Ordinary traffic rules for r2 and default relay remain intact.
	if !strings.Contains(offNFT, fmt.Sprintf(`ether saddr 52:54:00:83:00:13 meta l4proto { tcp, udp } tproxy to :%d meta mark set 1 accept`, p2)) {
		t.Errorf("off NFT missing ordinary tproxy rule for r2:\n%s", offNFT)
	}
	offFailClosed := buildFailClosedNFT(makeCfg("off"), lanIfaces, lanCIDRs, lanIPv6CIDRs, "eth0")
	if !strings.Contains(offFailClosed, `iifname != "lo" fib daddr type local return`) {
		t.Errorf("off fail-closed missing local fib return:\n%s", offFailClosed)
	}
	if strings.Contains(offFailClosed, "th dport 53") {
		t.Errorf("off fail-closed must not have :53 special-casing:\n%s", offFailClosed)
	}

	if _, err := exec.LookPath("nft"); err == nil {
		if _, err := exec.LookPath("unshare"); err == nil {
			for name, script := range map[string]string{
				"intercept":         interceptNFT,
				"local":             localNFT,
				"off":               offNFT,
				"local-fail-closed": localFailClosed,
				"off-fail-closed":   offFailClosed,
			} {
				cmd := exec.Command("unshare", "-rn", "nft", "-c", "-f", "-")
				cmd.Stdin = strings.NewReader(script)
				if outBytes, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("nft syntax check failed for %s:\n%s\nErr: %v\nOut: %s", name, script, err, string(outBytes))
				}
			}
		}
	}
}

func TestSyncOpenWrtFW4ForwardRules(t *testing.T) {
	origRun := runCommand
	origCombined := execCommandCombinedOutput
	origFW4Dir := fw4NFTablesDir
	defer func() {
		runCommand = origRun
		execCommandCombinedOutput = origCombined
		fw4NFTablesDir = origFW4Dir
	}()

	tmpDir := t.TempDir()
	fw4NFTablesDir = tmpDir

	var recorded [][]string
	runCommand = func(name string, args ...string) error {
		recorded = append(recorded, append([]string{name}, args...))
		return nil
	}
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		recorded = append(recorded, append([]string{name}, args...))
		return nil, nil
	}

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "proxy",
				Enabled: true,
				Path:    &config.PathConfig{Token: "tok"},
			},
		},
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LANEnabled:    true,
			LANInterfaces: []string{"br-lan"},
			RelayAlias:    "proxy",
		},
	}

	if err := syncOpenWrtFW4ForwardRules(cfg, true, []string{"42"}); err != nil {
		t.Fatalf("syncOpenWrtFW4ForwardRules() error = %v", err)
	}

	var gotInsertIn, gotInsertOut, gotDeleteOld bool
	for _, cmd := range recorded {
		joined := strings.Join(cmd, " ")
		if joined == `nft insert rule inet fw4 forward iifname path-tun accept comment "xray-proxya"` {
			gotInsertIn = true
		}
		if joined == `nft insert rule inet fw4 forward oifname path-tun accept comment "xray-proxya"` {
			gotInsertOut = true
		}
		if joined == `nft delete rule inet fw4 forward handle 42` {
			gotDeleteOld = true
		}
	}
	if !gotInsertIn || !gotInsertOut {
		t.Fatalf("expected iifname/oifname path-tun accept rules inserted into inet fw4 forward, got: %v", recorded)
	}
	if !gotDeleteOld {
		t.Fatalf("expected old handle 42 deleted from inet fw4 forward, got: %v", recorded)
	}

	includePath := fw4ForwardIncludePath()
	data, err := os.ReadFile(includePath)
	if err != nil {
		t.Fatalf("expected fw4 forward include file at %s: %v", includePath, err)
	}
	content := string(data)
	for _, want := range []string{
		`iifname "path-tun" accept comment "xray-proxya"`,
		`oifname "path-tun" accept comment "xray-proxya"`,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("fw4 include missing %q:\n%s", want, content)
		}
	}

	// Disabling PathLink should clean up both live handles and the include file.
	recorded = nil
	cfg.CustomOutbounds[0].Path = nil
	if err := syncOpenWrtFW4ForwardRules(cfg, true, []string{"99"}); err != nil {
		t.Fatalf("syncOpenWrtFW4ForwardRules(disabled) error = %v", err)
	}
	if _, err := os.Stat(includePath); !os.IsNotExist(err) {
		t.Fatalf("expected fw4 include file removed when tunnel disabled, stat err = %v", err)
	}
	foundDel99 := false
	for _, cmd := range recorded {
		if strings.Join(cmd, " ") == `nft delete rule inet fw4 forward handle 99` {
			foundDel99 = true
		}
	}
	if !foundDel99 {
		t.Fatalf("expected old handle 99 deleted when tunnel disabled, got: %v", recorded)
	}
}
