package gateway

import (
	"fmt"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestBuildNFT_ReloadDrainOrderingAndDualPortGuard(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk", Enabled: true},
			{Alias: "jp", Enabled: true},
		},
		Gateway: config.GatewayConfig{
			Mode:          "tproxy",
			State:         "proxy",
			LocalEnabled:  true,
			LANEnabled:    true,
			LANInterfaces: []string{"eth1"},
			WANInterface:  "eth0",
			RelayAlias:    "hk",
			TProxyPort:    53905,
			ReloadDrain:   300,
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:99", Target: "block"},
				{MAC: "52:54:00:83:00:11", Target: "jp"},
			},
		},
	}

	// Simulate active on Slot B (53969, 53970) while Slot A (53905, 53906) is draining.
	out := buildNFTMultiWithRuntimeOptions(cfg, []string{"eth1"}, []string{"10.0.83.0/24"}, nil, "eth0", nftRuntimeOptions{
		tproxyBasePort: 53969,
		drainingPorts:  []int{53905, 53906},
	})

	// 1. Input chain port guard must protect BOTH active (Slot B) and draining (Slot A) ports.
	wantGuard := "meta mark != 1 meta l4proto { tcp, udp } th dport { 53905, 53906, 53969, 53970 } drop"
	if !strings.Contains(out, wantGuard) {
		t.Fatalf("missing dual-slot input port guard %q in:\n%s", wantGuard, out)
	}

	// 2. Local loopback socket transparent rule must appear BEFORE local tproxy redirect.
	loTransparent := `iifname "lo" meta mark 1 meta l4proto tcp socket transparent 1 meta mark set 1 accept`
	loTProxy := `iifname "lo" meta mark 1 meta l4proto { tcp, udp } tproxy to :53969 meta mark set 1 accept`
	loTransIdx := strings.Index(out, loTransparent)
	loTProxyIdx := strings.Index(out, loTProxy)
	if loTransIdx < 0 || loTProxyIdx < 0 || loTransIdx > loTProxyIdx {
		t.Fatalf("expected lo socket transparent rule before lo tproxy rule (trans=%d, tproxy=%d):\n%s", loTransIdx, loTProxyIdx, out)
	}

	// 3. In prerouting chain, jump block_guard MUST appear BEFORE LAN socket transparent 1!
	preStart := strings.Index(out, "chain prerouting {")
	if preStart < 0 {
		t.Fatalf("missing prerouting chain")
	}
	pre := out[preStart:]
	blockIdx := strings.Index(pre, "jump block_guard")
	lanTrans := "\n        meta l4proto tcp socket transparent 1 meta mark set 1 accept\n"
	lanTransIdx := strings.Index(pre, lanTrans)
	if blockIdx < 0 || lanTransIdx < 0 {
		t.Fatalf("missing block_guard (%d) or lan socket transparent (%d) in prerouting:\n%s", blockIdx, lanTransIdx, pre)
	}
	if blockIdx > lanTransIdx {
		t.Fatalf("block_guard (%d) MUST precede socket transparent 1 (%d) so newly blocked devices are cut immediately:\n%s", blockIdx, lanTransIdx, pre)
	}

	// 4. New connections must target Slot B ports (53969 / 53970), not Slot A.
	if !strings.Contains(pre, "tproxy to :53969 meta mark set 1 accept") {
		t.Fatalf("expected new default TProxy traffic to target Slot B 53969:\n%s", pre)
	}
	if !strings.Contains(pre, "tproxy to :53970 meta mark set 1 accept") {
		t.Fatalf("expected new rule TProxy traffic to target Slot B 53970:\n%s", pre)
	}
}

func TestVerify_RespectsRuntimeSlotB(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)

	origListening := isTProxyPortListeningFn
	origForwarding := isIPv4ForwardingEnabledFn
	origExecRun := execCommandRun
	origExecCombined := execCommandCombinedOutput
	origCollectLAN := collectLANCIDRsFn
	defer func() {
		isTProxyPortListeningFn = origListening
		isIPv4ForwardingEnabledFn = origForwarding
		execCommandRun = origExecRun
		execCommandCombinedOutput = origExecCombined
		collectLANCIDRsFn = origCollectLAN
	}()

	// Persist Slot B active base port 53969.
	if err := config.SaveTProxyRuntimeState(&config.TProxyRuntimeState{
		ActiveBasePort: 53969,
		ActivePorts:    []int{53969},
	}); err != nil {
		t.Fatalf("SaveTProxyRuntimeState: %v", err)
	}

	// Only Slot B (53969) is listening; Slot A (53905) is NOT listening.
	isTProxyPortListeningFn = func(port int) bool {
		return port == 53969
	}
	isIPv4ForwardingEnabledFn = func() bool { return true }
	execCommandRun = func(name string, args ...string) error { return nil }
	execCommandCombinedOutput = func(name string, args ...string) ([]byte, error) {
		return []byte(""), nil
	}
	collectLANCIDRsFn = func([]string, bool) ([]string, []string, error) { return nil, nil, nil }

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk", Enabled: true},
		},
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			State:        "proxy",
			LocalEnabled: true,
			RelayAlias:   "hk",
			TProxyPort:   53905,
			ReloadDrain:  300,
		},
	}

	problems := Verify(cfg)
	for _, p := range problems {
		if strings.Contains(p, "tproxy port") {
			t.Fatalf("Verify spuriously failed TProxy port check on Slot B: %v (all: %v)", p, problems)
		}
	}

	// Now verify that if Slot B is NOT listening, Verify reports Slot B port 53969.
	isTProxyPortListeningFn = func(int) bool { return false }
	problemsDown := Verify(cfg)
	found := false
	for _, p := range problemsDown {
		if strings.Contains(p, fmt.Sprintf("tproxy port %d is not listening", 53969)) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected Verify to report Slot B port 53969 not listening, got: %v", problemsDown)
	}
}
