package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayfailover"

	"github.com/spf13/pflag"
)

func TestGatewayStatusFailoverJSONAndHuman(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway: config.GatewayConfig{
			Mode:             "tproxy",
			LocalEnabled:     true,
			RelayAlias:       "vless-main",
			UDPRelay:         "hy2-udp",
			State:            "proxy",
			FailoverMode:     config.FailoverModePassive,
			FailoverProbeURL: "http://10.0.82.1:18080/ip/plain",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "vless-main", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "hy2-udp", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("save active config: %v", err)
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("save staging config: %v", err)
	}

	since := time.Date(2026, 12, 10, 12, 30, 0, 0, time.UTC)
	liveSnap := gatewayfailover.Snapshot{
		PID:       0, // accepted as live in unit tests
		Running:   true,
		Mode:      config.FailoverModePassive,
		ProbeURL:  "http://10.0.82.1:18080/ip/plain",
		UpdatedAt: since,
		Balancers: []gatewayfailover.BalancerStatus{
			{
				BalancerTag:      "balancer-hy2-udp-fallback-vless-main",
				OverrideAlias:    "hy2-udp",
				OverrideOutbound: "outbound-hy2-udp",
				FallbackTarget:   "vless-main",
				FallbackOutbound: "outbound-vless-main",
				Protocol:         "udp",
				State:            gatewayfailover.StateFallback,
				CurrentTarget:    "vless-main",
				CurrentOutbound:  "outbound-vless-main",
				Since:            since,
				Reason:           "connection refused",
			},
		},
	}
	if err := gatewayfailover.WriteSnapshot(gatewayfailover.DefaultStatePath(), liveSnap); err != nil {
		t.Fatalf("WriteSnapshot failed: %v", err)
	}
	defer func() { _ = os.Remove(gatewayfailover.DefaultStatePath()) }()

	// 1. Verify --json output
	gatewayStatusCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	_ = gatewayStatusCmd.Flags().Set("json", "true")
	defer func() { _ = gatewayStatusCmd.Flags().Set("json", "false") }()

	var jsonBuf bytes.Buffer
	gatewayStatusCmd.SetOut(&jsonBuf)
	defer gatewayStatusCmd.SetOut(nil)
	if err := gatewayStatusCmd.RunE(gatewayStatusCmd, nil); err != nil {
		t.Fatalf("gateway status --json failed: %v", err)
	}
	jsonOut := jsonBuf.String()

	var parsed GatewayStatusJSON
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("unmarshal JSON: %v\noutput:\n%s", err, jsonOut)
	}
	if parsed.Active == nil || parsed.Active.FailoverMode != "passive" || parsed.Active.FailoverProbeURL != "http://10.0.82.1:18080/ip/plain" {
		t.Fatalf("unexpected active failover config JSON: %+v", parsed.Active)
	}
	if parsed.Runtime.Failover == nil || !parsed.Runtime.Failover.Running || len(parsed.Runtime.Failover.Balancers) != 1 {
		t.Fatalf("unexpected runtime failover JSON: %+v", parsed.Runtime.Failover)
	}
	b := parsed.Runtime.Failover.Balancers[0]
	if b.State != gatewayfailover.StateFallback || b.CurrentTarget != "vless-main" || b.Reason != "connection refused" {
		t.Fatalf("unexpected balancer status JSON: %+v", b)
	}

	// 2. Verify human-readable output (rule-centric view with live failover mapping, no TProxy port, no Failover Balancers dump)
	_ = gatewayStatusCmd.Flags().Set("json", "false")
	var humanBuf bytes.Buffer
	gatewayStatusCmd.SetOut(&humanBuf)
	if err := gatewayStatusCmd.RunE(gatewayStatusCmd, nil); err != nil {
		t.Fatalf("gateway status human failed: %v", err)
	}
	humanOut := humanBuf.String()

	if strings.Contains(humanOut, "Failover Balancers") || strings.Contains(humanOut, "TProxy Port") {
		t.Fatalf("legacy sections must not appear in redesigned output:\n%s", humanOut)
	}
	for _, want := range []string{
		"▸ Gateway Overview",
		"1 fallback",
		"▸ Routing Rules",
		"vless-main (udp: hy2-udp)",
		"→ vless-main (udp)",
		"▲ fallback",
	} {
		if !strings.Contains(humanOut, want) {
			t.Errorf("expected %q in redesigned output:\n%s", want, humanOut)
		}
	}
	if strings.Contains(humanOut, "->") || strings.Contains(humanOut, "\x1b[") {
		t.Errorf("output must not contain ASCII '->' or raw ANSI escapes in non-TTY:\n%s", humanOut)
	}

	// 3. Verify active state rendering when recovered
	liveSnap.Balancers[0].State = gatewayfailover.StateActive
	liveSnap.Balancers[0].CurrentTarget = "hy2-udp"
	liveSnap.Balancers[0].Since = time.Time{}
	liveSnap.Balancers[0].Reason = ""
	if err := gatewayfailover.WriteSnapshot(gatewayfailover.DefaultStatePath(), liveSnap); err != nil {
		t.Fatalf("WriteSnapshot active failed: %v", err)
	}
	var activeBuf bytes.Buffer
	gatewayStatusCmd.SetOut(&activeBuf)
	if err := gatewayStatusCmd.RunE(gatewayStatusCmd, nil); err != nil {
		t.Fatalf("gateway status active human failed: %v", err)
	}
	activeOut := activeBuf.String()
	if !strings.Contains(activeOut, "● all healthy") || !strings.Contains(activeOut, "● active") || !strings.Contains(activeOut, "vless-main (udp: hy2-udp)") {
		t.Errorf("expected active rule output, got:\n%s", activeOut)
	}
}
