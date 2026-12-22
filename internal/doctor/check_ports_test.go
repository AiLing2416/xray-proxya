package doctor

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func allocateFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestCheckPortConflictsSingleProtocolRelays(t *testing.T) {
	socksPort := allocateFreeTCPPort(t)
	httpPort := allocateFreeTCPPort(t)
	bothSocks := allocateFreeTCPPort(t)
	bothHttp := allocateFreeTCPPort(t)
	disabledPort := allocateFreeTCPPort(t)

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:             "relay-socks",
				Enabled:           true,
				InternalProxyPort: socksPort,
				InternalHttpPort:  0,
			},
			{
				Alias:             "relay-http",
				Enabled:           true,
				InternalProxyPort: 0,
				InternalHttpPort:  httpPort,
			},
			{
				Alias:             "relay-both",
				Enabled:           true,
				InternalProxyPort: bothSocks,
				InternalHttpPort:  bothHttp,
			},
			{
				Alias:             "relay-disabled",
				Enabled:           false,
				InternalProxyPort: disabledPort,
			},
		},
	}

	results := CheckPortConflicts(context.Background(), cfg)
	names := make(map[string]Status, len(results))
	for _, r := range results {
		names[r.Name] = r.Status
	}

	wantNames := []string{
		fmt.Sprintf("Relay Port (relay-socks) (%d)", socksPort),
		fmt.Sprintf("Relay HTTP Port (relay-http) (%d)", httpPort),
		fmt.Sprintf("Relay Port (relay-both) (%d)", bothSocks),
		fmt.Sprintf("Relay HTTP Port (relay-both) (%d)", bothHttp),
	}
	for _, wn := range wantNames {
		if _, ok := names[wn]; !ok {
			t.Errorf("expected port check %q in results, got %v", wn, names)
		}
	}

	for name := range names {
		if strings.Contains(name, "relay-socks") && strings.Contains(name, "HTTP") {
			t.Errorf("unexpected HTTP port check for SOCKS-only relay: %q", name)
		}
		if strings.Contains(name, "relay-http") && !strings.Contains(name, "HTTP") {
			t.Errorf("unexpected SOCKS port check for HTTP-only relay: %q", name)
		}
		if strings.Contains(name, "relay-disabled") {
			t.Errorf("unexpected port check for disabled relay: %q", name)
		}
	}
}

func TestCheckPortConflictsPresetMultiListenAndUnavailableIP(t *testing.T) {
	freePort := allocateFreeTCPPort(t)
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    freePort,
				Listen:  "127.0.0.1,127.0.0.2",
			},
			{
				Mode:    config.ModeVMessWS,
				Enabled: true,
				Port:    freePort,
				Listen:  "198.51.100.254", // RFC 5737 TEST-NET-2, not assigned locally
			},
		},
	}

	results := CheckPortConflicts(context.Background(), cfg)
	byName := make(map[string]CheckResult, len(results))
	for _, r := range results {
		byName[r.Name] = r
	}

	for _, wantName := range []string{
		fmt.Sprintf("Preset Port (vless-vision-reality-tcp) (127.0.0.1:%d)", freePort),
		fmt.Sprintf("Preset Port (vless-vision-reality-tcp) (127.0.0.2:%d)", freePort),
	} {
		res, ok := byName[wantName]
		if !ok {
			t.Fatalf("missing expected multi-listen check %q in %v", wantName, byName)
		}
		if res.Status != StatusPass {
			t.Errorf("check %q status = %v (detail: %s), want PASS", wantName, res.Status, res.Detail)
		}
	}

	unavailName := fmt.Sprintf("Preset Port (vmess-ws) (198.51.100.254:%d)", freePort)
	res, ok := byName[unavailName]
	if !ok {
		t.Fatalf("missing expected unavailable IP check %q in %v", unavailName, byName)
	}
	if res.Status != StatusFail || !strings.Contains(res.Detail, "not assigned to any local interface") {
		t.Fatalf("check %q = (%v, %q), want FAIL with local interface message", unavailName, res.Status, res.Detail)
	}
}
