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
