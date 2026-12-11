package config

import (
	"strings"
	"testing"
)

func TestCustomOutboundProxyHelpers(t *testing.T) {
	tests := []struct {
		name           string
		co             CustomOutbound
		wantSocks      bool
		wantHttp       bool
		wantLocal      bool
		wantStatus     string
		wantListenAddr string
	}{
		{
			name:           "off",
			co:             CustomOutbound{Alias: "r0"},
			wantSocks:      false,
			wantHttp:       false,
			wantLocal:      false,
			wantStatus:     "OFF",
			wantListenAddr: "127.0.0.1",
		},
		{
			name:           "socks-only",
			co:             CustomOutbound{Alias: "r1", InternalProxyPort: 10808},
			wantSocks:      true,
			wantHttp:       false,
			wantLocal:      true,
			wantStatus:     "SOCKS",
			wantListenAddr: "127.0.0.1",
		},
		{
			name:           "http-only",
			co:             CustomOutbound{Alias: "r2", InternalHttpPort: 18080, InternalListenAddr: " 0.0.0.0 "},
			wantSocks:      false,
			wantHttp:       true,
			wantLocal:      true,
			wantStatus:     "HTTP",
			wantListenAddr: "0.0.0.0",
		},
		{
			name:           "both",
			co:             CustomOutbound{Alias: "r3", InternalProxyPort: 10808, InternalHttpPort: 18080, InternalListenAddr: "192.168.1.2"},
			wantSocks:      true,
			wantHttp:       true,
			wantLocal:      true,
			wantStatus:     "BOTH",
			wantListenAddr: "192.168.1.2",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.co.HasSocksProxy(); got != tc.wantSocks {
				t.Errorf("HasSocksProxy() = %v, want %v", got, tc.wantSocks)
			}
			if got := tc.co.HasHttpProxy(); got != tc.wantHttp {
				t.Errorf("HasHttpProxy() = %v, want %v", got, tc.wantHttp)
			}
			if got := tc.co.HasLocalProxy(); got != tc.wantLocal {
				t.Errorf("HasLocalProxy() = %v, want %v", got, tc.wantLocal)
			}
			if got := tc.co.ProxyProtocolStatus(); got != tc.wantStatus {
				t.Errorf("ProxyProtocolStatus() = %q, want %q", got, tc.wantStatus)
			}
			if got := tc.co.EffectiveListenAddr(); got != tc.wantListenAddr {
				t.Errorf("EffectiveListenAddr() = %q, want %q", got, tc.wantListenAddr)
			}
		})
	}
}

func TestCheckProxyPortConflict(t *testing.T) {
	cfg := &UserConfig{
		APIInbound:   10085,
		TestInbound:  10086,
		SkinPort:     10087,
		SubPort:      8443,
		GuestSubPort: 8444,
		AdminSub:     AdminSubConfig{Port: 8445},
		SubscriptionInstances: map[string]AdminSubConfig{
			"alt": {Port: 8446},
		},
		Presets: []ModeInfo{
			{Mode: ModeVLESSReality, Enabled: true, Port: 443},
			{Mode: ModeVMessWS, Enabled: false, Port: 8080},
		},
		CustomOutbounds: []CustomOutbound{
			{
				Alias:              "socks-only",
				Enabled:            true,
				InternalProxyPort:  10808,
				InternalHttpPort:   0,
				InternalListenAddr: "127.0.0.1",
			},
			{
				Alias:              "http-only",
				Enabled:            true,
				InternalProxyPort:  0,
				InternalHttpPort:   18080,
				InternalListenAddr: "127.0.0.1",
			},
		},
	}

	// Both disabled: no conflict
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 0, 0); err != nil {
		t.Fatalf("expected no error when both ports disabled, got %v", err)
	}

	// Same port when both enabled
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 12000, 12000); err == nil {
		t.Fatalf("expected error when socksPort == httpPort and both > 0")
	}

	// Out of range
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 70000, 0); err == nil {
		t.Fatalf("expected error for out-of-range SOCKS port")
	}
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 0, 70000); err == nil {
		t.Fatalf("expected error for out-of-range HTTP port")
	}

	// No socks+1 fallback: 10809 must be free even though socks-only uses 10808
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 10809, 0); err != nil {
		t.Fatalf("expected 10809 to be free (no socks+1 fallback), got %v", err)
	}
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 0, 10809); err != nil {
		t.Fatalf("expected HTTP 10809 to be free (no socks+1 fallback), got %v", err)
	}

	// Conflict with existing SOCKS-only relay
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 0, 10808); err == nil || !strings.Contains(err.Error(), "socks-only") {
		t.Fatalf("expected conflict with socks-only relay, got %v", err)
	}

	// Conflict with existing HTTP-only relay
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 18080, 0); err == nil || !strings.Contains(err.Error(), "http-only") {
		t.Fatalf("expected conflict with http-only relay, got %v", err)
	}

	// Non-overlapping listen addresses do not conflict
	if err := CheckProxyPortConflict(cfg, "new", "192.168.1.50", 10808, 18080); err != nil {
		t.Fatalf("expected no conflict on non-overlapping listen IP, got %v", err)
	}

	// Self alias does not conflict with itself
	if err := CheckProxyPortConflict(cfg, "http-only", "127.0.0.1", 0, 18080); err != nil {
		t.Fatalf("expected no self-conflict for http-only, got %v", err)
	}

	// Disabled preset port is allowed; enabled preset port conflicts
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 0, 8080); err != nil {
		t.Fatalf("expected disabled preset port 8080 to be allowed, got %v", err)
	}
	if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 0, 443); err == nil {
		t.Fatalf("expected conflict with enabled preset port 443")
	}

	// Subscriptions, API, Test, Skin conflicts for single-protocol HTTP-only
	for _, port := range []int{8443, 8444, 8445, 8446, 10085, 10086, 10087} {
		if err := CheckProxyPortConflict(cfg, "new", "127.0.0.1", 0, port); err == nil {
			t.Errorf("expected HTTP port %d to conflict with configured service", port)
		}
	}
}

func TestValidateGatewayPortsSingleProtocolProxy(t *testing.T) {
	// SOCKS-only at 53904 must NOT claim 53905 (no socks+1 fallback), so TProxy base 53905 is valid.
	cfgSocksOnly := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			Mode:       "tproxy",
			TProxyPort: 53905,
		},
		CustomOutbounds: []CustomOutbound{
			{
				Alias:             "r-socks",
				Enabled:           true,
				InternalProxyPort: 53904,
				InternalHttpPort:  0,
			},
		},
	}
	if err := ValidateGatewayPorts(cfgSocksOnly); err != nil {
		t.Fatalf("expected no conflict for SOCKS-only relay at 53904 with TProxy at 53905, got %v", err)
	}

	// HTTP-only at 53905 MUST claim 53905 and conflict with TProxy base 53905.
	cfgHttpOnly := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			Mode:       "tproxy",
			TProxyPort: 53905,
		},
		CustomOutbounds: []CustomOutbound{
			{
				Alias:             "r-http",
				Enabled:           true,
				InternalProxyPort: 0,
				InternalHttpPort:  53905,
			},
		},
	}
	if err := ValidateGatewayPorts(cfgHttpOnly); err == nil {
		t.Fatalf("expected conflict for HTTP-only relay at 53905 with TProxy at 53905")
	}
}

func TestCollectNonTProxyConfiguredPortsSingleProtocol(t *testing.T) {
	cfg := &UserConfig{
		CustomOutbounds: []CustomOutbound{
			{Alias: "socks-only", InternalProxyPort: 10808, InternalHttpPort: 0},
			{Alias: "http-only", InternalProxyPort: 0, InternalHttpPort: 18080},
			{Alias: "both", InternalProxyPort: 20808, InternalHttpPort: 28080},
		},
	}
	used := CollectNonTProxyConfiguredPorts(cfg)
	if !used[10808] {
		t.Errorf("expected SOCKS port 10808 to be collected")
	}
	if used[10809] {
		t.Errorf("expected port 10809 NOT to be collected (no socks+1 fallback)")
	}
	if !used[18080] {
		t.Errorf("expected HTTP-only port 18080 to be collected")
	}
	if !used[20808] || !used[28080] {
		t.Errorf("expected both ports 20808 and 28080 to be collected")
	}
}

func TestDiffUserConfigSingleProtocolProxy(t *testing.T) {
	t.Run("enable socks-only does not report phantom http port", func(t *testing.T) {
		active := &UserConfig{
			CustomOutbounds: []CustomOutbound{{Alias: "hk", Enabled: true}},
		}
		staging := &UserConfig{
			CustomOutbounds: []CustomOutbound{{Alias: "hk", Enabled: true, InternalProxyPort: 10808}},
		}
		diff := strings.Join(DiffUserConfig(active, staging), "\n")
		if !strings.Contains(diff, "Local SOCKS Port 0 -> 10808") {
			t.Errorf("expected SOCKS port diff, got:\n%s", diff)
		}
		if strings.Contains(diff, "Local HTTP Port") {
			t.Errorf("unexpected HTTP port diff for SOCKS-only relay:\n%s", diff)
		}
		if !strings.Contains(diff, `Local Listen "" -> "127.0.0.1"`) {
			t.Errorf("expected default listen diff, got:\n%s", diff)
		}
	})

	t.Run("enable http-only reports http port and default listen", func(t *testing.T) {
		active := &UserConfig{
			CustomOutbounds: []CustomOutbound{{Alias: "hk", Enabled: true}},
		}
		staging := &UserConfig{
			CustomOutbounds: []CustomOutbound{{Alias: "hk", Enabled: true, InternalHttpPort: 18080}},
		}
		diff := strings.Join(DiffUserConfig(active, staging), "\n")
		if !strings.Contains(diff, "Local HTTP Port 0 -> 18080") {
			t.Errorf("expected HTTP port diff, got:\n%s", diff)
		}
		if strings.Contains(diff, "Local SOCKS Port") {
			t.Errorf("unexpected SOCKS port diff for HTTP-only relay:\n%s", diff)
		}
		if !strings.Contains(diff, `Local Listen "" -> "127.0.0.1"`) {
			t.Errorf("expected default listen diff, got:\n%s", diff)
		}
	})

	t.Run("disable socks while keeping http keeps listen address", func(t *testing.T) {
		active := &UserConfig{
			CustomOutbounds: []CustomOutbound{{Alias: "hk", Enabled: true, InternalProxyPort: 10808, InternalHttpPort: 18080}},
		}
		staging := &UserConfig{
			CustomOutbounds: []CustomOutbound{{Alias: "hk", Enabled: true, InternalProxyPort: 0, InternalHttpPort: 18080}},
		}
		diff := strings.Join(DiffUserConfig(active, staging), "\n")
		if !strings.Contains(diff, "Local SOCKS Port 10808 -> 0") {
			t.Errorf("expected SOCKS port disable diff, got:\n%s", diff)
		}
		if strings.Contains(diff, "Local Listen") {
			t.Errorf("unexpected Local Listen diff when HTTP stays enabled:\n%s", diff)
		}
	})
}
