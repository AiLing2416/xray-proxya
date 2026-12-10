package config

import (
	"strings"
	"testing"
)

func TestNormalizeFailoverMode(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"passive", FailoverModePassive},
		{"PASSIVE", FailoverModePassive},
		{"  on ", FailoverModePassive},
		{"auto", FailoverModePassive},
		{"AUTO", FailoverModePassive},
		{"off", FailoverModeOff},
		{"OFF", FailoverModeOff},
		{"none", FailoverModeOff},
		{"disabled", FailoverModeOff},
	}
	for _, tc := range valid {
		got, err := NormalizeFailoverMode(tc.in)
		if err != nil {
			t.Errorf("NormalizeFailoverMode(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeFailoverMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{"", "active", "always", "true", "false"} {
		if got, err := NormalizeFailoverMode(bad); err == nil {
			t.Errorf("NormalizeFailoverMode(%q) = %q, want error", bad, got)
		}
	}
}

func TestEffectiveFailoverMode(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", FailoverModePassive},
		{"passive", FailoverModePassive},
		{"on", FailoverModePassive},
		{"auto", FailoverModePassive},
		{"off", FailoverModeOff},
		{"none", FailoverModeOff},
		{"disabled", FailoverModeOff},
	}
	for _, tc := range cases {
		gw := GatewayConfig{FailoverMode: tc.raw}
		if got := gw.EffectiveFailoverMode(); got != tc.want {
			t.Errorf("GatewayConfig{FailoverMode:%q}.EffectiveFailoverMode() = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestNormalizeFailoverProbeURL(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{`""`, ""},
		{`''`, ""},
		{"off", ""},
		{"OFF", ""},
		{"none", ""},
		{"disabled", ""},
		{"https://www.gstatic.com/generate_204", "https://www.gstatic.com/generate_204"},
		{"http://10.0.82.1:18080/ip/plain", "http://10.0.82.1:18080/ip/plain"},
		{"http://[fd00:82::1]:18080/ip/plain", "http://[fd00:82::1]:18080/ip/plain"},
		{`"https://cp.cloudflare.com/generate_204"`, "https://cp.cloudflare.com/generate_204"},
		{"HTTPS://example.com/204", "https://example.com/204"},
		{"http://connectivitycheck.gstatic.com", "http://connectivitycheck.gstatic.com"},
	}
	for _, tc := range valid {
		got, err := NormalizeFailoverProbeURL(tc.in)
		if err != nil {
			t.Errorf("NormalizeFailoverProbeURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeFailoverProbeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"ftp://example.com/204",
		"socks5://127.0.0.1:1080",
		"example.com/204",
		"https://",
		"http:///generate_204",
		"http://10.0.82.1:0/ip",
		"http://10.0.82.1:99999/ip",
		"http://10.0.82.1:abc/ip",
		"https://example.com/a b",
		"https://example.com/\n204",
	}
	for _, bad := range invalid {
		if got, err := NormalizeFailoverProbeURL(bad); err == nil {
			t.Errorf("NormalizeFailoverProbeURL(%q) = %q, want error", bad, got)
		}
	}
}

func TestEffectiveFailoverProbeURL(t *testing.T) {
	if got := (GatewayConfig{}).EffectiveFailoverProbeURL(); got != DefaultFailoverProbeURL {
		t.Fatalf("empty EffectiveFailoverProbeURL = %q, want %q", got, DefaultFailoverProbeURL)
	}
	gw := GatewayConfig{FailoverProbeURL: "http://10.0.82.1:18080/ip/plain"}
	if got := gw.EffectiveFailoverProbeURL(); got != "http://10.0.82.1:18080/ip/plain" {
		t.Fatalf("custom EffectiveFailoverProbeURL = %q, want http://10.0.82.1:18080/ip/plain", got)
	}
}

func TestValidateGatewayFailover(t *testing.T) {
	okCfg := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			FailoverMode:     "off",
			FailoverProbeURL: "http://10.0.82.1:18080/ip/plain",
		},
	}
	if err := ValidateGatewayRuleTargets(okCfg); err != nil {
		t.Fatalf("valid failover config rejected: %v", err)
	}

	badMode := &UserConfig{
		Role:    RoleGateway,
		Gateway: GatewayConfig{FailoverMode: "active"},
	}
	if err := ValidateGatewayRuleTargets(badMode); err == nil {
		t.Fatalf("expected error for invalid failover mode")
	}

	badURL := &UserConfig{
		Role:    RoleGateway,
		Gateway: GatewayConfig{FailoverProbeURL: "ftp://example.com/204"},
	}
	if err := ValidateGatewayRuleTargets(badURL); err == nil {
		t.Fatalf("expected error for invalid failover probe url")
	}
}

func TestDiffUserConfigGatewayFailover(t *testing.T) {
	// Default empty vs explicit passive / default URL should produce no diff.
	a := &UserConfig{Role: RoleGateway}
	b := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			FailoverMode:     FailoverModePassive,
			FailoverProbeURL: DefaultFailoverProbeURL,
		},
	}
	if diffs := DiffUserConfig(a, b); len(diffs) != 0 {
		t.Fatalf("expected no diffs for equivalent defaults, got: %v", diffs)
	}

	// Non-default changes should appear clearly.
	c := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			FailoverMode:     FailoverModeOff,
			FailoverProbeURL: "http://10.0.82.1:18080/ip/plain",
		},
	}
	joined := strings.Join(DiffUserConfig(a, c), "\n")
	if !strings.Contains(joined, "Failover Mode: passive -> off") {
		t.Errorf("expected Failover Mode diff, got:\n%s", joined)
	}
	if !strings.Contains(joined, "Failover Probe URL: "+DefaultFailoverProbeURL+" -> http://10.0.82.1:18080/ip/plain") {
		t.Errorf("expected Failover Probe URL diff, got:\n%s", joined)
	}
}
