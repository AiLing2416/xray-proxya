package config

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestBackfillMigratesEnabledLegacyGatewayPathToSelectedRelay(t *testing.T) {
	var cfg UserConfig
	data := []byte(`{
  "role": "gateway",
  "gateway": {"relay_alias": "remote", "state": "proxy"},
  "custom_outbounds": [{"alias": "remote", "enabled": true, "config": {}}],
  "path": {"enabled": true, "listen": "127.0.0.1:2828", "token": "legacy-token", "idle_seconds": 20}
}`)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	changes := cfg.BackfillDefaults()
	if cfg.CustomOutbounds[0].Path == nil || cfg.CustomOutbounds[0].Path.Token != "legacy-token" || cfg.CustomOutbounds[0].Path.Listen != "127.0.0.1:2828" {
		t.Fatalf("legacy PathLink was not assigned to selected relay: %#v", cfg.CustomOutbounds[0].Path)
	}
	if cfg.Path.Token != "" {
		t.Fatalf("legacy global gateway PathLink remained populated: %#v", cfg.Path)
	}
	if len(changes) == 0 {
		t.Fatal("expected migration change")
	}
}

func TestBackfillDoesNotMigrateDisabledLegacyGatewayPath(t *testing.T) {
	var cfg UserConfig
	data := []byte(`{
  "role": "gateway",
  "gateway": {"relay_alias": "remote", "state": "proxy"},
  "custom_outbounds": [{"alias": "remote", "enabled": true, "config": {}}],
  "path": {"enabled": false, "token": "legacy-token"}
}`)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.BackfillDefaults()
	if cfg.CustomOutbounds[0].Path != nil {
		t.Fatalf("disabled legacy PathLink must not create relay credentials: %#v", cfg.CustomOutbounds[0].Path)
	}
}

func TestBackfillDefaultsPopulatesMissingFields(t *testing.T) {
	cfg := &UserConfig{
		CustomOutbounds: []CustomOutbound{
			{
				Alias:       "relay-a",
				DNSStrategy: "useipv4",
				DNSServers:  []string{" 1.1.1.1 ", "1.1.1.1", ""},
			},
		},
		Guests: []GuestConfig{
			{Alias: "guest-a", ResetDay: 0},
		},
	}

	changes := cfg.BackfillDefaults()
	if len(changes) == 0 {
		t.Fatalf("BackfillDefaults() returned no changes")
	}
	if cfg.Role != RoleServer {
		t.Fatalf("Role = %q, want %q", cfg.Role, RoleServer)
	}
	if cfg.UUID == "" {
		t.Fatalf("UUID was not generated")
	}
	if cfg.CustomOutbounds[0].UserUUID == "" {
		t.Fatalf("Custom outbound user UUID was not generated")
	}
	if cfg.CustomOutbounds[0].AllowPrivateTargets {
		t.Fatal("AllowPrivateTargets = true, want safe default false")
	}
	if cfg.CustomOutbounds[0].DNSStrategy != "UseIPv4" {
		t.Fatalf("DNSStrategy = %q, want UseIPv4", cfg.CustomOutbounds[0].DNSStrategy)
	}
	if len(cfg.CustomOutbounds[0].DNSServers) != 1 || cfg.CustomOutbounds[0].DNSServers[0] != "1.1.1.1" {
		t.Fatalf("DNSServers = %v, want [1.1.1.1]", cfg.CustomOutbounds[0].DNSServers)
	}
	if cfg.Guests[0].UUID == "" {
		t.Fatalf("Guest UUID was not generated")
	}
	if cfg.Guests[0].DisabledReason != GuestDisabledQuotaZero {
		t.Fatalf("DisabledReason = %q, want %q", cfg.Guests[0].DisabledReason, GuestDisabledQuotaZero)
	}
	if cfg.Guests[0].ResetDay != 1 {
		t.Fatalf("ResetDay = %d, want 1", cfg.Guests[0].ResetDay)
	}
	if cfg.CustomOutbounds[0].Config == nil {
		t.Fatalf("Custom outbound config was not initialized")
	}
	if len(cfg.Presets) != len(PresetOrder) {
		t.Fatalf("len(Presets) = %d, want %d", len(cfg.Presets), len(PresetOrder))
	}
}

func TestBackfillDefaultsGatewayMode(t *testing.T) {
	cfg := &UserConfig{
		Role:    RoleGateway,
		Gateway: GatewayConfig{},
	}

	cfg.BackfillDefaults()

	if cfg.Gateway.Mode != "tproxy" {
		t.Fatalf("Gateway.Mode = %q, want tproxy", cfg.Gateway.Mode)
	}
	if cfg.Gateway.TProxyPort != DefaultTProxyPort {
		t.Fatalf("Gateway.TProxyPort = %d, want %d", cfg.Gateway.TProxyPort, DefaultTProxyPort)
	}
	if cfg.Gateway.EffectiveTProxyPort() != DefaultTProxyPort {
		t.Fatalf("EffectiveTProxyPort() = %d, want %d", cfg.Gateway.EffectiveTProxyPort(), DefaultTProxyPort)
	}
	if len(cfg.Presets) != 0 {
		t.Fatalf("gateway config should not auto-expand active modes; got %d", len(cfg.Presets))
	}
}

func TestBackfillDefaultsGatewayPreservesTunMode(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			Mode: "tun",
		},
	}

	cfg.BackfillDefaults()

	if cfg.Gateway.Mode != "tun" {
		t.Fatalf("Gateway.Mode = %q, want tun", cfg.Gateway.Mode)
	}
	if !cfg.Gateway.EffectiveTUNEnabled() {
		t.Fatalf("EffectiveTUNEnabled() = false, want true")
	}
	if cfg.Gateway.EffectiveMode() != "tun" {
		t.Fatalf("EffectiveMode() = %q, want tun", cfg.Gateway.EffectiveMode())
	}
	if cfg.Gateway.TProxyPort != DefaultTProxyPort {
		t.Fatalf("Gateway.TProxyPort = %d, want %d", cfg.Gateway.TProxyPort, DefaultTProxyPort)
	}
}

func TestValidateGatewayMode(t *testing.T) {
	cases := []struct {
		mode    string
		wantErr bool
	}{
		{"", false},
		{"tproxy", false},
		{"TPROXY", false},
		{"tun", false},
		{"TUN", false},
		{"invalid", true},
	}
	for _, tc := range cases {
		cfg := &UserConfig{
			Role: RoleGateway,
			Gateway: GatewayConfig{
				Mode: tc.mode,
			},
		}
		err := ValidateGatewayMode(cfg)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateGatewayMode(%q) err = %v, wantErr = %v", tc.mode, err, tc.wantErr)
		}
	}
}

func TestNewDefaultConfig(t *testing.T) {
	cfg := NewDefaultConfig()
	if cfg.Role != RoleGateway {
		t.Fatalf("cfg.Role = %q, want %q", cfg.Role, RoleGateway)
	}
	if cfg.Gateway.Mode != "tproxy" {
		t.Fatalf("Gateway.Mode = %q, want tproxy", cfg.Gateway.Mode)
	}
	if cfg.Gateway.EffectiveTProxyPort() != DefaultTProxyPort {
		t.Fatalf("EffectiveTProxyPort() = %d, want %d", cfg.Gateway.EffectiveTProxyPort(), DefaultTProxyPort)
	}
}

func TestBackfillDefaultsSetsDisabledReasonForDisabledGuest(t *testing.T) {
	cfg := &UserConfig{
		Guests: []GuestConfig{
			{Alias: "guest-a", Enabled: false, QuotaGB: 0},
			{Alias: "guest-b", Enabled: false, QuotaGB: 5},
		},
	}

	cfg.BackfillDefaults()

	if cfg.Guests[0].DisabledReason != GuestDisabledQuotaZero {
		t.Fatalf("guest-a DisabledReason = %q, want %q", cfg.Guests[0].DisabledReason, GuestDisabledQuotaZero)
	}
	if cfg.Guests[1].DisabledReason != GuestDisabledManual {
		t.Fatalf("guest-b DisabledReason = %q, want %q", cfg.Guests[1].DisabledReason, GuestDisabledManual)
	}
}

func TestBackfillDefaultsMigratesLegacyAdminSubscription(t *testing.T) {
	var cfg UserConfig
	if err := json.Unmarshal([]byte(`{"subscriptions":[{"alias":"admin","target_type":"direct","address":"sub.example.com","token":"legacy-token"}],"sub_port":9443,"ipv6_pool":{"enabled":true,"subnet":"2001:db8::/64","interface":"eth0","max_addresses":6,"enable_ndp":true}}`), &cfg); err != nil {
		t.Fatal(err)
	}

	cfg.BackfillDefaults()

	if cfg.AdminSub.Token != "legacy-token" {
		t.Fatalf("token = %q, want legacy-token", cfg.AdminSub.Token)
	}
	if cfg.AdminSub.Address != "sub.example.com" {
		t.Fatalf("address = %q", cfg.AdminSub.Address)
	}
	if cfg.AdminSub.Port != 9443 {
		t.Fatalf("port = %d, want 9443", cfg.AdminSub.Port)
	}
	if cfg.AdminSub.IPv6Rotation != "default" {
		t.Fatalf("rotation = %q, want default", cfg.AdminSub.IPv6Rotation)
	}
	if cfg.IPv6Rotations["default"].Subnet != "2001:db8::/64" {
		t.Fatalf("subnet = %q", cfg.IPv6Rotations["default"].Subnet)
	}
	if len(cfg.Subscriptions) != 0 {
		t.Fatalf("expected legacy managed subscription to be removed from subscriptions, got %d", len(cfg.Subscriptions))
	}
}

func TestUserConfigUnmarshalLegacyActiveModes(t *testing.T) {
	jsonData := []byte(`{
		"role": "server",
		"active_modes": [
			{"mode": "vless-vision-reality-tcp", "enabled": true, "port": 443}
		]
	}`)
	var cfg UserConfig
	if err := json.Unmarshal(jsonData, &cfg); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if len(cfg.Presets) != 1 {
		t.Fatalf("expected 1 preset, got %d", len(cfg.Presets))
	}
	if cfg.Presets[0].Mode != ModeVLESSVision {
		t.Fatalf("expected mode %q, got %q", ModeVLESSVision, cfg.Presets[0].Mode)
	}
}

func TestGetConfigDir(t *testing.T) {
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", "/tmp/xray-proxya-test-dir")
	dir := GetConfigDir()
	if dir != "/tmp/xray-proxya-test-dir" {
		t.Fatalf("GetConfigDir() = %q, want /tmp/xray-proxya-test-dir", dir)
	}
}

func TestBackfillDefaultsPreservesQuotaResetSentinel(t *testing.T) {
	cfg := &UserConfig{
		Guests: []GuestConfig{
			{Alias: "guest-reset", UsedBytes: -1, QuotaGB: 10, ResetDay: 1},
		},
	}
	cfg.BackfillDefaults()
	if cfg.Guests[0].UsedBytes != -1 {
		t.Fatalf("UsedBytes = %d, want -1 (quota reset sentinel should be preserved)", cfg.Guests[0].UsedBytes)
	}
}

func TestGetHomeDir(t *testing.T) {
	home := GetHomeDir()
	if home == "" {
		t.Fatalf("GetHomeDir() returned empty string")
	}
}

func TestBackfillDefaultsRealitySNIAndDestMigration(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:    ModeVLESSVision,
				Enabled: true,
				SNI:     "SUB.Example.COM.",
				Dest:    "",
				Skin:    "invalid-skin",
			},
			{
				Mode:    ModeVLESSReality,
				Enabled: true,
				SNI:     "target.org",
				Dest:    "mismatched.net:443",
				Skin:    "",
			},
		},
	}

	changes := cfg.BackfillDefaults()
	if len(changes) == 0 {
		t.Fatalf("expected changes during BackfillDefaults")
	}

	// 1. SNI normalized, dest backfilled, invalid Skin cleared
	if cfg.Presets[0].SNI != "sub.example.com" {
		t.Errorf("Preset 0 SNI = %q, want sub.example.com", cfg.Presets[0].SNI)
	}
	if cfg.Presets[0].Dest != "sub.example.com:443" {
		t.Errorf("Preset 0 Dest = %q, want sub.example.com:443", cfg.Presets[0].Dest)
	}
	if cfg.Presets[0].Skin != "" {
		t.Errorf("Preset 0 Skin = %q, want empty", cfg.Presets[0].Skin)
	}

	// 2. Mismatched dest aligned with SNI even when skin was false
	if cfg.Presets[1].SNI != "target.org" {
		t.Errorf("Preset 1 SNI = %q, want target.org", cfg.Presets[1].SNI)
	}
	if cfg.Presets[1].Dest != "target.org:443" {
		t.Errorf("Preset 1 Dest = %q, want target.org:443", cfg.Presets[1].Dest)
	}

	// 3. Test matching custom port preservation
	cfgCustom := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:    ModeVLESSVision,
				Enabled: true,
				SNI:     "custom.port.com",
				Dest:    "custom.port.com:8443",
			},
		},
	}
	cfgCustom.BackfillDefaults()
	if cfgCustom.Presets[0].Dest != "custom.port.com:8443" {
		t.Errorf("Preset Dest = %q, want custom.port.com:8443", cfgCustom.Presets[0].Dest)
	}
}

func TestRealityFingerprintAllowlist(t *testing.T) {
	for i := 0; i < 50; i++ {
		fp, err := GetRandomRealityFingerprint()
		if err != nil {
			t.Fatalf("GetRandomRealityFingerprint failed: %v", err)
		}
		if !IsAllowedRealityFingerprint(fp) {
			t.Errorf("generated fingerprint %q not in allowlist", fp)
		}
	}

	if IsAllowedRealityFingerprint("random") || IsAllowedRealityFingerprint("randomized") || IsAllowedRealityFingerprint("") || IsAllowedRealityFingerprint("ios") || IsAllowedRealityFingerprint("edge") {
		t.Errorf("IsAllowedRealityFingerprint accepted forbidden fingerprint")
	}
}

func TestBackfillDefaultsMigratesLegacyEdgeAndIOSFingerprints(t *testing.T) {
	for _, legacyFP := range []string{"edge", "ios", "random", "360", "qq"} {
		cfg := &UserConfig{
			Role: RoleServer,
			Presets: []ModeInfo{
				{
					Mode:        ModeVLESSVision,
					Enabled:     true,
					SNI:         "test.domain.com",
					Dest:        "test.domain.com:443",
					Fingerprint: legacyFP,
				},
			},
		}
		cfg.BackfillDefaults()
		got := cfg.Presets[0].Fingerprint
		if !IsAllowedRealityFingerprint(got) {
			t.Errorf("legacy fingerprint %q was not migrated to an allowed fingerprint, got %q", legacyFP, got)
		}
	}
}

func TestBackfillDefaultsFingerprintIdempotent(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:    ModeVLESSVision,
				Enabled: true,
				SNI:     "test.domain.com",
				Dest:    "test.domain.com:443",
			},
		},
	}

	cfg.BackfillDefaults()
	fp1 := cfg.Presets[0].Fingerprint
	if fp1 == "" || !IsAllowedRealityFingerprint(fp1) {
		t.Fatalf("expected valid initial fingerprint, got %q", fp1)
	}

	// Repeat backfill - must preserve fp1
	changes2 := cfg.BackfillDefaults()
	fp2 := cfg.Presets[0].Fingerprint
	if fp2 != fp1 {
		t.Errorf("fingerprint mutated on second backfill: %q != %q", fp2, fp1)
	}
	for _, c := range changes2 {
		if c == "backfilled reality fingerprint for preset "+string(ModeVLESSVision) {
			t.Errorf("redundant fingerprint backfill change reported")
		}
	}
}

func TestNormalizeMinClientVersion(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"26.11.9", "26.11.9", false},
		{"v26.11.9", "26.11.9", false},
		{"26.3.27", "26.3.27", false},
		{"v26.3.27", "26.3.27", false},
		{"V26.3.27", "26.3.27", false},
		{"26.3", "26.3.0", false},
		{"26", "26.0.0", false},
		{"0", "0.0.0", false},
		{"0.0.0", "0.0.0", false},
		{"1.8.0", "1.8.0", false},
		{"", "", true},
		{"   ", "", true},
		{"invalid", "", true},
		{"1.2.3.4", "", true},
		{"1.-2.3", "", true},
	}

	for _, tt := range tests {
		got, err := NormalizeMinClientVersion(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("NormalizeMinClientVersion(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("NormalizeMinClientVersion(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestResolveMinClientVersion(t *testing.T) {
	if got := ResolveMinClientVersion(nil); got != MinRealityClientVersion {
		t.Errorf("ResolveMinClientVersion(nil) = %q, want %q", got, MinRealityClientVersion)
	}

	mDefault := &ModeInfo{Mode: ModeVLESSVision}
	if got := ResolveMinClientVersion(mDefault); got != MinRealityClientVersion {
		t.Errorf("ResolveMinClientVersion(mDefault) = %q, want %q", got, MinRealityClientVersion)
	}

	mCustom := &ModeInfo{Mode: ModeVLESSVision, MinClientVer: "0.0.0"}
	if got := ResolveMinClientVersion(mCustom); got != "0.0.0" {
		t.Errorf("ResolveMinClientVersion(mCustom) = %q, want 0.0.0", got)
	}
}

func TestBackfillDefaultsSkinPort(t *testing.T) {
	// Case 1: Skin configured, SkinPort == 0 -> should allocate random free port
	cfg := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:       ModeVLESSVision,
				Enabled:    true,
				Skin:       "seafile",
				SkinDomain: "sea.example.com",
				SNI:        "sea.example.com",
			},
		},
	}
	cfg.BackfillDefaults()
	if cfg.SkinPort <= 0 || cfg.SkinPort >= 65536 {
		t.Fatalf("expected allocated SkinPort, got %d", cfg.SkinPort)
	}
	expectedDest := fmt.Sprintf("127.0.0.1:%d", cfg.SkinPort)
	if cfg.Presets[0].Dest != expectedDest {
		t.Errorf("Dest = %q, want %q", cfg.Presets[0].Dest, expectedDest)
	}

	// Case 2: SkinPort already persisted -> should preserve it
	savedPort := cfg.SkinPort
	cfg.BackfillDefaults()
	if cfg.SkinPort != savedPort {
		t.Errorf("SkinPort changed from %d to %d", savedPort, cfg.SkinPort)
	}

	// Case 3: Explicit custom port in Dest adopted when SkinPort is 0
	cfgCustom := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:       ModeVLESSVision,
				Enabled:    true,
				Skin:       "nextcloud",
				SkinDomain: "cloud.example.com",
				SNI:        "cloud.example.com",
				Dest:       "127.0.0.1:18443",
			},
		},
	}
	cfgCustom.BackfillDefaults()
	if cfgCustom.SkinPort != 18443 {
		t.Errorf("SkinPort = %d, want 18443", cfgCustom.SkinPort)
	}
	if cfgCustom.Presets[0].Dest != "127.0.0.1:18443" {
		t.Errorf("Dest = %q, want 127.0.0.1:18443", cfgCustom.Presets[0].Dest)
	}

	// Case 4: No skins enabled -> SkinPort remains 0
	cfgNoSkin := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:    ModeVLESSVision,
				Enabled: true,
				SNI:     "direct.example.com",
			},
		},
	}
	cfgNoSkin.BackfillDefaults()
	if cfgNoSkin.SkinPort != 0 {
		t.Errorf("expected SkinPort = 0 when no skin is configured, got %d", cfgNoSkin.SkinPort)
	}
}

func TestBackfillDefaultsEndpointsAndGateURL(t *testing.T) {
	// Case 1: Legacy config with AddressNode and AddressSub
	cfg1 := &UserConfig{
		Role:        RoleServer,
		AddressNode: "node.legacy.com",
		AddressSub:  "https://sub.legacy.com",
	}
	cfg1.BackfillDefaults()

	if cfg1.GateURL != "https://sub.legacy.com" {
		t.Errorf("GateURL = %q, want https://sub.legacy.com", cfg1.GateURL)
	}
	ep1, ok := cfg1.Endpoints["default"]
	if !ok {
		t.Fatal("missing default endpoint in Endpoints")
	}
	if ep1.Type != EndpointTypeStatic || ep1.Host != "node.legacy.com" {
		t.Errorf("ep1 = %+v, want static node.legacy.com", ep1)
	}

	// Case 2: Clean config without AddressNode or AddressSub
	cfg2 := &UserConfig{
		Role: RoleServer,
	}
	cfg2.BackfillDefaults()

	if cfg2.GateURL != "" {
		t.Errorf("expected empty GateURL, got %q", cfg2.GateURL)
	}
	ep2, ok := cfg2.Endpoints["default"]
	if !ok {
		t.Fatal("missing default endpoint in Endpoints")
	}
	if ep2.Type != EndpointTypeAuto || ep2.Family != "v4" {
		t.Errorf("ep2 = %+v, want auto(v4)", ep2)
	}
}

func TestGuestAliasCleaningAndSanitization(t *testing.T) {
	cases := []struct {
		input       string
		wantClean   string
		wantSan     string
		expectError bool
	}{
		{"  Alice  ", "alice", "alice", false},
		{"Bob-01", "bob-01", "bob-01", false},
		{"Guest_User", "guest_user", "guest-user", false},
		{"x", "", "x", true},
		{"toolongguestnameovertwenty", "", "toolongguestnameovertwenty", true},
		{"invalid@guest", "", "invalid-guest", true},
	}

	for _, tc := range cases {
		clean, err := CleanGuestAlias(tc.input)
		if tc.expectError {
			if err == nil {
				t.Errorf("CleanGuestAlias(%q) expected error, got nil", tc.input)
			}
		} else {
			if err != nil {
				t.Errorf("CleanGuestAlias(%q) unexpected error: %v", tc.input, err)
			}
			if clean != tc.wantClean {
				t.Errorf("CleanGuestAlias(%q) = %q, want %q", tc.input, clean, tc.wantClean)
			}
		}

		san := SanitizeGuestAlias(tc.input)
		if san != tc.wantSan {
			t.Errorf("SanitizeGuestAlias(%q) = %q, want %q", tc.input, san, tc.wantSan)
		}
	}
}

func TestBackfillDefaultsNormalizesGuestAlias(t *testing.T) {
	cfg := &UserConfig{
		Guests: []GuestConfig{
			{Alias: "Alice_Upper", Enabled: true},
			{Alias: "bob-already-clean", Enabled: true},
		},
	}
	changes := cfg.BackfillDefaults()
	if cfg.Guests[0].Alias != "alice_upper" {
		t.Errorf("Guest 0 alias = %q, want %q", cfg.Guests[0].Alias, "alice_upper")
	}
	if cfg.Guests[1].Alias != "bob-already-clean" {
		t.Errorf("Guest 1 alias = %q, want %q", cfg.Guests[1].Alias, "bob-already-clean")
	}

	foundNormalizedChange := false
	for _, c := range changes {
		if strings.Contains(c, "normalized guest alias") {
			foundNormalizedChange = true
			break
		}
	}
	if !foundNormalizedChange {
		t.Errorf("expected changes to record normalized guest alias")
	}
}

func TestParseDNSListen(t *testing.T) {
	tests := []struct {
		input    string
		wantHost string
		wantPort int
		wantNorm string
		wantErr  bool
	}{
		{"127.0.0.1:5353", "127.0.0.1", 5353, "127.0.0.1:5353", false},
		{"5353", "127.0.0.1", 5353, "127.0.0.1:5353", false},
		{":53", "::", 53, ":53", false},
		{"0.0.0.0:53", "::", 53, ":53", false},
		{"[::]:53", "::", 53, ":53", false},
		{"[::1]:5353", "::1", 5353, "[::1]:5353", false},
		{"192.168.1.1:53", "192.168.1.1", 53, "192.168.1.1:53", false},
		{"[2001:db8::1]:5353", "2001:db8::1", 5353, "[2001:db8::1]:5353", false},
		{"", "", 0, "", true},
		{"0", "", 0, "", true},
		{"70000", "", 0, "", true},
		{":-1", "", 0, "", true},
		{":70000", "", 0, "", true},
		{"localhost:53", "", 0, "", true},
		{"example.com:53", "", 0, "", true},
		{"127.0.0.1", "", 0, "", true},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			host, port, norm, err := ParseDNSListen(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseDNSListen(%q) error = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr {
				if host != tc.wantHost || port != tc.wantPort || norm != tc.wantNorm {
					t.Errorf("ParseDNSListen(%q) = (%q, %d, %q), want (%q, %d, %q)",
						tc.input, host, port, norm, tc.wantHost, tc.wantPort, tc.wantNorm)
				}
			}
		})
	}
}

func TestValidateDNSServerEntry(t *testing.T) {
	tests := []struct {
		input    string
		wantNorm string
		wantErr  bool
	}{
		{"1.1.1.1", "1.1.1.1", false},
		{"2606:4700:4700::1111", "2606:4700:4700::1111", false},
		{"8.8.8.8:53", "8.8.8.8:53", false},
		{"[2606:4700:4700::1111]:53", "[2606:4700:4700::1111]:53", false},
		{"localhost", "localhost", false},
		{"https://1.1.1.1/dns-query", "https://1.1.1.1/dns-query", false},
		{"https+local://1.1.1.1/dns-query", "https+local://1.1.1.1/dns-query", false},
		{"h2c://127.0.0.1:8053", "h2c://127.0.0.1:8053", false},
		{"tcp://8.8.8.8:53", "tcp://8.8.8.8:53", false},
		{"tcp+local://8.8.8.8:53", "tcp+local://8.8.8.8:53", false},
		{"tls://1.1.1.1:853", "tls://1.1.1.1:853", false},
		{"quic://dns.adguard.com:853", "quic://dns.adguard.com:853", false},
		{"quic+local://dns.adguard.com:853", "quic+local://dns.adguard.com:853", false},
		{"", "", true},
		{"ftp://1.1.1.1", "", true},
		{"invalid-server", "", true},
		{"8.8.8.8:99999", "", true},
		{"https://", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			norm, err := ValidateDNSServerEntry(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateDNSServerEntry(%q) error = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && norm != tc.wantNorm {
				t.Errorf("ValidateDNSServerEntry(%q) = %q, want %q", tc.input, norm, tc.wantNorm)
			}
		})
	}
}

func TestNormalizeDNSRecordDomain(t *testing.T) {
	tests := []struct {
		input    string
		wantNorm string
		wantErr  bool
	}{
		{"router.lan", "router.lan", false},
		{"  ROUTER.LAN  ", "router.lan", false},
		{"domain:google.com", "domain:google.com", false},
		{"full:router.lan", "full:router.lan", false},
		{"regexp:.*\\.lan", "regexp:.*\\.lan", false},
		{"", "", true},
		{"   ", "", true},
		{"router lan", "", true},
		{"router/lan", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			norm, err := NormalizeDNSRecordDomain(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NormalizeDNSRecordDomain(%q) error = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && norm != tc.wantNorm {
				t.Errorf("NormalizeDNSRecordDomain(%q) = %q, want %q", tc.input, norm, tc.wantNorm)
			}
		})
	}
}

func TestValidateDNSRecordIPs(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		wantNorm []string
		wantErr  bool
	}{
		{"single IPv4", []string{"10.0.82.1"}, []string{"10.0.82.1"}, false},
		{"dual stack with dedup", []string{"10.0.82.1", "10.0.82.1", "fd00:82::1"}, []string{"10.0.82.1", "fd00:82::1"}, false},
		{"empty list", []string{}, nil, true},
		{"invalid IP", []string{"not-an-ip"}, nil, true},
		{"mix valid and invalid", []string{"10.0.82.1", "bad-ip"}, nil, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			norm, err := ValidateDNSRecordIPs(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateDNSRecordIPs(%v) error = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr {
				if len(norm) != len(tc.wantNorm) {
					t.Fatalf("len = %d, want %d", len(norm), len(tc.wantNorm))
				}
				for i := range norm {
					if norm[i] != tc.wantNorm[i] {
						t.Errorf("norm[%d] = %q, want %q", i, norm[i], tc.wantNorm[i])
					}
				}
			}
		})
	}
}

func TestBackfillDefaultsGatewayDNS(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			DNSStrategy: "useipv4",
			DNSServers:  []string{" 1.1.1.1 ", "1.1.1.1", ""},
			DNSListen:   "5353",
			DNSRecords: map[string][]string{
				" ROUTER.LAN ": {" 10.0.82.1 ", "10.0.82.1"},
			},
		},
	}

	cfg.BackfillDefaults()
	if cfg.Gateway.DNSStrategy != "UseIPv4" {
		t.Errorf("DNSStrategy = %q, want UseIPv4", cfg.Gateway.DNSStrategy)
	}
	if len(cfg.Gateway.DNSServers) != 1 || cfg.Gateway.DNSServers[0] != "1.1.1.1" {
		t.Errorf("DNSServers = %v, want [1.1.1.1]", cfg.Gateway.DNSServers)
	}
	if cfg.Gateway.DNSListen != "127.0.0.1:5353" {
		t.Errorf("DNSListen = %q, want 127.0.0.1:5353", cfg.Gateway.DNSListen)
	}
	ips, ok := cfg.Gateway.DNSRecords["router.lan"]
	if !ok || len(ips) != 1 || ips[0] != "10.0.82.1" {
		t.Errorf("DNSRecords[router.lan] = %v, want [10.0.82.1]", ips)
	}
}

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"52:54:00:83:00:11", "52:54:00:83:00:11", false},
		{"52-54-00-83-00-11", "52:54:00:83:00:11", false},
		{"5254.0083.0011", "52:54:00:83:00:11", false},
		{"  52:54:00:AB:CD:EF  ", "52:54:00:ab:cd:ef", false},
		{"", "", true},
		{"invalid", "", true},
		{"52:54:00:83:00", "", true},          // 5 bytes
		{"52:54:00:83:00:11:22:33", "", true}, // 8 bytes (EUI-64)
	}

	for _, tc := range tests {
		got, err := NormalizeMAC(tc.input)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeMAC(%q) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestValidateGatewayRule(t *testing.T) {
	// Empty MAC and interface
	_, err := ValidateGatewayRule(GatewayRule{Target: "direct"})
	if err == nil {
		t.Error("expected error for empty MAC and interface")
	}

	// Empty target
	_, err = ValidateGatewayRule(GatewayRule{Interface: "eth1"})
	if err == nil {
		t.Error("expected error for empty target")
	}

	// Valid rule with MAC and interface, target case normalization
	rule, err := ValidateGatewayRule(GatewayRule{
		MAC:       "52-54-00-83-00-11",
		Interface: "  eth1  ",
		Target:    "DIRECT",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rule.MAC != "52:54:00:83:00:11" {
		t.Errorf("MAC = %q, want 52:54:00:83:00:11", rule.MAC)
	}
	if rule.Interface != "eth1" {
		t.Errorf("Interface = %q, want eth1", rule.Interface)
	}
	if rule.Target != "direct" {
		t.Errorf("Target = %q, want direct", rule.Target)
	}

	// Target BLOCK normalization
	ruleBlock, err := ValidateGatewayRule(GatewayRule{
		Interface: "eth2",
		Target:    "BLOCK",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ruleBlock.Target != "block" {
		t.Errorf("Target = %q, want block", ruleBlock.Target)
	}

	// Target custom relay
	ruleRelay, err := ValidateGatewayRule(GatewayRule{
		MAC:    "52:54:00:83:00:12",
		Target: "relay-jp",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ruleRelay.Target != "relay-jp" {
		t.Errorf("Target = %q, want relay-jp", ruleRelay.Target)
	}

	// Valid pure IPv4 rule
	ruleIPv4, err := ValidateGatewayRule(GatewayRule{
		IP:     "192.168.1.95",
		Target: "direct",
	})
	if err != nil {
		t.Fatalf("unexpected error for pure IPv4: %v", err)
	}
	if ruleIPv4.IP != "192.168.1.95" {
		t.Errorf("IP = %q, want 192.168.1.95", ruleIPv4.IP)
	}

	// Valid pure IPv4 CIDR rule (with host bit normalization)
	ruleCIDR, err := ValidateGatewayRule(GatewayRule{
		IP:     "10.0.82.55/24",
		Target: "relay-hk",
	})
	if err != nil {
		t.Fatalf("unexpected error for CIDR: %v", err)
	}
	if ruleCIDR.IP != "10.0.82.0/24" {
		t.Errorf("IP = %q, want 10.0.82.0/24", ruleCIDR.IP)
	}

	// Valid IPv6 address
	ruleIPv6, err := ValidateGatewayRule(GatewayRule{
		IP:     "fd00:82::1",
		Target: "direct",
	})
	if err != nil {
		t.Fatalf("unexpected error for IPv6: %v", err)
	}
	if ruleIPv6.IP != "fd00:82::1" {
		t.Errorf("IP = %q, want fd00:82::1", ruleIPv6.IP)
	}

	// Valid IPv6 CIDR
	ruleIPv6CIDR, err := ValidateGatewayRule(GatewayRule{
		IP:     "fd00:82::1/64",
		Target: "direct",
	})
	if err != nil {
		t.Fatalf("unexpected error for IPv6 CIDR: %v", err)
	}
	if ruleIPv6CIDR.IP != "fd00:82::/64" {
		t.Errorf("IP = %q, want fd00:82::/64", ruleIPv6CIDR.IP)
	}

	// Valid IP + Interface rule
	ruleIPIface, err := ValidateGatewayRule(GatewayRule{
		IP:        "192.168.1.95",
		Interface: "eth1",
		Target:    "direct",
	})
	if err != nil {
		t.Fatalf("unexpected error for IP+Interface: %v", err)
	}
	if ruleIPIface.IP != "192.168.1.95" || ruleIPIface.Interface != "eth1" {
		t.Errorf("IP+Interface rule mismatch: %+v", ruleIPIface)
	}

	// Invalid IP / CIDR format
	if _, err := ValidateGatewayRule(GatewayRule{IP: "invalid-ip", Target: "direct"}); err == nil {
		t.Error("expected error for invalid IP")
	}
	if _, err := ValidateGatewayRule(GatewayRule{IP: "192.168.1.300/24", Target: "direct"}); err == nil {
		t.Error("expected error for out of range IP in CIDR")
	}
}

func TestEffectiveLANInterfaces(t *testing.T) {
	// From LANInterface
	g1 := GatewayConfig{LANInterface: "eth1, eth2 ,eth1"}
	got1 := g1.EffectiveLANInterfaces()
	if len(got1) != 2 || got1[0] != "eth1" || got1[1] != "eth2" {
		t.Errorf("EffectiveLANInterfaces() = %v, want [eth1 eth2]", got1)
	}

	// From LANInterfaces
	g2 := GatewayConfig{LANInterfaces: []string{"eth1", "eth2", "eth1"}}
	got2 := g2.EffectiveLANInterfaces()
	if len(got2) != 2 || got2[0] != "eth1" || got2[1] != "eth2" {
		t.Errorf("EffectiveLANInterfaces() = %v, want [eth1 eth2]", got2)
	}

	// Mixed
	g3 := GatewayConfig{
		LANInterface:  "eth2,eth3",
		LANInterfaces: []string{"eth1", "eth2"},
	}
	got3 := g3.EffectiveLANInterfaces()
	if len(got3) != 3 || got3[0] != "eth1" || got3[1] != "eth2" || got3[2] != "eth3" {
		t.Errorf("EffectiveLANInterfaces() = %v, want [eth1 eth2 eth3]", got3)
	}
}

func TestValidateGatewayInterfaces(t *testing.T) {
	// 1. WAN collision with LANInterface
	cfg1 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterface: "eth0",
			WANInterface: "eth0",
		},
	}
	err1 := ValidateGatewayInterfaces(cfg1)
	if err1 == nil || !strings.Contains(err1.Error(), `WAN interface "eth0" cannot also be configured as a LAN interface`) {
		t.Fatalf("expected WAN collision error, got: %v", err1)
	}

	// 2. WAN collision with LANInterfaces (slice)
	cfg2 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterfaces: []string{"eth1", "eth2"},
			WANInterface:  "eth2",
		},
	}
	err2 := ValidateGatewayInterfaces(cfg2)
	if err2 == nil || !strings.Contains(err2.Error(), `WAN interface "eth2" cannot also be configured as a LAN interface`) {
		t.Fatalf("expected WAN collision error, got: %v", err2)
	}

	// 3. WAN distinct from LAN
	cfg3 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterfaces: []string{"eth1", "eth2"},
			WANInterface:  "eth0",
		},
	}
	if err := ValidateGatewayInterfaces(cfg3); err != nil {
		t.Fatalf("unexpected error for distinct interfaces: %v", err)
	}

	// 4. WAN set to auto or empty
	cfg4 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterface: "eth0",
			WANInterface: "auto",
		},
	}
	if err := ValidateGatewayInterfaces(cfg4); err != nil {
		t.Fatalf("unexpected error for WAN=auto: %v", err)
	}
	cfg4.Gateway.WANInterface = ""
	if err := ValidateGatewayInterfaces(cfg4); err != nil {
		t.Fatalf("unexpected error for WAN empty: %v", err)
	}

	// 5. Invalid interface names
	cfg5 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterface: "invalid;iface",
		},
	}
	if err := ValidateGatewayInterfaces(cfg5); err == nil {
		t.Fatal("expected error for invalid LAN interface name")
	}

	cfg6 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterface: "eth1",
			WANInterface: "invalid;wan",
		},
	}
	if err := ValidateGatewayInterfaces(cfg6); err == nil {
		t.Fatal("expected error for invalid WAN interface name")
	}

	// 6. Isolated interface validation & WAN collision
	cfg7 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterfaces:      []string{"eth1", "eth2"},
			WANInterface:       "eth0",
			IsolatedInterfaces: []string{"eth2"},
		},
	}
	if err := ValidateGatewayInterfaces(cfg7); err != nil {
		t.Fatalf("unexpected error for valid isolated interface: %v", err)
	}

	cfg8 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterfaces:      []string{"eth1", "eth2"},
			WANInterface:       "eth0",
			IsolatedInterfaces: []string{"eth0"},
		},
	}
	if err := ValidateGatewayInterfaces(cfg8); err == nil || !strings.Contains(err.Error(), `cannot be configured as an isolated interface`) {
		t.Fatalf("expected error for isolated WAN collision, got: %v", err)
	}

	cfg9 := &UserConfig{
		Gateway: GatewayConfig{
			LANInterfaces:      []string{"eth1"},
			IsolatedInterfaces: []string{"invalid;iso"},
		},
	}
	if err := ValidateGatewayInterfaces(cfg9); err == nil || !strings.Contains(err.Error(), `gateway isolated interface`) {
		t.Fatalf("expected error for invalid isolated interface name, got: %v", err)
	}
}

func TestEffectiveIsolatedInterfaces(t *testing.T) {
	gw := GatewayConfig{
		IsolatedInterfaces: []string{"vmbr1", "eth2, vmbr1", " eth3 ", ""},
	}
	eff := gw.EffectiveIsolatedInterfaces()
	want := []string{"eth2", "eth3", "vmbr1"}
	if !reflect.DeepEqual(eff, want) {
		t.Fatalf("EffectiveIsolatedInterfaces() = %v, want %v", eff, want)
	}
}

func TestValidateGatewayRulesForMode(t *testing.T) {
	// Relay rules are supported even when TUN is enabled because TProxy handles routing
	cfg1 := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			Mode:       "tun",
			TUNEnabled: true,
			Rules: []GatewayRule{
				{Interface: "eth1", Target: "direct"},
				{MAC: "52:54:00:12:34:56", Target: "relay-us"},
			},
		},
	}
	if err := ValidateGatewayRulesForMode(cfg1); err != nil {
		t.Fatalf("expected relay target to be supported with TUN enabled, got: %v", err)
	}

	// Direct and block targets pass
	cfg2 := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			Mode: "tun",
			Rules: []GatewayRule{
				{Interface: "eth1", Target: "direct"},
				{MAC: "52:54:00:12:34:56", Target: "block"},
			},
		},
	}
	if err := ValidateGatewayRulesForMode(cfg2); err != nil {
		t.Fatalf("expected direct and block to pass in TUN mode, got: %v", err)
	}

	// TProxy mode allows relay targets
	cfg3 := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			Mode: "tproxy",
			Rules: []GatewayRule{
				{Interface: "eth1", Target: "relay-us"},
			},
		},
	}
	if err := ValidateGatewayRulesForMode(cfg3); err != nil {
		t.Fatalf("expected relay target to pass in TProxy mode, got: %v", err)
	}

	// 4. ValidateGatewayMode also invokes ValidateGatewayRulesForMode
	if err := ValidateGatewayMode(cfg1); err != nil {
		t.Fatalf("expected ValidateGatewayMode to succeed for TUN adapter with relay targets: %v", err)
	}
}

func TestGatewayTProxyPorts(t *testing.T) {
	cfg := &UserConfig{
		Gateway: GatewayConfig{
			TProxyPort: 12345,
			RelayAlias: "relay-default",
			Rules: []GatewayRule{
				{Interface: "eth1", Target: "direct"},
				{Interface: "eth2", Target: "block"},
				{Interface: "eth3", Target: "relay-extra1"},
				{MAC: "52:54:00:83:00:11", Target: "relay-extra1"}, // duplicate target
				{MAC: "52:54:00:83:00:12", Target: "relay-extra2"},
			},
		},
	}

	ports := GatewayTProxyPorts(cfg)
	if ports["relay-default"] != 12345 {
		t.Errorf("relay-default port = %d, want 12345", ports["relay-default"])
	}
	if ports["relay-extra1"] != 12346 {
		t.Errorf("relay-extra1 port = %d, want 12346", ports["relay-extra1"])
	}
	if ports["relay-extra2"] != 12347 {
		t.Errorf("relay-extra2 port = %d, want 12347", ports["relay-extra2"])
	}
	if _, ok := ports["direct"]; ok {
		t.Error("ports should not contain direct")
	}
	if _, ok := ports["block"]; ok {
		t.Error("ports should not contain block")
	}

	// No default relay
	cfgNoDef := &UserConfig{
		Gateway: GatewayConfig{
			TProxyPort: 12345,
			Rules: []GatewayRule{
				{Interface: "eth1", Target: "relay-first"},
				{Interface: "eth2", Target: "relay-second"},
			},
		},
	}
	portsNoDef := GatewayTProxyPorts(cfgNoDef)
	if portsNoDef["relay-first"] != 12345 {
		t.Errorf("relay-first port = %d, want 12345", portsNoDef["relay-first"])
	}
	if portsNoDef["relay-second"] != 12346 {
		t.Errorf("relay-second port = %d, want 12346", portsNoDef["relay-second"])
	}
}

func TestBackfillDefaultsGatewayRouter(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			LANInterface: "eth1,eth2, eth1",
			WANInterface: "  eth0  ",
			Rules: []GatewayRule{
				{MAC: "52-54-00-83-00-11", Target: "DIRECT"},
				{MAC: "invalid", Target: "direct"}, // invalid, should be discarded
			},
		},
	}

	cfg.BackfillDefaults()
	if len(cfg.Gateway.LANInterfaces) != 2 || cfg.Gateway.LANInterfaces[0] != "eth1" || cfg.Gateway.LANInterfaces[1] != "eth2" {
		t.Errorf("LANInterfaces = %v, want [eth1 eth2]", cfg.Gateway.LANInterfaces)
	}
	if cfg.Gateway.LANInterface != "eth1,eth2" {
		t.Errorf("LANInterface = %q, want eth1,eth2", cfg.Gateway.LANInterface)
	}
	if cfg.Gateway.WANInterface != "eth0" {
		t.Errorf("WANInterface = %q, want eth0", cfg.Gateway.WANInterface)
	}
	if len(cfg.Gateway.Rules) != 1 || cfg.Gateway.Rules[0].MAC != "52:54:00:83:00:11" || cfg.Gateway.Rules[0].Target != "direct" {
		t.Errorf("Rules = %v, want 1 normalized rule", cfg.Gateway.Rules)
	}
}

func TestWithLifecycleLockReentrant(t *testing.T) {
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", t.TempDir())
	innerCalled := false
	err := WithLifecycleLock(func() error {
		return WithLifecycleLock(func() error {
			innerCalled = true
			return nil
		})
	})
	if err != nil {
		t.Fatalf("unexpected error in reentrant WithLifecycleLock: %v", err)
	}
	if !innerCalled {
		t.Fatal("expected inner callback to be executed")
	}
}

func TestGenerateSelfSignedCert(t *testing.T) {
	tests := []struct {
		name    string
		domain  string
		wantCN  string
		wantDNS string
		isIP    bool
	}{
		{
			name:    "standard domain",
			domain:  "EXAMPLE.com.",
			wantCN:  "example.com",
			wantDNS: "example.com",
		},
		{
			name:    "empty domain defaults to bing",
			domain:  "   ",
			wantCN:  "www.bing.com",
			wantDNS: "www.bing.com",
		},
		{
			name:    "ip address",
			domain:  "192.168.1.100",
			wantCN:  "192.168.1.100",
			wantDNS: "192.168.1.100",
			isIP:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, keyPEM, sha256Hex, err := GenerateSelfSignedCert(tc.domain)
			if err != nil {
				t.Fatalf("GenerateSelfSignedCert failed: %v", err)
			}

			// Validate cert PEM
			block, rest := pem.Decode([]byte(certPEM))
			if block == nil || block.Type != "CERTIFICATE" {
				t.Fatalf("invalid cert PEM block: %v", block)
			}
			if len(rest) > 0 && strings.TrimSpace(string(rest)) != "" {
				t.Errorf("unexpected trailing data in cert PEM: %q", string(rest))
			}

			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatalf("x509.ParseCertificate failed: %v", err)
			}

			if cert.Subject.CommonName != tc.wantCN {
				t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, tc.wantCN)
			}
			if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != "Xray Inc" {
				t.Errorf("Organization = %v, want [Xray Inc]", cert.Subject.Organization)
			}
			if len(cert.DNSNames) != 1 || cert.DNSNames[0] != tc.wantDNS {
				t.Errorf("DNSNames = %v, want [%s]", cert.DNSNames, tc.wantDNS)
			}
			if tc.isIP {
				if len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != tc.wantCN {
					t.Errorf("IPAddresses = %v, want [%s]", cert.IPAddresses, tc.wantCN)
				}
			}
			if cert.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageDigitalSignature) != (x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature) {
				t.Errorf("unexpected KeyUsage: %v", cert.KeyUsage)
			}
			if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
				t.Errorf("unexpected ExtKeyUsage: %v", cert.ExtKeyUsage)
			}
			if !cert.BasicConstraintsValid {
				t.Errorf("BasicConstraintsValid is false")
			}
			if cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 {
				t.Errorf("SerialNumber is invalid or not positive: %v", cert.SerialNumber)
			}

			// Validate SHA-256 fingerprint
			if len(sha256Hex) != 64 {
				t.Errorf("sha256Hex length = %d, want 64", len(sha256Hex))
			}
			sum := sha256.Sum256(block.Bytes)
			expectedHex := hex.EncodeToString(sum[:])
			if sha256Hex != expectedHex {
				t.Errorf("sha256Hex = %q, want %q", sha256Hex, expectedHex)
			}

			// Validate key PEM
			kBlock, kRest := pem.Decode([]byte(keyPEM))
			if kBlock == nil || kBlock.Type != "EC PRIVATE KEY" {
				t.Fatalf("invalid key PEM block: %v", kBlock)
			}
			if len(kRest) > 0 && strings.TrimSpace(string(kRest)) != "" {
				t.Errorf("unexpected trailing data in key PEM: %q", string(kRest))
			}
			ecPriv, err := x509.ParseECPrivateKey(kBlock.Bytes)
			if err != nil {
				t.Fatalf("x509.ParseECPrivateKey failed: %v", err)
			}
			pubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("cert PublicKey is not *ecdsa.PublicKey: %T", cert.PublicKey)
			}
			if !ecPriv.PublicKey.Equal(pubKey) {
				t.Errorf("private key does not match certificate public key")
			}
		})
	}
}

func TestNormalizeHysteria2Preset(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleServer,
	}
	cfg.Normalize()

	if len(cfg.Presets) != len(PresetOrder) {
		t.Fatalf("len(Presets) = %d, want %d", len(cfg.Presets), len(PresetOrder))
	}

	var found *ModeInfo
	for i := range cfg.Presets {
		if cfg.Presets[i].Mode == ModeHysteria2 {
			found = &cfg.Presets[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("ModeHysteria2 preset not found after Normalize()")
	}
	if found.Enabled {
		t.Errorf("ModeHysteria2 Enabled = true, want false")
	}
	if found.Port != 443 {
		t.Errorf("ModeHysteria2 Port = %d, want 443", found.Port)
	}
}

func TestBackfillDefaultsHysteria2(t *testing.T) {
	t.Run("server empty presets backfills ModeHysteria2 completely", func(t *testing.T) {
		cfg := &UserConfig{
			Role: RoleServer,
		}
		changes := cfg.BackfillDefaults()
		if len(changes) == 0 {
			t.Fatal("expected changes from BackfillDefaults")
		}

		var hy2 *ModeInfo
		for i := range cfg.Presets {
			if cfg.Presets[i].Mode == ModeHysteria2 {
				hy2 = &cfg.Presets[i]
				break
			}
		}
		if hy2 == nil {
			t.Fatal("ModeHysteria2 preset missing after BackfillDefaults")
		}
		if hy2.Port != 443 && (os.Geteuid() == 0 || hy2.Port != 10443) {
			t.Errorf("unexpected Port = %d", hy2.Port)
		}
		if hy2.SNI != "www.bing.com" {
			t.Errorf("SNI = %q, want www.bing.com", hy2.SNI)
		}
		if hy2.Dest != "www.bing.com:443" {
			t.Errorf("Dest = %q, want www.bing.com:443", hy2.Dest)
		}
		if len(hy2.Settings.Password) != 16 {
			t.Errorf("Password length = %d, want 16 hex chars", len(hy2.Settings.Password))
		}
		if hy2.Settings.CertPEM == "" {
			t.Errorf("CertPEM is empty")
		}
		if hy2.Settings.PrivateKey == "" {
			t.Errorf("PrivateKey is empty")
		}
		if len(hy2.Settings.PublicKey) != 64 {
			t.Errorf("PublicKey length = %d, want 64", len(hy2.Settings.PublicKey))
		}

		// Verify PublicKey matches CertPEM DER SHA-256
		block, _ := pem.Decode([]byte(hy2.Settings.CertPEM))
		if block == nil {
			t.Fatal("failed to decode CertPEM")
		}
		sum := sha256.Sum256(block.Bytes)
		if hex.EncodeToString(sum[:]) != hy2.Settings.PublicKey {
			t.Errorf("PublicKey = %q does not match CertPEM SHA-256 %q", hy2.Settings.PublicKey, hex.EncodeToString(sum[:]))
		}
	})

	t.Run("inherits SNI from ModeVLESSVision", func(t *testing.T) {
		cfg := &UserConfig{
			Role: RoleServer,
			Presets: []ModeInfo{
				{
					Mode:    ModeVLESSVision,
					Enabled: true,
					SNI:     "custom.vision-domain.com",
				},
			},
		}
		cfg.BackfillDefaults()

		var hy2 *ModeInfo
		for i := range cfg.Presets {
			if cfg.Presets[i].Mode == ModeHysteria2 {
				hy2 = &cfg.Presets[i]
				break
			}
		}
		if hy2 == nil {
			t.Fatal("ModeHysteria2 preset missing")
		}
		if hy2.SNI != "custom.vision-domain.com" {
			t.Errorf("SNI = %q, want custom.vision-domain.com", hy2.SNI)
		}
		if hy2.Dest != "custom.vision-domain.com:443" {
			t.Errorf("Dest = %q, want custom.vision-domain.com:443", hy2.Dest)
		}
	})

	t.Run("skin support with default skin domain and skin port dest", func(t *testing.T) {
		cfg := &UserConfig{
			Role: RoleServer,
			Presets: []ModeInfo{
				{
					Mode:       ModeHysteria2,
					Enabled:    true,
					Skin:       "nextcloud",
					SkinDomain: "",
					SNI:        "my-hy2.org",
				},
			},
		}
		cfg.BackfillDefaults()

		var hy2 *ModeInfo
		for i := range cfg.Presets {
			if cfg.Presets[i].Mode == ModeHysteria2 {
				hy2 = &cfg.Presets[i]
				break
			}
		}
		if hy2 == nil {
			t.Fatal("ModeHysteria2 preset missing")
		}
		if hy2.Skin != "nextcloud" {
			t.Errorf("Skin was cleared: %q", hy2.Skin)
		}
		if hy2.SkinDomain != "my-hy2.org" {
			t.Errorf("SkinDomain = %q, want my-hy2.org", hy2.SkinDomain)
		}
		if cfg.SkinPort <= 0 {
			t.Errorf("SkinPort not allocated: %d", cfg.SkinPort)
		}
		expectedDest := fmt.Sprintf("127.0.0.1:%d", cfg.SkinPort)
		if hy2.Dest != expectedDest {
			t.Errorf("Dest = %q, want %q", hy2.Dest, expectedDest)
		}
	})
}

func TestLegacyShadowsocksTCPMigration(t *testing.T) {
	t.Run("UnmarshalJSON migrates shadowsocks-tcp to shadowsocks preserving fields", func(t *testing.T) {
		raw := `{"role":"server","presets":[{"mode":"shadowsocks-tcp","enabled":true,"port":8388,"settings":{"cipher":"aes-256-gcm","password":"secret-ss-password"}}]}`
		var cfg UserConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("json.Unmarshal failed: %v", err)
		}
		if len(cfg.Presets) != 1 {
			t.Fatalf("expected 1 preset, got %d", len(cfg.Presets))
		}
		p := cfg.Presets[0]
		if p.Mode != ModeShadowsocks {
			t.Errorf("Mode = %q, want %q", p.Mode, ModeShadowsocks)
		}
		if !p.Enabled || p.Port != 8388 || p.Settings.Cipher != "aes-256-gcm" || p.Settings.Password != "secret-ss-password" {
			t.Errorf("migrated preset lost fields: %+v", p)
		}
	})

	t.Run("BackfillDefaults and Normalize migrate in-memory legacy mode", func(t *testing.T) {
		cfg := &UserConfig{
			Role: RoleServer,
			Presets: []ModeInfo{
				{
					Mode:    LegacyModeShadowsocksTCP,
					Enabled: true,
					Port:    8082,
					Settings: Settings{
						Cipher:   "chacha20-poly1305",
						Password: "keep-password",
					},
				},
			},
		}
		changes := cfg.BackfillDefaults()
		foundMigrationChange := false
		for _, ch := range changes {
			if strings.Contains(ch, "shadowsocks-tcp") && strings.Contains(ch, "shadowsocks") {
				foundMigrationChange = true
				break
			}
		}
		if !foundMigrationChange {
			t.Errorf("expected migration change note in BackfillDefaults, got %v", changes)
		}
		var found *ModeInfo
		for i := range cfg.Presets {
			if cfg.Presets[i].Mode == ModeShadowsocks {
				found = &cfg.Presets[i]
				break
			}
		}
		if found == nil {
			t.Fatal("ModeShadowsocks preset missing after BackfillDefaults")
		}
		if !found.Enabled || found.Port != 8082 || found.Settings.Password != "keep-password" {
			t.Errorf("migrated preset lost fields after Normalize: %+v", *found)
		}
	})
}

func TestValidatePortForwardRule(t *testing.T) {
	tests := []struct {
		name    string
		rule    PortForwardRule
		wantErr bool
	}{
		{
			name:    "valid tcp",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
			wantErr: false,
		},
		{
			name:    "valid udp",
			rule:    PortForwardRule{WANPort: 5353, TargetIP: "192.168.1.100", TargetPort: 53, Proto: "udp"},
			wantErr: false,
		},
		{
			name:    "valid default proto (empty)",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80},
			wantErr: false,
		},
		{
			name:    "valid tcp,udp",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp,udp"},
			wantErr: false,
		},
		{
			name:    "valid ipv6 target",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "fd00::100", TargetPort: 80, Proto: "tcp"},
			wantErr: false,
		},
		{
			name:    "invalid wan port zero",
			rule:    PortForwardRule{WANPort: 0, TargetIP: "192.168.1.100", TargetPort: 80},
			wantErr: true,
		},
		{
			name:    "invalid wan port too high",
			rule:    PortForwardRule{WANPort: 70000, TargetIP: "192.168.1.100", TargetPort: 80},
			wantErr: true,
		},
		{
			name:    "invalid target port zero",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 0},
			wantErr: true,
		},
		{
			name:    "invalid target port too high",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 65536},
			wantErr: true,
		},
		{
			name:    "empty target ip",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "", TargetPort: 80},
			wantErr: true,
		},
		{
			name:    "invalid target ip hostname",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "nas.local", TargetPort: 80},
			wantErr: true,
		},
		{
			name:    "invalid target ip cidr",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "192.168.1.0/24", TargetPort: 80},
			wantErr: true,
		},
		{
			name:    "invalid proto",
			rule:    PortForwardRule{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "sctp"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePortForwardRule(tc.rule)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidatePortForwardRule() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidateGatewayPorts_PortForward(t *testing.T) {
	baseCfg := func() *UserConfig {
		return &UserConfig{
			Role:       RoleGateway,
			APIInbound: 10085,
			Gateway: GatewayConfig{
				Mode:       "tun",
				TProxyPort: 12345,
			},
		}
	}

	t.Run("no port forwards", func(t *testing.T) {
		cfg := baseCfg()
		if err := ValidateGatewayPorts(cfg); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("valid port forwards", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Gateway.PortForwards = []PortForwardRule{
			{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
			{WANPort: 9090, TargetIP: "192.168.1.100", TargetPort: 90, Proto: "udp"},
		}
		if err := ValidateGatewayPorts(cfg); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("same wan port disjoint proto", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Gateway.PortForwards = []PortForwardRule{
			{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
			{WANPort: 8080, TargetIP: "192.168.1.200", TargetPort: 80, Proto: "udp"},
		}
		if err := ValidateGatewayPorts(cfg); err != nil {
			t.Errorf("expected disjoint proto on same port to succeed, got: %v", err)
		}
	})

	t.Run("conflict with api inbound", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Gateway.PortForwards = []PortForwardRule{
			{WANPort: 10085, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
		}
		if err := ValidateGatewayPorts(cfg); err == nil {
			t.Error("expected conflict with api inbound port 10085, got nil")
		}
	})

	t.Run("conflict with tproxy port in tproxy mode", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Gateway.Mode = "tproxy"
		cfg.Gateway.PortForwards = []PortForwardRule{
			{WANPort: 12345, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
		}
		if err := ValidateGatewayPorts(cfg); err == nil {
			t.Error("expected conflict with tproxy base port 12345, got nil")
		}
	})

	t.Run("conflict between port forwards same proto", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Gateway.PortForwards = []PortForwardRule{
			{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp"},
			{WANPort: 8080, TargetIP: "192.168.1.200", TargetPort: 8080, Proto: "tcp"},
		}
		if err := ValidateGatewayPorts(cfg); err == nil {
			t.Error("expected duplicate port forward conflict, got nil")
		}
	})

	t.Run("conflict between port forwards overlapping proto", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Gateway.PortForwards = []PortForwardRule{
			{WANPort: 8080, TargetIP: "192.168.1.100", TargetPort: 80, Proto: "tcp,udp"},
			{WANPort: 8080, TargetIP: "192.168.1.200", TargetPort: 8080, Proto: "tcp"},
		}
		if err := ValidateGatewayPorts(cfg); err == nil {
			t.Error("expected overlapping proto conflict, got nil")
		}
	})
}

func TestCommitStagingPreservesTunEnabled(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	active := &UserConfig{
		Role: RoleGateway,
	}
	if err := active.SaveEx(false); err != nil {
		t.Fatal(err)
	}

	stg := &UserConfig{
		Role: RoleGateway,
	}
	if err := stg.SaveEx(true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(GetGatewayConfPath(), []byte("set mode tproxy\nset tun true\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := CommitStaging(); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadConfigEx(false)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Gateway.EffectiveTUNEnabled() {
		t.Fatalf("expected EffectiveTUNEnabled true, got false")
	}
	if !loaded.Gateway.TUNEnabled {
		t.Fatalf("expected TUNEnabled true, got false")
	}
}

func TestBackfillDefaultsMLDSA65(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:    ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "pkg.go.dev",
				Dest:    "pkg.go.dev:443",
				Settings: Settings{
					MLDSA65Seed:   "vision-seed",
					MLDSA65Verify: "vision-verify",
				},
			},
			{
				Mode:    ModeVLESSReality,
				Enabled: true,
				Port:    8443,
				SNI:     "pkg.go.dev",
				Dest:    "pkg.go.dev:443",
				Settings: Settings{
					MLDSA65Seed:   "reality-seed",
					MLDSA65Verify: "reality-verify",
				},
			},
			{
				Mode:    ModeHysteria2,
				Enabled: false,
				Port:    443,
				Settings: Settings{
					MLDSA65Seed:   "bad-seed",
					MLDSA65Verify: "bad-verify",
				},
			},
			{
				Mode:    ModeVLESSXHTTP,
				Enabled: false,
				Port:    2053,
				Settings: Settings{
					MLDSA65Seed: "bad-seed-2",
				},
			},
		},
	}

	changes := cfg.BackfillDefaults()
	joined := strings.Join(changes, "\n")
	if !strings.Contains(joined, "cleared unsupported mldsa65 settings for preset hysteria2") {
		t.Errorf("expected hysteria2 mldsa65 cleared change, got: %s", joined)
	}
	if !strings.Contains(joined, "cleared unsupported mldsa65 settings for preset vless-xhttp-kem768") {
		t.Errorf("expected vless-xhttp-kem768 mldsa65 cleared change, got: %s", joined)
	}

	for _, p := range cfg.Presets {
		switch p.Mode {
		case ModeVLESSVision:
			if p.Settings.MLDSA65Seed != "vision-seed" || p.Settings.MLDSA65Verify != "vision-verify" {
				t.Errorf("ModeVLESSVision mldsa65 unexpectedly altered: %+v", p.Settings)
			}
		case ModeVLESSReality:
			if p.Settings.MLDSA65Seed != "reality-seed" || p.Settings.MLDSA65Verify != "reality-verify" {
				t.Errorf("ModeVLESSReality mldsa65 unexpectedly altered: %+v", p.Settings)
			}
		default:
			if p.Settings.MLDSA65Seed != "" || p.Settings.MLDSA65Verify != "" {
				t.Errorf("non-REALITY preset %s still has mldsa65 fields: %+v", p.Mode, p.Settings)
			}
		}
	}

	// Partial/incomplete ML-DSA-65 keypair on a REALITY preset should be cleared
	partialCfg := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{
				Mode:    ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "pkg.go.dev",
				Dest:    "pkg.go.dev:443",
				Settings: Settings{
					MLDSA65Seed: "only-seed-no-verify",
				},
			},
		},
	}
	partialChanges := strings.Join(partialCfg.BackfillDefaults(), "\n")
	if !strings.Contains(partialChanges, "cleared incomplete mldsa65 keypair for preset vless-vision-reality-tcp") {
		t.Errorf("expected incomplete keypair cleared, got: %s", partialChanges)
	}
	if partialCfg.Presets[0].Settings.MLDSA65Seed != "" || partialCfg.Presets[0].Settings.MLDSA65Verify != "" {
		t.Errorf("expected partial mldsa65 fields cleared, got %+v", partialCfg.Presets[0].Settings)
	}
}

func TestNormalizeAndValidateGatewayDNS(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"intercept", DNSModeIntercept, false},
		{" LOCAL ", DNSModeLocal, false},
		{"Off", DNSModeOff, false},
		{"", "", true},
		{"bogus", "", true},
	} {
		got, err := NormalizeDNSMode(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeDNSMode(%q) err = %v, wantErr = %v", tc.raw, err, tc.wantErr)
		}
		if got != tc.want {
			t.Errorf("NormalizeDNSMode(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if got := (GatewayConfig{}).EffectiveDNSMode(); got != DNSModeIntercept {
		t.Errorf("empty EffectiveDNSMode() = %q, want %q", got, DNSModeIntercept)
	}
	if got := (GatewayConfig{DNSMode: "local"}).EffectiveDNSMode(); got != DNSModeLocal {
		t.Errorf("local EffectiveDNSMode() = %q, want %q", got, DNSModeLocal)
	}
	if got := (GatewayConfig{DNSMode: "off"}).EffectiveDNSMode(); got != DNSModeOff {
		t.Errorf("off EffectiveDNSMode() = %q, want %q", got, DNSModeOff)
	}

	validCases := []GatewayConfig{
		{},
		{DNSMode: "intercept", DNSListen: ":53"},
		{DNSMode: "local"},
		{DNSMode: "off"},
	}
	for i, gw := range validCases {
		cfg := &UserConfig{Role: RoleGateway, Gateway: gw}
		if err := ValidateGatewayDNS(cfg); err != nil {
			t.Errorf("case %d: expected valid gateway DNS, got: %v", i, err)
		}
	}

	invalidCases := []GatewayConfig{
		{DNSMode: "unknown"},
		{DNSMode: "local", DNSListen: ":53"},
		{DNSMode: "off", DNSListen: "127.0.0.1:5353"},
	}
	for i, gw := range invalidCases {
		cfg := &UserConfig{Role: RoleGateway, Gateway: gw}
		if err := ValidateGatewayDNS(cfg); err == nil {
			t.Errorf("case %d (%+v): expected validation error, got nil", i, gw)
		}
	}
}

func TestLoadConfigRawExAndSaveJSON_NoSideEffects(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("config dir is fixed for root")
	}
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	// 1. Legacy inline gateway JSON: LoadConfigRawEx must NOT create gateway.conf or run BackfillDefaults.
	legacy := `{"role":"gateway","gateway":{"mode":"tun","wan_interface":"eth0","relay_alias":"hk"}}`
	if err := os.WriteFile(GetConfigPath(), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := LoadConfigRawEx(false)
	if err != nil {
		t.Fatalf("LoadConfigRawEx(false) error = %v", err)
	}
	if !raw.HasLegacyInlineGateway() {
		t.Fatal("expected HasLegacyInlineGateway() = true")
	}
	if raw.UUID != "" {
		t.Errorf("LoadConfigRawEx unexpectedly backfilled UUID = %q", raw.UUID)
	}
	if GatewayConfExists() {
		t.Fatal("LoadConfigRawEx unexpectedly wrote gateway.conf")
	}
	if raw.Gateway.Mode != "tun" || raw.Gateway.RelayAlias != "hk" {
		t.Errorf("inline gateway not preserved in raw load: %+v", raw.Gateway)
	}

	// 2. With gateway.conf present: SaveJSON must NOT invoke GatewayConfigSaver or alter gateway.conf.
	gwConfContent := "# custom gateway.conf\nset state proxy\nset mode tproxy\nset nat_disabled true\nset relay hk\n"
	if err := os.WriteFile(GetGatewayConfPath(), []byte(gwConfContent), 0600); err != nil {
		t.Fatal(err)
	}
	prevSaver := GatewayConfigSaver
	saverCalled := false
	GatewayConfigSaver = func(gw *GatewayConfig, staging bool) error {
		saverCalled = true
		return nil
	}
	t.Cleanup(func() { GatewayConfigSaver = prevSaver })

	loaded, err := LoadConfigRawEx(false)
	if err != nil {
		t.Fatalf("LoadConfigRawEx with gateway.conf error = %v", err)
	}
	if !loaded.Gateway.NATDisabled || loaded.Gateway.RelayAlias != "hk" {
		t.Errorf("defaultGatewayConfLoader failed to parse nat_disabled/relay: %+v", loaded.Gateway)
	}
	if err := loaded.SaveJSON(false); err != nil {
		t.Fatalf("SaveJSON(false) error = %v", err)
	}
	if saverCalled {
		t.Fatal("SaveJSON unexpectedly invoked GatewayConfigSaver")
	}
	afterGW, err := os.ReadFile(GetGatewayConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(afterGW) != gwConfContent {
		t.Fatalf("SaveJSON altered gateway.conf:\n%s", string(afterGW))
	}
}

func TestLoadConfigEx_MigratesLegacyPathAfterLoadingGatewayConf(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("config dir is fixed for root")
	}
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	cfgJSON := `{
  "role": "gateway",
  "uuid": "11112222333344445555666677778888",
  "custom_outbounds": [{"alias": "hk", "enabled": true, "user_uuid": "aaaa1111bbbb2222cccc3333dddd4444", "config": {}}],
  "path": {"enabled": true, "listen": "127.0.0.1:2828", "token": "gw-path-token", "idle_seconds": 20}
}`
	if err := os.WriteFile(GetConfigPath(), []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(GetGatewayConfPath(), []byte("set state proxy\nset relay hk\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadConfigEx(false)
	if err != nil {
		t.Fatalf("LoadConfigEx(false) error = %v", err)
	}
	if loaded.CustomOutbounds[0].Path == nil || loaded.CustomOutbounds[0].Path.Token != "gw-path-token" {
		t.Fatalf("LoadConfigEx did not migrate legacy path using relay from gateway.conf: %#v", loaded.CustomOutbounds[0].Path)
	}
	if loaded.Path.Token != "" {
		t.Errorf("legacy top-level path token remained populated: %#v", loaded.Path)
	}
}

func TestBackfillJSONDefaults_DoesNotMutateGateway(t *testing.T) {
	cfg := &UserConfig{
		Role:            RoleGateway,
		UUID:            "11112222333344445555666677778888",
		Presets:         []ModeInfo{},
		CustomOutbounds: []CustomOutbound{},
		Guests:          []GuestConfig{},
		Subscriptions:   []Subscription{},
		GuestSubBind:    "127.0.0.1",
		Endpoints:       map[string]EndpointConfig{"default": {Type: EndpointTypeAuto, Family: "v4"}},
		Gateway: GatewayConfig{
			Mode:          "tproxy",
			LANInterfaces: []string{"eth1", "eth2"},
			LANInterface:  "eth1",
			TProxyPort:    0, // omitted default in gateway.conf
		},
	}

	changes := cfg.BackfillJSONDefaults()
	if len(changes) != 0 {
		t.Fatalf("expected 0 JSON backfill changes on clean gateway, got %v", changes)
	}
	if cfg.Gateway.TProxyPort != 0 || cfg.Gateway.LANInterface != "eth1" {
		t.Errorf("BackfillJSONDefaults mutated Gateway fields: %+v", cfg.Gateway)
	}
}
