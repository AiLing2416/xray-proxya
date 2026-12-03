package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"xray-proxya/internal/config"

	"github.com/spf13/cobra"
)

func TestShowResolveIPs_DefaultUsesIPv4(t *testing.T) {
	origV4 := getPublicIPv4Func
	origV6 := getPublicIPv6Func
	origLocal := getLocalIPFunc
	defer func() {
		getPublicIPv4Func = origV4
		getPublicIPv6Func = origV6
		getLocalIPFunc = origLocal
		showIPv4 = true
		showIPv6 = false
	}()

	getPublicIPv4Func = func() string { return "198.51.100.1" }
	getPublicIPv6Func = func() string { return "2001:db8::1" }
	getLocalIPFunc = func() string { return "10.0.0.2" }

	cmd := &cobra.Command{}
	cmd.Flags().BoolVarP(&showIPv4, "ipv4", "4", true, "")
	cmd.Flags().BoolVarP(&showIPv6, "ipv6", "6", false, "")

	ips := resolveShowIPs(cmd)
	if len(ips) != 1 || ips[0] != "198.51.100.1" {
		t.Fatalf("resolveShowIPs() = %v, want [198.51.100.1]", ips)
	}
}

func TestShowResolveIPs_ExplicitIPv6Only(t *testing.T) {
	origV4 := getPublicIPv4Func
	origV6 := getPublicIPv6Func
	origLocal := getLocalIPFunc
	defer func() {
		getPublicIPv4Func = origV4
		getPublicIPv6Func = origV6
		getLocalIPFunc = origLocal
		showIPv4 = true
		showIPv6 = false
	}()

	getPublicIPv4Func = func() string { return "198.51.100.1" }
	getPublicIPv6Func = func() string { return "2001:db8::1" }
	getLocalIPFunc = func() string { return "10.0.0.2" }

	cmd := &cobra.Command{}
	cmd.Flags().BoolVarP(&showIPv4, "ipv4", "4", true, "")
	cmd.Flags().BoolVarP(&showIPv6, "ipv6", "6", false, "")
	if err := cmd.Flags().Set("ipv6", "true"); err != nil {
		t.Fatalf("Set ipv6 error: %v", err)
	}

	ips := resolveShowIPs(cmd)
	if len(ips) != 1 || ips[0] != "2001:db8::1" {
		t.Fatalf("resolveShowIPs() with --ipv6 = %v, want [2001:db8::1]", ips)
	}
}

func TestShowResolveIPs_ExplicitIPv6NoFallbackToIPv4(t *testing.T) {
	origV4 := getPublicIPv4Func
	origV6 := getPublicIPv6Func
	origLocal := getLocalIPFunc
	defer func() {
		getPublicIPv4Func = origV4
		getPublicIPv6Func = origV6
		getLocalIPFunc = origLocal
		showIPv4 = true
		showIPv6 = false
	}()

	getPublicIPv4Func = func() string { return "198.51.100.1" }
	getPublicIPv6Func = func() string { return "" } // No public IPv6
	getLocalIPFunc = func() string { return "10.0.0.2" }

	cmd := &cobra.Command{}
	cmd.Flags().BoolVarP(&showIPv4, "ipv4", "4", true, "")
	cmd.Flags().BoolVarP(&showIPv6, "ipv6", "6", false, "")
	if err := cmd.Flags().Set("ipv6", "true"); err != nil {
		t.Fatalf("Set ipv6 error: %v", err)
	}

	ips := resolveShowIPs(cmd)
	if len(ips) != 0 {
		t.Fatalf("resolveShowIPs() with missing IPv6 = %v, want empty (no fallback to IPv4)", ips)
	}
}

func TestShowResolveIPs_ExplicitDualStack(t *testing.T) {
	origV4 := getPublicIPv4Func
	origV6 := getPublicIPv6Func
	origLocal := getLocalIPFunc
	defer func() {
		getPublicIPv4Func = origV4
		getPublicIPv6Func = origV6
		getLocalIPFunc = origLocal
		showIPv4 = true
		showIPv6 = false
	}()

	getPublicIPv4Func = func() string { return "198.51.100.1" }
	getPublicIPv6Func = func() string { return "2001:db8::1" }
	getLocalIPFunc = func() string { return "10.0.0.2" }

	cmd := &cobra.Command{}
	cmd.Flags().BoolVarP(&showIPv4, "ipv4", "4", true, "")
	cmd.Flags().BoolVarP(&showIPv6, "ipv6", "6", false, "")
	if err := cmd.Flags().Set("ipv4", "true"); err != nil {
		t.Fatalf("Set ipv4 error: %v", err)
	}
	if err := cmd.Flags().Set("ipv6", "true"); err != nil {
		t.Fatalf("Set ipv6 error: %v", err)
	}

	ips := resolveShowIPs(cmd)
	if len(ips) != 2 || ips[0] != "198.51.100.1" || ips[1] != "2001:db8::1" {
		t.Fatalf("resolveShowIPs() dual stack = %v, want [198.51.100.1, 2001:db8::1]", ips)
	}
}

func TestFormatAddressDisplay(t *testing.T) {
	testCases := []struct {
		addrInput   string
		wantType    string
		wantDisplay string
	}{
		{"custom.domain.com", "Hostname", "custom.domain.com"},
		{"87.229.95.124", "IP", "87.229.95.124"},
		{"2001:db8::1", "IP", "[2001:db8::1]"},
		{"[2001:db8::1]", "IP", "[2001:db8::1]"},
	}

	for _, tc := range testCases {
		gotType, gotDisplay := formatAddressDisplay(tc.addrInput)
		if gotType != tc.wantType || gotDisplay != tc.wantDisplay {
			t.Errorf("formatAddressDisplay(%q) = (%q, %q), want (%q, %q)",
				tc.addrInput, gotType, gotDisplay, tc.wantType, tc.wantDisplay)
		}
	}
}

func TestShowCmd_ExecutionMultiIPAndHeaders(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-1234",
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "mock.com",
				Dest:    "mock.com:443",
			},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	origV4 := getPublicIPv4Func
	origV6 := getPublicIPv6Func
	origLocal := getLocalIPFunc
	defer func() {
		getPublicIPv4Func = origV4
		getPublicIPv6Func = origV6
		getLocalIPFunc = origLocal
		showIPv4 = true
		showIPv6 = false
		showCmd.Flags().Lookup("ipv4").Changed = false
		showCmd.Flags().Lookup("ipv6").Changed = false
	}()

	getPublicIPv4Func = func() string { return "198.51.100.1" }
	getPublicIPv6Func = func() string { return "2001:db8::1" }
	showIPv4 = true
	showIPv6 = true
	showCmd.Flags().Lookup("ipv4").Changed = true
	showCmd.Flags().Lookup("ipv6").Changed = true

	// Capture stdout
	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := showCmd.RunE(showCmd, []string{})

	w.Close()
	os.Stdout = origStdout

	if err != nil {
		t.Fatalf("showCmd.RunE failed: %v", err)
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	output := buf.String()

	if !strings.Contains(output, "Sharing Links for Admin, Using IP 198.51.100.1") {
		t.Errorf("output missing IPv4 atomic group header: %s", output)
	}
	if !strings.Contains(output, "Sharing Links for Admin, Using IP [2001:db8::1]") {
		t.Errorf("output missing IPv6 atomic group header: %s", output)
	}
	if !strings.Contains(output, showDivider) {
		t.Errorf("output missing 59-char divider: %s", output)
	}
	if strings.Contains(output, "→ SHARING LINKS") {
		t.Errorf("output should not contain old banner: %s", output)
	}
	if strings.Contains(output, "=== Address:") {
		t.Errorf("output should not contain nested address header: %s", output)
	}
	if strings.Contains(output, "# DIRECT") {
		t.Errorf("output should not contain old direct header: %s", output)
	}
}

func TestShowCmd_GuestAndRelayAtomicHeaders(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-5678",
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "mock.com",
				Dest:    "mock.com:443",
			},
		},
		Guests: []config.GuestConfig{
			{Alias: "tom", UUID: "uuid-tom", Enabled: true},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "exti-1", Enabled: true, UserUUID: "uuid-relay", Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	origV4 := getPublicIPv4Func
	defer func() {
		getPublicIPv4Func = origV4
		showGuest = ""
		showRelay = ""
	}()
	getPublicIPv4Func = func() string { return "87.229.95.124" }

	// Test Guest
	showGuest = "Tom"
	showRelay = ""
	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := showCmd.RunE(showCmd, []string{})
	w.Close()
	os.Stdout = origStdout
	if err != nil {
		t.Fatalf("showCmd.RunE guest failed: %v", err)
	}
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	guestOut := buf.String()
	if !strings.Contains(guestOut, "Sharing Links for Guest tom, Using IP 87.229.95.124") {
		t.Errorf("expected Guest tom header, got: %s", guestOut)
	}

	// Test Relay
	showGuest = ""
	showRelay = "exti-1"
	r2, w2, _ := os.Pipe()
	os.Stdout = w2

	err = showCmd.RunE(showCmd, []string{})
	w2.Close()
	os.Stdout = origStdout
	if err != nil {
		t.Fatalf("showCmd.RunE relay failed: %v", err)
	}
	buf.Reset()
	_, _ = io.Copy(&buf, r2)
	relayOut := buf.String()
	if !strings.Contains(relayOut, "Sharing Links for Relay exti-1, Using IP 87.229.95.124") {
		t.Errorf("expected Relay exti-1 header, got: %s", relayOut)
	}
}

func TestShowCmd_NoIPError(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-1234",
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	origV4 := getPublicIPv4Func
	origV6 := getPublicIPv6Func
	origLocal := getLocalIPFunc
	defer func() {
		getPublicIPv4Func = origV4
		getPublicIPv6Func = origV6
		getLocalIPFunc = origLocal
		showIPv4 = true
		showIPv6 = false
		showCmd.Flags().Lookup("ipv6").Changed = false
	}()

	getPublicIPv4Func = func() string { return "" }
	getPublicIPv6Func = func() string { return "" }
	getLocalIPFunc = func() string { return "" }
	showIPv6 = true
	showCmd.Flags().Lookup("ipv6").Changed = true

	err := showCmd.RunE(showCmd, []string{})
	if err == nil {
		t.Fatal("expected error when no IP address found, got nil")
	}
}

func TestShowCmd_EndpointFlag(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-ep",
		Presets: []config.ModeInfo{{
			Mode:    config.ModeVLESSVision,
			Enabled: true,
			Port:    443,
			SNI:     "example.com",
			Settings: config.Settings{
				PublicKey: "pub",
				ShortID:   "abcd",
			},
		}},
		Endpoints: map[string]config.EndpointConfig{
			"my-domain": {
				Type: config.EndpointTypeStatic,
				Host: "test.example.com",
			},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	defer func() {
		showEndpoint = "default"
		showCmd.Flags().Lookup("endpoint").Changed = false
		_ = showCmd.Flags().Lookup("endpoint").Value.Set("default")
	}()

	showEndpoint = "my-domain"
	showCmd.Flags().Lookup("endpoint").Changed = true

	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := showCmd.RunE(showCmd, []string{})
	w.Close()
	os.Stdout = origStdout
	if err != nil {
		t.Fatalf("showCmd.RunE with --endpoint failed: %v", err)
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	output := buf.String()

	if !strings.Contains(output, "@test.example.com:443?") {
		t.Errorf("expected @test.example.com:443? in output, got: %s", output)
	}
}

func TestShowCmd_DefaultEndpointAppliedWithoutFlag(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-def-ep",
		Presets: []config.ModeInfo{{
			Mode:    config.ModeVLESSVision,
			Enabled: true,
			Port:    443,
			SNI:     "example.com",
			Settings: config.Settings{
				PublicKey: "pub",
				ShortID:   "abcd",
			},
		}},
		Endpoints: map[string]config.EndpointConfig{
			"default": {
				Type: config.EndpointTypeStatic,
				Host: "node.example.com",
			},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	defer func() {
		showEndpoint = "default"
		showCmd.Flags().Lookup("endpoint").Changed = false
		_ = showCmd.Flags().Lookup("endpoint").Value.Set("default")
	}()

	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := showCmd.RunE(showCmd, []string{})
	w.Close()
	os.Stdout = origStdout
	if err != nil {
		t.Fatalf("showCmd.RunE failed: %v", err)
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	output := buf.String()

	if !strings.Contains(output, "@node.example.com:443?") {
		t.Errorf("expected @node.example.com:443? in output without --endpoint flag, got: %s", output)
	}
}

func TestShowCmd_QRCodeFlag(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-qr",
		Presets: []config.ModeInfo{{
			Mode:    config.ModeVLESSVision,
			Enabled: true,
			Port:    443,
			SNI:     "example.com",
			Settings: config.Settings{
				PublicKey: "pub",
				ShortID:   "abcd",
			},
		}},
		Endpoints: map[string]config.EndpointConfig{
			"default": {
				Type: config.EndpointTypeStatic,
				Host: "198.51.100.1",
			},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	defer func() {
		showQRCode = false
		showQRInvert = false
		showCmd.Flags().Lookup("qrcode").Changed = false
		_ = showCmd.Flags().Lookup("qrcode").Value.Set("false")
		showCmd.Flags().Lookup("qr-invert").Changed = false
		_ = showCmd.Flags().Lookup("qr-invert").Value.Set("false")
	}()

	// 1. Run with --qrcode
	showQRCode = true
	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(readDone)
	}()

	err := showCmd.RunE(showCmd, []string{})
	w.Close()
	<-readDone
	os.Stdout = origStdout
	r.Close()
	if err != nil {
		t.Fatalf("showCmd.RunE failed: %v", err)
	}

	output := buf.String()

	if !strings.Contains(output, "vless://test-uuid-show-qr@198.51.100.1:443") {
		t.Errorf("expected vless link in output, got: %s", output)
	}
	if !strings.Contains(output, "█") || !strings.Contains(output, "▀") {
		t.Errorf("expected QR code blocks in output when --qrcode is set, got: %s", output)
	}

	// 2. Run without --qrcode
	showQRCode = false
	r2, w2, _ := os.Pipe()
	os.Stdout = w2

	var buf2 bytes.Buffer
	readDone2 := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf2, r2)
		close(readDone2)
	}()

	err = showCmd.RunE(showCmd, []string{})
	w2.Close()
	<-readDone2
	os.Stdout = origStdout
	r2.Close()
	if err != nil {
		t.Fatalf("showCmd.RunE without qrcode failed: %v", err)
	}

	output2 := buf2.String()

	if !strings.Contains(output2, "vless://test-uuid-show-qr@198.51.100.1:443") {
		t.Errorf("expected vless link in output, got: %s", output2)
	}
	if strings.Contains(output2, "▀") {
		t.Errorf("unexpected QR code blocks in output when --qrcode is false, got: %s", output2)
	}
}

func TestShowCmd_GuestEndpointRespectedWithoutFlag(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-guest-ep",
		Presets: []config.ModeInfo{{
			Mode:    config.ModeVLESSVision,
			Enabled: true,
			Port:    443,
			SNI:     "example.com",
			Settings: config.Settings{
				PublicKey: "pub",
				ShortID:   "abcd",
			},
		}},
		Endpoints: map[string]config.EndpointConfig{
			"default": {Type: config.EndpointTypeStatic, Host: "default.example.com"},
			"hk-ep":   {Type: config.EndpointTypeStatic, Host: "hk.example.com"},
			"ovr-ep":  {Type: config.EndpointTypeStatic, Host: "override.example.com"},
		},
		Guests: []config.GuestConfig{
			{Alias: "alice", UUID: "uuid-alice", Enabled: true, Endpoint: "hk-ep"},
			{Alias: "bob", UUID: "uuid-bob", Enabled: true, Endpoint: ""},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	defer func() {
		showGuest = ""
		showAll = false
		showEndpoint = "default"
		showCmd.Flags().Lookup("endpoint").Changed = false
		_ = showCmd.Flags().Lookup("endpoint").Value.Set("default")
	}()

	captureShow := func() string {
		origStdout := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		err := showCmd.RunE(showCmd, []string{})
		w.Close()
		os.Stdout = origStdout
		if err != nil {
			t.Fatalf("showCmd.RunE failed: %v", err)
		}
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		return buf.String()
	}

	// 1. show -g alice (no -e) -> uses hk.example.com
	showGuest = "alice"
	showAll = false
	outAlice := captureShow()
	if !strings.Contains(outAlice, "uuid-alice@hk.example.com:443?") {
		t.Errorf("expected alice to use hk.example.com, got: %s", outAlice)
	}

	// 2. show -g bob (no -e) -> falls back to default.example.com
	showGuest = "bob"
	outBob := captureShow()
	if !strings.Contains(outBob, "uuid-bob@default.example.com:443?") {
		t.Errorf("expected bob to fall back to default.example.com, got: %s", outBob)
	}

	// 3. show --all (no -e) -> Admin & bob use default.example.com, alice uses hk.example.com
	showGuest = ""
	showAll = true
	outAll := captureShow()
	if !strings.Contains(outAll, "test-uuid-show-guest-ep@default.example.com:443?") {
		t.Errorf("expected Admin to use default.example.com in --all, got: %s", outAll)
	}
	if !strings.Contains(outAll, "uuid-alice@hk.example.com:443?") {
		t.Errorf("expected alice to use hk.example.com in --all, got: %s", outAll)
	}
	if !strings.Contains(outAll, "uuid-bob@default.example.com:443?") {
		t.Errorf("expected bob to use default.example.com in --all, got: %s", outAll)
	}

	// 4. show -g alice -e ovr-ep -> explicit -e overrides guest.Endpoint
	showAll = false
	showGuest = "alice"
	showEndpoint = "ovr-ep"
	showCmd.Flags().Lookup("endpoint").Changed = true
	outOverride := captureShow()
	if !strings.Contains(outOverride, "uuid-alice@override.example.com:443?") {
		t.Errorf("expected explicit -e to override guest endpoint, got: %s", outOverride)
	}
}

func TestShowCmd_DynamicV6IsolatedClearGuidance(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-iso",
		Presets: []config.ModeInfo{{
			Mode:    config.ModeVLESSVision,
			Enabled: true,
			Port:    443,
			SNI:     "example.com",
			Settings: config.Settings{
				PublicKey: "pub",
				ShortID:   "abcd",
			},
		}},
		Endpoints: map[string]config.EndpointConfig{
			"default": {
				Type:      config.EndpointTypeDynamicV6,
				Subnet:    "fd00:82:200::/64",
				Interface: "eth0",
				Profile:   config.RotationProfileIsolated,
			},
			"static-ep": {
				Type: config.EndpointTypeStatic,
				Host: "static.example.com",
			},
		},
		Guests: []config.GuestConfig{
			{Alias: "alice", UUID: "uuid-alice", Enabled: true, Endpoint: "default"},
			{Alias: "bob", UUID: "uuid-bob", Enabled: true, Endpoint: "static-ep"},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	defer func() {
		showGuest = ""
		showAll = false
		showEndpoint = "default"
		showCmd.Flags().Lookup("endpoint").Changed = false
		_ = showCmd.Flags().Lookup("endpoint").Value.Set("default")
	}()

	// 1. Default `show` (Admin) returns clear isolated guidance instead of silently falling back to IPv4
	showGuest = ""
	showAll = false
	err := showCmd.RunE(showCmd, []string{})
	if err == nil {
		t.Fatalf("expected error for unleasable isolated dynamic-v6 default endpoint, got nil")
	}
	if !strings.Contains(err.Error(), "dynamic-v6 (isolated)") || !strings.Contains(err.Error(), "--consumer admin") {
		t.Errorf("unexpected error message for admin isolated endpoint: %v", err)
	}

	// 2. `show -g alice` returns clear isolated guidance for consumer guest:alice
	showGuest = "alice"
	err = showCmd.RunE(showCmd, []string{})
	if err == nil {
		t.Fatalf("expected error for guest alice on isolated dynamic-v6, got nil")
	}
	if !strings.Contains(err.Error(), "--consumer guest:alice") {
		t.Errorf("unexpected error message for guest:alice isolated endpoint: %v", err)
	}

	// 3. `show --all` skips Admin & alice with notices, but still renders bob (static-ep)
	showGuest = ""
	showAll = true
	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err = showCmd.RunE(showCmd, []string{})
	w.Close()
	os.Stdout = origStdout
	if err != nil {
		t.Fatalf("show --all should not abort on isolated default endpoint, got: %v", err)
	}
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	out := buf.String()
	if !strings.Contains(out, "Skipping Admin") {
		t.Errorf("expected Skipping Admin notice in show --all, got: %s", out)
	}
	if !strings.Contains(out, "Skipping Guest alice") {
		t.Errorf("expected Skipping Guest alice notice in show --all, got: %s", out)
	}
	if !strings.Contains(out, "uuid-bob@static.example.com:443?") {
		t.Errorf("expected bob's static endpoint link in show --all, got: %s", out)
	}
}

func TestShowCmd_QRCodeGracefulDegradation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	longVerify := strings.Repeat("Z", 2603)
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-show-pq",
		Presets: []config.ModeInfo{
			{
				Mode:        config.ModeVLESSVision,
				Enabled:     true,
				Port:        443,
				SNI:         "pkg.go.dev",
				Dest:        "pkg.go.dev:443",
				Fingerprint: "chrome",
				Settings: config.Settings{
					PublicKey:     "pub-vision",
					ShortID:       "1234abcd",
					MLDSA65Seed:   "seed-vision",
					MLDSA65Verify: longVerify,
				},
			},
			{
				Mode:        config.ModeVLESSReality,
				Enabled:     true,
				Port:        8443,
				SNI:         "pkg.go.dev",
				Dest:        "pkg.go.dev:443",
				Path:        "/xhttp",
				Fingerprint: "firefox",
				Settings: config.Settings{
					PublicKey: "pub-reality",
					ShortID:   "5678ef01",
				},
			},
			{
				Mode:    config.ModeVLESSXHTTP,
				Enabled: true,
				Port:    2053,
				Path:    "/kem",
				Settings: config.Settings{
					Password: "mlkem768x25519plus.native.0rtt." + strings.Repeat("K", 1600),
				},
			},
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	origV4 := getPublicIPv4Func
	origV6 := getPublicIPv6Func
	origLocal := getLocalIPFunc
	defer func() {
		getPublicIPv4Func = origV4
		getPublicIPv6Func = origV6
		getLocalIPFunc = origLocal
		showIPv4 = true
		showIPv6 = false
		showAll = false
		showGuest = ""
		showRelay = ""
		showOutbound = ""
		showQRCode = false
		showQRInvert = false
		showEndpoint = "default"
		showCmd.Flags().Lookup("qrcode").Changed = false
		showCmd.Flags().Lookup("endpoint").Changed = false
	}()

	getPublicIPv4Func = func() string { return "198.51.100.1" }
	showIPv4 = true
	showIPv6 = false
	showAll = false
	showGuest = ""
	showRelay = ""
	showOutbound = ""
	showQRCode = true
	showQRInvert = false
	showEndpoint = "default"

	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := showCmd.RunE(showCmd, []string{})
	_ = w.Close()
	os.Stdout = origStdout
	if err != nil {
		t.Fatalf("showCmd.RunE failed: %v", err)
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	out := buf.String()

	if !strings.Contains(out, "&pqv="+longVerify+"#") {
		t.Errorf("expected full pqv link in show -q output")
	}
	wantNotice := "(QR code omitted: link too long for terminal QR; copy the link directly or use 'xray-proxya sub show -q' instead)"
	if !strings.Contains(out, wantNotice) {
		t.Errorf("expected graceful QR omission notice in output, got:\n%s", out)
	}
	if !strings.Contains(out, "vless://test-uuid-show-pq@198.51.100.1:8443?") {
		t.Errorf("expected short Reality link in output")
	}
	if !strings.Contains(out, "vless://test-uuid-show-pq@198.51.100.1:2053?") {
		t.Errorf("expected ~1700-byte ML-KEM-768 link in output")
	}
	if strings.Count(out, wantNotice) != 1 {
		t.Errorf("expected exactly 1 QR omission notice (only for pqv link, not ML-KEM-768 or short Reality), got %d", strings.Count(out, wantNotice))
	}
	if !strings.Contains(out, "█") {
		t.Errorf("expected QR code blocks to still render for the short and ML-KEM-768 links")
	}
}


