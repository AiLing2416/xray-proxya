package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"xray-proxya/internal/config"
)

func TestRenderPresetsWithSkin(t *testing.T) {
	active := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:       config.ModeVLESSReality,
				Port:       443,
				Enabled:    true,
				Skin:       "seafile",
				SkinDomain: "sea.example.com",
			},
		},
	}
	staging := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:       config.ModeVLESSReality,
				Port:       443,
				Enabled:    true,
				Skin:       "nextcloud",
				SkinDomain: "cloud.example.com",
			},
		},
	}

	out := RenderPresets(active, staging, 0, 120)
	if !strings.Contains(out, "SKIN") {
		t.Errorf("expected RenderPresets output to contain 'SKIN' header, got: %s", out)
	}
	if !strings.Contains(out, "LISTEN") {
		t.Errorf("expected RenderPresets output to contain 'LISTEN' header, got: %s", out)
	}
	if !strings.Contains(out, "nextcloud (cloud.example.com)") {
		t.Errorf("expected RenderPresets output to contain skin name and domain on wide terminal, got: %s", out)
	}
	// Since active skin differs from staging skin, it must show [*] indicator
	if !strings.Contains(out, "[*]") {
		t.Errorf("expected RenderPresets to show [*] modified indicator when skin changes, got: %s", out)
	}
}

func TestRenderPresetsDropsSkinDomainWhenCrowded(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:       config.ModeVLESSVision,
				Port:       443,
				Listen:     "127.0.0.1,10.10.0.2",
				Enabled:    true,
				Skin:       "nextcloud",
				SkinDomain: "cloud.very-long-domain.example.com",
			},
		},
	}

	// Crowded medium width drops parenthesized domain while keeping full skin name
	medium := RenderPresetsWindow(cfg, cfg, 0, 95, 10, 0)
	if !strings.Contains(medium, "nextcloud") {
		t.Errorf("expected medium crowded table to keep skin name, got:\n%s", medium)
	}
	if strings.Contains(medium, "cloud.very-long-domain.example.com") {
		t.Errorf("expected medium crowded table to drop skin domain, got:\n%s", medium)
	}
	for i, line := range strings.Split(medium, "\n") {
		if w := visualWidth(line); w > 95 {
			t.Errorf("medium line %d exceeds width 95 (got %d): %q", i, w, line)
		}
	}

	// Narrow 80-col main pane (cWidth ~ 68) never overflows and keeps domain hidden
	narrow := RenderPresetsWindow(cfg, cfg, 0, 68, 10, 0)
	if strings.Contains(narrow, "cloud.very-long-domain.example.com") {
		t.Errorf("expected narrow table to drop skin domain when crowded, got:\n%s", narrow)
	}
	for i, line := range strings.Split(narrow, "\n") {
		if w := visualWidth(line); w > 68 {
			t.Errorf("narrow line %d exceeds width 68 (got %d): %q", i, w, line)
		}
	}

	// Wide terminal (e.g. 200 cols) displays full skin + domain and listen addresses
	wide := RenderPresetsWindow(cfg, cfg, 0, 200, 10, 0)
	if !strings.Contains(wide, "nextcloud (cloud.very-long-domain.example.com)") {
		t.Errorf("expected wide table to show full skin + domain, got:\n%s", wide)
	}
	if !strings.Contains(wide, "127.0.0.1,10.10.0.2") {
		t.Errorf("expected wide table to show full listen addresses, got:\n%s", wide)
	}
}

func TestBuildPresetReportShowsFullDetailsWithoutLink(t *testing.T) {
	active := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Port:    443,
				Enabled: true,
				SNI:     "www.microsoft.com",
				Dest:    "www.microsoft.com:443",
			},
		},
	}
	staging := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:       config.ModeVLESSVision,
				Port:       8443,
				Listen:     "127.0.0.1,10.10.0.2",
				Enabled:    true,
				SNI:        "sea.example.com",
				Dest:       "127.0.0.1:51334",
				Skin:       "seafile",
				SkinDomain: "sea.example.com",
			},
		},
	}

	report := BuildPresetReport(active, staging, 0)
	for _, want := range []string{
		"Preset:",
		"vless-vision",
		"Port:",
		"8443",
		"Listen: 127.0.0.1,10.10.0.2",
		"SNI:",
		"sea.example.com",
		"Dest: 127.0.0.1:51334",
		"Skin:",
		"seafile (sea.example.com)",
		"ML-DSA-65: OFF",
		"Staged:",
		"Port 443 → 8443",
		"Listen :: → 127.0.0.1,10.10.0.2",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("expected BuildPresetReport to contain %q, got:\n%s", want, report)
		}
	}
	if strings.Contains(report, "vless://") {
		t.Errorf("expected BuildPresetReport not to display share link, got:\n%s", report)
	}
}

func TestPresetsTabIgnoresDirectDigitPortEdit(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Port: 443, Enabled: true},
		},
	}
	m := Model{
		currentTab: tabPresets,
		active:     cfg,
		staging:    cfg,
		width:      120,
		height:     30,
	}

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'8'}})
	updated := next.(Model)
	if updated.staging.Presets[0].Port != 443 {
		t.Fatalf("expected digit key not to mutate port directly, got %d", updated.staging.Presets[0].Port)
	}
	footer := updated.renderFooter()
	if strings.Contains(footer, "[0-9] Port") {
		t.Errorf("expected footer not to contain removed [0-9] Port badge, got: %s", footer)
	}
}

func TestRenderPresetsEmpty(t *testing.T) {
	out := RenderPresets(nil, nil, 0, 100)
	if !strings.Contains(out, "No presets found") {
		t.Errorf("expected 'No presets found', got: %s", out)
	}
}

func TestGetSecurityName(t *testing.T) {
	tests := []struct {
		mode     config.ModeInfo
		expected string
	}{
		{
			mode:     config.ModeInfo{Mode: config.ModeVMessWS},
			expected: "chacha20-poly1305",
		},
		{
			mode:     config.ModeInfo{Mode: config.ModeVMessWS, Settings: config.Settings{Cipher: "aes-128-gcm"}},
			expected: "aes-128-gcm",
		},
		{
			mode:     config.ModeInfo{Mode: config.ModeVLESSReality},
			expected: "Reality",
		},
		{
			mode:     config.ModeInfo{Mode: config.ModeVLESSVision},
			expected: "Vision-Reality",
		},
		{
			mode:     config.ModeInfo{Mode: config.ModeVLESSXHTTP},
			expected: "ML-KEM768",
		},
		{
			mode:     config.ModeInfo{Mode: config.ModeShadowsocks},
			expected: "aes-256-gcm",
		},
		{
			mode:     config.ModeInfo{Mode: config.ModeShadowsocks, Settings: config.Settings{Cipher: "chacha20-poly1305"}},
			expected: "chacha20-poly1305",
		},
		{
			mode:     config.ModeInfo{Mode: config.ModeHysteria2},
			expected: "TLS-Pin+Obfs",
		},
	}

	for _, tc := range tests {
		got := getSecurityName(tc.mode)
		if got != tc.expected {
			t.Errorf("getSecurityName for mode %s with cipher %q: got %q, want %q", tc.mode.Mode, tc.mode.Settings.Cipher, got, tc.expected)
		}
	}

	if netName := getNetworkName(config.ModeShadowsocks); netName != "TCP/UDP" {
		t.Errorf("getNetworkName(ModeShadowsocks) = %q, want TCP/UDP", netName)
	}
	if netName := getNetworkName(config.ModeHysteria2); netName != "UDP" {
		t.Errorf("getNetworkName(ModeHysteria2) = %q, want UDP", netName)
	}
}

func TestRenderPresetsShadowsocksNarrowWidth(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Port: 443, Enabled: true},
			{Mode: config.ModeShadowsocks, Port: 8082, Enabled: true, Settings: config.Settings{Cipher: "aes-256-gcm"}},
			{Mode: config.ModeHysteria2, Port: 443, Enabled: false},
		},
	}
	out := RenderPresetsWindow(cfg, cfg, 1, 68, 10, 0)
	if !strings.Contains(out, "TCP/UDP") {
		t.Errorf("expected RenderPresetsWindow to contain TCP/UDP for shadowsocks, got:\n%s", out)
	}
	for i, line := range strings.Split(out, "\n") {
		if w := visualWidth(line); w > 68 {
			t.Errorf("line %d exceeds width 68 (got %d): %q", i, w, line)
		}
	}
}
