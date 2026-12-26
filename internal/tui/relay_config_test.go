package tui

import (
	"path/filepath"
	"strings"
	"testing"

	"xray-proxya/internal/config"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

func keyMsg(k string) tea.KeyMsg {
	switch k {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case " ":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	default:
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
	}
}

func newTestTUIModel(t *testing.T, active, staging *config.UserConfig, tab sessionTab) Model {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))
	ti := textinput.New()
	m := Model{
		active:        active,
		staging:       staging,
		currentTab:    tab,
		width:         120,
		height:        32,
		textInput:     ti,
		relayViewMode: make(map[string]string),
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
	}
	if tab == tabGateway {
		m.gwSnapshot.applyConfContent(readStagingGatewayConf())
	}
	return m
}

func TestRenderRelaysProxyColumnAndDirtyDetection(t *testing.T) {
	active := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "r-socks", Enabled: true, InternalProxyPort: 10808, Config: map[string]interface{}{"protocol": "vless"}},
			{Alias: "r-http", Enabled: true, InternalHttpPort: 18080, Config: map[string]interface{}{"protocol": "vless"}},
			{Alias: "r-both", Enabled: true, InternalProxyPort: 20808, InternalHttpPort: 28080, Config: map[string]interface{}{"protocol": "vless"}},
			{Alias: "r-off", Enabled: true, Config: map[string]interface{}{"protocol": "vless"}},
		},
	}
	staging := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "r-socks", Enabled: true, InternalProxyPort: 10808, Config: map[string]interface{}{"protocol": "vless"}},
			{Alias: "r-http", Enabled: true, InternalHttpPort: 18081, Config: map[string]interface{}{"protocol": "vless"}}, // dirty HTTP port
			{Alias: "r-both", Enabled: true, InternalProxyPort: 20808, InternalHttpPort: 28080, InternalListenAddr: "0.0.0.0", Config: map[string]interface{}{"protocol": "vless"}}, // dirty listen
			{Alias: "r-off", Enabled: true, Path: &config.PathConfig{Token: "tok123", Listen: "127.0.0.1:41955", IdleSeconds: 20}, Config: map[string]interface{}{"protocol": "vless"}}, // dirty Path
		},
	}

	out := RenderRelays(active, staging, 0, 140, nil)
	if !strings.Contains(out, "PROXY") {
		t.Fatalf("expected PROXY column header, got:\n%s", out)
	}
	for _, want := range []string{"SOCKS", "HTTP", "BOTH", "OFF"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in PROXY column output:\n%s", want, out)
		}
	}

	lines := strings.Split(out, "\n")
	for _, line := range lines {
		switch {
		case strings.Contains(line, "r-socks"):
			if strings.Contains(line, "[S]") {
				t.Errorf("expected unchanged r-socks NOT to have [S] indicator: %q", line)
			}
		case strings.Contains(line, "r-http"):
			if !strings.Contains(line, "[S]") {
				t.Errorf("expected modified HTTP port on r-http to show [S]: %q", line)
			}
		case strings.Contains(line, "r-both"):
			if !strings.Contains(line, "[S]") {
				t.Errorf("expected modified ListenAddr on r-both to show [S]: %q", line)
			}
		case strings.Contains(line, "r-off"):
			if !strings.Contains(line, "[S]") {
				t.Errorf("expected modified Path on r-off to show [S]: %q", line)
			}
		}
	}
}

func TestRelayEnterMenuServerVsGateway(t *testing.T) {
	origGeteuid := osGeteuidFn
	defer func() { osGeteuidFn = origGeteuid }()

	t.Run("server role shows only Local Proxy and no PathLink", func(t *testing.T) {
		osGeteuidFn = func() int { return 0 }
		cfg := &config.UserConfig{
			Role: config.RoleServer,
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "hk", Enabled: true, InternalProxyPort: 10808, Config: map[string]interface{}{"protocol": "vless"}},
			},
		}
		items := loadRelayMenuItems(cfg, "hk")
		if len(items) != 1 {
			t.Fatalf("expected 1 menu item on Server, got %d: %+v", len(items), items)
		}
		if items[0].Key != "proxy" || items[0].Summary != "SOCKS 127.0.0.1:10808" {
			t.Fatalf("unexpected Server menu item: %+v", items[0])
		}

		m := newTestTUIModel(t, cfg, cfg, tabRelays)
		detail := m.getSelectedDetailContent()
		if !strings.Contains(detail, "Proxy:    SOCKS 127.0.0.1:10808") {
			t.Errorf("expected Proxy line in Server detail, got:\n%s", detail)
		}
		if strings.Contains(detail, "PathLink:") {
			t.Errorf("did not expect PathLink line in Server detail, got:\n%s", detail)
		}
	})

	t.Run("gateway role root shows Local Proxy and PathLink", func(t *testing.T) {
		osGeteuidFn = func() int { return 0 }
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			CustomOutbounds: []config.CustomOutbound{
				{
					Alias:            "hk",
					Enabled:          true,
					InternalHttpPort: 18080,
					Path:             &config.PathConfig{Token: "abc", Listen: "127.0.0.1:41955", IdleSeconds: 20},
					Config:           map[string]interface{}{"protocol": "vless"},
				},
			},
		}
		items := loadRelayMenuItems(cfg, "hk")
		if len(items) != 2 {
			t.Fatalf("expected 2 menu items on Gateway, got %d: %+v", len(items), items)
		}
		if items[0].Key != "proxy" || items[0].Summary != "HTTP 127.0.0.1:18080" {
			t.Errorf("unexpected proxy menu item: %+v", items[0])
		}
		if items[1].Key != "pathlink" || items[1].Disabled || items[1].Summary != "ON 127.0.0.1:41955" {
			t.Errorf("unexpected pathlink menu item: %+v", items[1])
		}
	})

	t.Run("gateway role non-root marks PathLink root required and blocks editing", func(t *testing.T) {
		osGeteuidFn = func() int { return 1000 }
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "hk", Enabled: true, Config: map[string]interface{}{"protocol": "vless"}},
			},
		}
		m := newTestTUIModel(t, cfg, cfg, tabRelays)
		// Enter relay menu
		updated, _ := m.Update(keyMsg("enter"))
		m = updated.(Model)
		if !m.relayMenuMode || len(m.relayMenuItems) != 2 {
			t.Fatalf("expected relayMenuMode with 2 items, got mode=%v items=%+v", m.relayMenuMode, m.relayMenuItems)
		}
		if !m.relayMenuItems[1].Disabled || !strings.Contains(m.relayMenuItems[1].Summary, "root required") {
			t.Fatalf("expected PathLink to be disabled with root required, got %+v", m.relayMenuItems[1])
		}
		// Move down to PathLink and press Enter
		updated, _ = m.Update(keyMsg("down"))
		m = updated.(Model)
		updated, _ = m.Update(keyMsg("enter"))
		m = updated.(Model)
		if m.relayPropMode {
			t.Fatalf("expected non-root Enter on PathLink to stay blocked in menu")
		}
		if !strings.Contains(strings.ToLower(m.relayValidationError), "root") {
			t.Fatalf("expected root-required error/notice, got %q", m.relayValidationError)
		}
	})
}

func TestRelayLocalProxySingleProtocolEditAndEscNavigation(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk", Enabled: true, Config: map[string]interface{}{"protocol": "vless"}},
			{Alias: "jp", Enabled: true, InternalProxyPort: 10900, Config: map[string]interface{}{"protocol": "vless"}},
		},
	}
	m := newTestTUIModel(t, cfg, cfg, tabRelays)

	// Footer on RELAYS tab includes [Enter] Config
	if footer := m.renderFooter(); !strings.Contains(footer, "[Enter] Config") {
		t.Errorf("expected RELAYS footer to include [Enter] Config, got:\n%s", footer)
	}

	// Level 1: Enter opens Relay Menu
	updated, _ := m.Update(keyMsg("enter"))
	m = updated.(Model)
	if !m.relayMenuMode || m.relayConfigAlias != "hk" {
		t.Fatalf("expected relayMenuMode for hk")
	}

	// Level 2: Enter opens Local Proxy properties
	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	if !m.relayPropMode || m.relayPropSection != "proxy" || len(m.relayProps) != 3 {
		t.Fatalf("expected proxy property list (3 props), got mode=%v section=%q len=%d", m.relayPropMode, m.relayPropSection, len(m.relayProps))
	}

	// Select SOCKS Port (index 1), open Level 3 edit, set 10808
	updated, _ = m.Update(keyMsg("down"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	if !m.relayPropEdit {
		t.Fatalf("expected relayPropEdit")
	}
	if m.textInput.Value() != "" {
		t.Fatalf("expected empty textInput for OFF SOCKS port, got %q", m.textInput.Value())
	}
	m.textInput.SetValue("10808")
	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	if m.relayPropEdit || m.relayValidationError != "" {
		t.Fatalf("expected valid SOCKS edit to close edit mode, err=%q", m.relayValidationError)
	}
	if cfg.CustomOutbounds[0].InternalProxyPort != 10808 || cfg.CustomOutbounds[0].InternalHttpPort != 0 {
		t.Fatalf("expected SOCKS=10808 HTTP=0 (no auto-alloc), got SOCKS=%d HTTP=%d",
			cfg.CustomOutbounds[0].InternalProxyPort, cfg.CustomOutbounds[0].InternalHttpPort)
	}

	// Move to HTTP Port (index 2): try conflicting port 10808 (same as SOCKS)
	updated, _ = m.Update(keyMsg("down"))
	m = updated.(Model)
	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	m.textInput.SetValue("10808")
	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	if !m.relayPropEdit || m.relayValidationError == "" {
		t.Fatalf("expected conflict error when HTTP == SOCKS")
	}

	// Try conflicting port 10900 (used by relay jp)
	m.textInput.SetValue("10900")
	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	if !m.relayPropEdit || !strings.Contains(m.relayValidationError, "jp") {
		t.Fatalf("expected conflict error mentioning jp, got %q", m.relayValidationError)
	}

	// Set valid HTTP port 18080 -> BOTH
	m.textInput.SetValue("18080")
	updated, _ = m.Update(keyMsg("enter"))
	m = updated.(Model)
	if m.relayPropEdit || cfg.CustomOutbounds[0].ProxyProtocolStatus() != "BOTH" {
		t.Fatalf("expected BOTH status, got %s (err=%q)", cfg.CustomOutbounds[0].ProxyProtocolStatus(), m.relayValidationError)
	}

	// Set Listen IP to 0.0.0.0
	if err := validateAndApplyRelayProp(cfg, "hk", "proxy", ServiceProperty{Key: "ListenIP"}, "0.0.0.0"); err != nil {
		t.Fatalf("unexpected ListenIP error: %v", err)
	}
	if cfg.CustomOutbounds[0].InternalListenAddr != "0.0.0.0" {
		t.Fatalf("expected ListenAddr 0.0.0.0, got %q", cfg.CustomOutbounds[0].InternalListenAddr)
	}

	// Disable SOCKS (0) -> HTTP stays enabled & ListenAddr preserved
	if err := validateAndApplyRelayProp(cfg, "hk", "proxy", ServiceProperty{Key: "SocksPort"}, "0"); err != nil {
		t.Fatalf("unexpected disable SOCKS error: %v", err)
	}
	if cfg.CustomOutbounds[0].ProxyProtocolStatus() != "HTTP" || cfg.CustomOutbounds[0].InternalListenAddr != "0.0.0.0" {
		t.Fatalf("expected HTTP with preserved ListenAddr 0.0.0.0, got status=%s listen=%q",
			cfg.CustomOutbounds[0].ProxyProtocolStatus(), cfg.CustomOutbounds[0].InternalListenAddr)
	}

	// Disable HTTP (empty) -> both 0 -> InternalListenAddr automatically cleared!
	if err := validateAndApplyRelayProp(cfg, "hk", "proxy", ServiceProperty{Key: "HttpPort"}, ""); err != nil {
		t.Fatalf("unexpected disable HTTP error: %v", err)
	}
	if cfg.CustomOutbounds[0].ProxyProtocolStatus() != "OFF" || cfg.CustomOutbounds[0].InternalListenAddr != "" {
		t.Fatalf("expected OFF with cleared InternalListenAddr, got status=%s listen=%q",
			cfg.CustomOutbounds[0].ProxyProtocolStatus(), cfg.CustomOutbounds[0].InternalListenAddr)
	}

	// Verify Esc navigates back level-by-level: Edit -> Properties -> Menu -> RELAYS
	updated, _ = m.Update(keyMsg("enter")) // enter edit
	m = updated.(Model)
	if !m.relayPropEdit {
		t.Fatalf("expected relayPropEdit")
	}
	updated, _ = m.Update(keyMsg("esc")) // Edit -> Properties
	m = updated.(Model)
	if m.relayPropEdit || !m.relayPropMode {
		t.Fatalf("expected Properties after first Esc")
	}
	updated, _ = m.Update(keyMsg("esc")) // Properties -> Menu
	m = updated.(Model)
	if m.relayPropMode || !m.relayMenuMode {
		t.Fatalf("expected Menu after second Esc")
	}
	updated, _ = m.Update(keyMsg("esc")) // Menu -> RELAYS
	m = updated.(Model)
	if m.relayMenuMode {
		t.Fatalf("expected RELAYS after third Esc")
	}
}

func TestRelayPathLinkEdits(t *testing.T) {
	origGeteuid := osGeteuidFn
	defer func() { osGeteuidFn = origGeteuid }()
	osGeteuidFn = func() int { return 0 }

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk", Enabled: true, Config: map[string]interface{}{"protocol": "vless"}},
		},
	}

	// Setting Listen before Token fails
	if err := validateAndApplyRelayProp(cfg, "hk", "pathlink", ServiceProperty{Key: "Listen"}, "127.0.0.1:41955"); err == nil {
		t.Fatalf("expected error setting Listen before Auth Token")
	}

	// Setting Auth Token enables PathLink with defaults
	if err := validateAndApplyRelayProp(cfg, "hk", "pathlink", ServiceProperty{Key: "Token"}, "secret123"); err != nil {
		t.Fatalf("unexpected Token error: %v", err)
	}
	if cfg.CustomOutbounds[0].Path == nil || cfg.CustomOutbounds[0].Path.Token != "secret123" {
		t.Fatalf("expected Path.Token = secret123, got %+v", cfg.CustomOutbounds[0].Path)
	}

	// Setting Listen Address validates loopback
	if err := validateAndApplyRelayProp(cfg, "hk", "pathlink", ServiceProperty{Key: "Listen"}, "0.0.0.0:41955"); err == nil {
		t.Fatalf("expected error for non-loopback PathLink listen address")
	}
	if err := validateAndApplyRelayProp(cfg, "hk", "pathlink", ServiceProperty{Key: "Listen"}, "127.0.0.1:42000"); err != nil {
		t.Fatalf("unexpected loopback Listen error: %v", err)
	}
	if cfg.CustomOutbounds[0].Path.Listen != "127.0.0.1:42000" {
		t.Fatalf("expected Listen 127.0.0.1:42000, got %q", cfg.CustomOutbounds[0].Path.Listen)
	}

	// Setting Idle Timeout
	if err := validateAndApplyRelayProp(cfg, "hk", "pathlink", ServiceProperty{Key: "Idle"}, "0"); err == nil {
		t.Fatalf("expected error for non-positive idle timeout")
	}
	if err := validateAndApplyRelayProp(cfg, "hk", "pathlink", ServiceProperty{Key: "Idle"}, "45"); err != nil {
		t.Fatalf("unexpected Idle error: %v", err)
	}
	if cfg.CustomOutbounds[0].Path.IdleSeconds != 45 {
		t.Fatalf("expected IdleSeconds 45, got %d", cfg.CustomOutbounds[0].Path.IdleSeconds)
	}

	// Clearing Auth Token sets co.Path = nil (PathLink OFF)
	if err := validateAndApplyRelayProp(cfg, "hk", "pathlink", ServiceProperty{Key: "Token"}, ""); err != nil {
		t.Fatalf("unexpected clear Token error: %v", err)
	}
	if cfg.CustomOutbounds[0].Path != nil {
		t.Fatalf("expected co.Path == nil after clearing Token, got %+v", cfg.CustomOutbounds[0].Path)
	}
}

func TestServiceGatewayPathdGuard(t *testing.T) {
	gwCfg := &config.UserConfig{Role: config.RoleGateway}
	services := []ManagedServiceItem{
		{DisplayName: "Core", UnitName: "xray-proxya.service", Active: true, PID: 1234, Status: "Running", Enabled: true, Description: "Core proxy"},
		{DisplayName: "Pathd", UnitName: "xray-proxya-pathd.service", Active: false, PID: 0, Status: "Stopped", Enabled: false, Description: "PathLink daemon"},
	}

	// 1. Table shows N/A and -- for Pathd on Gateway
	table := RenderServiceList(gwCfg, gwCfg, services, 1, 120)
	var pathdLine string
	for _, l := range strings.Split(table, "\n") {
		if strings.Contains(l, "Pathd") {
			pathdLine = l
			break
		}
	}
	if pathdLine == "" {
		t.Fatalf("Pathd row not found in table:\n%s", table)
	}
	if !strings.Contains(pathdLine, "N/A") || !strings.Contains(pathdLine, "--") {
		t.Errorf("expected Gateway Pathd row to show N/A and --, got: %q", pathdLine)
	}
	if strings.Contains(pathdLine, "Stopped") || strings.Contains(pathdLine, "Off") {
		t.Errorf("did not expect Gateway Pathd row to show Stopped/Off, got: %q", pathdLine)
	}

	// 2. BuildServiceReport shows only first-half note and NO [Enter] mention
	report := BuildServiceReport(services[1], config.RoleGateway)
	if !strings.Contains(report, "Note:        Pathd daemon is Server-only and cannot be started on Gateway.") {
		t.Errorf("expected Gateway Pathd note in BuildServiceReport, got:\n%s", report)
	}
	if strings.Contains(report, "[Enter]") {
		t.Errorf("BuildServiceReport must NOT mention [Enter], got:\n%s", report)
	}

	// 3. Block Space/s/S/r/R/e/E/d/D on Gateway Pathd, allow Enter
	m := newTestTUIModel(t, gwCfg, gwCfg, tabService)
	m.managedServices = services
	m.cursor = 1 // Pathd

	for _, k := range []string{" ", "s", "S", "r", "R", "e", "E", "d", "D"} {
		m.transientMsg = ""
		updated, _ := m.Update(keyMsg(k))
		m2 := updated.(Model)
		if m2.transientMsg != "pathd service is server-only; cannot start or enable on gateway" {
			t.Errorf("key %q on Gateway Pathd: transientMsg = %q, want guard notice", k, m2.transientMsg)
		}
	}

	// Enter MUST remain allowed
	updated, _ := m.Update(keyMsg("enter"))
	mEnter := updated.(Model)
	if !mEnter.servicePropMode {
		t.Fatalf("expected Enter on Gateway Pathd to open servicePropMode")
	}
}
