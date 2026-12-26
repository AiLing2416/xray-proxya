package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"xray-proxya/internal/buildinfo"
	"xray-proxya/internal/config"
)

func newTestPresetModel(cfg *config.UserConfig) Model {
	ti := textinput.New()
	return Model{
		currentTab: tabPresets,
		active:     cfg,
		staging:    cfg,
		textInput:  ti,
		width:      120,
		height:     30,
	}
}

func propKeys(props []ServiceProperty) []string {
	keys := make([]string, len(props))
	for i, p := range props {
		keys[i] = p.Key
	}
	return keys
}

func findPropIndex(t *testing.T, props []ServiceProperty, key string) int {
	t.Helper()
	for i, p := range props {
		if p.Key == key {
			return i
		}
	}
	t.Fatalf("property %q not found in %+v", key, propKeys(props))
	return -1
}

func TestLoadPresetPropertiesOrderAndHiding(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Port: 443},
			{Mode: config.ModeVLESSReality, Port: 8443},
			{Mode: config.ModeHysteria2, Port: 443},
			{Mode: config.ModeVLESSXHTTP, Port: 8080},
			{Mode: config.ModeVMessWS, Port: 8081},
			{Mode: config.ModeShadowsocks, Port: 8082},
		},
	}

	want := map[int][]string{
		0: {"Port", "Skin", "SNI", "Dest", "Listen", "MLDSA65"},
		1: {"Port", "Skin", "SNI", "Dest", "Listen", "MLDSA65"},
		2: {"Port", "Skin", "SNI", "Dest", "Listen"},
		3: {"Port", "Listen"},
		4: {"Port", "Listen"},
		5: {"Port", "Listen"},
	}
	if buildinfo.IsSlim {
		want[0] = []string{"Port", "SNI", "Dest", "Listen", "MLDSA65"}
		want[1] = []string{"Port", "SNI", "Dest", "Listen", "MLDSA65"}
		want[2] = []string{"Port", "SNI", "Dest", "Listen"}
	}

	for idx, expected := range want {
		got := propKeys(loadPresetProperties(cfg, idx))
		if strings.Join(got, ",") != strings.Join(expected, ",") {
			t.Errorf("mode %s prop order: got %v, want %v", cfg.Presets[idx].Mode, got, expected)
		}
	}
}

func TestPresetConfigPortEditAndValidation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: 10085,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Port: 443, Enabled: true},
			{Mode: config.ModeVLESSReality, Port: 8443, Enabled: true},
		},
	}

	m := newTestPresetModel(cfg)
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropMode {
		t.Fatal("expected Enter on PRESETS tab to open presetPropMode")
	}
	wantKeys := []string{"Port", "Skin", "SNI", "Dest", "Listen", "MLDSA65"}
	if buildinfo.IsSlim {
		wantKeys = []string{"Port", "SNI", "Dest", "Listen", "MLDSA65"}
	}
	if got := propKeys(m.presetProps); strings.Join(got, ",") != strings.Join(wantKeys, ",") {
		t.Fatalf("unexpected presetProps: got %+v, want %+v", got, wantKeys)
	}

	// Open Port editor
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit {
		t.Fatal("expected Enter on Port property to open presetPropEdit")
	}

	// Out-of-range port rejected
	m.textInput.SetValue("99999")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit || m.presetValidationError == "" || m.staging.Presets[0].Port != 443 {
		t.Fatalf("expected invalid port rejected, edit=%v err=%q port=%d", m.presetPropEdit, m.presetValidationError, m.staging.Presets[0].Port)
	}

	// Conflict with another enabled preset on overlapping listen
	m.textInput.SetValue("8443")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit || !strings.Contains(m.presetValidationError, "conflicts with preset") {
		t.Fatalf("expected conflict error with slot 2, got edit=%v err=%q", m.presetPropEdit, m.presetValidationError)
	}

	// Conflict with APIInbound
	m.textInput.SetValue("10085")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit || !strings.Contains(m.presetValidationError, "API inbound") {
		t.Fatalf("expected conflict error with API inbound, got edit=%v err=%q", m.presetPropEdit, m.presetValidationError)
	}

	// Esc cancels without mutating port
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if m.presetPropEdit || m.staging.Presets[0].Port != 443 {
		t.Fatalf("expected Esc to cancel port edit, edit=%v port=%d", m.presetPropEdit, m.staging.Presets[0].Port)
	}

	// Valid port update saves cleanly
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.textInput.SetValue("9443")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.presetPropEdit || m.staging.Presets[0].Port != 9443 {
		t.Fatalf("expected port 9443 saved, edit=%v port=%d err=%q", m.presetPropEdit, m.staging.Presets[0].Port, m.presetValidationError)
	}
}

func TestPresetConfigListenMultiAndSamePortCoexistence(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Port: 443, Listen: "127.0.0.1", Enabled: true},
			{Mode: config.ModeVLESSReality, Port: 8443, Listen: "10.10.0.2", Enabled: true},
		},
	}

	if err := validateAndApplyPresetPort(cfg, 1, "443"); err != nil {
		t.Fatalf("expected same-port coexistence on distinct IPs, got error: %v", err)
	}
	if _, err := validateAndApplyPresetListen(cfg, 1, "127.0.0.1,10.10.0.2"); err == nil {
		t.Fatal("expected conflict when slot 1 listen overlaps slot 0 on port 443")
	}
	if _, err := validateAndApplyPresetListen(cfg, 1, "10.10.0.2,fd00:82::20"); err != nil {
		t.Fatalf("expected multi-listen distinct IPs to succeed, got: %v", err)
	}
	if cfg.Presets[1].Listen != "10.10.0.2,fd00:82::20" {
		t.Fatalf("unexpected Listen value: %q", cfg.Presets[1].Listen)
	}
	if _, err := validateAndApplyPresetListen(cfg, 0, "0.0.0.0,::"); err == nil {
		t.Fatal("expected overlapping wildcards 0.0.0.0,:: to be rejected")
	}
	cfg.Presets[1].Port = 8443
	if _, err := validateAndApplyPresetListen(cfg, 1, "default"); err != nil {
		t.Fatalf("expected default listen reset to succeed, got: %v", err)
	}
	if cfg.Presets[1].Listen != "" || cfg.Presets[1].EffectiveListenDisplay() != "::" {
		t.Fatalf("expected reset listen to be '' / '::', got %q / %q", cfg.Presets[1].Listen, cfg.Presets[1].EffectiveListenDisplay())
	}
}

func TestPresetConfigSkinTwoStepFlowAndCancel(t *testing.T) {
	if buildinfo.IsSlim {
		t.Skip("Skin configuration is disabled in slim build")
	}
	t.Setenv("HOME", t.TempDir())
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Certs: []config.ManagedCert{
			{Domain: "sea.example.com", CertPath: "/tmp/cert.pem", KeyPath: "/tmp/key.pem"},
		},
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

	m := newTestPresetModel(cfg)
	// Enter Config -> move to Skin (index 1) -> Enter Skin Step 1
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	if !m.presetPropEdit || m.presetSkinPending != "" {
		t.Fatalf("expected Skin Step 1 choice list, edit=%v pending=%q", m.presetPropEdit, m.presetSkinPending)
	}

	// Pick "seafile" (index 3 in [OFF, nextcloud, filebrowser, seafile])
	for i, c := range m.presetChoiceOptions {
		if c == "seafile" {
			m.presetChoiceIdx = i
			break
		}
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	// Must now be in Step 2 (domain input) with staging still untouched
	if !m.presetPropEdit || m.presetSkinPending != "seafile" {
		t.Fatalf("expected Skin Step 2 pending=seafile, edit=%v pending=%q", m.presetPropEdit, m.presetSkinPending)
	}
	if m.staging.Presets[0].Skin != "" {
		t.Fatalf("expected staging Skin untouched before Step 2 confirmation, got %q", m.staging.Presets[0].Skin)
	}

	// Esc in Step 2 must cancel entire Skin operation
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if m.presetPropEdit || m.presetSkinPending != "" || m.staging.Presets[0].Skin != "" {
		t.Fatalf("expected Esc in Step 2 to cancel whole Skin edit, edit=%v pending=%q skin=%q",
			m.presetPropEdit, m.presetSkinPending, m.staging.Presets[0].Skin)
	}

	// Re-enter Skin, choose seafile, enter domain without cert -> error stays in Step 2
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	for i, c := range m.presetChoiceOptions {
		if c == "seafile" {
			m.presetChoiceIdx = i
			break
		}
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.textInput.SetValue("nocert.example.com")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit || !strings.Contains(m.presetValidationError, "no cert") {
		t.Fatalf("expected missing cert error in Step 2, edit=%v err=%q", m.presetPropEdit, m.presetValidationError)
	}

	// Enter certified domain -> atomically binds skin, domain, SNI, and 127.0.0.1:<skinPort>
	m.textInput.SetValue("sea.example.com")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.presetPropEdit || m.presetSkinPending != "" {
		t.Fatalf("expected Step 2 success to close edit, edit=%v err=%q", m.presetPropEdit, m.presetValidationError)
	}
	p := m.staging.Presets[0]
	if p.Skin != "seafile" || p.SkinDomain != "sea.example.com" || p.SNI != "sea.example.com" || !strings.HasPrefix(p.Dest, "127.0.0.1:") {
		t.Fatalf("unexpected preset state after Skin apply: %+v", p)
	}

	// Turning Skin OFF restores Dest to SNI:443
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.presetChoiceIdx = 0 // OFF
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	p = m.staging.Presets[0]
	if p.Skin != "" || p.SkinDomain != "" || p.Dest != "sea.example.com:443" {
		t.Fatalf("expected Skin OFF to clear skin and restore Dest, got %+v", p)
	}
}

func TestPresetConfigAsyncSNIDestAndHysteria2Dest(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	origValidate := validateRealityTargetFn
	origValidatePQ := validateRealityTargetForMLDSA65Fn
	defer func() {
		validateRealityTargetFn = origValidate
		validateRealityTargetForMLDSA65Fn = origValidatePQ
	}()

	validateRealityTargetFn = func(target string, timeout time.Duration) (time.Duration, error) {
		if strings.HasPrefix(target, "bad.") {
			return 0, fmt.Errorf("TLS 1.3 handshake failed")
		}
		return 28 * time.Millisecond, nil
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeHysteria2,
				Port:    443,
				Enabled: true,
				SNI:     "www.bing.com",
				Dest:    "www.bing.com:443",
			},
		},
	}
	cfg.Normalize()
	hyIdx := -1
	for i, p := range cfg.Presets {
		if p.Mode == config.ModeHysteria2 {
			hyIdx = i
			break
		}
	}
	if hyIdx < 0 {
		t.Fatal("expected ModeHysteria2 after Normalize")
	}

	m := newTestPresetModel(cfg)
	m.cursor = hyIdx
	// Enter Config on Hysteria2
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	// Navigate to Dest
	m.presetPropIndex = findPropIndex(t, m.presetProps, "Dest")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	// Host mismatch must fail synchronously
	m.textInput.SetValue("other.example.com:8443")
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if cmd != nil || !strings.Contains(m.presetValidationError, "must match SNI") {
		t.Fatalf("expected SNI mismatch error for Dest, cmd=%v err=%q", cmd != nil, m.presetValidationError)
	}

	// Valid host:port triggers async probe for Hysteria2 Dest
	m.textInput.SetValue("www.bing.com:8443")
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetProbing || cmd == nil {
		t.Fatalf("expected async Dest probe to start for Hysteria2, probing=%v cmd=%v", m.presetProbing, cmd != nil)
	}
	resMsg := cmd()
	next, _ = m.Update(resMsg)
	m = next.(Model)
	if m.presetProbing || m.presetPropEdit {
		t.Fatalf("expected probe completion to close edit, probing=%v edit=%v err=%q", m.presetProbing, m.presetPropEdit, m.presetValidationError)
	}
	if m.staging.Presets[hyIdx].Dest != "www.bing.com:8443" {
		t.Fatalf("expected Hysteria2 Dest updated to www.bing.com:8443, got %q", m.staging.Presets[hyIdx].Dest)
	}

	// Test Esc cancelling in-flight SNI probe ignores late callback
	m.presetPropIndex = findPropIndex(t, m.presetProps, "SNI")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.textInput.SetValue("www.microsoft.com")
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetProbing || cmd == nil {
		t.Fatal("expected SNI probe to start")
	}
	// Cancel while in flight
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if m.presetProbing {
		t.Fatal("expected Esc to cancel probing state")
	}
	// Deliver stale probe result -> must be ignored
	lateMsg := cmd()
	next, _ = m.Update(lateMsg)
	m = next.(Model)
	if m.staging.Presets[hyIdx].SNI != "www.bing.com" {
		t.Fatalf("expected cancelled probe not to overwrite SNI, got %q", m.staging.Presets[hyIdx].SNI)
	}
}

func TestPresetConfigMLDSA65ToggleAndSkinExclusion(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	origValidatePQ := validateRealityTargetForMLDSA65Fn
	origKeygen := generateMLDSA65Fn
	defer func() {
		validateRealityTargetForMLDSA65Fn = origValidatePQ
		generateMLDSA65Fn = origKeygen
	}()

	validateRealityTargetForMLDSA65Fn = func(target string, timeout time.Duration) (time.Duration, error) {
		return 35 * time.Millisecond, nil
	}
	generateMLDSA65Fn = func() (string, string, error) {
		return "mock-seed-value", "mock-verify-value", nil
	}

	cfg := &config.UserConfig{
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

	m := newTestPresetModel(cfg)
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	// Move to ML-DSA-65 and press Space to enable asynchronously
	m.presetPropIndex = findPropIndex(t, m.presetProps, "MLDSA65")
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	m = next.(Model)
	if !m.presetProbing || cmd == nil {
		t.Fatalf("expected ML-DSA-65 enable to start async probe, probing=%v cmd=%v err=%q", m.presetProbing, cmd != nil, m.presetValidationError)
	}
	next, _ = m.Update(cmd())
	m = next.(Model)
	if !m.staging.Presets[0].HasMLDSA65() {
		t.Fatalf("expected ML-DSA-65 enabled after probe, err=%q", m.presetValidationError)
	}

	if !buildinfo.IsSlim {
		// Attempting to pick a Skin while ML-DSA-65 is ON must be blocked
		m.presetPropIndex = findPropIndex(t, m.presetProps, "Skin")
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		m = next.(Model)
		m.presetChoiceIdx = 1 // nextcloud
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		m = next.(Model)
		if m.presetSkinPending != "" || !strings.Contains(m.presetValidationError, "disable ML-DSA-65") {
			t.Fatalf("expected mutual exclusion error when enabling Skin with ML-DSA-65 ON, pending=%q err=%q", m.presetSkinPending, m.presetValidationError)
		}

		// Cancel Skin, move back to ML-DSA-65
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		m = next.(Model)
		m.presetPropIndex = findPropIndex(t, m.presetProps, "MLDSA65")
	}

	// Space disables ML-DSA-65 immediately without probe
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	m = next.(Model)
	if m.presetProbing || m.staging.Presets[0].HasMLDSA65() {
		t.Fatalf("expected ML-DSA-65 disable to apply immediately, probing=%v enabled=%v", m.presetProbing, m.staging.Presets[0].HasMLDSA65())
	}
}

func TestPresetConfigNarrowRender80x24(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Port: 443, Listen: "127.0.0.1,10.10.0.2", Enabled: true},
		},
	}
	m := newTestPresetModel(cfg)
	m.width = 80
	m.height = 24

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	view := m.View()
	lines := strings.Split(view, "\n")
	if len(lines) > 24 {
		t.Errorf("expected View lines <= 24 on 80x24, got %d", len(lines))
	}
	for i, l := range lines {
		if w := visualWidth(l); w > 80 {
			t.Errorf("line %d exceeds width 80 (got %d): %q", i, w, l)
		}
	}
	if !strings.Contains(view, "Preset vless-vision") {
		t.Errorf("expected Info Pane title 'Preset vless-vision' in View, got:\n%s", view)
	}
	if !strings.Contains(view, "[Space] Toggle") {
		t.Errorf("expected footer to show [Space] Toggle when ML-DSA-65 is present")
	}
}
