package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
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
	// Open Config menu on slot 0
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropMode {
		t.Fatal("expected Enter on PRESETS tab to open presetPropMode")
	}
	if len(m.presetProps) < 2 || m.presetProps[0].Key != "Port" || m.presetProps[1].Key != "Listen" {
		t.Fatalf("unexpected presetProps: %+v", m.presetProps)
	}

	// Open Port editor
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit {
		t.Fatal("expected Enter on Port property to open presetPropEdit")
	}

	// Invalid port should stay in edit mode with validation error and not mutate staging
	m.textInput.SetValue("99999")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit {
		t.Fatal("expected invalid port to keep editor open")
	}
	if m.presetValidationError == "" {
		t.Fatal("expected validation error for out-of-range port")
	}
	if m.staging.Presets[0].Port != 443 {
		t.Fatalf("expected port unchanged on error, got %d", m.staging.Presets[0].Port)
	}

	// Conflict with another enabled preset on overlapping listen (both ::)
	m.textInput.SetValue("8443")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.presetPropEdit || !strings.Contains(m.presetValidationError, "conflicts with preset") {
		t.Fatalf("expected conflict error with slot 2, got edit=%v err=%q", m.presetPropEdit, m.presetValidationError)
	}

	// Conflict with APIInbound on 127.0.0.1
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
	if m.presetPropEdit {
		t.Fatalf("expected valid port to close edit mode, err=%q", m.presetValidationError)
	}
	if m.staging.Presets[0].Port != 9443 {
		t.Fatalf("expected port 9443, got %d", m.staging.Presets[0].Port)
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

	// Distinct non-overlapping IPs allow sharing port 443
	if err := validateAndApplyPresetPort(cfg, 1, "443"); err != nil {
		t.Fatalf("expected same-port coexistence on distinct IPs, got error: %v", err)
	}
	if cfg.Presets[1].Port != 443 {
		t.Fatalf("expected slot 1 port 443, got %d", cfg.Presets[1].Port)
	}

	// Overlapping listen addresses on same port rejected
	if _, err := validateAndApplyPresetListen(cfg, 1, "127.0.0.1,10.10.0.2"); err == nil {
		t.Fatal("expected conflict when slot 1 listen overlaps slot 0 on port 443")
	}

	// Multi-listen on distinct IPs accepted
	if _, err := validateAndApplyPresetListen(cfg, 1, "10.10.0.2,fd00:82::20"); err != nil {
		t.Fatalf("expected multi-listen distinct IPs to succeed, got: %v", err)
	}
	if cfg.Presets[1].Listen != "10.10.0.2,fd00:82::20" {
		t.Fatalf("unexpected Listen value: %q", cfg.Presets[1].Listen)
	}

	// Overlapping wildcards rejected
	if _, err := validateAndApplyPresetListen(cfg, 0, "0.0.0.0,::"); err == nil {
		t.Fatal("expected overlapping wildcards 0.0.0.0,:: to be rejected")
	}

	// Resetting Listen with empty/default on non-conflicting port reverts to "" (::)
	cfg.Presets[1].Port = 8443
	if _, err := validateAndApplyPresetListen(cfg, 1, "default"); err != nil {
		t.Fatalf("expected default listen reset to succeed, got: %v", err)
	}
	if cfg.Presets[1].Listen != "" || cfg.Presets[1].EffectiveListenDisplay() != "::" {
		t.Fatalf("expected reset listen to be '' / '::', got %q / %q", cfg.Presets[1].Listen, cfg.Presets[1].EffectiveListenDisplay())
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
	if !strings.Contains(view, "[↑/↓] Select") {
		t.Errorf("expected footer select badge in presetPropMode")
	}
}
