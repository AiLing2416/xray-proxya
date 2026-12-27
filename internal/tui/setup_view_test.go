package tui

import (
	"errors"
	"strings"
	"testing"

	"xray-proxya/internal/config"
	"xray-proxya/internal/initops"
	"xray-proxya/internal/service"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func assertFrameFits80x24(t *testing.T, view string, width, height int) {
	t.Helper()
	lines := strings.Split(view, "\n")
	if len(lines) != height {
		t.Fatalf("view line count = %d, want %d\nview:\n%s", len(lines), height, view)
	}
	for i, line := range lines {
		w := lipgloss.Width(line)
		if w > width {
			t.Errorf("line %d visual width = %d > %d: %q", i, w, width, line)
		}
	}
}

func TestInitialModelEntersSetupWhenUninitialized(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	origPreflight := inspectPreflightFn
	t.Cleanup(func() { inspectPreflightFn = origPreflight })
	inspectPreflightFn = func() initops.PreflightInfo {
		return initops.PreflightInfo{
			IsRoot:      true,
			UserName:    "root",
			InitType:    service.InitSystemd,
			ConfigDir:   dir,
			XrayPresent: true,
		}
	}

	m := InitialModel()
	if m.setupStage != setupStageRole {
		t.Fatalf("expected setupStageRole when uninitialized, got %v", m.setupStage)
	}
	if cmd := m.Init(); cmd != nil {
		t.Fatalf("expected nil Init() cmd while in SETUP mode")
	}

	m.width = 80
	m.height = 24
	view := m.View()
	assertFrameFits80x24(t, view, 80, 24)
	if !strings.Contains(view, "SETUP") {
		t.Errorf("expected SETUP sidebar tab in view:\n%s", view)
	}
	if !strings.Contains(view, "Setup › Select Role") {
		t.Errorf("expected role selector header in view:\n%s", view)
	}
}

func TestSetupRoleGatewayMissingDepsBlocksInline(t *testing.T) {
	m := Model{
		width:      80,
		height:     24,
		setupStage: setupStageRole,
		setupPreflight: initops.PreflightInfo{
			IsRoot:            true,
			UserName:          "root",
			InitType:          service.InitSystemd,
			ConfigDir:         "/tmp/cfg",
			MissingGatewayBin: []string{"nft"},
		},
		flash: NewFlashManager(),
	}

	// Move down to Gateway
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = nm.(Model)
	if m.selectedSetupRole() != config.RoleGateway {
		t.Fatalf("expected RoleGateway selected, got %v", m.selectedSetupRole())
	}

	// Pressing Enter should fail inline without starting init
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if cmd != nil {
		t.Fatalf("expected nil cmd when gateway deps missing")
	}
	if m.setupStage != setupStageRole {
		t.Fatalf("expected to stay in setupStageRole, got %v", m.setupStage)
	}
	if !strings.Contains(m.setupErr, "nft") {
		t.Fatalf("expected setupErr mentioning nft, got %q", m.setupErr)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)
}

func TestSetupFullFlowServerInitInstallAndLingerDefaultEnable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	origInspect := inspectInstallPlanFn
	origInstall := installServicesFn
	origPromptLinger := shouldPromptLingerFn
	origSetLinger := setLingerFn
	t.Cleanup(func() {
		inspectInstallPlanFn = origInspect
		installServicesFn = origInstall
		shouldPromptLingerFn = origPromptLinger
		setLingerFn = origSetLinger
	})

	installCalls := 0
	lingerEnabledFor := ""

	inspectInstallPlanFn = func(cfg *config.UserConfig) service.InstallPlan {
		return service.InstallPlan{
			InitType:       service.InitSystemd,
			IsRoot:         false,
			UnitDir:        "/home/ailing/.config/systemd/user",
			BinaryPath:     "/home/ailing/.local/bin/xray-proxya",
			BinaryValid:    true,
			Units:          []string{"Core", "Sub"},
			CanInstall:     true,
			LingerEligible: true,
			LingerEnabled:  false,
			LingerUser:     "ailing",
		}
	}
	installServicesFn = func(cfg *config.UserConfig) error {
		installCalls++
		return nil
	}
	shouldPromptLingerFn = func() (bool, string) {
		return true, "ailing"
	}
	setLingerFn = func(username string, enable bool) error {
		if enable {
			lingerEnabledFor = username
		}
		return nil
	}

	// Simulate streaming progress -> init done
	m := Model{
		width:      80,
		height:     24,
		setupStage: setupStageRunning,
		setupSteps: defaultSetupSteps(config.RoleServer),
		flash:      NewFlashManager(),
	}

	nm, _ := m.Update(setupStreamEventMsg{
		event: initops.ProgressEvent{
			Step:    initops.StepReality,
			Status:  initops.StatusDone,
			Message: "REALITY target: www.cloudflare.com",
			Detail:  "Selected generic REALITY target: www.cloudflare.com (RTT: 5.0ms)",
		},
	})
	m = nm.(Model)
	assertFrameFits80x24(t, m.View(), 80, 24)

	cfg := &config.UserConfig{Role: config.RoleServer, UUID: "test-uuid", APIInbound: 10085}
	nm, _ = m.Update(setupStreamEventMsg{
		done: true,
		res:  &initops.Result{Config: cfg},
	})
	m = nm.(Model)
	if m.setupStage != setupStagePostInstall {
		t.Fatalf("expected setupStagePostInstall, got %v", m.setupStage)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Press Enter to install services (choice 0)
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if m.setupStage != setupStageInstalling {
		t.Fatalf("expected setupStageInstalling, got %v", m.setupStage)
	}
	if cmd == nil {
		t.Fatalf("expected async install cmd")
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Execute async install cmd
	installMsg := cmd()
	if installCalls != 1 {
		t.Fatalf("installCalls = %d, want 1", installCalls)
	}
	nm, _ = m.Update(installMsg)
	m = nm.(Model)
	if m.setupStage != setupStageLinger {
		t.Fatalf("expected setupStageLinger after non-root systemd install, got %v", m.setupStage)
	}
	// Verify default choice is Enable (index 0)
	if m.setupLingerIdx != 0 {
		t.Fatalf("expected default setupLingerIdx = 0 (Enable), got %d", m.setupLingerIdx)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Press Enter on default choice (Enable)
	nm, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if m.setupStage != setupStageSettingLinger {
		t.Fatalf("expected setupStageSettingLinger, got %v", m.setupStage)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	lingerMsg := cmd()
	if lingerEnabledFor != "ailing" {
		t.Fatalf("expected linger enabled for ailing, got %q", lingerEnabledFor)
	}
	nm, _ = m.Update(lingerMsg)
	m = nm.(Model)
	if m.setupStage != setupStageNone {
		t.Fatalf("expected setupStageNone after completion, got %v", m.setupStage)
	}
	if m.currentTab != tabStatus {
		t.Fatalf("expected tabStatus after setup completion, got %v", m.currentTab)
	}
}

func TestSetupFailedAllowsRetryAndBackToRole(t *testing.T) {
	m := Model{
		width:      80,
		height:     24,
		setupStage: setupStageRunning,
		setupSteps: defaultSetupSteps(config.RoleServer),
		flash:      NewFlashManager(),
	}

	nm, _ := m.Update(setupStreamEventMsg{
		done: true,
		err:  errors.New("benchmark failed"),
	})
	m = nm.(Model)
	if m.setupStage != setupStageFailed {
		t.Fatalf("expected setupStageFailed, got %v", m.setupStage)
	}
	view := m.View()
	assertFrameFits80x24(t, view, 80, 24)
	if !strings.Contains(view, "Initialization Failed") {
		t.Errorf("expected failure message in view:\n%s", view)
	}

	// Esc returns to role selection
	origPreflight := inspectPreflightFn
	t.Cleanup(func() { inspectPreflightFn = origPreflight })
	inspectPreflightFn = func() initops.PreflightInfo { return initops.PreflightInfo{IsRoot: true, UserName: "root", InitType: service.InitSystemd} }

	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = nm.(Model)
	if m.setupStage != setupStageRole {
		t.Fatalf("expected Esc to return to setupStageRole, got %v", m.setupStage)
	}
}

func TestSetupGatewayRoleDelegatesToInitOps(t *testing.T) {
	origRunInit := runInitFn
	t.Cleanup(func() { runInitFn = origRunInit })

	var captured initops.Options
	runInitFn = func(opts initops.Options) (*initops.Result, error) {
		captured = opts
		return &initops.Result{
			Config: &config.UserConfig{
				Role: config.RoleGateway,
				Gateway: config.GatewayConfig{
					State:        "proxy",
					DNSMode:      config.DNSModeLocal,
					NATDisabled:  true,
					LocalEnabled: true,
					LANEnabled:   true,
				},
			},
		}, nil
	}

	m := Model{
		width:        80,
		height:       24,
		setupStage:   setupStageRole,
		setupRoleIdx: 1, // Gateway
		setupPreflight: initops.PreflightInfo{
			IsRoot:      true,
			UserName:    "root",
			InitType:    service.InitSystemd,
			ConfigDir:   t.TempDir(),
			XrayPresent: true,
		},
		flash: NewFlashManager(),
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if m.setupStage != setupStageRunning {
		t.Fatalf("expected setupStageRunning, got %v", m.setupStage)
	}
	if cmd == nil {
		t.Fatal("expected async init stream cmd")
	}
	msg := cmd().(setupStreamEventMsg)
	if !msg.done || msg.err != nil {
		t.Fatalf("expected clean init completion, got done=%v err=%v", msg.done, msg.err)
	}
	if captured.Role != config.RoleGateway || captured.Force {
		t.Fatalf("unexpected initops.Options: role=%q force=%v", captured.Role, captured.Force)
	}
}
