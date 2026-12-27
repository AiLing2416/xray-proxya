package tui

import (
	"strings"
	"testing"

	"xray-proxya/internal/config"
	"xray-proxya/internal/service"
	"xray-proxya/internal/xray"

	tea "github.com/charmbracelet/bubbletea"
)

func TestStatusViewShowsNotInstalledWithoutInstallShortcut(t *testing.T) {
	cfg := &config.UserConfig{
		Role:       config.RoleServer,
		UUID:       "test-uuid",
		APIInbound: 10085,
	}
	state := xray.ServiceState{
		IsRoot:        true,
		InitSystem:    "systemd",
		ControlMode:   "unmanaged",
		UnitInstalled: false,
		Active:        false,
	}

	rendered := RenderStatusWindow(cfg, state, nil, 68, 18, 0)
	if !strings.Contains(rendered, "Not Installed") {
		t.Fatalf("expected STATUS view to display 'Not Installed', got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Systemd (Root · Not Installed)") {
		t.Fatalf("expected STATUS control mode to show 'Systemd (Root · Not Installed)', got:\n%s", rendered)
	}

	report := BuildStatusReport(cfg, state, nil)
	if !strings.Contains(report, "Main Service:     Not Installed") {
		t.Fatalf("expected BuildStatusReport to show Not Installed, got:\n%s", report)
	}

	m := Model{
		active:       cfg,
		staging:      cfg,
		currentTab:   tabStatus,
		serviceState: state,
		width:        80,
		height:       24,
		flash:        NewFlashManager(),
	}
	footer := m.renderFooter()
	if strings.Contains(footer, "[I] Install") {
		t.Fatalf("STATUS tab footer must NOT expose [I] Install, got:\n%s", footer)
	}

	// Pressing 'i' on STATUS tab must NOT open service setup.
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupNone {
		t.Fatalf("expected STATUS tab 'i' to remain inactive, got stage %v", m.svcSetupStage)
	}

	// Pressing 's' on STATUS tab when Not Installed should guide user instead of invoking systemctl.
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = nm.(Model)
	if !strings.Contains(m.transientMsg, "SERVICE") {
		t.Fatalf("expected guidance notice mentioning SERVICE tab, got %q", m.transientMsg)
	}
}

func TestServiceTabNotInstalledDisplayAndInstallLingerFlow(t *testing.T) {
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
	lingerEnabled := false

	inspectInstallPlanFn = func(cfg *config.UserConfig) service.InstallPlan {
		return service.InstallPlan{
			InitType:       service.InitSystemd,
			IsRoot:         false,
			UnitDir:        "/home/ailing/.config/systemd/user",
			BinaryPath:     "/home/ailing/.local/bin/xray-proxya",
			BinaryValid:    true,
			Units:          []string{"Core", "Sub"},
			AnyInstalled:   false,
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
		lingerEnabled = enable
		return nil
	}

	cfg := &config.UserConfig{Role: config.RoleServer, UUID: "uuid-1"}
	services := []ManagedServiceItem{
		{DisplayName: "Core", UnitName: "xray-proxya.service", Status: "Not Installed", Installed: false, InitType: service.InitSystemd, Description: "Main Xray-Core proxy service"},
		{DisplayName: "Sub", UnitName: "xray-proxya-sub.service", Status: "Not Installed", Installed: false, InitType: service.InitSystemd, Description: "Subscription server"},
	}

	// Verify table and pure-data report
	table := RenderServiceListWindow(cfg, cfg, services, 0, 68, 16, 0)
	if !strings.Contains(table, "Not Installed") {
		t.Fatalf("expected SERVICE table to show 'Not Installed', got:\n%s", table)
	}
	report := BuildServiceReport(services[0], config.RoleServer)
	if !strings.Contains(report, "Installed:   No") {
		t.Fatalf("expected pure-data report with 'Installed:   No', got:\n%s", report)
	}
	if strings.Contains(report, "[I]") {
		t.Fatalf("idle BuildServiceReport must not contain keybinding hints, got:\n%s", report)
	}

	m := Model{
		active:          cfg,
		staging:         cfg,
		currentTab:      tabService,
		managedServices: services,
		width:           80,
		height:          24,
		flash:           NewFlashManager(),
	}

	// Footer should offer [I] Install when uninstalled
	if !strings.Contains(m.renderFooter(), "[I] Install") {
		t.Fatalf("expected [I] Install badge when services are not installed, got:\n%s", m.renderFooter())
	}

	// Pressing Space on uninstalled unit shows helpful notice
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	m = nm.(Model)
	if !strings.Contains(m.transientMsg, "[I]") {
		t.Fatalf("expected Space on Not Installed to guide user to [I], got %q", m.transientMsg)
	}

	// Press 'i' -> enters svcSetupLoading and returns async inspect cmd
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupLoading || cmd == nil {
		t.Fatalf("expected svcSetupLoading with async cmd, got stage=%v cmd=%v", m.svcSetupStage, cmd != nil)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)
	nm, _ = m.Update(cmd())
	m = nm.(Model)
	if m.svcSetupStage != svcSetupInstallConfirm {
		t.Fatalf("expected svcSetupInstallConfirm, got %v", m.svcSetupStage)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Press Enter -> executes install (without starting!)
	nm, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupRunning || cmd == nil {
		t.Fatalf("expected svcSetupRunning with async cmd, got stage=%v", m.svcSetupStage)
	}
	opMsg := cmd()
	if installCalls != 1 {
		t.Fatalf("installCalls = %d, want 1", installCalls)
	}

	// Handle install result -> enters linger prompt with default = Enable (0)
	nm, _ = m.Update(opMsg)
	m = nm.(Model)
	if m.svcSetupStage != svcSetupLingerPrompt {
		t.Fatalf("expected svcSetupLingerPrompt, got %v", m.svcSetupStage)
	}
	if m.svcSetupLingerIdx != 0 {
		t.Fatalf("expected default linger selection 0 (Enable), got %d", m.svcSetupLingerIdx)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Press Enter -> enables linger and exits panel
	nm, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	lingerMsg := cmd()
	if !lingerEnabled {
		t.Fatalf("expected linger to be enabled")
	}
	nm, _ = m.Update(lingerMsg)
	m = nm.(Model)
	if m.svcSetupStage != svcSetupNone {
		t.Fatalf("expected svcSetupNone after enabling linger, got %v", m.svcSetupStage)
	}
}

func TestServiceTabInstalledMenuAndUninstallGuard(t *testing.T) {
	origInspect := inspectInstallPlanFn
	origUninstall := uninstallServicesFn
	t.Cleanup(func() {
		inspectInstallPlanFn = origInspect
		uninstallServicesFn = origUninstall
	})

	uninstallCalls := 0
	activeUnits := []string{"Core"}

	inspectInstallPlanFn = func(cfg *config.UserConfig) service.InstallPlan {
		return service.InstallPlan{
			InitType:     service.InitSystemd,
			IsRoot:       true,
			UnitDir:      "/etc/systemd/system",
			BinaryPath:   "/root/.local/bin/xray-proxya",
			BinaryValid:  true,
			Units:        []string{"Core", "Sub", "Pathd", "GatewayRestore"},
			AnyInstalled: true,
			ActiveUnits:  activeUnits,
			CanInstall:   true,
		}
	}
	uninstallServicesFn = func() error {
		uninstallCalls++
		return nil
	}

	cfg := &config.UserConfig{Role: config.RoleServer, UUID: "uuid-1"}
	services := []ManagedServiceItem{
		{DisplayName: "Core", UnitName: "xray-proxya.service", Status: "Running", Active: true, Installed: true},
	}
	m := Model{
		active:          cfg,
		staging:         cfg,
		currentTab:      tabService,
		managedServices: services,
		width:           80,
		height:          24,
		flash:           NewFlashManager(),
	}

	if !strings.Contains(m.renderFooter(), "[I] Setup") {
		t.Fatalf("expected [I] Setup badge when installed, got:\n%s", m.renderFooter())
	}

	// Press 'i' -> enters svcSetupLoading -> resolves to setup menu
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupLoading || cmd == nil {
		t.Fatalf("expected svcSetupLoading with async cmd, got stage=%v cmd=%v", m.svcSetupStage, cmd != nil)
	}
	nm, _ = m.Update(cmd())
	m = nm.(Model)
	if m.svcSetupStage != svcSetupMenu {
		t.Fatalf("expected svcSetupMenu, got %v", m.svcSetupStage)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Select Uninstall (index 1) -> Enter -> async inspect -> blocked while Core is active
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = nm.(Model)
	nm, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupLoading || cmd == nil {
		t.Fatalf("expected svcSetupLoading before uninstall confirm, got stage=%v", m.svcSetupStage)
	}
	nm, _ = m.Update(cmd())
	m = nm.(Model)
	if m.svcSetupStage != svcSetupUninstallConfirm {
		t.Fatalf("expected svcSetupUninstallConfirm, got %v", m.svcSetupStage)
	}
	view := m.View()
	assertFrameFits80x24(t, view, 80, 24)
	if !strings.Contains(view, "Stop active services first: Core") {
		t.Fatalf("expected active unit block message, got:\n%s", view)
	}

	// Pressing Enter while blocked must NOT call uninstall
	nm, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if cmd != nil || uninstallCalls != 0 {
		t.Fatalf("uninstall should be blocked while services are active")
	}

	// Esc returns to menu; stop services; try Uninstall again -> succeeds
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupMenu {
		t.Fatalf("expected Esc to return to svcSetupMenu, got %v", m.svcSetupStage)
	}

	activeUnits = nil
	nm, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupLoading || cmd == nil {
		t.Fatalf("expected svcSetupLoading on retry uninstall, got stage=%v", m.svcSetupStage)
	}
	nm, _ = m.Update(cmd())
	m = nm.(Model)
	nm, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if cmd == nil {
		t.Fatalf("expected uninstall cmd when all services stopped")
	}
	opMsg := cmd()
	if uninstallCalls != 1 {
		t.Fatalf("uninstallCalls = %d, want 1", uninstallCalls)
	}
	nm, _ = m.Update(opMsg)
	m = nm.(Model)
	if m.svcSetupStage != svcSetupNone {
		t.Fatalf("expected svcSetupNone after uninstall, got %v", m.svcSetupStage)
	}
}
