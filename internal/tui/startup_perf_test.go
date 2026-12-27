package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/initops"
	"xray-proxya/internal/service"
	"xray-proxya/internal/xray"

	tea "github.com/charmbracelet/bubbletea"
)

func TestInitialModelAsyncServiceStatusAndLoadingState(t *testing.T) {
	origLoadActive := loadActiveConfigFn
	origLoadEx := loadConfigExFn
	origStagingExists := stagingExistsFn
	origGetState := getServiceStateFn
	origQueryManaged := queryManagedServicesFn
	t.Cleanup(func() {
		loadActiveConfigFn = origLoadActive
		loadConfigExFn = origLoadEx
		stagingExistsFn = origStagingExists
		getServiceStateFn = origGetState
		queryManagedServicesFn = origQueryManaged
	})

	stateCalls := 0
	managedCalls := 0
	loadExCalls := 0

	activeCfg := &config.UserConfig{
		Role:       config.RoleServer,
		UUID:       "uuid-1",
		APIInbound: 10085,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443},
		},
	}

	loadActiveConfigFn = func() (*config.UserConfig, error) {
		return activeCfg, nil
	}
	stagingExistsFn = func() bool {
		return false
	}
	loadConfigExFn = func(staging bool) (*config.UserConfig, error) {
		if staging {
			loadExCalls++
		}
		return nil, nil
	}
	getServiceStateFn = func() xray.ServiceState {
		stateCalls++
		return xray.ServiceState{
			Active:        true,
			PID:           4321,
			UnitInstalled: true,
			InitSystem:    "systemd",
			IsRoot:        true,
		}
	}
	queryManagedServicesFn = func(cfg *config.UserConfig) []ManagedServiceItem {
		managedCalls++
		return []ManagedServiceItem{
			{DisplayName: "Core", UnitName: "xray-proxya.service", Active: true, Installed: true, PID: 4321, Status: "Running"},
		}
	}

	m := InitialModel()
	if stateCalls != 0 || managedCalls != 0 {
		t.Fatalf("InitialModel must not query service state synchronously (stateCalls=%d, managedCalls=%d)", stateCalls, managedCalls)
	}
	if loadExCalls != 0 {
		t.Fatalf("InitialModel must not call LoadConfigEx(true) when !StagingExists, got %d calls", loadExCalls)
	}
	if !m.serviceStatusLoading || m.serviceStatusLoaded {
		t.Fatalf("expected serviceStatusLoading=true, serviceStatusLoaded=false, got loading=%v loaded=%v", m.serviceStatusLoading, m.serviceStatusLoaded)
	}

	m.width = 80
	m.height = 24
	statusView := m.View()
	assertFrameFits80x24(t, statusView, 80, 24)
	if !strings.Contains(statusView, "Loading...") {
		t.Fatalf("expected STATUS view to display Loading... before snapshot arrives:\n%s", statusView)
	}
	if strings.Contains(statusView, "Not Installed") {
		t.Fatalf("STATUS view must not falsely report Not Installed while loading:\n%s", statusView)
	}

	// Switch to SERVICE tab while still loading.
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = nm.(Model)
	svcView := m.View()
	assertFrameFits80x24(t, svcView, 80, 24)
	if !strings.Contains(svcView, "Loading services...") {
		t.Fatalf("expected SERVICE view to display Loading services... before snapshot arrives:\n%s", svcView)
	}

	// Stale message with wrong seq must be ignored.
	nm, _ = m.Update(serviceStatusLoadedMsg{
		seq:     m.serviceStatusSeq + 99,
		state:   xray.ServiceState{Active: false, UnitInstalled: false},
		managed: nil,
	})
	m = nm.(Model)
	if !m.serviceStatusLoading {
		t.Fatalf("stale serviceStatusLoadedMsg must be ignored")
	}

	// Run async command directly and feed valid snapshot.
	cmd := refreshServiceStatusCmd(m.active, m.serviceStatusSeq)
	if cmd == nil {
		t.Fatalf("expected non-nil refreshServiceStatusCmd")
	}
	msg := cmd()
	if stateCalls != 1 || managedCalls != 1 {
		t.Fatalf("expected async cmd to query state/managed once, got state=%d managed=%d", stateCalls, managedCalls)
	}
	nm, _ = m.Update(msg)
	m = nm.(Model)
	if m.serviceStatusLoading || !m.serviceStatusLoaded {
		t.Fatalf("expected loading=false, loaded=true after snapshot")
	}
	if len(m.managedServices) != 1 || m.managedServices[0].Status != "Running" {
		t.Fatalf("unexpected managedServices after snapshot: %+v", m.managedServices)
	}
}

func TestNoDuplicateStagingLoadAndIsolationAndCachedHasStaging(t *testing.T) {
	origLoadActive := loadActiveConfigFn
	origLoadEx := loadConfigExFn
	origStagingExists := stagingExistsFn
	t.Cleanup(func() {
		loadActiveConfigFn = origLoadActive
		loadConfigExFn = origLoadEx
		stagingExistsFn = origStagingExists
	})

	stagingExistsCalls := 0
	loadExCalls := 0
	activeCfg := &config.UserConfig{
		Role:       config.RoleGateway,
		UUID:       "gw-uuid",
		APIInbound: 10085,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "hk",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "vless"},
			},
		},
		Gateway: config.GatewayConfig{
			State:         "proxy",
			LANInterfaces: []string{"eth1"},
			Rules:         []config.GatewayRule{{IP: "10.0.0.2", Target: "hk"}},
		},
	}

	stagingExistsFn = func() bool {
		stagingExistsCalls++
		return false
	}
	loadActiveConfigFn = func() (*config.UserConfig, error) {
		return activeCfg, nil
	}
	loadConfigExFn = func(staging bool) (*config.UserConfig, error) {
		if staging {
			loadExCalls++
		}
		return nil, nil
	}

	m := InitialModel()
	if loadExCalls != 0 {
		t.Fatalf("expected 0 LoadConfigEx(true) calls when staging does not exist, got %d", loadExCalls)
	}
	if stagingExistsCalls != 1 {
		t.Fatalf("expected exactly 1 StagingExists call in InitialModel, got %d", stagingExistsCalls)
	}
	if m.staging == nil || m.staging == m.active {
		t.Fatalf("m.staging must be an isolated clone of m.active, not the same pointer")
	}

	// Mutating m.staging must not pollute m.active.
	m.staging.CustomOutbounds[0].AllowPrivateTargets = true
	m.staging.CustomOutbounds[0].Config["protocol"] = "vmess"
	m.staging.Gateway.State = "disabled"
	m.staging.Gateway.LANInterfaces[0] = "eth2"
	if m.active.CustomOutbounds[0].AllowPrivateTargets {
		t.Fatalf("mutating staging CustomOutbounds leaked to active")
	}
	if m.active.CustomOutbounds[0].Config["protocol"] != "vless" {
		t.Fatalf("mutating staging CustomOutbounds.Config map leaked to active")
	}
	if m.active.Gateway.State != "proxy" || m.active.Gateway.LANInterfaces[0] != "eth1" {
		t.Fatalf("mutating staging Gateway leaked to active")
	}

	// View() and renderDetailPane() must NOT call StagingExists().
	callsBeforeView := stagingExistsCalls
	m.width = 80
	m.height = 24
	_ = m.View()
	_ = m.View()
	if stagingExistsCalls != callsBeforeView {
		t.Fatalf("View() called StagingExists() %d times, want 0", stagingExistsCalls-callsBeforeView)
	}

	// reloadAfterSetup also avoids LoadConfigEx(true) when !StagingExists().
	m.reloadAfterSetup()
	if loadExCalls != 0 {
		t.Fatalf("reloadAfterSetup must not call LoadConfigEx(true) when !StagingExists, got %d", loadExCalls)
	}
}

func TestBuildGatewayReportTruncates5000Rules(t *testing.T) {
	rules := make([]config.GatewayRule, 5000)
	domainRules := make([]config.GatewayDomainRule, 5000)
	destRules := make([]config.GatewayDestRule, 5000)
	for i := 0; i < 5000; i++ {
		rules[i] = config.GatewayRule{IP: fmt.Sprintf("10.0.%d.%d/32", (i/250)+1, (i%250)+1), Target: "direct"}
		domainRules[i] = config.GatewayDomainRule{Domain: fmt.Sprintf("d%d.example.com", i), Target: "direct"}
		destRules[i] = config.GatewayDestRule{Addr: fmt.Sprintf("198.18.%d.%d/32", (i/250)+1, (i%250)+1), Target: "direct"}
	}

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:       "proxy",
			Rules:       rules,
			DomainRules: domainRules,
			DestRules:   destRules,
		},
	}

	start := time.Now()
	report := BuildGatewayReport(cfg, cfg, gatewayRulesRow(), true, true, false, true, "", "", GatewaySnapshot{})
	elapsed := time.Since(start)

	if !strings.Contains(report, "Rules (5000 client, 5000 domain, 5000 dest)") {
		t.Fatalf("expected summary header in report:\n%s", report)
	}
	if !strings.Contains(report, "client [49]") || strings.Contains(report, "client [50]") {
		t.Fatalf("expected client rules truncated to first 50 entries")
	}
	if !strings.Contains(report, "domain [49]") || strings.Contains(report, "domain [50]") {
		t.Fatalf("expected domain rules truncated to first 50 entries")
	}
	if !strings.Contains(report, "dest   [49]") || strings.Contains(report, "dest   [50]") {
		t.Fatalf("expected dest rules truncated to first 50 entries")
	}
	if count := strings.Count(report, "... and 4950 more"); count != 3 {
		t.Fatalf("expected 3 overflow hints '... and 4950 more', got %d", count)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("BuildGatewayReport with 15000 rules took too long: %v", elapsed)
	}
}

func TestOpenServiceSetupIsAsyncAndEscCancelsLoading(t *testing.T) {
	origInspect := inspectInstallPlanFn
	origGetState := getServiceStateFn
	origQueryManaged := queryManagedServicesFn
	t.Cleanup(func() {
		inspectInstallPlanFn = origInspect
		getServiceStateFn = origGetState
		queryManagedServicesFn = origQueryManaged
	})

	inspectCalls := 0
	inspectInstallPlanFn = func(cfg *config.UserConfig) service.InstallPlan {
		inspectCalls++
		return service.InstallPlan{
			InitType:     service.InitSystemd,
			UnitDir:      "/etc/systemd/system",
			BinaryPath:   "/root/.local/bin/xray-proxya",
			BinaryValid:  true,
			Units:        []string{"Core"},
			AnyInstalled: false,
			CanInstall:   true,
		}
	}

	cfg := &config.UserConfig{Role: config.RoleServer, UUID: "uuid-1"}
	m := Model{
		active:     cfg,
		staging:    cfg,
		currentTab: tabService,
		width:      80,
		height:     24,
		flash:      NewFlashManager(),
	}

	// Pressing 'i' must NOT invoke inspectInstallPlanFn synchronously in Update().
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = nm.(Model)
	if inspectCalls != 0 {
		t.Fatalf("expected 0 synchronous inspectInstallPlanFn calls in Update(), got %d", inspectCalls)
	}
	if m.svcSetupStage != svcSetupLoading || cmd == nil {
		t.Fatalf("expected svcSetupLoading with async cmd, got stage=%v", m.svcSetupStage)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Cancel with Esc before async inspection completes.
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = nm.(Model)
	if m.svcSetupStage != svcSetupNone {
		t.Fatalf("expected Esc to exit svcSetupLoading, got %v", m.svcSetupStage)
	}

	// Late plan message from cancelled cmd must be ignored.
	lateMsg := cmd()
	if inspectCalls != 1 {
		t.Fatalf("expected async cmd to call inspectInstallPlanFn once, got %d", inspectCalls)
	}
	nm, _ = m.Update(lateMsg)
	m = nm.(Model)
	if m.svcSetupStage != svcSetupNone {
		t.Fatalf("stale svcSetupPlanMsg after Esc cancel must be ignored, got stage=%v", m.svcSetupStage)
	}

	// Verify serviceActionMsg with pre-collected managed services does NOT call QueryManagedServices in Update().
	managedCalls := 0
	queryManagedServicesFn = func(cfg *config.UserConfig) []ManagedServiceItem {
		managedCalls++
		return nil
	}
	nm, _ = m.Update(serviceActionMsg{
		action:     "restart",
		state:      xray.ServiceState{Active: true, PID: 99, UnitInstalled: true},
		managed:    []ManagedServiceItem{{DisplayName: "Core", Active: true, Installed: true, Status: "Running"}},
		hasManaged: true,
	})
	m = nm.(Model)
	if managedCalls != 0 {
		t.Fatalf("expected 0 synchronous QueryManagedServices calls in serviceActionMsg handler, got %d", managedCalls)
	}
	if len(m.managedServices) != 1 || !m.serviceState.Active {
		t.Fatalf("expected serviceActionMsg to update state and managedServices")
	}
}

func TestSetupRunningEscCancelsAndDiscardsStaleEvents(t *testing.T) {
	origRunInit := runInitFn
	t.Cleanup(func() { runInitFn = origRunInit })

	started := make(chan struct{})
	release := make(chan struct{})
	runInitFn = func(opts initops.Options) (*initops.Result, error) {
		close(started)
		if opts.OnProgress != nil {
			opts.OnProgress(initops.ProgressEvent{
				Step:    initops.StepPreflight,
				Status:  initops.StatusRunning,
				Message: "Running preflight",
			})
		}
		<-release
		return &initops.Result{Config: &config.UserConfig{Role: config.RoleServer}}, nil
	}
	t.Cleanup(func() { close(release) })

	m := Model{
		width:      80,
		height:     24,
		setupStage: setupStageRole,
		setupPreflight: initops.PreflightInfo{
			IsRoot:   true,
			UserName: "root",
			InitType: service.InitSystemd,
		},
		flash: NewFlashManager(),
	}

	// Start setup initialization.
	nm, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = nm.(Model)
	if m.setupStage != setupStageRunning || cmd == nil || m.setupCancel == nil {
		t.Fatalf("expected setupStageRunning with cmd and setupCancel")
	}
	footer := m.renderFooter()
	if !strings.Contains(footer, "[Esc] Cancel") {
		t.Fatalf("expected [Esc] Cancel badge in setupStageRunning footer, got:\n%s", footer)
	}
	<-started

	oldSeq := m.setupRunSeq

	// Press Esc while running -> cancels context and returns to role selection.
	nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = nm.(Model)
	if m.setupStage != setupStageRole {
		t.Fatalf("expected Esc to return to setupStageRole, got %v", m.setupStage)
	}
	if m.setupCancel != nil {
		t.Fatalf("expected setupCancel to be cleared after Esc")
	}
	if !strings.Contains(m.transientMsg, "cancelled") {
		t.Fatalf("expected friendly cancellation notice, got %q", m.transientMsg)
	}
	view := m.View()
	assertFrameFits80x24(t, view, 80, 24)
	if !strings.Contains(view, "cancelled") {
		t.Fatalf("expected cancelled feedback visible in view:\n%s", view)
	}

	// Waiter cmd should unblock promptly on ctx cancel, and Update must discard stale stream events.
	msg := cmd()
	nm, _ = m.Update(msg)
	m = nm.(Model)
	if m.setupStage != setupStageRole {
		t.Fatalf("stale stream event after cancel must keep setupStageRole, got %v", m.setupStage)
	}

	// Simulated stale completion event with old seq must also be ignored.
	nm, _ = m.Update(setupStreamEventMsg{
		seq:  oldSeq,
		done: true,
		res:  &initops.Result{Config: &config.UserConfig{Role: config.RoleServer}},
	})
	m = nm.(Model)
	if m.setupStage != setupStageRole {
		t.Fatalf("stale done event with old seq must be ignored, got %v", m.setupStage)
	}
}
