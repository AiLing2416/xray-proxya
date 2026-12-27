package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/initops"
	"xray-proxya/internal/service"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Overridable hooks for deterministic unit tests.
var (
	inspectPreflightFn   = func() initops.PreflightInfo { return initops.InspectPreflight(nil) }
	runInitFn            = initops.Run
	inspectInstallPlanFn = service.InspectInstallPlan
	installServicesFn    = service.Install
	uninstallServicesFn  = service.Uninstall
	shouldPromptLingerFn = service.ShouldPromptLinger
	setLingerFn          = service.SetLinger
)

type setupStage int

const (
	setupStageNone setupStage = iota
	setupStageRole
	setupStageRunning
	setupStageFailed
	setupStagePostInstall
	setupStageInstalling
	setupStageLinger
	setupStageSettingLinger
)

type setupStepItem struct {
	ID     initops.StepID
	Label  string
	Status initops.StepStatus
	Detail string
}

type setupStreamEventMsg struct {
	seq            uint64
	ctx            context.Context
	event          initops.ProgressEvent
	done           bool
	res            *initops.Result
	err            error
	installPlan    service.InstallPlan
	hasInstallPlan bool
	ch             <-chan setupStreamEventMsg
}

type setupInstallResultMsg struct {
	err          error
	promptLinger bool
	lingerUser   string
	plan         service.InstallPlan
	hasPlan      bool
}

type setupLingerResultMsg struct {
	user string
	err  error
}

var setupRoleOptions = []struct {
	Role  config.AppRole
	Label string
}{
	{
		Role:  config.RoleServer,
		Label: "Server   Proxy upstream (REALITY / XHTTP / Hysteria2, guests & sub)",
	},
	{
		Role:  config.RoleGateway,
		Label: "Gateway  Transparent router / TProxy / TUN (requires root + nft/ip)",
	},
}

func defaultSetupSteps(role config.AppRole) []setupStepItem {
	steps := []setupStepItem{
		{ID: initops.StepPreflight, Label: "Preflight checks", Status: initops.StatusPending},
	}
	if role == config.RoleServer {
		steps = append(steps, setupStepItem{
			ID:     initops.StepReality,
			Label:  "Cloud detection & REALITY benchmark",
			Status: initops.StatusPending,
		})
	}
	steps = append(steps,
		setupStepItem{ID: initops.StepBinary, Label: "Ensure Xray core binary", Status: initops.StatusPending},
		setupStepItem{ID: initops.StepGenerate, Label: "Generate keys, certificates & presets", Status: initops.StatusPending},
		setupStepItem{ID: initops.StepCommit, Label: "Commit initial active configuration", Status: initops.StatusPending},
	)
	return steps
}

func (m Model) selectedSetupRole() config.AppRole {
	if m.setupRoleIdx == 1 {
		return config.RoleGateway
	}
	return config.RoleServer
}

func startSetupInitCmd(ctx context.Context, role config.AppRole, seq uint64) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	ch := make(chan setupStreamEventMsg, 32)
	go func() {
		defer close(ch)
		send := func(msg setupStreamEventMsg) bool {
			select {
			case ch <- msg:
				return true
			case <-ctx.Done():
				return false
			}
		}
		res, err := runInitFn(initops.Options{
			Context: ctx,
			Role:    role,
			Force:   false,
			OnProgress: func(ev initops.ProgressEvent) {
				if ctx.Err() != nil {
					return
				}
				send(setupStreamEventMsg{seq: seq, ctx: ctx, event: ev, ch: ch})
			},
		})
		if ctx.Err() != nil {
			return
		}
		var plan service.InstallPlan
		hasPlan := false
		if err == nil {
			var cfg *config.UserConfig
			if res != nil {
				cfg = res.Config
			}
			if cfg == nil {
				cfg, _ = loadActiveConfigFn()
			}
			plan = inspectInstallPlanFn(cfg)
			hasPlan = true
		}
		send(setupStreamEventMsg{
			seq:            seq,
			ctx:            ctx,
			done:           true,
			res:            res,
			err:            err,
			installPlan:    plan,
			hasInstallPlan: hasPlan,
			ch:             ch,
		})
	}()
	return waitForSetupStream(ctx, seq, ch)
}

func waitForSetupStream(ctx context.Context, seq uint64, ch <-chan setupStreamEventMsg) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	return func() tea.Msg {
		select {
		case <-ctx.Done():
			return setupStreamEventMsg{seq: seq, ctx: ctx, done: true, err: ctx.Err()}
		case msg, ok := <-ch:
			if !ok {
				return setupStreamEventMsg{seq: seq, ctx: ctx, done: true}
			}
			if msg.seq == 0 {
				msg.seq = seq
			}
			if msg.ctx == nil {
				msg.ctx = ctx
			}
			return msg
		}
	}
}

func runSetupInstallServicesCmd(cfg *config.UserConfig) tea.Cmd {
	snap := cloneUserConfig(cfg)
	return func() tea.Msg {
		err := installServicesFn(snap)
		plan := inspectInstallPlanFn(snap)
		if err != nil {
			return setupInstallResultMsg{err: err, plan: plan, hasPlan: true}
		}
		needLinger, user := shouldPromptLingerFn()
		return setupInstallResultMsg{
			err:          nil,
			promptLinger: needLinger,
			lingerUser:   user,
			plan:         plan,
			hasPlan:      true,
		}
	}
}

func runSetupEnableLingerCmd(username string) tea.Cmd {
	return func() tea.Msg {
		err := setLingerFn(username, true)
		return setupLingerResultMsg{user: username, err: err}
	}
}

func (m *Model) applySetupProgress(ev initops.ProgressEvent) {
	for i := range m.setupSteps {
		if m.setupSteps[i].ID == ev.Step {
			m.setupSteps[i].Status = ev.Status
			if ev.Message != "" {
				m.setupSteps[i].Label = ev.Message
			}
			if ev.Detail != "" {
				m.setupSteps[i].Detail = ev.Detail
			}
			break
		}
	}
	if ev.Detail != "" {
		m.setupLogs = append(m.setupLogs, ev.Detail)
		if len(m.setupLogs) > 30 {
			m.setupLogs = m.setupLogs[len(m.setupLogs)-30:]
		}
	} else if ev.Message != "" && ev.Status == initops.StatusDone {
		m.setupLogs = append(m.setupLogs, ev.Message)
		if len(m.setupLogs) > 30 {
			m.setupLogs = m.setupLogs[len(m.setupLogs)-30:]
		}
	}
}

func (m *Model) cancelSetupInit() {
	if m.setupCancel != nil {
		m.setupCancel()
		m.setupCancel = nil
	}
}

func (m *Model) reloadAfterSetup() {
	active, _ := loadActiveConfigFn()
	hasStaging := stagingExistsFn()
	var staging *config.UserConfig
	if hasStaging {
		staging, _ = loadConfigExFn(true)
	}
	if staging == nil {
		staging = cloneUserConfig(active)
	}
	m.active = active
	m.staging = staging
	m.hasStaging = hasStaging
	m.serviceStatusLoading = true
	m.serviceStatusLoaded = false
	m.serviceStatusSeq++
}

func (m *Model) finishSetup(notice string) tea.Cmd {
	m.cancelSetupInit()
	m.setupStage = setupStageNone
	m.setupErr = ""
	m.setupLogs = nil
	m.setupSteps = nil
	m.currentTab = tabStatus
	m.cursor = 0
	m.listScroll = 0
	m.statusScroll = 0
	m.reloadAfterSetup()

	apiPort := 10085
	if m.staging != nil && m.staging.APIInbound > 0 {
		apiPort = m.staging.APIInbound
	}
	cmds := []tea.Cmd{
		refreshServiceStatusCmd(m.active, m.serviceStatusSeq),
		tickStats(apiPort),
		fetchPublicIP(),
	}
	if gwCmd := m.triggerGatewayRefresh(true, true); gwCmd != nil {
		cmds = append(cmds, gwCmd)
	}
	if notice != "" {
		cmds = append(cmds, m.setNotice(notice))
	}
	return tea.Batch(cmds...)
}

func (m Model) handleSetupKey(s string) (tea.Model, tea.Cmd) {
	if s == "ctrl+c" {
		m.cancelSetupInit()
		return m, tea.Quit
	}
	switch s {
	case "+", "=":
		m.largeInfo = true
		return m, nil
	case "-":
		m.largeInfo = false
		return m, nil
	}

	switch m.setupStage {
	case setupStageRole:
		switch s {
		case "q", "Q":
			return m, tea.Quit
		case "up", "k":
			m.setupErr = ""
			if m.setupRoleIdx > 0 {
				m.setupRoleIdx--
			}
			return m, nil
		case "down", "j":
			m.setupErr = ""
			if m.setupRoleIdx < len(setupRoleOptions)-1 {
				m.setupRoleIdx++
			}
			return m, nil
		case "pgup":
			if m.setupScroll > 0 {
				m.setupScroll--
			}
			return m, nil
		case "pgdown":
			m.setupScroll++
			return m, nil
		case "enter":
			role := m.selectedSetupRole()
			if role == config.RoleGateway && len(m.setupPreflight.MissingGatewayBin) > 0 {
				m.setupErr = fmt.Sprintf("missing required gateway tools: %s", strings.Join(m.setupPreflight.MissingGatewayBin, ", "))
				return m, nil
			}
			m.cancelSetupInit()
			m.setupRunSeq++
			ctx, cancel := context.WithCancel(context.Background())
			m.setupCancel = cancel
			m.setupStage = setupStageRunning
			m.setupErr = ""
			m.setupLogs = []string{fmt.Sprintf("Starting initialization as %s...", role)}
			m.setupSteps = defaultSetupSteps(role)
			return m, startSetupInitCmd(ctx, role, m.setupRunSeq)
		}

	case setupStageRunning:
		if s == "esc" {
			m.cancelSetupInit()
			m.setupRunSeq++
			m.setupStage = setupStageRole
			m.setupSteps = nil
			m.setupLogs = nil
			m.setupErr = ""
			return m, m.setNotice("initialization cancelled")
		}
		return m, nil

	case setupStageInstalling, setupStageSettingLinger:
		// Wait for in-flight async step (Ctrl+C handled above).
		return m, nil

	case setupStageFailed:
		switch s {
		case "q", "Q":
			return m, tea.Quit
		case "esc":
			m.setupStage = setupStageRole
			m.setupErr = ""
			if m.setupPreflight.UserName == "" && m.setupPreflight.ConfigDir == "" {
				m.setupPreflight = inspectPreflightFn()
			}
			return m, nil
		case "r", "R", "enter":
			role := m.selectedSetupRole()
			m.cancelSetupInit()
			m.setupRunSeq++
			ctx, cancel := context.WithCancel(context.Background())
			m.setupCancel = cancel
			m.setupStage = setupStageRunning
			m.setupErr = ""
			m.setupLogs = []string{fmt.Sprintf("Retrying initialization as %s...", role)}
			m.setupSteps = defaultSetupSteps(role)
			return m, startSetupInitCmd(ctx, role, m.setupRunSeq)
		}

	case setupStagePostInstall:
		choices := m.setupPostInstallChoices()
		switch s {
		case "q", "Q":
			return m, tea.Quit
		case "up", "k":
			if m.setupActionIdx > 0 {
				m.setupActionIdx--
			}
			return m, nil
		case "down", "j":
			if m.setupActionIdx < len(choices)-1 {
				m.setupActionIdx++
			}
			return m, nil
		case "esc":
			cmd := m.finishSetup("Initialization complete (services not installed)")
			return m, cmd
		case "enter":
			if !m.setupInstallPlan.CanInstall || m.setupActionIdx == 1 {
				cmd := m.finishSetup("Initialization complete (services not installed)")
				return m, cmd
			}
			// Choice 0 when CanInstall: run service install (does NOT start services).
			m.setupStage = setupStageInstalling
			m.setupErr = ""
			return m, runSetupInstallServicesCmd(m.active)
		}

	case setupStageLinger:
		switch s {
		case "q", "Q":
			return m, tea.Quit
		case "up", "k":
			if m.setupLingerIdx > 0 {
				m.setupLingerIdx--
			}
			return m, nil
		case "down", "j":
			if m.setupLingerIdx < 1 {
				m.setupLingerIdx++
			}
			return m, nil
		case "esc":
			cmd := m.finishSetup("Services installed (user lingering skipped)")
			return m, cmd
		case "enter":
			if m.setupLingerIdx == 0 {
				m.setupStage = setupStageSettingLinger
				m.setupErr = ""
				return m, runSetupEnableLingerCmd(m.setupLingerUser)
			}
			cmd := m.finishSetup("Services installed (user lingering skipped)")
			return m, cmd
		}
	}

	return m, nil
}

func (m Model) setupPostInstallChoices() []string {
	if !m.setupInstallPlan.CanInstall {
		return []string{"Continue to TUI (skip service install)"}
	}
	scope := m.setupInstallPlan.FormatScopeLabel()
	label := fmt.Sprintf("Install managed services now (%s → %s)", scope, m.setupInstallPlan.UnitDir)
	if m.setupErr != "" {
		label = fmt.Sprintf("Retry service install (%s → %s)", scope, m.setupInstallPlan.UnitDir)
	}
	return []string{
		label,
		"Skip for now (enter TUI)",
	}
}

func (m Model) setupLingerChoices() []string {
	user := m.setupLingerUser
	if user == "" {
		user = service.CurrentLingerUser()
	}
	label := fmt.Sprintf("Enable user lingering for %s (recommended; persists after logout)", user)
	if m.setupErr != "" {
		label = fmt.Sprintf("Retry enabling user lingering for %s", user)
	}
	return []string{
		label,
		"Skip for now (enter TUI)",
	}
}

func (m Model) renderSetupSidebar(height int) string {
	line := lipgloss.NewStyle().Reverse(true).Render(" SETUP ")
	return lipgloss.NewStyle().
		Width(11).
		Height(height).
		MaxHeight(height).
		BorderStyle(lipgloss.NormalBorder()).
		BorderRight(true).
		Render(line + "\n")
}

// RenderSetupWindow renders the main right-side pane for the uninitialized SETUP workflow.
func RenderSetupWindow(
	preflight initops.PreflightInfo,
	stage setupStage,
	selectedRole config.AppRole,
	steps []setupStepItem,
	installPlan service.InstallPlan,
	errMsg string,
	width int,
	maxHeight int,
	scrollOffset int,
) string {
	okDot := lipgloss.NewStyle().Foreground(lipgloss.Color("2")).Render("●")
	warnGlyph := lipgloss.NewStyle().Foreground(lipgloss.Color("3")).Render("▲")
	errDot := lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Render("○")
	pendingDot := lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("○")
	runGlyph := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("33")).Render("▸")
	sectionStyle := lipgloss.NewStyle().Bold(true)

	var b strings.Builder
	b.WriteString(renderHomeTitle())
	b.WriteString("\n\n")

	switch stage {
	case setupStageRole:
		b.WriteString(sectionStyle.Render("Environment Preflight"))
		b.WriteString("\n")

		privStr := fmt.Sprintf("%s (Non-root)", preflight.UserName)
		if preflight.IsRoot {
			if preflight.ViaSudo {
				privStr = warnGlyph + " root (via sudo; direct root shell required for services)"
			} else {
				privStr = okDot + " root (Direct)"
			}
		}

		initStr := string(preflight.InitType)
		if initStr == "" {
			initStr = string(service.InitUnknown)
		}
		if preflight.InitType == service.InitSystemd {
			if preflight.IsRoot {
				initStr = "systemd (Root)"
			} else {
				initStr = "systemd (User)"
			}
		} else if preflight.InitType == service.InitUnknown {
			initStr = warnGlyph + " unknown (no supported init system)"
		}

		xrayStr := pendingDot + " Not found (will download on init)"
		if preflight.XrayPresent {
			xrayStr = okDot + " Installed"
		}

		gwDepsStr := okDot + " nft, ip available"
		if len(preflight.MissingGatewayBin) > 0 {
			gwDepsStr = warnGlyph + " Missing: " + strings.Join(preflight.MissingGatewayBin, ", ")
		}

		rows := [][]string{
			{"Privilege", privStr},
			{"Init System", initStr},
			{"Xray Core", xrayStr},
			{"Gateway Deps", gwDepsStr},
			{"Config Dir", preflight.ConfigDir + " (Not initialized)"},
		}
		for _, r := range rows {
			b.WriteString(fmt.Sprintf("  %-14s %s\n", r[0]+":", r[1]))
		}

		b.WriteString("\n")
		if selectedRole == config.RoleGateway {
			b.WriteString(sectionStyle.Render("Role Preview: Gateway"))
			b.WriteString("\n")
			b.WriteString("  - Enables Local & LAN transparent gateway (TProxy / TUN) defaults\n")
			b.WriteString("  - Creates environment-aware gateway.conf (AUTO-CONFIG); presets disabled\n")
			if len(preflight.MissingGatewayBin) > 0 {
				b.WriteString("  " + warnGlyph + " Install nftables and iproute2 before initializing Gateway\n")
			} else if !preflight.IsRoot {
				b.WriteString("  " + warnGlyph + " Non-root can initialize config, but Gateway service requires root\n")
			}
		} else {
			b.WriteString(sectionStyle.Render("Role Preview: Server"))
			b.WriteString("\n")
			b.WriteString("  - Auto-detects cloud vendor & benchmarks REALITY SNI/Dest\n")
			b.WriteString("  - Enables Preset 1 (VLESS Vision) & supports Relays, Guests, Sub, Pathd\n")
		}

	case setupStageRunning, setupStageFailed:
		roleTitle := "Server"
		if selectedRole == config.RoleGateway {
			roleTitle = "Gateway"
		}
		if stage == setupStageFailed {
			b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("9")).Render("Initialization Failed (" + roleTitle + ")"))
		} else {
			b.WriteString(sectionStyle.Render("Initializing Xray-Proxya as " + roleTitle + "..."))
		}
		b.WriteString("\n\n")

		for _, st := range steps {
			var marker string
			switch st.Status {
			case initops.StatusDone:
				marker = okDot
			case initops.StatusRunning:
				marker = runGlyph
			case initops.StatusFailed:
				marker = errDot
			default:
				marker = pendingDot
			}
			line := fmt.Sprintf("  %s %s", marker, st.Label)
			b.WriteString(line + "\n")
		}
		if stage == setupStageFailed && errMsg != "" {
			b.WriteString("\n  " + lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Render("Error: "+errMsg) + "\n")
		}

	case setupStagePostInstall, setupStageInstalling:
		roleTitle := "Server"
		if selectedRole == config.RoleGateway {
			roleTitle = "Gateway"
		}
		b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("2")).Render("● Initialization Complete (" + roleTitle + ")"))
		b.WriteString("\n\n")
		b.WriteString(sectionStyle.Render("Service Installation Plan"))
		b.WriteString("\n")
		b.WriteString(fmt.Sprintf("  %-14s %s\n", "Init Scope:", installPlan.FormatScopeLabel()))
		b.WriteString(fmt.Sprintf("  %-14s %s\n", "Unit Dir:", valueOrDash(installPlan.UnitDir)))
		b.WriteString(fmt.Sprintf("  %-14s %s\n", "Units:", strings.Join(installPlan.Units, ", ")))
		if installPlan.BinaryValid {
			b.WriteString(fmt.Sprintf("  %-14s %s %s\n", "Binary:", okDot, installPlan.BinaryPath))
		} else {
			b.WriteString(fmt.Sprintf("  %-14s %s %s\n", "Binary:", warnGlyph, valueOrDash(installPlan.BinaryErr)))
		}
		if !installPlan.CanInstall {
			b.WriteString(fmt.Sprintf("\n  %s Service install unavailable: %s\n", warnGlyph, installPlan.BlockReason))
		} else if stage == setupStageInstalling {
			b.WriteString(fmt.Sprintf("\n  %s Writing managed service unit files (services will not be started)...\n", runGlyph))
		} else {
			b.WriteString("\n  Units are written only; start services anytime from the SERVICE tab.\n")
		}

	case setupStageLinger, setupStageSettingLinger:
		b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("2")).Render("● Managed Services Installed"))
		b.WriteString("\n\n")
		b.WriteString(sectionStyle.Render("User Session Lingering"))
		b.WriteString("\n")
		user := installPlan.LingerUser
		if user == "" {
			user = service.CurrentLingerUser()
		}
		b.WriteString(fmt.Sprintf("  %s User session lingering is disabled for %q.\n", warnGlyph, user))
		b.WriteString("  Without lingering, user-level systemd services stop when you log out.\n")
		if stage == setupStageSettingLinger {
			b.WriteString(fmt.Sprintf("\n  %s Enabling user lingering via loginctl...\n", runGlyph))
		}
	}

	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	innerWidth := 0
	if width > 2 {
		innerWidth = width - 2
	}
	for i := range lines {
		lines[i] = normalizeDisplayText(lines[i])
		if innerWidth > 0 {
			lines[i] = truncateVisual(lines[i], innerWidth)
		}
	}

	if maxHeight > 0 && len(lines) > maxHeight {
		visible := maxHeight
		showIndicator := false
		if maxHeight >= 2 {
			visible = maxHeight - 1
			showIndicator = true
		}
		start, end := clampScrollWindow(len(lines), -1, scrollOffset, visible)
		sliced := append([]string(nil), lines[start:end]...)
		if showIndicator {
			ind := fmt.Sprintf("Lines %d-%d of %d", start+1, end, len(lines))
			if innerWidth > 0 {
				ind = truncateVisual(ind, innerWidth)
			}
			sliced = append(sliced, faintStyle.Render(ind))
		}
		lines = sliced
	}

	return lipgloss.NewStyle().Padding(0, 1).Render(strings.Join(lines, "\n"))
}

func (m Model) renderSetupDetailPane(height int) string {
	lineWidth := m.width
	if lineWidth <= 0 {
		lineWidth = 80
	} else if lineWidth < 10 {
		lineWidth = 10
	}

	maxBodyLines := height - 1
	if maxBodyLines < 0 {
		maxBodyLines = 0
	}

	title := " Setup "
	isErrorTitle := false
	isPromptTitle := true
	var rightBadges []string
	var rawLines []string

	switch m.setupStage {
	case setupStageRole:
		if m.setupErr != "" {
			title = " [" + m.setupErr + "] Setup › Select Role "
			isErrorTitle = true
			isPromptTitle = false
		} else if time.Now().Before(m.transientUntil) && m.transientMsg != "" {
			title = " Setup › Select Role (" + m.transientMsg + ") "
		} else {
			title = " Setup › Select Role "
		}
		rightBadges = []string{"[+/-] Height", "[Q] Quit"}
		choices := make([]string, len(setupRoleOptions))
		for i, opt := range setupRoleOptions {
			choices[i] = opt.Label
		}
		if maxBodyLines > 0 {
			rawLines = RenderVerticalChoiceListWidth(choices, m.setupRoleIdx, maxBodyLines, lineWidth)
		}

	case setupStageRunning:
		roleLabel := "Server"
		if m.selectedSetupRole() == config.RoleGateway {
			roleLabel = "Gateway"
		}
		title = " Initializing " + roleLabel + " "
		if len(m.setupLogs) > 0 && maxBodyLines > 0 {
			start := 0
			if len(m.setupLogs) > maxBodyLines {
				start = len(m.setupLogs) - maxBodyLines
			}
			for i := start; i < len(m.setupLogs); i++ {
				rawLines = append(rawLines, wrapVisual("  "+m.setupLogs[i], lineWidth)...)
			}
		} else {
			rawLines = append(rawLines, wrapVisual("  Running initialization...", lineWidth)...)
		}

	case setupStageFailed:
		title = " [err] Initialization Failed "
		isErrorTitle = true
		isPromptTitle = false
		rightBadges = []string{"[Q] Quit"}
		if m.setupErr != "" {
			rawLines = append(rawLines, wrapVisual("  "+m.setupErr, lineWidth)...)
		} else {
			rawLines = append(rawLines, wrapVisual("  Initialization failed. Press [R] to retry or [Esc] to change role.", lineWidth)...)
		}

	case setupStagePostInstall:
		if m.setupErr != "" {
			title = " [" + m.setupErr + "] Service Install Failed "
			isErrorTitle = true
			isPromptTitle = false
		} else {
			title = " Setup Complete › Install Services? "
		}
		choices := m.setupPostInstallChoices()
		if maxBodyLines > 0 {
			rawLines = RenderVerticalChoiceListWidth(choices, m.setupActionIdx, maxBodyLines, lineWidth)
		}

	case setupStageInstalling:
		title = " Installing Managed Services "
		rawLines = append(rawLines, wrapVisual("  Writing service unit files ("+m.setupInstallPlan.FormatScopeLabel()+")...", lineWidth)...)

	case setupStageLinger:
		if m.setupErr != "" {
			title = " [" + m.setupErr + "] User Session Linger "
			isErrorTitle = true
			isPromptTitle = false
		} else {
			title = " Setup Complete › User Session Linger "
		}
		choices := m.setupLingerChoices()
		if maxBodyLines > 0 {
			rawLines = RenderVerticalChoiceListWidth(choices, m.setupLingerIdx, maxBodyLines, lineWidth)
		}

	case setupStageSettingLinger:
		title = " Enabling User Linger "
		rawLines = append(rawLines, wrapVisual("  Running loginctl enable-linger for "+m.setupLingerUser+"...", lineWidth)...)
	}

	var styledTitle string
	if isErrorTitle {
		styledTitle = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Render(title)
	} else if isPromptTitle {
		styledTitle = lipgloss.NewStyle().Foreground(lipgloss.Color("33")).Render(title)
	} else {
		styledTitle = title
	}

	header := detailPaneHeaderWithBadges(styledTitle, title, rightBadges, lineWidth)
	return assembleDetailPaneLines(header, rawLines, lineWidth, maxBodyLines)
}

func (m Model) renderSetupFooterBadges() []string {
	switch m.setupStage {
	case setupStageRole:
		return []string{"[↑/↓] Select", "[Enter] Initialize", "[Q] Quit"}
	case setupStageRunning:
		return []string{"Initializing...", "[Esc] Cancel"}
	case setupStageFailed:
		return []string{"[R] Retry", "[Esc] Change Role", "[Q] Quit"}
	case setupStagePostInstall:
		if !m.setupInstallPlan.CanInstall {
			return []string{"[Enter] Continue to TUI", "[Q] Quit"}
		}
		return []string{"[↑/↓] Select", "[Enter] Confirm", "[Esc] Skip"}
	case setupStageInstalling:
		return []string{"Installing service units..."}
	case setupStageLinger:
		return []string{"[↑/↓] Select", "[Enter] Confirm", "[Esc] Skip"}
	case setupStageSettingLinger:
		return []string{"Enabling user lingering..."}
	default:
		return []string{"[Q] Quit"}
	}
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func assembleDetailPaneLines(header string, rawLines []string, lineWidth, maxBodyLines int) string {
	var flatBodyLines []string
	for _, l := range rawLines {
		for _, sub := range strings.Split(l, "\n") {
			if visualWidth(sub) > lineWidth {
				sub = truncateVisual(sub, lineWidth)
			}
			flatBodyLines = append(flatBodyLines, sub)
		}
	}
	if len(flatBodyLines) > maxBodyLines {
		flatBodyLines = flatBodyLines[:maxBodyLines]
	}
	for len(flatBodyLines) < maxBodyLines {
		flatBodyLines = append(flatBodyLines, "")
	}
	return header + "\n" + strings.Join(flatBodyLines, "\n")
}

// Keep unused time import check clean if needed later.
var _ = time.Second
