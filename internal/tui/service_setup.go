package tui

import (
	"fmt"
	"strings"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/service"
	"xray-proxya/internal/xray"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type svcSetupStage int

const (
	svcSetupNone svcSetupStage = iota
	svcSetupLoading
	svcSetupMenu
	svcSetupInstallConfirm
	svcSetupUninstallConfirm
	svcSetupRunning
	svcSetupLingerPrompt
)

type svcInspectMode int

const (
	svcInspectOpen svcInspectMode = iota
	svcInspectReinstall
	svcInspectUninstall
)

type svcSetupPlanMsg struct {
	seq  uint64
	mode svcInspectMode
	plan service.InstallPlan
}

type svcSetupMenuItem struct {
	Key   string
	Label string
}

type svcSetupOpMsg struct {
	op           string // "install", "uninstall", "linger-enable", "linger-disable"
	err          error
	promptLinger bool
	lingerUser   string
	state        xray.ServiceState
	managed      []ManagedServiceItem
	hasManaged   bool
	plan         service.InstallPlan
	hasPlan      bool
}

func anyManagedServiceInstalled(services []ManagedServiceItem) bool {
	for _, s := range services {
		if s.Installed || s.Active || (s.Status != "" && s.Status != "Not Installed" && s.Status != "N/A") {
			return true
		}
	}
	return false
}

func inspectServiceSetupCmd(cfg *config.UserConfig, seq uint64, mode svcInspectMode) tea.Cmd {
	return func() tea.Msg {
		plan := inspectInstallPlanFn(cfg)
		return svcSetupPlanMsg{
			seq:  seq,
			mode: mode,
			plan: plan,
		}
	}
}

func (m *Model) openServiceSetup() tea.Cmd {
	cfg := m.active
	if cfg == nil {
		cfg = m.staging
	}
	m.svcSetupSeq++
	m.svcSetupStage = svcSetupLoading
	m.svcSetupErr = ""
	m.svcSetupOpLabel = "Inspecting managed service units..."
	m.svcSetupMenuIdx = 0
	m.svcSetupLingerIdx = 0
	m.svcSetupLingerUser = ""
	m.infoShowLogs = false
	m.serviceFollow = false
	m.transientMsg = ""
	m.transientUntil = time.Time{}
	m.overrideMsg = ""
	return inspectServiceSetupCmd(cloneUserConfig(cfg), m.svcSetupSeq, svcInspectOpen)
}

func (m Model) handleSvcSetupPlan(msg svcSetupPlanMsg) (tea.Model, tea.Cmd) {
	if msg.seq != m.svcSetupSeq || m.svcSetupStage != svcSetupLoading {
		return m, nil
	}
	m.svcSetupPlan = msg.plan
	m.svcSetupErr = ""
	m.svcSetupOpLabel = ""

	switch msg.mode {
	case svcInspectReinstall:
		m.svcSetupFromMenu = true
		m.svcSetupStage = svcSetupInstallConfirm
	case svcInspectUninstall:
		m.svcSetupFromMenu = true
		m.svcSetupStage = svcSetupUninstallConfirm
	default:
		if msg.plan.AnyInstalled {
			m.svcSetupFromMenu = true
			m.svcSetupStage = svcSetupMenu
		} else {
			m.svcSetupFromMenu = false
			m.svcSetupStage = svcSetupInstallConfirm
		}
	}
	return m, nil
}

func (m Model) buildSvcSetupMenuItems() []svcSetupMenuItem {
	items := []svcSetupMenuItem{
		{Key: "reinstall", Label: "Reinstall / Refresh Units   Rewrite unit files & reload daemon"},
		{Key: "uninstall", Label: "Uninstall All Units         Remove stopped unit files"},
	}
	if m.svcSetupPlan.LingerEligible {
		user := m.svcSetupPlan.LingerUser
		if user == "" {
			user = service.CurrentLingerUser()
		}
		if m.svcSetupPlan.LingerEnabled {
			items = append(items, svcSetupMenuItem{
				Key:   "linger-disable",
				Label: fmt.Sprintf("Disable User Linger (%s)    Stop user services on logout", user),
			})
		} else {
			items = append(items, svcSetupMenuItem{
				Key:   "linger-enable",
				Label: fmt.Sprintf("Enable User Linger (%s)     Keep user services running after logout", user),
			})
		}
	}
	return items
}

func runSvcSetupInstallCmd(cfg *config.UserConfig) tea.Cmd {
	snap := cloneUserConfig(cfg)
	return func() tea.Msg {
		err := installServicesFn(snap)
		state := getServiceStateFn()
		managed := queryManagedServicesFn(snap)
		plan := inspectInstallPlanFn(snap)
		if err != nil {
			return svcSetupOpMsg{
				op:         "install",
				err:        err,
				state:      state,
				managed:    managed,
				hasManaged: true,
				plan:       plan,
				hasPlan:    true,
			}
		}
		needLinger, user := shouldPromptLingerFn()
		return svcSetupOpMsg{
			op:           "install",
			err:          nil,
			promptLinger: needLinger,
			lingerUser:   user,
			state:        state,
			managed:      managed,
			hasManaged:   true,
			plan:         plan,
			hasPlan:      true,
		}
	}
}

func runSvcSetupUninstallCmd(cfg *config.UserConfig) tea.Cmd {
	snap := cloneUserConfig(cfg)
	return func() tea.Msg {
		err := uninstallServicesFn()
		return svcSetupOpMsg{
			op:         "uninstall",
			err:        err,
			state:      getServiceStateFn(),
			managed:    queryManagedServicesFn(snap),
			hasManaged: true,
			plan:       inspectInstallPlanFn(snap),
			hasPlan:    true,
		}
	}
}

func runSvcSetupLingerCmd(cfg *config.UserConfig, username string, enable bool) tea.Cmd {
	op := "linger-enable"
	if !enable {
		op = "linger-disable"
	}
	snap := cloneUserConfig(cfg)
	return func() tea.Msg {
		err := setLingerFn(username, enable)
		return svcSetupOpMsg{
			op:         op,
			err:        err,
			lingerUser: username,
			state:      getServiceStateFn(),
			managed:    queryManagedServicesFn(snap),
			hasManaged: true,
			plan:       inspectInstallPlanFn(snap),
			hasPlan:    true,
		}
	}
}

func (m Model) handleSvcSetupKey(s string) (tea.Model, tea.Cmd) {
	if s == "ctrl+c" {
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

	switch m.svcSetupStage {
	case svcSetupLoading:
		if s == "esc" {
			m.svcSetupSeq++
			m.svcSetupStage = svcSetupNone
			m.svcSetupErr = ""
			m.svcSetupOpLabel = ""
			return m, nil
		}
		return m, nil

	case svcSetupMenu:
		items := m.buildSvcSetupMenuItems()
		switch s {
		case "esc":
			m.svcSetupStage = svcSetupNone
			m.svcSetupErr = ""
			return m, nil
		case "up", "k":
			m.svcSetupErr = ""
			if m.svcSetupMenuIdx > 0 {
				m.svcSetupMenuIdx--
			}
			return m, nil
		case "down", "j":
			m.svcSetupErr = ""
			if m.svcSetupMenuIdx < len(items)-1 {
				m.svcSetupMenuIdx++
			}
			return m, nil
		case "enter":
			if m.svcSetupMenuIdx < 0 || m.svcSetupMenuIdx >= len(items) {
				return m, nil
			}
			cfg := m.active
			if cfg == nil {
				cfg = m.staging
			}
			m.svcSetupErr = ""
			switch items[m.svcSetupMenuIdx].Key {
			case "reinstall":
				m.svcSetupSeq++
				m.svcSetupStage = svcSetupLoading
				m.svcSetupOpLabel = "Inspecting managed service units..."
				return m, inspectServiceSetupCmd(cloneUserConfig(cfg), m.svcSetupSeq, svcInspectReinstall)
			case "uninstall":
				m.svcSetupSeq++
				m.svcSetupStage = svcSetupLoading
				m.svcSetupOpLabel = "Inspecting managed service units..."
				return m, inspectServiceSetupCmd(cloneUserConfig(cfg), m.svcSetupSeq, svcInspectUninstall)
			case "linger-enable":
				user := m.svcSetupPlan.LingerUser
				if user == "" {
					user = service.CurrentLingerUser()
				}
				m.svcSetupStage = svcSetupRunning
				m.svcSetupOpLabel = fmt.Sprintf("Enabling user lingering for %s...", user)
				return m, runSvcSetupLingerCmd(cfg, user, true)
			case "linger-disable":
				user := m.svcSetupPlan.LingerUser
				if user == "" {
					user = service.CurrentLingerUser()
				}
				m.svcSetupStage = svcSetupRunning
				m.svcSetupOpLabel = fmt.Sprintf("Disabling user lingering for %s...", user)
				return m, runSvcSetupLingerCmd(cfg, user, false)
			}
		}

	case svcSetupInstallConfirm:
		switch s {
		case "esc":
			m.svcSetupErr = ""
			if m.svcSetupFromMenu {
				m.svcSetupStage = svcSetupMenu
			} else {
				m.svcSetupStage = svcSetupNone
			}
			return m, nil
		case "enter":
			if !m.svcSetupPlan.CanInstall {
				return m, nil
			}
			cfg := m.active
			if cfg == nil {
				cfg = m.staging
			}
			m.svcSetupStage = svcSetupRunning
			m.svcSetupErr = ""
			m.svcSetupOpLabel = fmt.Sprintf("Writing managed %s unit files...", m.svcSetupPlan.InitType)
			return m, runSvcSetupInstallCmd(cfg)
		}

	case svcSetupUninstallConfirm:
		switch s {
		case "esc":
			m.svcSetupErr = ""
			if m.svcSetupFromMenu {
				m.svcSetupStage = svcSetupMenu
			} else {
				m.svcSetupStage = svcSetupNone
			}
			return m, nil
		case "enter":
			if len(m.svcSetupPlan.ActiveUnits) > 0 {
				return m, nil
			}
			cfg := m.active
			if cfg == nil {
				cfg = m.staging
			}
			m.svcSetupStage = svcSetupRunning
			m.svcSetupErr = ""
			m.svcSetupOpLabel = fmt.Sprintf("Removing managed %s unit files...", m.svcSetupPlan.InitType)
			return m, runSvcSetupUninstallCmd(cfg)
		}

	case svcSetupRunning:
		return m, nil

	case svcSetupLingerPrompt:
		switch s {
		case "esc":
			m.svcSetupStage = svcSetupNone
			m.svcSetupErr = ""
			return m, m.setNotice("services installed (user lingering skipped)")
		case "up", "k":
			if m.svcSetupLingerIdx > 0 {
				m.svcSetupLingerIdx--
			}
			return m, nil
		case "down", "j":
			if m.svcSetupLingerIdx < 1 {
				m.svcSetupLingerIdx++
			}
			return m, nil
		case "enter":
			if m.svcSetupLingerIdx == 0 {
				user := m.svcSetupLingerUser
				if user == "" {
					user = service.CurrentLingerUser()
				}
				cfg := m.active
				if cfg == nil {
					cfg = m.staging
				}
				m.svcSetupStage = svcSetupRunning
				m.svcSetupErr = ""
				m.svcSetupOpLabel = fmt.Sprintf("Enabling user lingering for %s...", user)
				return m, runSvcSetupLingerCmd(cfg, user, true)
			}
			m.svcSetupStage = svcSetupNone
			m.svcSetupErr = ""
			return m, m.setNotice("services installed (user lingering skipped)")
		}
	}

	return m, nil
}

func (m Model) handleSvcSetupOpResult(msg svcSetupOpMsg) (tea.Model, tea.Cmd) {
	m.serviceState = msg.state
	if msg.hasManaged {
		m.managedServices = msg.managed
		m.serviceStatusLoading = false
		m.serviceStatusLoaded = true
	}
	if msg.hasPlan {
		m.svcSetupPlan = msg.plan
	}

	switch msg.op {
	case "install":
		if msg.err != nil {
			m.svcSetupStage = svcSetupInstallConfirm
			m.svcSetupErr = msg.err.Error()
			return m, nil
		}
		if msg.promptLinger {
			m.svcSetupStage = svcSetupLingerPrompt
			m.svcSetupLingerIdx = 0 // default: Enable
			m.svcSetupLingerUser = msg.lingerUser
			m.svcSetupErr = ""
			return m, nil
		}
		m.svcSetupStage = svcSetupNone
		m.svcSetupErr = ""
		return m, m.setNotice(fmt.Sprintf("installed %s service units", m.svcSetupPlan.InitType))

	case "uninstall":
		if msg.err != nil {
			m.svcSetupStage = svcSetupUninstallConfirm
			m.svcSetupErr = msg.err.Error()
			return m, nil
		}
		m.svcSetupStage = svcSetupNone
		m.svcSetupErr = ""
		return m, m.setNotice(fmt.Sprintf("uninstalled %s service units", m.svcSetupPlan.InitType))

	case "linger-enable":
		if msg.err != nil {
			m.svcSetupErr = msg.err.Error()
			if m.svcSetupLingerUser != "" {
				m.svcSetupStage = svcSetupLingerPrompt
			} else {
				m.svcSetupStage = svcSetupMenu
			}
			return m, nil
		}
		m.svcSetupStage = svcSetupNone
		m.svcSetupErr = ""
		m.svcSetupLingerUser = ""
		return m, m.setNotice(fmt.Sprintf("user lingering enabled for %s", msg.lingerUser))

	case "linger-disable":
		if msg.err != nil {
			m.svcSetupErr = msg.err.Error()
			m.svcSetupStage = svcSetupMenu
			return m, nil
		}
		m.svcSetupStage = svcSetupNone
		m.svcSetupErr = ""
		return m, m.setNotice(fmt.Sprintf("user lingering disabled for %s", msg.lingerUser))
	}

	m.svcSetupStage = svcSetupNone
	return m, nil
}

func (m Model) svcSetupTitleAndState() (title string, isPrompt bool, isError bool) {
	scope := m.svcSetupPlan.FormatScopeLabel()
	switch m.svcSetupStage {
	case svcSetupLoading:
		return " Service Setup › Inspecting ", true, false

	case svcSetupMenu:
		if m.svcSetupErr != "" {
			return " [" + m.svcSetupErr + "] Service Setup (" + scope + ") ", false, true
		}
		return " Service Setup (" + scope + ") ", true, false

	case svcSetupInstallConfirm:
		verb := "Install Units"
		if m.svcSetupPlan.AnyInstalled {
			verb = "Reinstall Units"
		}
		if !m.svcSetupPlan.CanInstall {
			return " [blocked] " + verb + " (" + scope + ") ", false, true
		}
		if m.svcSetupErr != "" {
			return " [" + m.svcSetupErr + "] " + verb + " (" + scope + ") ", false, true
		}
		return " Service Setup › " + verb + " (" + scope + ") ", true, false

	case svcSetupUninstallConfirm:
		if len(m.svcSetupPlan.ActiveUnits) > 0 {
			return " [blocked] Uninstall All Units ", false, true
		}
		if m.svcSetupErr != "" {
			return " [" + m.svcSetupErr + "] Uninstall All Units ", false, true
		}
		return " Service Setup › Uninstall All Units ", true, false

	case svcSetupRunning:
		return " Service Setup › Working ", true, false

	case svcSetupLingerPrompt:
		if m.svcSetupErr != "" {
			return " [" + m.svcSetupErr + "] User Session Linger ", false, true
		}
		return " Service Installed › User Session Linger ", true, false
	}
	return " Service Setup ", true, false
}

func (m Model) renderSvcSetupBody(lineWidth, maxBodyLines int) []string {
	okDot := lipgloss.NewStyle().Foreground(lipgloss.Color("2")).Render("●")
	warnGlyph := lipgloss.NewStyle().Foreground(lipgloss.Color("3")).Render("▲")

	switch m.svcSetupStage {
	case svcSetupLoading:
		label := m.svcSetupOpLabel
		if label == "" {
			label = "Inspecting managed service units..."
		}
		return wrapVisual("  "+label, lineWidth)

	case svcSetupMenu:
		items := m.buildSvcSetupMenuItems()
		labels := make([]string, len(items))
		for i, item := range items {
			labels[i] = item.Label
		}
		if maxBodyLines > 0 {
			return RenderVerticalChoiceListWidth(labels, m.svcSetupMenuIdx, maxBodyLines, lineWidth)
		}

	case svcSetupInstallConfirm:
		var lines []string
		lines = append(lines, wrapVisual(
			fmt.Sprintf("  Dir: %s  ·  Units: %s", valueOrDash(m.svcSetupPlan.UnitDir), strings.Join(m.svcSetupPlan.Units, ", ")),
			lineWidth,
		)...)
		if !m.svcSetupPlan.CanInstall {
			lines = append(lines, wrapVisual("  "+warnGlyph+" Blocked: "+m.svcSetupPlan.BlockReason, lineWidth)...)
		} else {
			if m.svcSetupPlan.StagedPending {
				lines = append(lines, wrapVisual("  "+warnGlyph+" Pending staging changes (install uses active config; press [A] first if needed)", lineWidth)...)
			} else {
				lines = append(lines, wrapVisual("  Binary: "+okDot+" "+m.svcSetupPlan.BinaryPath, lineWidth)...)
			}
			lines = append(lines, wrapVisual("  Writes unit files only (services are not started automatically).", lineWidth)...)
		}
		return lines

	case svcSetupUninstallConfirm:
		var lines []string
		if len(m.svcSetupPlan.ActiveUnits) > 0 {
			lines = append(lines, wrapVisual("  "+warnGlyph+" Stop active services first: "+strings.Join(m.svcSetupPlan.ActiveUnits, ", "), lineWidth)...)
		} else {
			lines = append(lines, wrapVisual("  Remove managed unit files from "+valueOrDash(m.svcSetupPlan.UnitDir)+" (units will be disabled).", lineWidth)...)
			lines = append(lines, wrapVisual("  Configuration files in "+config.GetConfigDir()+" are preserved.", lineWidth)...)
		}
		return lines

	case svcSetupRunning:
		label := m.svcSetupOpLabel
		if label == "" {
			label = "Processing service operation..."
		}
		return wrapVisual("  "+label, lineWidth)

	case svcSetupLingerPrompt:
		user := m.svcSetupLingerUser
		if user == "" {
			user = service.CurrentLingerUser()
		}
		enableLabel := fmt.Sprintf("Enable user lingering for %s (recommended; persists after logout)", user)
		if m.svcSetupErr != "" {
			enableLabel = fmt.Sprintf("Retry enabling user lingering for %s", user)
		}
		choices := []string{enableLabel, "Skip for now"}
		if maxBodyLines > 0 {
			return RenderVerticalChoiceListWidth(choices, m.svcSetupLingerIdx, maxBodyLines, lineWidth)
		}
	}
	return nil
}

func (m Model) renderSvcSetupFooterBadges() []string {
	switch m.svcSetupStage {
	case svcSetupLoading:
		return []string{"[Esc] Cancel"}

	case svcSetupMenu:
		return []string{"[↑/↓] Select", "[Enter] Open", "[Esc] Back"}
	case svcSetupInstallConfirm:
		backLabel := "[Esc] Cancel"
		if m.svcSetupFromMenu {
			backLabel = "[Esc] Back"
		}
		if !m.svcSetupPlan.CanInstall {
			return []string{backLabel}
		}
		verb := "[Enter] Install"
		if m.svcSetupPlan.AnyInstalled {
			verb = "[Enter] Reinstall"
		}
		return []string{verb, backLabel}
	case svcSetupUninstallConfirm:
		backLabel := "[Esc] Cancel"
		if m.svcSetupFromMenu {
			backLabel = "[Esc] Back"
		}
		if len(m.svcSetupPlan.ActiveUnits) > 0 {
			return []string{backLabel}
		}
		return []string{"[Enter] Confirm Uninstall", backLabel}
	case svcSetupRunning:
		return []string{"Working..."}
	case svcSetupLingerPrompt:
		return []string{"[↑/↓] Select", "[Enter] Confirm", "[Esc] Skip"}
	}
	return nil
}
