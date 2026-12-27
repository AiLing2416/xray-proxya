package tui

import (
	"fmt"
	"sort"
	"strings"
	"xray-proxya/internal/buildinfo"
	"xray-proxya/internal/config"
	"xray-proxya/internal/endpoint"
	"xray-proxya/internal/trafficstats"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/units"

	"github.com/charmbracelet/lipgloss"
)

type namedStatRow struct {
	name  string
	value int64
}

func formatTUIDefaultEndpoint(cfg *config.UserConfig) string {
	if cfg == nil || cfg.Endpoints == nil {
		return "auto (v4)"
	}
	ep, ok := cfg.Endpoints["default"]
	if !ok {
		return "auto (v4)"
	}
	target := endpoint.GetTargetDescription(ep)
	switch ep.Type {
	case config.EndpointTypeStatic:
		return fmt.Sprintf("static (%s)", target)
	case config.EndpointTypeAuto:
		return target
	case config.EndpointTypeDynamicV6:
		return fmt.Sprintf("dynamic-v6 (%s, %s)", target, endpoint.NormalizeProfile(ep.Profile))
	default:
		return target
	}
}

// RenderStatus renders the optimized STATUS home view, combining the ASCII banner,
// core service runtime status, and real-time cumulative traffic analytics.
func RenderStatus(cfg *config.UserConfig, state xray.ServiceState, allStats map[string]int64) string {
	return RenderStatusWindow(cfg, state, allStats, 0, 0, 0)
}

func formatStatusControlMode(state xray.ServiceState) string {
	base := state.InitSystem
	if base == "" || base == "none" {
		base = state.ControlMode
	}
	switch base {
	case "systemd":
		if state.IsRoot {
			base = "Systemd (Root)"
		} else {
			base = "Systemd (User)"
		}
	case "openrc":
		base = "OpenRC"
	case "procd":
		base = "Procd"
	case "nohup":
		base = "Nohup (Fallback)"
	case "", "none", "unmanaged":
		base = "Unmanaged"
	}
	if !state.Active && !state.UnitInstalled {
		if strings.HasSuffix(base, ")") {
			return strings.TrimSuffix(base, ")") + " · Not Installed)"
		}
		return base + " (Not Installed)"
	}
	return base
}

// RenderStatusWindow renders the STATUS home view constrained to width/maxHeight with scrollOffset.
func RenderStatusWindow(cfg *config.UserConfig, state xray.ServiceState, allStats map[string]int64, width int, maxHeight int, scrollOffset int) string {
	return renderStatusWindowWithState(cfg, state, allStats, width, maxHeight, scrollOffset, false, config.StagingExists())
}

func renderStatusWindowWithState(cfg *config.UserConfig, state xray.ServiceState, allStats map[string]int64, width int, maxHeight int, scrollOffset int, serviceLoading bool, hasStaging bool) string {
	var statusStr string
	var statusStyle lipgloss.Style
	var controlMode string
	if serviceLoading {
		statusStr = "Loading..."
		statusStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
		controlMode = lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("—")
	} else {
		statusStr = "Inactive (Stopped)"
		statusStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("9"))
		if state.Active {
			if state.PID > 0 {
				statusStr = fmt.Sprintf("Active (PID: %d)", state.PID)
			} else {
				statusStr = "Active"
			}
			statusStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("2"))
		} else if !state.UnitInstalled {
			statusStr = "Not Installed"
			statusStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("3"))
		}
		controlMode = formatStatusControlMode(state)
	}

	summary := trafficstats.Summarize(allStats)
	var b strings.Builder

	// 1. ASCII Banner & Version
	b.WriteString(renderHomeTitle())
	b.WriteString("\n\n")

	// 2. Core Service Runtime & System Information
	roleName := "Server"
	if cfg != nil && cfg.Role == config.RoleGateway {
		roleName = "Gateway"
	}

	stagingStatus := lipgloss.NewStyle().Foreground(lipgloss.Color("2")).Render("Clean (In sync)")
	if hasStaging {
		stagingStatus = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("3")).Render("▲ Pending changes [A to apply]")
	}

	coreRows := [][]string{
		{"Core Service", statusStyle.Render(statusStr)},
		{"Control Mode", controlMode},
		{"Role", roleName},
		{"Staging Config", stagingStatus},
		{"Direct Traffic", HumanizeBytes(summary.Direct)},
		{"Relay Traffic", HumanizeBytes(summary.Relay)},
	}
	if cfg != nil {
		if cfg.Role != config.RoleGateway {
			coreRows = append(coreRows, []string{"Default Endpoint", formatTUIDefaultEndpoint(cfg)})
		}
		coreRows = append(coreRows,
			[]string{"Global UUID", cfg.UUID},
			[]string{"API Inbound", fmt.Sprintf("127.0.0.1:%d", cfg.APIInbound)},
		)
	}

	for _, r := range coreRows {
		b.WriteString(fmt.Sprintf("%-17s %s\n", r[0]+":", r[1]))
	}

	// 3. Traffic Usage Breakdowns
	appendOrderedInboundStats(&b, "\nInbound Presets Traffic", cfg, summary.InboundStats)
	appendNamedStats(&b, "\nOutbound Relays Traffic", summary.RelayStats)
	appendNamedStats(&b, "\nGuests Traffic", summary.GuestStats)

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

// BuildStatusReport generates a clean plain-text status report for clipboard copying.
func BuildStatusReport(cfg *config.UserConfig, state xray.ServiceState, allStats map[string]int64) string {
	return buildStatusReportWithState(cfg, state, allStats, false, config.StagingExists())
}

func buildStatusReportWithState(cfg *config.UserConfig, state xray.ServiceState, allStats map[string]int64, serviceLoading bool, hasStaging bool) string {
	statusStr := "Inactive (Stopped)"
	controlMode := ""
	if serviceLoading {
		statusStr = "Loading..."
		controlMode = "—"
	} else {
		if state.Active {
			if state.PID > 0 {
				statusStr = fmt.Sprintf("Active (PID: %d)", state.PID)
			} else {
				statusStr = "Active"
			}
		} else if !state.UnitInstalled {
			statusStr = "Not Installed"
		}
		controlMode = formatStatusControlMode(state)
	}

	stagingStatusPlain := "Clean (In sync with active)"
	if hasStaging {
		stagingStatusPlain = "Pending changes in STAGING (Run 'apply' to commit)"
	}

	summary := trafficstats.Summarize(allStats)
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Xray-Proxya v%s Status Report\n", buildinfo.Version))
	b.WriteString("=====================================\n")
	b.WriteString(fmt.Sprintf("Main Service:     %s\n", statusStr))
	b.WriteString(fmt.Sprintf("Control Mode:     %s\n", controlMode))
	if cfg != nil {
		b.WriteString(fmt.Sprintf("Role:             %s\n", cfg.Role))
		if cfg.Role != config.RoleGateway {
			b.WriteString(fmt.Sprintf("Default Endpoint: %s\n", formatTUIDefaultEndpoint(cfg)))
		}
		b.WriteString(fmt.Sprintf("Global UUID:      %s\n", cfg.UUID))
		b.WriteString(fmt.Sprintf("API Inbound:      127.0.0.1:%d\n", cfg.APIInbound))
		b.WriteString(fmt.Sprintf("Config Path:      %s\n", config.GetConfigPath()))
	}
	b.WriteString(fmt.Sprintf("Staging Config:   %s\n", stagingStatusPlain))
	b.WriteString(fmt.Sprintf("Direct Outbound:  %s\n", HumanizeBytes(summary.Direct)))
	b.WriteString(fmt.Sprintf("Relay Outbound:   %s\n", HumanizeBytes(summary.Relay)))

	appendOrderedPlainInboundStats(&b, "\nInbound Usage:", cfg, summary.InboundStats)
	appendPlainNamedStats(&b, "\nRelay Usage:", summary.RelayStats)
	appendPlainNamedStats(&b, "\nGuest Usage:", summary.GuestStats)
	return strings.TrimSpace(b.String())
}

func appendOrderedInboundStats(b *strings.Builder, title string, cfg *config.UserConfig, stats map[string]int64) {
	if len(stats) == 0 {
		return
	}
	rows := orderedInboundRows(cfg, stats)
	if len(rows) == 0 {
		return
	}
	b.WriteString(title)
	b.WriteString("\n")
	for _, row := range rows {
		b.WriteString(fmt.Sprintf("  %-20s %s\n", row.name, HumanizeBytes(row.value)))
	}
}

func appendNamedStats(b *strings.Builder, title string, stats map[string]int64) {
	if len(stats) == 0 {
		return
	}
	b.WriteString(title)
	b.WriteString("\n")
	keys := sortedKeys(stats)
	for _, key := range keys {
		b.WriteString(fmt.Sprintf("  %-20s %s\n", key, HumanizeBytes(stats[key])))
	}
}

func renderHomeTitle() string {
	lines := []string{
		"__  __                  ___                           ",
		"\\ \\/ /_ __ __ _ _   _  / _ \\_ __ _____  ___   _  __ _ ",
		" \\  /| '__/ _` | | | |/ /_)/ '__/ _ \\ \\/ / | | |/ _` |",
		" /  \\| | | (_| | |_| / ___/| | | (_) >  <| |_| | (_| |",
		"/_/\\_\\_|  \\__,_|\\__, \\/    |_|  \\___/_/\\_\\\\__, |\\__,_|",
		"                |___/                     |___/       " + lipgloss.NewStyle().Foreground(lipgloss.Color("244")).Render("v"+buildinfo.Version),
	}
	return strings.Join(lines, "\n")
}

func appendOrderedPlainInboundStats(b *strings.Builder, title string, cfg *config.UserConfig, stats map[string]int64) {
	if len(stats) == 0 {
		return
	}
	rows := orderedInboundRows(cfg, stats)
	if len(rows) == 0 {
		return
	}
	b.WriteString(title)
	b.WriteString("\n")
	for _, row := range rows {
		b.WriteString(fmt.Sprintf("  %-22s %s\n", row.name, HumanizeBytes(row.value)))
	}
}

func appendPlainNamedStats(b *strings.Builder, title string, stats map[string]int64) {
	if len(stats) == 0 {
		return
	}
	b.WriteString(title)
	b.WriteString("\n")
	keys := sortedKeys(stats)
	for _, key := range keys {
		b.WriteString(fmt.Sprintf("  %-22s %s\n", key, HumanizeBytes(stats[key])))
	}
}

func sortedKeys(stats map[string]int64) []string {
	keys := make([]string, 0, len(stats))
	for key := range stats {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func orderedInboundRows(cfg *config.UserConfig, stats map[string]int64) []namedStatRow {
	if len(stats) == 0 {
		return nil
	}
	rows := make([]namedStatRow, 0, len(stats))
	seen := make(map[string]bool, len(stats))
	if cfg != nil {
		for _, mode := range cfg.Presets {
			if !mode.Enabled {
				continue
			}
			key := string(mode.Mode)
			val, ok := stats[key]
			if !ok {
				continue
			}
			rows = append(rows, namedStatRow{name: key, value: val})
			seen[key] = true
		}
	}
	for _, key := range sortedKeys(stats) {
		if seen[key] {
			continue
		}
		rows = append(rows, namedStatRow{name: key, value: stats[key]})
	}
	return rows
}

func HumanizeBytes(b int64) string {
	return units.FormatIEC(b)
}
