package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"xray-proxya/internal/config"
)

var (
	headerStyle = lipgloss.NewStyle().Bold(true).BorderStyle(lipgloss.NormalBorder()).BorderBottom(true)
	activeStyle = lipgloss.NewStyle().Reverse(true)
	faintStyle  = lipgloss.NewStyle().Faint(true)
)

func presetSupportsReality(mode config.PresetMode) bool {
	return mode == config.ModeVLESSVision || mode == config.ModeVLESSReality
}

func presetSupportsSNI(mode config.PresetMode) bool {
	return mode == config.ModeVLESSVision || mode == config.ModeVLESSReality || mode == config.ModeHysteria2
}

func presetSupportsSkin(mode config.PresetMode) bool {
	return mode == config.ModeVLESSVision || mode == config.ModeVLESSReality || mode == config.ModeHysteria2
}

func presetIsModified(active *config.UserConfig, staging *config.UserConfig, idx int) bool {
	if staging == nil || idx < 0 || idx >= len(staging.Presets) {
		return false
	}
	m := staging.Presets[idx]
	if active == nil || idx >= len(active.Presets) {
		return true
	}
	a := active.Presets[idx]
	return m.Port != a.Port ||
		m.EffectiveListenDisplay() != a.EffectiveListenDisplay() ||
		m.Path != a.Path ||
		m.SNI != a.SNI ||
		m.Skin != a.Skin ||
		m.SkinDomain != a.SkinDomain ||
		m.Enabled != a.Enabled ||
		m.Dest != a.Dest ||
		m.MinClientVer != a.MinClientVer ||
		m.Settings.MLDSA65Seed != a.Settings.MLDSA65Seed ||
		m.Settings.MLDSA65Verify != a.Settings.MLDSA65Verify
}

func formatPresetSkinCell(m config.ModeInfo, includeDomain bool) string {
	if m.Skin == "" {
		return "-"
	}
	if includeDomain && m.SkinDomain != "" {
		return fmt.Sprintf("%s (%s)", m.Skin, m.SkinDomain)
	}
	return m.Skin
}

func naturalTableWidth(headers []string, rows [][]string, minWidths []int) int {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = max(visualWidth(normalizeDisplayText(h)), minWidths[i])
	}
	for _, row := range rows {
		for i := 0; i < len(row) && i < len(widths); i++ {
			if w := visualWidth(normalizeDisplayText(row[i])); w > widths[i] {
				widths[i] = w
			}
		}
	}
	total := 0
	for _, w := range widths {
		total += w
	}
	if len(widths) > 1 {
		total += (len(widths) - 1) * tableGap
	}
	return total
}

func RenderPresets(active *config.UserConfig, staging *config.UserConfig, selectedIdx int, width int) string {
	return RenderPresetsWindow(active, staging, selectedIdx, width, 0, 0)
}

func RenderPresetsWindow(active *config.UserConfig, staging *config.UserConfig, selectedIdx int, width int, maxHeight int, scrollOffset int) string {
	if staging == nil || len(staging.Presets) == 0 {
		return "No presets found. Run 'init' first."
	}

	headers := []string{"   ", "PRESETS", "PORT", "LISTEN", "NET", "SECURITY", "SKIN", "STATUS"}
	minWidths := []int{3, 10, 4, 6, 7, 10, 4, 4}
	rows := make([][]string, 0, len(staging.Presets))
	disabled := make([]bool, 0, len(staging.Presets))

	for i, m := range staging.Presets {
		indicator := "   "
		isMod := presetIsModified(active, staging, i)
		if m.RegenFlag {
			indicator = "[R]"
		} else if isMod {
			indicator = "[*]"
		}

		status := "UP"
		if !m.Enabled || isMod {
			status = "DOWN"
		} else if active == nil || i >= len(active.Presets) || !active.Presets[i].Enabled {
			status = "DOWN"
		}

		row := []string{
			indicator,
			string(m.Mode),
			fmt.Sprintf("%d", m.Port),
			m.EffectiveListenDisplay(),
			getNetworkName(m.Mode),
			getSecurityName(m),
			formatPresetSkinCell(m, true),
			status,
		}
		rows = append(rows, row)
		disabled = append(disabled, !m.Enabled)
	}

	// On crowded terminals, drop the parenthesized skin domain from the table
	// while keeping the full skin + domain in the Info Pane detail report.
	if width > 0 && naturalTableWidth(headers, rows, minWidths) > width {
		for i, m := range staging.Presets {
			if m.Skin != "" && m.SkinDomain != "" {
				rows[i][6] = formatPresetSkinCell(m, false)
			}
		}
	}

	widths := fitTableWidths(headers, rows, minWidths, width)
	headerBlock := renderRow(headers, widths, true)
	return renderTableBody(headerBlock, rows, widths, disabled, selectedIdx, width, maxHeight, scrollOffset)
}

// BuildPresetReport builds the structured pure-data detail report shown in the
// Info Pane when a preset row is selected.
func BuildPresetReport(active *config.UserConfig, staging *config.UserConfig, idx int) string {
	if staging == nil || idx < 0 || idx >= len(staging.Presets) {
		return ""
	}
	m := staging.Presets[idx]
	isMod := presetIsModified(active, staging, idx)

	status := "OFF"
	if m.Enabled {
		status = "ON"
		if active != nil && idx < len(active.Presets) && active.Presets[idx].Enabled && !isMod {
			status = "UP"
		} else {
			status = "DOWN (staged)"
		}
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("Preset:    %s (%s · %s)  ·  Status: %s\n",
		m.Mode, getNetworkName(m.Mode), getSecurityName(m), status))
	b.WriteString(fmt.Sprintf("Port:      %d  ·  Listen: %s\n", m.Port, m.EffectiveListenDisplay()))

	if presetSupportsSNI(m.Mode) {
		sni := m.SNI
		if sni == "" {
			sni = "-"
		}
		dest := m.Dest
		if dest == "" {
			dest = "-"
		}
		b.WriteString(fmt.Sprintf("SNI:       %s  ·  Dest: %s\n", sni, dest))
	} else if m.Mode == config.ModeVLESSXHTTP || m.Mode == config.ModeVMessWS {
		path := m.Path
		if path == "" {
			path = "-"
		}
		b.WriteString(fmt.Sprintf("Path:      %s\n", path))
	} else if m.Mode == config.ModeShadowsocks {
		b.WriteString(fmt.Sprintf("Cipher:    %s\n", getSecurityName(m)))
	}

	if presetSupportsSkin(m.Mode) || presetSupportsReality(m.Mode) {
		parts := make([]string, 0, 3)
		if presetSupportsSkin(m.Mode) {
			parts = append(parts, fmt.Sprintf("Skin:      %s", formatPresetSkinCell(m, true)))
		}
		if presetSupportsReality(m.Mode) {
			pq := "OFF"
			if m.HasMLDSA65() {
				pq = "ON"
			}
			parts = append(parts, fmt.Sprintf("ML-DSA-65: %s", pq))
			parts = append(parts, fmt.Sprintf("Min Ver: %s", config.ResolveMinClientVersion(&m)))
		}
		b.WriteString(strings.Join(parts, "  ·  ") + "\n")
	}

	if m.RegenFlag || (isMod && active != nil && idx < len(active.Presets)) {
		diffs := buildPresetStageDiffs(active, staging, idx)
		if len(diffs) > 0 {
			b.WriteString(fmt.Sprintf("Staged:    %s\n", strings.Join(diffs, "  ·  ")))
		}
	}

	return strings.TrimRight(b.String(), "\n")
}

func buildPresetStageDiffs(active *config.UserConfig, staging *config.UserConfig, idx int) []string {
	m := staging.Presets[idx]
	var diffs []string
	if m.RegenFlag {
		diffs = append(diffs, "Regen queued")
	}
	if active == nil || idx >= len(active.Presets) {
		return diffs
	}
	a := active.Presets[idx]
	if m.Enabled != a.Enabled {
		from, to := "OFF", "ON"
		if a.Enabled {
			from, to = "ON", "OFF"
		}
		diffs = append(diffs, fmt.Sprintf("Enabled %s → %s", from, to))
	}
	if m.Port != a.Port {
		diffs = append(diffs, fmt.Sprintf("Port %d → %d", a.Port, m.Port))
	}
	if m.EffectiveListenDisplay() != a.EffectiveListenDisplay() {
		diffs = append(diffs, fmt.Sprintf("Listen %s → %s", a.EffectiveListenDisplay(), m.EffectiveListenDisplay()))
	}
	if m.Skin != a.Skin || m.SkinDomain != a.SkinDomain {
		diffs = append(diffs, fmt.Sprintf("Skin %s → %s", formatPresetSkinCell(a, true), formatPresetSkinCell(m, true)))
	}
	if m.SNI != a.SNI {
		from, to := a.SNI, m.SNI
		if from == "" {
			from = "-"
		}
		if to == "" {
			to = "-"
		}
		diffs = append(diffs, fmt.Sprintf("SNI %s → %s", from, to))
	}
	if m.Dest != a.Dest {
		from, to := a.Dest, m.Dest
		if from == "" {
			from = "-"
		}
		if to == "" {
			to = "-"
		}
		diffs = append(diffs, fmt.Sprintf("Dest %s → %s", from, to))
	}
	if m.HasMLDSA65() != a.HasMLDSA65() {
		from, to := "OFF", "ON"
		if a.HasMLDSA65() {
			from, to = "ON", "OFF"
		}
		diffs = append(diffs, fmt.Sprintf("ML-DSA-65 %s → %s", from, to))
	}
	return diffs
}

func getSecurityName(m config.ModeInfo) string {
	switch m.Mode {
	case config.ModeVLESSReality, config.ModeVLESSVision:
		if m.Mode == config.ModeVLESSVision {
			if m.HasMLDSA65() {
				return "Vision-Reality+PQ"
			}
			return "Vision-Reality"
		}
		if m.HasMLDSA65() {
			return "Reality+PQ"
		}
		return "Reality"
	case config.ModeVLESSXHTTP:
		return "ML-KEM768"
	case config.ModeVMessWS:
		if m.Settings.Cipher != "" {
			return m.Settings.Cipher
		}
		return "chacha20-poly1305"
	case config.ModeShadowsocks:
		if m.Settings.Cipher != "" {
			return m.Settings.Cipher
		}
		return "aes-256-gcm"
	case config.ModeHysteria2:
		return "TLS-Pin+Obfs"
	}
	return "-"
}

func getNetworkName(m config.PresetMode) string {
	switch m {
	case config.ModeVLESSVision:
		return "TCP"
	case config.ModeShadowsocks:
		return "TCP/UDP"
	case config.ModeVLESSReality, config.ModeVLESSXHTTP:
		return "XHTTP"
	case config.ModeVMessWS:
		return "WS"
	case config.ModeHysteria2:
		return "UDP"
	}
	return "TCP"
}
