package tui

import (
	"fmt"
	"github.com/charmbracelet/lipgloss"
	"xray-proxya/internal/config"
)

var (
	headerStyle = lipgloss.NewStyle().Bold(true).BorderStyle(lipgloss.NormalBorder()).BorderBottom(true)
	activeStyle = lipgloss.NewStyle().Reverse(true)
	faintStyle  = lipgloss.NewStyle().Faint(true)
)

func RenderPresets(active *config.UserConfig, staging *config.UserConfig, selectedIdx int, width int) string {
	return RenderPresetsWindow(active, staging, selectedIdx, width, 0, 0)
}

func RenderPresetsWindow(active *config.UserConfig, staging *config.UserConfig, selectedIdx int, width int, maxHeight int, scrollOffset int) string {
	if staging == nil || len(staging.Presets) == 0 {
		return "No presets found. Run 'init' first."
	}

	headers := []string{"  ", "PRESETS", "PORT", "NET", "SECURITY", "SKIN", "STATUS"}
	rows := make([][]string, 0, len(staging.Presets))
	disabled := make([]bool, 0, len(staging.Presets))

	for i, m := range staging.Presets {
		indicator := "   "
		isMod := false
		if m.RegenFlag {
			indicator = "[R]"
		} else if active != nil && i < len(active.Presets) {
			a := active.Presets[i]
			if m.Port != a.Port || m.EffectiveListenDisplay() != a.EffectiveListenDisplay() || m.Path != a.Path || m.SNI != a.SNI || m.Skin != a.Skin || m.SkinDomain != a.SkinDomain || m.Enabled != a.Enabled || m.Dest != a.Dest || m.Settings.MLDSA65Seed != a.Settings.MLDSA65Seed || m.Settings.MLDSA65Verify != a.Settings.MLDSA65Verify {
				isMod = true
			}
		} else if active == nil {
			isMod = true
		}
		if isMod && !m.RegenFlag {
			indicator = "[*]"
		}

		status := "UP"
		if !m.Enabled || isMod {
			status = "DOWN"
		} else if active == nil || i >= len(active.Presets) || !active.Presets[i].Enabled {
			status = "DOWN"
		}

		skinStr := "-"
		if m.Skin != "" {
			skinStr = m.Skin
			if m.SkinDomain != "" {
				skinStr = fmt.Sprintf("%s (%s)", m.Skin, m.SkinDomain)
			}
		}

		row := []string{indicator, string(m.Mode), fmt.Sprintf("%d", m.Port), getNetworkName(m.Mode), getSecurityName(m), skinStr, status}
		rows = append(rows, row)
		disabled = append(disabled, !m.Enabled)
	}

	widths := fitTableWidths(headers, rows, []int{3, 10, 4, 7, 14, 4, 4}, width)
	headerBlock := renderRow(headers, widths, true)
	return renderTableBody(headerBlock, rows, widths, disabled, selectedIdx, width, maxHeight, scrollOffset)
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
