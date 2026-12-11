package tui

import (
	"fmt"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/service"
)

// ManagedServiceItem represents a simplified service unit entry for the list-based SERVICE view.
type ManagedServiceItem struct {
	DisplayName string // e.g. "Core", "Pathd", "Sub"
	UnitName    string // e.g. "xray-proxya.service", "xray-proxya-pathd.service"
	Active      bool
	PID         int
	Status      string // "Running", "Stopped", "Failed"
	Enabled     bool   // systemd enabled on boot
	Description string
}

// QueryManagedServices scans and checks status for all core and auxiliary services.
func QueryManagedServices(cfg *config.UserConfig) []ManagedServiceItem {
	statuses, _ := service.ListManagedServices(cfg)
	list := make([]ManagedServiceItem, len(statuses))
	for i, st := range statuses {
		status := st.State
		if st.Active {
			status = "Running"
		} else if st.State == "Not Installed" {
			status = "Stopped"
		}
		list[i] = ManagedServiceItem{
			DisplayName: st.DisplayName,
			UnitName:    st.UnitName,
			Active:      st.Active,
			PID:         st.PID,
			Status:      status,
			Enabled:     st.Enabled,
			Description: st.Description,
		}
	}
	return list
}

// RenderServiceList renders the list table of managed services with simplified names.
func RenderServiceList(active *config.UserConfig, staging *config.UserConfig, services []ManagedServiceItem, selectedIdx int, width int) string {
	return RenderServiceListWindow(active, staging, services, selectedIdx, width, 0, 0)
}

func effectiveServiceRole(active, staging *config.UserConfig) config.AppRole {
	if staging != nil && staging.Role != "" {
		return staging.Role
	}
	if active != nil && active.Role != "" {
		return active.Role
	}
	return ""
}

func isGatewayPathdItem(role config.AppRole, item ManagedServiceItem) bool {
	return role == config.RoleGateway && item.DisplayName == "Pathd"
}

// RenderServiceListWindow renders the list table of managed services constrained to maxHeight and scrollOffset.
func RenderServiceListWindow(active *config.UserConfig, staging *config.UserConfig, services []ManagedServiceItem, selectedIdx int, width int, maxHeight int, scrollOffset int) string {
	if len(services) == 0 {
		return "No managed services found."
	}

	role := effectiveServiceRole(active, staging)
	headers := []string{"   ", "SERVICE", "STATUS", "PID", "AUTOSTART", "DESCRIPTION"}
	rows := make([][]string, 0, len(services))
	disabled := make([]bool, 0, len(services))

	for _, s := range services {
		indicator := "   "
		if serviceHasStagedChanges(active, staging, s) {
			indicator = "[*]"
		}
		statusStr := s.Status
		pidStr := "--"
		if s.PID > 0 {
			pidStr = fmt.Sprintf("%d", s.PID)
		}
		autostartStr := "Off"
		if s.Enabled {
			autostartStr = "On"
		}
		isDisabled := !s.Active

		if isGatewayPathdItem(role, s) {
			statusStr = "N/A"
			pidStr = "--"
			autostartStr = "--"
			isDisabled = true
		}

		rows = append(rows, []string{
			indicator,
			s.DisplayName,
			statusStr,
			pidStr,
			autostartStr,
			s.Description,
		})
		disabled = append(disabled, isDisabled)
	}

	widths := fitTableWidths(headers, rows, []int{3, 12, 9, 6, 9, 28}, width)
	headerBlock := renderRow(headers, widths, true)
	return renderTableBody(headerBlock, rows, widths, disabled, selectedIdx, width, maxHeight, scrollOffset)
}

// BuildServiceReport builds an informative report for the selected service item.
func BuildServiceReport(item ManagedServiceItem, role config.AppRole) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Service:     %s\n", item.DisplayName))
	b.WriteString(fmt.Sprintf("Unit File:   %s\n", item.UnitName))
	if isGatewayPathdItem(role, item) {
		b.WriteString("Status:      N/A\n")
		b.WriteString("Main PID:    -\n")
		b.WriteString("Autostart:   --\n")
		b.WriteString(fmt.Sprintf("Description: %s\n", item.Description))
		b.WriteString("Note:        Pathd daemon is Server-only and cannot be started on Gateway.\n")
		return strings.TrimSpace(b.String())
	}
	b.WriteString(fmt.Sprintf("Status:      %s\n", item.Status))
	if item.PID > 0 {
		b.WriteString(fmt.Sprintf("Main PID:    %d\n", item.PID))
	} else {
		b.WriteString("Main PID:    -\n")
	}
	if item.Enabled {
		b.WriteString("Autostart:   Enabled (starts on boot)\n")
	} else {
		b.WriteString("Autostart:   Disabled\n")
	}
	b.WriteString(fmt.Sprintf("Description: %s\n", item.Description))
	return strings.TrimSpace(b.String())
}

