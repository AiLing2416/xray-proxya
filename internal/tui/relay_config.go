package tui

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/pathd"

	"github.com/charmbracelet/lipgloss"
)

// osGeteuidFn is overridable in unit tests to simulate root and non-root callers.
var osGeteuidFn = os.Geteuid

// RelayMenuItem represents one top-level configuration section in the RELAYS Enter menu.
type RelayMenuItem struct {
	Key            string // "proxy" or "pathlink"
	Label          string // "Local Proxy" or "PathLink"
	Summary        string
	Disabled       bool
	DisabledReason string
}

func findCustomOutbound(cfg *config.UserConfig, alias string) *config.CustomOutbound {
	if cfg == nil {
		return nil
	}
	for i := range cfg.CustomOutbounds {
		if cfg.CustomOutbounds[i].Alias == alias {
			return &cfg.CustomOutbounds[i]
		}
	}
	return nil
}

// formatRelayProxySummary returns a concise live summary for a relay's local proxy configuration.
func formatRelayProxySummary(co config.CustomOutbound) string {
	switch co.ProxyProtocolStatus() {
	case "BOTH":
		return fmt.Sprintf("BOTH %s:%d/%d", co.EffectiveListenAddr(), co.InternalProxyPort, co.InternalHttpPort)
	case "SOCKS":
		return fmt.Sprintf("SOCKS %s:%d", co.EffectiveListenAddr(), co.InternalProxyPort)
	case "HTTP":
		return fmt.Sprintf("HTTP %s:%d", co.EffectiveListenAddr(), co.InternalHttpPort)
	default:
		return "OFF"
	}
}

// formatRelayPathSummary returns a concise live summary for a relay's PathLink configuration.
func formatRelayPathSummary(co config.CustomOutbound) string {
	if co.Path != nil && strings.TrimSpace(co.Path.Token) != "" {
		listen := strings.TrimSpace(co.Path.Listen)
		if listen == "" {
			listen = pathd.DefaultListenAddress
		}
		return fmt.Sprintf("ON %s", listen)
	}
	return "OFF"
}

// loadRelayMenuItems builds the top-level Enter menu items for the selected relay.
// Server role exposes ONLY Local Proxy; Gateway role exposes Local Proxy and PathLink.
func loadRelayMenuItems(cfg *config.UserConfig, alias string) []RelayMenuItem {
	co := findCustomOutbound(cfg, alias)
	var cur config.CustomOutbound
	if co != nil {
		cur = *co
	}

	items := []RelayMenuItem{
		{
			Key:     "proxy",
			Label:   "Local Proxy",
			Summary: formatRelayProxySummary(cur),
		},
	}

	if cfg != nil && cfg.Role == config.RoleGateway {
		pathItem := RelayMenuItem{
			Key:     "pathlink",
			Label:   "PathLink",
			Summary: formatRelayPathSummary(cur),
		}
		if osGeteuidFn() != 0 {
			pathItem.Disabled = true
			pathItem.DisabledReason = "PathLink configuration requires root privileges"
			pathItem.Summary = pathItem.Summary + " (root required)"
		}
		items = append(items, pathItem)
	}

	return items
}

// relaySectionLabel returns the human-readable title for a relay config section key.
func relaySectionLabel(section string) string {
	switch section {
	case "proxy":
		return "Local Proxy"
	case "pathlink":
		return "PathLink"
	default:
		return section
	}
}

// loadRelayProperties builds the editable property list for the given relay section.
func loadRelayProperties(cfg *config.UserConfig, alias string, section string) []ServiceProperty {
	co := findCustomOutbound(cfg, alias)
	if co == nil {
		return nil
	}

	switch section {
	case "proxy":
		socksVal := "OFF"
		if co.HasSocksProxy() {
			socksVal = strconv.Itoa(co.InternalProxyPort)
		}
		httpVal := "OFF"
		if co.HasHttpProxy() {
			httpVal = strconv.Itoa(co.InternalHttpPort)
		}
		return []ServiceProperty{
			{
				Key:   "ListenIP",
				Label: "Listen IP",
				Value: co.EffectiveListenAddr(),
				Type:  PropInput,
			},
			{
				Key:   "SocksPort",
				Label: "SOCKS Port",
				Value: socksVal,
				Type:  PropInput,
			},
			{
				Key:   "HttpPort",
				Label: "HTTP Port",
				Value: httpVal,
				Type:  PropInput,
			},
		}

	case "pathlink":
		p := getGatewayRelayPathConfig(cfg, alias)
		return []ServiceProperty{
			{
				Key:   "Token",
				Label: "Auth Token",
				Value: p.Token,
				Type:  PropInput,
			},
			{
				Key:   "Listen",
				Label: "Listen Address",
				Value: p.Listen,
				Type:  PropInput,
			},
			{
				Key:   "Idle",
				Label: "Idle Timeout (s)",
				Value: strconv.Itoa(p.IdleSeconds),
				Type:  PropInput,
			},
		}
	}

	return nil
}

// parseOptionalProxyPort parses a user-entered port value where empty, "0", or "off" disables the protocol.
func parseOptionalProxyPort(raw string) (int, error) {
	v := strings.TrimSpace(raw)
	if v == "" || v == "0" || strings.EqualFold(v, "off") {
		return 0, nil
	}
	port, err := strconv.Atoi(v)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port must be 1-65535 (or 0/empty to disable)")
	}
	return port, nil
}

// validateAndApplyRelayProp validates and applies a single relay property edit into staging config.
func validateAndApplyRelayProp(cfg *config.UserConfig, alias string, section string, prop ServiceProperty, newVal string) error {
	if cfg == nil {
		return fmt.Errorf("no staging configuration loaded")
	}
	co := findCustomOutbound(cfg, alias)
	if co == nil {
		return fmt.Errorf("relay %q not found", alias)
	}
	newVal = strings.TrimSpace(newVal)

	switch section {
	case "proxy":
		switch prop.Key {
		case "ListenIP":
			if newVal == "" {
				newVal = "127.0.0.1"
			}
			if net.ParseIP(newVal) == nil {
				return fmt.Errorf("invalid IP address %q", newVal)
			}
			if co.HasLocalProxy() {
				if err := config.CheckProxyPortConflict(cfg, alias, newVal, co.InternalProxyPort, co.InternalHttpPort); err != nil {
					return err
				}
			}
			co.InternalListenAddr = newVal
			return nil

		case "SocksPort":
			port, err := parseOptionalProxyPort(newVal)
			if err != nil {
				return err
			}
			if err := config.CheckProxyPortConflict(cfg, alias, co.EffectiveListenAddr(), port, co.InternalHttpPort); err != nil {
				return err
			}
			co.InternalProxyPort = port
			if !co.HasLocalProxy() {
				co.InternalListenAddr = ""
			}
			return nil

		case "HttpPort":
			port, err := parseOptionalProxyPort(newVal)
			if err != nil {
				return err
			}
			if err := config.CheckProxyPortConflict(cfg, alias, co.EffectiveListenAddr(), co.InternalProxyPort, port); err != nil {
				return err
			}
			co.InternalHttpPort = port
			if !co.HasLocalProxy() {
				co.InternalListenAddr = ""
			}
			return nil
		}

	case "pathlink":
		if cfg.Role != config.RoleGateway {
			return fmt.Errorf("PathLink configuration is only available on Gateway role")
		}
		if osGeteuidFn() != 0 {
			return fmt.Errorf("PathLink configuration requires root privileges")
		}
		switch prop.Key {
		case "Token":
			if newVal == "" || newVal == "-" || newVal == "(none)" {
				return setGatewayRelayPathConfig(cfg, alias, config.PathConfig{})
			}
			p := getGatewayRelayPathConfig(cfg, alias)
			p.Token = newVal
			return setGatewayRelayPathConfig(cfg, alias, p)

		case "Listen":
			if err := pathd.ValidateListenAddress(newVal); err != nil {
				return err
			}
			p := getGatewayRelayPathConfig(cfg, alias)
			if p.Token == "" {
				return fmt.Errorf("configure Auth Token first")
			}
			p.Listen = newVal
			return setGatewayRelayPathConfig(cfg, alias, p)

		case "Idle":
			v, err := strconv.Atoi(newVal)
			if err != nil || v <= 0 {
				return fmt.Errorf("idle timeout must be positive seconds")
			}
			p := getGatewayRelayPathConfig(cfg, alias)
			if p.Token == "" {
				return fmt.Errorf("configure Auth Token first")
			}
			p.IdleSeconds = v
			return setGatewayRelayPathConfig(cfg, alias, p)
		}
	}

	return nil
}

// RenderRelayMenuListWindow renders the top-level relay menu items inside the Info Bar.
func RenderRelayMenuListWindow(items []RelayMenuItem, selectedIdx int, width int, maxVisible int) []string {
	if len(items) == 0 {
		return nil
	}
	start, end := 0, len(items)
	if maxVisible > 0 && maxVisible < len(items) {
		start, end = clampScrollWindow(len(items), selectedIdx, selectedIdx-maxVisible/2, maxVisible)
	}
	lines := make([]string, 0, end-start)
	for i := start; i < end; i++ {
		item := items[i]
		line := normalizeDisplayText(fmt.Sprintf("%-20s %s", item.Label+":", item.Summary))
		if width > 2 {
			line = truncateVisual(line, width-2)
		}
		if i == selectedIdx {
			if item.Disabled {
				line = lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("> " + line)
			} else {
				line = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("33")).Render("> " + line)
			}
		} else if item.Disabled {
			line = lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("  " + line)
		} else {
			line = "  " + line
		}
		lines = append(lines, line)
	}
	return lines
}
