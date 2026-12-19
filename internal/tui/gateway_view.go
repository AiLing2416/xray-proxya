package tui

import (
	"fmt"
	"reflect"
	"strings"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gateway"

	"github.com/charmbracelet/lipgloss"
)

func RenderGateway(active *config.UserConfig, staging *config.UserConfig, cursor int, width int, nft, tproxy, tun, fwd bool, localIP, lanIP string) string {
	return RenderGatewayWindow(active, staging, cursor, width, nft, tproxy, tun, fwd, localIP, lanIP, 0, 0)
}

// RenderGatewayWindow renders the stage-1 registry-driven gateway form:
// pinned runtime row, grouped editable fields, read-only rules summary.
// Cursor indexes gatewayRowCount() rows (0=runtime, 1..N=fields, last=rules).
func RenderGatewayWindow(active *config.UserConfig, staging *config.UserConfig, cursor int, width int, nft, tproxy, tun, fwd bool, localIP, lanIP string, maxHeight int, scrollOffset int) string {
	if staging == nil {
		return "No configuration loaded."
	}
	headers := []string{"  ", "OPTION", "INFO", "STATUS", "TEST IP"}

	conflictKeys := map[string]bool{}
	for _, c := range gatewayConflicts() {
		// Messages look like: "line 4: set relay outside AUTO-CONFIG block"
		if idx := strings.Index(c, "set "); idx >= 0 {
			rest := c[idx+4:]
			if sp := strings.Index(rest, " "); sp >= 0 {
				conflictKeys[rest[:sp]] = true
			}
		}
	}

	// Pinned runtime row.
	isActiveRules := nft && tproxy && fwd
	rulesIndicator := " "
	if active != nil && HasGatewayStagedChanges(active, staging) {
		rulesIndicator = "*"
	}
	rows := [][]string{
		{rulesIndicator, "TProxy Rules", getBoolText(isActiveRules), getBoolStatus(isActiveRules), ""},
	}

	prevGroup := ""
	for i := range gatewayFields {
		f := &gatewayFields[i]
		if f.Group != prevGroup {
			rows = append(rows, []string{" ", "▸ " + f.Group, "", "", ""})
			prevGroup = f.Group
		}
		indicator := " "
		if active != nil && gatewayFieldStaged(f, &active.Gateway, &staging.Gateway) {
			indicator = "*"
		}
		status := gatewayFieldStatus(f, staging)
		if conflictKeys[f.Key] {
			status = "CONFLICT"
		}
		testIP := ""
		if f.Key == "local" {
			testIP = localIP
		} else if f.Key == "lan" {
			testIP = lanIP
		}
		rows = append(rows, []string{indicator, f.Label, gatewayFieldInfoText(f, &staging.Gateway), status, testIP})
	}

	ruleCounts := fmt.Sprintf("%d client · %d domain · %d dest",
		len(staging.Gateway.Rules), len(staging.Gateway.DomainRules), len(staging.Gateway.DestRules))
	ruleStatus := "READY"
	if len(staging.Gateway.Rules)+len(staging.Gateway.DomainRules)+len(staging.Gateway.DestRules) == 0 {
		ruleStatus = "DEFAULT"
	}
	rows = append(rows, []string{" ", "Rules", ruleCounts, ruleStatus, ""})

	widths := fitTableWidths(headers, rows, []int{3, 22, 24, 12, 20}, width)
	res := renderRow(headers, widths, false)
	statusLine := fmt.Sprintf("%sNFTABLES   %sTPROXY   %sTUN   %sFORWARD",
		getStatusEmoji(nft), getStatusEmoji(tproxy), getStatusEmoji(tun), getStatusEmoji(fwd))

	var headerBlock string
	if width <= 0 || lipgloss.Width(res)+2+lipgloss.Width(statusLine) <= width {
		spacing := width - lipgloss.Width(res) - lipgloss.Width(statusLine) - 2
		if spacing < 2 {
			spacing = 2
		}
		combinedHeaders := res + strings.Repeat(" ", spacing) + statusLine
		if width > 0 {
			headerBlock = headerStyle.Width(width).Render(combinedHeaders)
		} else {
			headerBlock = headerStyle.Render(combinedHeaders)
		}
	} else {
		compactStatus := fmt.Sprintf("%sNFT  %sTPROXY  %sTUN  %sFWD",
			getStatusEmoji(nft), getStatusEmoji(tproxy), getStatusEmoji(tun), getStatusEmoji(fwd))
		if lipgloss.Width(statusLine) <= width {
			compactStatus = statusLine
		}
		headerBlock = truncateVisual(compactStatus, width) + "\n" + headerStyle.Render(res)
	}
	// Group header rows are not selectable: renderTableBody treats every row
	// as a data row, so map the cursor onto data rows only by passing a
	// synthetic selection index. Simpler: render without table windowing
	// selection when cursor lands on a group header by nudging to previous
	// data row. The model never lands cursor on group headers because
	// navigation moves by data-row count, not visual rows.
	return renderGatewayTable(headerBlock, rows, widths, cursor, width, maxHeight, scrollOffset)
}

// renderGatewayTable windows visual rows (data + group headers) while the
// model cursor/scroll are in data-row units. Both are converted exactly:
// the visual cursor is the index of the cursor-th data row, and the visual
// scroll offset is the visual index of the scroll-th data row.
func renderGatewayTable(headerBlock string, rows [][]string, widths []int, cursor int, width int, maxHeight int, scrollOffset int) string {
	visualCursor := 0
	visualScroll := 0
	dataIdx := -1
	for vi, r := range rows {
		if isGatewayGroupHeader(r) {
			continue
		}
		dataIdx++
		if dataIdx == cursor {
			visualCursor = vi
		}
		if dataIdx == scrollOffset {
			visualScroll = vi
			// Pull preceding group headers into the window start so a
			// group label is not orphaned above its first field.
			for visualScroll > 0 && isGatewayGroupHeader(rows[visualScroll-1]) {
				visualScroll--
			}
		}
	}
	return renderTableBody(headerBlock, rows, widths, nil, visualCursor, width, maxHeight, visualScroll)
}

func isGatewayGroupHeader(r []string) bool {
	if len(r) < 2 {
		return false
	}
	return strings.HasPrefix(r[1], "▸")
}

func getStatusEmoji(val bool) string {
	if val {
		return "🟢"
	}
	return "🔴"
}

func getBoolText(val bool) string {
	if val {
		return "ENABLE"
	}
	return "DISABLE"
}

func getBoolStatus(val bool) string {
	if val {
		return "UP"
	}
	return "DOWN"
}

func sliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// HasGatewayStagedChanges reports whether the gateway configuration has
// unapplied changes in staging (registry scalars + rule collections).
// Kept for existing callers/tests; delegates to the registry implementation.
func HasGatewayStagedChanges(active, staging *config.UserConfig) bool {
	if staging == nil {
		return false
	}
	if active == nil {
		return true
	}
	if HasGatewayStagedChangesNow(active, staging) {
		return true
	}
	if !reflect.DeepEqual(active.Gateway.Rules, staging.Gateway.Rules) ||
		!reflect.DeepEqual(active.Gateway.DomainRules, staging.Gateway.DomainRules) ||
		!reflect.DeepEqual(active.Gateway.DestRules, staging.Gateway.DestRules) ||
		gatewayRoutesDiffer(&active.Gateway, &staging.Gateway) {
		return true
	}
	return false
}

// BuildGatewayReport generates a structured detail report for the currently
// selected gateway row (registry-driven).
func BuildGatewayReport(active, staging *config.UserConfig, cursor int, nft, tproxy, tun, fwd bool, localIP, lanIP string) string {
	if staging == nil {
		return "No configuration loaded."
	}
	var b strings.Builder
	gw := staging.Gateway

	if cursor == gwRowRules {
		rulesStatus := "DOWN"
		if nft && tproxy && fwd {
			rulesStatus = "UP (Active)"
		}
		b.WriteString(fmt.Sprintf("Option:      TProxy Rules (%s)\n", rulesStatus))
		nftStr := "Inactive"
		if nft {
			nftStr = "Active (table inet xray_proxya)"
		}
		tproxyStr := "Down"
		if tproxy {
			tproxyStr = "Active (lo table 100)"
		}
		fwdStr := "Disabled"
		if fwd {
			fwdStr = "Enabled (net.ipv4.ip_forward = 1)"
		}
		b.WriteString(fmt.Sprintf("NFTables:    %s\n", nftStr))
		b.WriteString(fmt.Sprintf("TProxy:      %s\n", tproxyStr))
		b.WriteString(fmt.Sprintf("IP Forward:  %s\n", fwdStr))
		b.WriteString("Scope:       Primary transparent gateway mechanism for local and LAN traffic\n")
		b.WriteString("Action:      Space toggles gateway up/down (applies ACTIVE config)\n")
	} else if cursor == gatewayRulesRow() {
		b.WriteString(fmt.Sprintf("Option:      Rules (%d client, %d domain, %d dest)\n",
			len(gw.Rules), len(gw.DomainRules), len(gw.DestRules)))
		for i, r := range gw.Rules {
			b.WriteString(fmt.Sprintf("  client [%d] %s\n", i, formatClientRuleLine(r)))
		}
		for i, r := range gw.DomainRules {
			b.WriteString(fmt.Sprintf("  domain [%d] %s\n", i, formatDomainRuleLine(r)))
		}
		for i, r := range gw.DestRules {
			b.WriteString(fmt.Sprintf("  dest   [%d] %s\n", i, formatDestRuleLine(r)))
		}
		b.WriteString("Manage:      Press Enter to open the rule editor (add/edit/delete in staging)\n")
	} else if f := gatewayFieldAt(cursor); f != nil {
		info := gatewayFieldInfoText(f, &gw)
		b.WriteString(fmt.Sprintf("Option:      %s (%s)\n", f.Label, info))
		if f.Kind != gwKindRoute {
			b.WriteString(fmt.Sprintf("Key:         set %s\n", f.Key))
		}
		b.WriteString(fmt.Sprintf("Group:       %s\n", f.Group))
		if f.Info != "" {
			b.WriteString(fmt.Sprintf("About:       %s\n", f.Info))
		}
		if f.Kind == gwKindRoute {
			b.WriteString(routeRowDetail(f.Key))
		}
		switch f.Key {
		case "state":
			switch gw.State {
			case "proxy":
				b.WriteString("Mode:        Full transparent proxying (TProxy + Table 100 dev lo redirect to Xray)\n")
			case "forward-only":
				b.WriteString("Mode:        Direct kernel IP forwarding (bypasses Xray proxy)\n")
			case "disabled":
				b.WriteString("Mode:        Gateway routing tables and redirection rules are disabled\n")
			default:
				b.WriteString("Mode:        Unspecified state (treated as disabled)\n")
			}
		case "dns_mode":
			switch gw.EffectiveDNSMode() {
			case config.DNSModeIntercept:
				b.WriteString("Behavior:    Hijack all LAN :53 queries to Xray TProxy, including queries to the gateway's own IP\n")
			case config.DNSModeLocal:
				b.WriteString("Behavior:    Leave :53 addressed to the gateway's own IP for the local resolver (e.g. dnsmasq); hijack other :53 queries\n")
			case config.DNSModeOff:
				b.WriteString("Behavior:    No :53 DNS hijacking; :53 traffic is treated like ordinary traffic and Xray starts no DNS listener\n")
			}
		case "relay":
			if gw.RelayAlias != "" {
				found := false
				for _, co := range staging.CustomOutbounds {
					if co.Alias == gw.RelayAlias {
						found = true
						proto := "unknown"
						if p, ok := co.Config["protocol"].(string); ok && p != "" {
							proto = p
						}
						b.WriteString(fmt.Sprintf("Protocol:    %s\n", proto))
						stateStr := "Enabled"
						if !co.Enabled {
							stateStr = "Disabled"
						}
						b.WriteString(fmt.Sprintf("Node Status: %s\n", stateStr))
						break
					}
				}
				if !found {
					b.WriteString("Warning:     Relay alias not found in custom outbounds\n")
				}
			} else {
				b.WriteString("Routing:     Direct local network egress (no upstream relay)\n")
			}
		case "local":
			testStr := localIP
			if testStr == "" {
				testStr = "Not tested"
			}
			b.WriteString(fmt.Sprintf("Egress IP:   %s\n", testStr))
		case "lan":
			testStr := lanIP
			if testStr == "" {
				testStr = "Not tested"
			}
			b.WriteString(fmt.Sprintf("Egress IP:   %s\n", testStr))
		case "dns_servers":
			if len(gw.DNSServers) == 0 {
				b.WriteString("Status:      DEFAULT (unset: falls back to per-relay DNS, then built-in Google/Cloudflare DoH)\n")
			}
		case "bootstrap_dns":
			if strings.TrimSpace(gw.BootstrapDNS) == "" {
				if gatewayHasDomainRelay(staging) {
					b.WriteString("Status:      WARNING (unset while a relay uses a hostname: proxy resolution may loop without a bootstrap resolver)\n")
				} else {
					b.WriteString("Status:      DEFAULT (unset: no bootstrap resolver injected; fine for IP-literal relays)\n")
				}
			}
		}
		if err := config.ValidateGatewayDNS(staging); err != nil && f.Group == gwGroupDNS {
			b.WriteString(fmt.Sprintf("Warning:     %v\n", err))
		}
		if active != nil && gatewayFieldStaged(f, &active.Gateway, &gw) {
			b.WriteString(fmt.Sprintf("Staged:      Pending apply (Active: %s => Staging: %s)\n", f.Get(&active.Gateway), f.Get(&gw)))
		}
		if conflicts := gatewayConflicts(); len(conflicts) > 0 {
			b.WriteString("Conflict:    AUTO-CONFIG conflicts block apply:\n")
			for _, c := range conflicts {
				b.WriteString(fmt.Sprintf("  • %s\n", c))
			}
		}
	} else {
		b.WriteString("Option:      -\n")
	}

	targetCfg := active
	if targetCfg == nil {
		targetCfg = staging
	}
	if targetCfg != nil {
		problems := gateway.Verify(targetCfg)
		if len(problems) > 0 {
			b.WriteString("\nRuntime Problems Detected:\n")
			for _, p := range problems {
				b.WriteString(fmt.Sprintf("  • %s\n", p))
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func validateCountryCodes(input string) ([]string, error) {
	parts := strings.Split(input, ",")
	var codes []string
	for _, part := range parts {
		t := strings.ToUpper(strings.TrimSpace(part))
		if t == "" {
			continue
		}
		if len(t) != 2 || !isAlpha(t) {
			return nil, fmt.Errorf("invalid country code '%s': must be 2-letter ISO (e.g. CN, US)", t)
		}
		codes = append(codes, t)
	}
	return codes, nil
}

func isAlpha(s string) bool {
	for _, r := range s {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return true
}
