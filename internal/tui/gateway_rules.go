package tui

import (
	"fmt"
	"strings"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"

	tea "github.com/charmbracelet/bubbletea"
)

// Gateway rule-collection editor (stage 2). Enter on the Rules summary row
// opens an in-bar list over the three declarative collections (client rules,
// domain rules, dest rules). Each entry is edited as one whole gateway.conf
// rule line; on confirm the line is parsed and fully validated (including
// relay-target existence) before any write, then persisted through the same
// ModifyGatewayConf updaters the CLI uses, so the staging file's hand-written
// content (comments, defs, AUTO-CONFIG block) is preserved verbatim. A
// validation failure keeps the editor open with the error in the title.
//
// Keys in list mode: up/down move, tab cycles collection, enter/e edits the
// selected line, n adds a new line, x deletes the selection, esc backs out.
// In edit mode: enter confirms, esc cancels without writing.

type gwRuleKind int

const (
	gwRuleClient gwRuleKind = iota
	gwRuleDomain
	gwRuleDest
	gwRuleLocal // local route (single line), edited from the Local Route row
	gwRuleZone  // zone route lines, edited from the Zone Routes row
)

func (k gwRuleKind) label() string {
	switch k {
	case gwRuleClient:
		return "Client Rules"
	case gwRuleDomain:
		return "Domain Rules"
	case gwRuleDest:
		return "Dest Rules"
	case gwRuleLocal:
		return "Local Route"
	case gwRuleZone:
		return "Zone Routes"
	default:
		return "Rules"
	}
}

func (k gwRuleKind) placeholder() string {
	switch k {
	case gwRuleClient:
		return "mac 52:54:00:83:00:11 -> hk-relay tcp=direct udp=block quic=udp fallback=direct"
	case gwRuleDomain:
		return "domain full:example.com -> hk-relay fallback=direct"
	case gwRuleDest:
		return "dest tcp:203.0.113.10:443 -> hk-relay fallback=direct"
	case gwRuleLocal:
		return "local -> hk-relay tcp=direct udp=block quic=udp fallback=direct"
	case gwRuleZone:
		return "zone lan -> hk-relay tcp=direct udp=block quic=udp fallback=direct"
	default:
		return ""
	}
}

// --- formatting compiled rules as editable lines (mirrors gatewayconf) ---

func formatRuleSuffix(r config.GatewayRule) string {
	var b strings.Builder
	if r.TCPTarget != "" {
		b.WriteString(" tcp=" + r.TCPTarget)
	}
	if r.UDPTarget != "" {
		b.WriteString(" udp=" + r.UDPTarget)
	}
	if r.QUICPolicy != "" {
		b.WriteString(" quic=" + r.QUICPolicy)
	}
	if r.Fallback != "" {
		b.WriteString(" fallback=" + r.Fallback)
	}
	return b.String()
}

func formatClientRuleLine(r config.GatewayRule) string {
	target := r.Target
	if target == "" {
		target = "direct"
	}
	suffix := formatRuleSuffix(r)
	criteria := 0
	for _, v := range []string{r.MAC, r.IP, r.Interface} {
		if v != "" {
			criteria++
		}
	}
	if criteria > 1 {
		var parts []string
		if r.MAC != "" {
			parts = append(parts, "mac="+r.MAC)
		}
		if r.IP != "" {
			parts = append(parts, "ip="+r.IP)
		}
		if r.Interface != "" {
			parts = append(parts, "interface="+r.Interface)
		}
		return fmt.Sprintf("rule %s -> %s%s", strings.Join(parts, " "), target, suffix)
	}
	switch {
	case r.MAC != "":
		return fmt.Sprintf("mac %s -> %s%s", r.MAC, target, suffix)
	case r.IP != "":
		return fmt.Sprintf("ip %s -> %s%s", r.IP, target, suffix)
	case r.Interface != "":
		return fmt.Sprintf("interface %s -> %s%s", r.Interface, target, suffix)
	default:
		return fmt.Sprintf("rule -> %s%s", target, suffix)
	}
}

func formatDomainRuleLine(r config.GatewayDomainRule) string {
	line := fmt.Sprintf("domain %s -> %s", r.Domain, r.Target)
	if r.Fallback != "" {
		line += " fallback=" + r.Fallback
	}
	return line
}

func formatDestRuleLine(r config.GatewayDestRule) string {
	line := fmt.Sprintf("dest %s -> %s", r.Spec(), r.Target)
	if r.Fallback != "" {
		line += " fallback=" + r.Fallback
	}
	return line
}

// gwRuleLines returns the editable one-line renderings of a collection.
func gwRuleLines(g *config.GatewayConfig, kind gwRuleKind) []string {
	var lines []string
	switch kind {
	case gwRuleClient:
		for _, r := range g.Rules {
			lines = append(lines, formatClientRuleLine(r))
		}
	case gwRuleDomain:
		for _, r := range g.DomainRules {
			lines = append(lines, formatDomainRuleLine(r))
		}
	case gwRuleDest:
		for _, r := range g.DestRules {
			lines = append(lines, formatDestRuleLine(r))
		}
	}
	return lines
}

// --- parsing + validating one edited line ---

// parseGatewayRuleLine parses a single rule line into the compiled structs
// and validates it the same way the file compiler would, including that the
// target (and tcp/udp/quic/fallback targets) name an existing relay.
func parseGatewayRuleLine(staging *config.UserConfig, kind gwRuleKind, line string) (client config.GatewayRule, domain config.GatewayDomainRule, dest config.GatewayDestRule, err error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return client, domain, dest, fmt.Errorf("rule line cannot be empty")
	}
	ast, perr := gatewayconf.Parse(line)
	if perr != nil {
		return client, domain, dest, perr
	}
	// Only mac/ip/interface/rule lines are editable here; device/group/zone/
	// local lines live outside the compiled collections this editor manages.
	for _, r := range ast.Rules {
		switch r.Kind {
		case gatewayconf.SubjectMAC, gatewayconf.SubjectInterface, gatewayconf.SubjectIP, gatewayconf.SubjectRule:
		default:
			return client, domain, dest, fmt.Errorf("only mac/ip/interface/rule lines are editable here (got %q); edit device/group/zone/local lines in gateway.conf", r.Kind)
		}
	}
	compiled, cerr := gatewayconf.Compile(ast, gatewayconf.WithUserConfig(staging))
	if cerr != nil {
		return client, domain, dest, cerr
	}
	g := compiled
	switch kind {
	case gwRuleClient:
		if len(g.Rules) == 0 {
			return client, domain, dest, fmt.Errorf("expected a client rule line (mac/ip/interface/rule ... -> target)")
		}
		// Compiler expansion can yield several rules (device/group lines);
		// the editor edits exactly one compiled rule, so reject expansions.
		if len(g.Rules) > 1 {
			return client, domain, dest, fmt.Errorf("line expands to %d rules; edit a single mac/ip/interface/rule line", len(g.Rules))
		}
		client = g.Rules[0]
		if _, verr := config.ValidateGatewayRule(client); verr != nil {
			return client, domain, dest, verr
		}
	case gwRuleDomain:
		if len(g.DomainRules) == 0 {
			return client, domain, dest, fmt.Errorf("expected a domain rule line (domain <pattern> -> target)")
		}
		domain = g.DomainRules[0]
		if _, verr := config.ValidateGatewayDomainRule(domain); verr != nil {
			return client, domain, dest, verr
		}
	case gwRuleDest:
		if len(g.DestRules) == 0 {
			return client, domain, dest, fmt.Errorf("expected a dest rule line (dest <spec> -> target)")
		}
		dest = g.DestRules[0]
		if norm, verr := config.ValidateGatewayDestRule(dest); verr != nil {
			return client, domain, dest, verr
		} else {
			dest = norm
		}
	}
	// Relay-target existence (enabled outbounds) plus fallback validation,
	// checked against a candidate copy so a bad edit never half-applies.
	cand := *staging
	cand.Gateway = staging.Gateway
	switch kind {
	case gwRuleClient:
		cand.Gateway.Rules = append(append([]config.GatewayRule{}, staging.Gateway.Rules...), client)
	case gwRuleDomain:
		cand.Gateway.DomainRules = append(append([]config.GatewayDomainRule{}, staging.Gateway.DomainRules...), domain)
	case gwRuleDest:
		cand.Gateway.DestRules = append(append([]config.GatewayDestRule{}, staging.Gateway.DestRules...), dest)
	}
	if verr := config.ValidateGatewayRuleTargets(&cand); verr != nil {
		return client, domain, dest, verr
	}
	return client, domain, dest, nil
}

// --- persistence through ModifyGatewayConf (staging file only) ---

// persistGatewayRuleUpsert validates and writes one rule line to the staging
// gateway.conf via the CLI updaters, then reloads staging so the in-memory
// model matches the file. oldKind/oldLine identify the previous entry when
// editing (nil-ish line "" means add). Selector-changing edits are done as
// delete-old + upsert-new.
func persistGatewayRuleUpsert(m *Model, kind gwRuleKind, oldLine, newLine string) error {
	if kind == gwRuleLocal || kind == gwRuleZone {
		return persistGatewayRouteUpsert(m, kind, oldLine, newLine)
	}
	client, domain, dest, err := parseGatewayRuleLine(m.staging, kind, newLine)
	if err != nil {
		return err
	}
	_ = client
	var updatedContent string
	writeErr := gatewayconf.ModifyGatewayConf(func(content string) string {
		if oldLine != "" && oldLine != newLine {
			content = deleteRuleLine(content, kind, oldLine, m.staging)
		}
		switch kind {
		case gwRuleClient:
			content = gatewayconf.UpdateRule(content, client)
		case gwRuleDomain:
			content = gatewayconf.UpdateDomainRule(content, domain)
		case gwRuleDest:
			content = gatewayconf.UpdateDestRule(content, dest)
		}
		updatedContent = content
		return content
	})
	if writeErr != nil {
		return writeErr
	}
	m.applyGatewayConfSnapshot(updatedContent)
	return reloadStagingGateway(m)
}

func persistGatewayRuleDelete(m *Model, kind gwRuleKind, line string) error {
	if kind == gwRuleLocal || kind == gwRuleZone {
		return persistGatewayRouteDelete(m, kind, line)
	}
	var updatedContent string
	writeErr := gatewayconf.ModifyGatewayConf(func(content string) string {
		updatedContent = deleteRuleLine(content, kind, line, m.staging)
		return updatedContent
	})
	if writeErr != nil {
		return writeErr
	}
	m.applyGatewayConfSnapshot(updatedContent)
	return reloadStagingGateway(m)
}

func deleteRuleLine(content string, kind gwRuleKind, line string, staging *config.UserConfig) string {
	switch kind {
	case gwRuleClient:
		c, d, _, err := parseGatewayRuleLine(staging, kind, line)
		_ = d
		if err != nil {
			return content
		}
		return gatewayconf.DeleteRule(content, c)
	case gwRuleDomain:
		_, d, _, err := parseGatewayRuleLine(staging, kind, line)
		if err != nil {
			return content
		}
		return gatewayconf.DeleteDomainRule(content, d.Domain)
	case gwRuleDest:
		_, _, ds, err := parseGatewayRuleLine(staging, kind, line)
		if err != nil {
			return content
		}
		return gatewayconf.DeleteDestRule(content, ds.Spec())
	}
	return content
}

func reloadStagingGateway(m *Model) error {
	fresh, err := config.LoadConfigEx(true)
	if err != nil {
		return err
	}
	if fresh != nil {
		m.staging = fresh
	}
	return nil
}

// --- model helpers ---

func (m *Model) gwRulesClamp() {
	n := 0
	if m.staging != nil {
		n = len(m.gwRuleLineTexts())
	}
	if m.gwRuleIdx < 0 {
		m.gwRuleIdx = 0
	}
	if n == 0 {
		m.gwRuleIdx = 0
	} else if m.gwRuleIdx > n-1 {
		m.gwRuleIdx = n - 1
	}
}

func (m *Model) enterGatewayRules() {
	if m.staging == nil {
		return
	}
	m.gwRuleFixed = false
	m.gwRuleMode = true
	m.gwRuleEdit = false
	m.gwRuleValidationError = ""
	m.gwRuleKind = gwRuleClient
	m.gwRuleIdx = 0
	m.gwRulesClamp()
	m.overrideMsg = ""
	m.infoSelectMode = false
}

func (m *Model) exitGatewayRules() {
	m.gwRuleMode = false
	m.gwRuleEdit = false
	m.gwRuleValidationError = ""
	m.textInput.Blur()
}

func (m *Model) gwRuleCurrentLine() string {
	if m.staging == nil {
		return ""
	}
	lines := m.gwRuleLineTexts()
	if m.gwRuleIdx < 0 || m.gwRuleIdx >= len(lines) {
		return ""
	}
	return lines[m.gwRuleIdx]
}

func (m *Model) cycleGwRuleKind(dir int) {
	if m.gwRuleFixed {
		return
	}
	m.gwRuleKind = gwRuleKind(((int(m.gwRuleKind)+dir)%3 + 3) % 3)
	m.gwRuleIdx = 0
	m.gwRulesClamp()
}

func (m Model) gwRuleEditTitle() string {
	if m.gwRuleEdit {
		if m.gwRuleIsNew {
			return "New " + m.gwRuleKind.label()
		}
		return "Edit " + m.gwRuleKind.label()
	}
	return m.gwRuleKind.label()
}

// handleGatewayRuleKey processes keys while the rule editor is open. Edit
// sub-mode forwards typing to the shared textInput; any other key clears a
// stale validation error before being applied.
func (m *Model) handleGatewayRuleKey(msg tea.Msg, s string) (tea.Model, tea.Cmd) {
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	if m.gwRuleEdit {
		switch s {
		case "esc":
			m.gwRuleEdit = false
			m.gwRuleValidationError = ""
			m.textInput.Blur()
			return m, nil
		case "enter":
			return m.confirmGatewayRuleEdit()
		default:
			if m.gwRuleValidationError != "" {
				m.gwRuleValidationError = ""
			}
			var cmd tea.Cmd
			m.textInput, cmd = m.textInput.Update(keyMsg)
			return m, cmd
		}
	}
	switch s {
	case "esc":
		m.exitGatewayRules()
		return m, nil
	case "tab", "shift+tab":
		if s == "shift+tab" {
			m.cycleGwRuleKind(-1)
		} else {
			m.cycleGwRuleKind(1)
		}
		return m, nil
	case "up", "k":
		if m.gwRuleIdx > 0 {
			m.gwRuleIdx--
		}
		return m, nil
	case "down", "j":
		m.gwRulesClamp()
		if n := len(m.gwRuleLineTexts()); n > 0 && m.gwRuleIdx < n-1 {
			m.gwRuleIdx++
		}
		return m, nil
	case "pgup":
		step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
		m.gwRuleIdx = max(0, m.gwRuleIdx-step)
		return m, nil
	case "pgdown":
		step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
		if n := len(m.gwRuleLineTexts()); n > 0 {
			m.gwRuleIdx = min(n-1, m.gwRuleIdx+step)
		}
		return m, nil
	case "home":
		m.gwRuleIdx = 0
		return m, nil
	case "end":
		if n := len(m.gwRuleLineTexts()); n > 0 {
			m.gwRuleIdx = n - 1
		}
		return m, nil
	case "enter", "e", "E":
		line := m.gwRuleCurrentLine()
		if line == "" {
			return m, m.setNotice("no rule selected; press N to add one")
		}
		if m.gwRuleSelectedReadOnly() {
			m.setOverride("Hand-written outside the AUTO-CONFIG block (read-only here):\n" + line + "\nEdit gateway.conf, or move the line into the AUTO-CONFIG block, to change it.")
			return m, m.setNotice("read-only rule")
		}
		m.gwRuleIsNew = false
		m.gwRuleOldLine = line
		m.gwRuleEdit = true
		m.gwRuleValidationError = ""
		m.textInput.SetValue(line)
		m.textInput.Focus()
		return m, nil
	case "n", "N":
		if m.gwRuleKind == gwRuleLocal && len(m.gwRuleLineTexts()) > 0 {
			return m, m.setNotice("a local rule already exists; edit it instead")
		}
		m.gwRuleIsNew = true
		m.gwRuleOldLine = ""
		m.gwRuleEdit = true
		m.gwRuleValidationError = ""
		m.textInput.SetValue(m.gwRuleKind.newPrefill())
		m.textInput.Focus()
		return m, nil
	case "x", "X":
		line := m.gwRuleCurrentLine()
		if line == "" {
			return m, m.setNotice("no rule selected")
		}
		if m.gwRuleSelectedReadOnly() {
			m.setOverride("Hand-written outside the AUTO-CONFIG block (read-only here):\n" + line + "\nDelete it in gateway.conf instead.")
			return m, m.setNotice("read-only rule")
		}
		if err := persistGatewayRuleDelete(m, m.gwRuleKind, line); err != nil {
			m.setOverride(fmt.Sprintf("Delete rule rejected:\n%v", err))
			return m, m.setNotice("delete failed")
		}
		m.gwRulesClamp()
		return m, tea.Batch(m.setNotice("rule deleted: "+line), m.triggerGatewayRefresh(false, true))
	}
	return m, nil
}

func (m *Model) confirmGatewayRuleEdit() (tea.Model, tea.Cmd) {
	val := strings.TrimSpace(m.textInput.Value())
	if err := persistGatewayRuleUpsert(m, m.gwRuleKind, m.gwRuleOldLine, val); err != nil {
		m.gwRuleValidationError = err.Error()
		return m, nil
	}
	m.gwRuleEdit = false
	m.gwRuleValidationError = ""
	m.gwRuleOldLine = ""
	m.textInput.Blur()
	m.gwRulesClamp()
	return m, tea.Batch(m.setNotice("rule saved: "+val), m.triggerGatewayRefresh(false, true))
}

// renderGatewayRuleLines renders the editor body: collection tabs, the
// windowed rule list (or the text input while editing), and usage hints.
func (m Model) renderGatewayRuleLines(lineWidth, maxBodyLines int) []string {
	var out []string
	// Collection tabs.
	var tabs []string
	kinds := []gwRuleKind{gwRuleClient, gwRuleDomain, gwRuleDest}
	if m.gwRuleFixed {
		kinds = []gwRuleKind{m.gwRuleKind}
	}
	for _, k := range kinds {
		label := k.label()
		if k == m.gwRuleKind {
			label = "[" + label + "]"
		}
		tabs = append(tabs, label)
	}
	out = append(out, wrapVisual("  "+strings.Join(tabs, "  "), lineWidth)...)
	if m.gwRuleEdit {
		out = append(out, wrapVisual("  "+m.gwRuleKind.placeholder(), lineWidth)...)
		out = append(out, "  "+m.textInput.View())
		return out
	}
	if m.staging == nil {
		out = append(out, wrapVisual("  no configuration loaded", lineWidth)...)
		return out
	}
	lines := m.gwRuleDisplayLines()
	if len(lines) == 0 {
		out = append(out, wrapVisual("  (no rules) - press N to add a "+strings.ToLower(m.gwRuleKind.label())+" line:", lineWidth)...)
		out = append(out, wrapVisual("  "+m.gwRuleKind.placeholder(), lineWidth)...)
		return out
	}
	avail := maxBodyLines - 1
	if avail < 1 {
		avail = 1
	}
	out = append(out, RenderVerticalChoiceListWidth(lines, m.gwRuleIdx, avail, lineWidth)...)
	return out
}
