package tui

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gateway"
	"xray-proxya/internal/gatewayconf"

	tea "github.com/charmbracelet/bubbletea"
)

// GatewaySnapshot holds cached, pre-parsed gateway data so Model.View(),
// RenderGatewayWindow(), BuildGatewayReport(), and gateway row/route helpers
// are pure in-memory functions with zero OS subprocesses, /proc scans,
// netlink queries, or file reads.
type GatewaySnapshot struct {
	// Parsed from staging (or active fallback) gateway.conf.
	Conflicts    []string
	ConflictKeys map[string]bool // canonical keys defined both inside and outside AUTO-CONFIG
	ReadOnlyKeys map[string]bool // canonical keys defined ONLY outside AUTO-CONFIG
	OutsideLines map[string]int  // canonical key -> 1-based line number outside AUTO-CONFIG
	RouteLines   []gatewayconf.RouteLine
	ConfLoaded   bool

	// Runtime and host interface inspection results.
	DefaultWAN     string
	HostIfaces     map[string]bool
	LocalIfaces    []string
	VerifyProblems []string
	RuntimeLoaded  bool
}

func canonicalGatewayFieldKey(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "nat_disabled":
		return "nat"
	case "tun_enabled":
		return "tun"
	case "wan_interface":
		return "wan"
	case "tproxy":
		return "tproxy_port"
	case "relay_alias":
		return "relay"
	case "tcp_relay_alias":
		return "tcp_relay"
	case "udp_relay_alias":
		return "udp_relay"
	case "quic_policy":
		return "quic"
	case "failover_mode":
		return "failover"
	case "local_enabled":
		return "local"
	case "lan_enabled":
		return "lan"
	case "lan_interface":
		return "lan_interfaces"
	case "failopen":
		return "fail_open"
	case "dns_bootstrap":
		return "bootstrap_dns"
	default:
		return strings.ToLower(strings.TrimSpace(k))
	}
}

func parseConflictMessageKey(msg string) string {
	idx := strings.Index(msg, "set ")
	if idx < 0 {
		return ""
	}
	rest := msg[idx+4:]
	if sp := strings.IndexAny(rest, " \t:;,()"); sp >= 0 {
		return canonicalGatewayFieldKey(rest[:sp])
	}
	return canonicalGatewayFieldKey(rest)
}

// locateAutoConfigSpan returns the 0-based inclusive line indices [begin, end]
// of the AUTO-CONFIG managed block, or (-1, -1) if absent.
func locateAutoConfigSpan(lines []string) (int, int) {
	begin, end := -1, -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, gatewayconf.AutoConfigBegin) && begin < 0 {
			begin = i
			continue
		}
		if strings.HasPrefix(t, gatewayconf.AutoConfigEnd) && begin >= 0 && end < 0 {
			end = i
		}
	}
	if begin < 0 {
		return -1, -1
	}
	if end < 0 {
		end = len(lines) - 1
	}
	return begin, end
}

func isLineInsideAutoConfig(lines []string, i, begin, end int) bool {
	if begin < 0 || i <= begin || i > end {
		return false
	}
	if i == end && strings.HasPrefix(strings.TrimSpace(lines[end]), gatewayconf.AutoConfigEnd) {
		return false
	}
	return true
}

func parseSetDirectiveKey(line string) (rawKey string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "set") {
		return "", false
	}
	raw := strings.ToLower(strings.TrimSpace(fields[1]))
	if eq := strings.IndexByte(raw, '='); eq > 0 {
		raw = strings.TrimSpace(raw[:eq])
	}
	return raw, raw != ""
}

// parseGatewayConfOwnership scans gateway.conf content to classify every
// TUI-managed `set` key (including aliases and `wan`/`lan_interfaces`) into:
//   - readOnlyKeys: defined ONLY outside AUTO-CONFIG (not duplicated inside)
//   - conflictKeys: defined BOTH inside AND outside AUTO-CONFIG
//   - conflicts: user-facing conflict messages (outside-only lines are NOT conflicts)
func parseGatewayConfOwnership(content string) (readOnlyKeys map[string]bool, outsideLines map[string]int, conflictKeys map[string]bool, conflicts []string) {
	var lines []string
	if content != "" {
		lines = strings.Split(content, "\n")
	}
	begin, end := locateAutoConfigSpan(lines)

	inside := make(map[string]bool)
	outsideLine := make(map[string]int)
	outsideRaw := make(map[string]string)

	for i, line := range lines {
		rawKey, ok := parseSetDirectiveKey(line)
		if !ok {
			continue
		}
		canon := canonicalGatewayFieldKey(rawKey)
		if gatewayFieldByKey(canon) == nil {
			continue
		}
		if isLineInsideAutoConfig(lines, i, begin, end) {
			inside[canon] = true
		} else if _, exists := outsideLine[canon]; !exists {
			outsideLine[canon] = i + 1
			outsideRaw[canon] = rawKey
		}
	}

	for canon, lineNo := range outsideLine {
		if inside[canon] {
			if conflictKeys == nil {
				conflictKeys = make(map[string]bool)
			}
			conflictKeys[canon] = true
		} else {
			if readOnlyKeys == nil {
				readOnlyKeys = make(map[string]bool)
			}
			if outsideLines == nil {
				outsideLines = make(map[string]int)
			}
			readOnlyKeys[canon] = true
			outsideLines[canon] = lineNo
		}
	}

	reportedKeys := make(map[string]bool)
	for _, msg := range gatewayconf.DetectConflicts(content) {
		k := parseConflictMessageKey(msg)
		if k != "" && readOnlyKeys[k] && !conflictKeys[k] {
			// Outside-only key is user-owned READ ONLY, not a duplicate conflict.
			continue
		}
		conflicts = append(conflicts, msg)
		if k != "" {
			reportedKeys[k] = true
		}
	}

	if len(conflictKeys) > 0 {
		type missingConflict struct {
			line int
			msg  string
		}
		var extra []missingConflict
		for canon := range conflictKeys {
			if reportedKeys[canon] {
				continue
			}
			lineNo := outsideLine[canon]
			rawKey := outsideRaw[canon]
			var msg string
			if rawKey != "" && rawKey != canon {
				msg = fmt.Sprintf("line %d: set %s (via %s) conflicts with AUTO-CONFIG block", lineNo, canon, rawKey)
			} else {
				msg = fmt.Sprintf("line %d: set %s conflicts with AUTO-CONFIG block", lineNo, canon)
			}
			extra = append(extra, missingConflict{line: lineNo, msg: msg})
		}
		sort.Slice(extra, func(i, j int) bool { return extra[i].line < extra[j].line })
		for _, item := range extra {
			conflicts = append(conflicts, item.msg)
		}
	}

	return readOnlyKeys, outsideLines, conflictKeys, conflicts
}

func (s GatewaySnapshot) conflictKeys() map[string]bool {
	if len(s.Conflicts) == 0 && len(s.ConflictKeys) == 0 {
		return nil
	}
	keys := make(map[string]bool, len(s.Conflicts)+len(s.ConflictKeys))
	for k, v := range s.ConflictKeys {
		if v {
			keys[canonicalGatewayFieldKey(k)] = true
		}
	}
	for _, c := range s.Conflicts {
		if k := parseConflictMessageKey(c); k != "" {
			keys[k] = true
		}
	}
	return keys
}

func (s GatewaySnapshot) isFieldReadOnly(key string) bool {
	canon := canonicalGatewayFieldKey(key)
	if s.conflictKeys()[canon] {
		return false
	}
	return s.ReadOnlyKeys[canon]
}

func (s GatewaySnapshot) routeLinesFor(kind gwRuleKind) []gatewayconf.RouteLine {
	if len(s.RouteLines) == 0 {
		return nil
	}
	want := kind.routeKind()
	var out []gatewayconf.RouteLine
	for _, r := range s.RouteLines {
		if r.Kind == want {
			out = append(out, r)
		}
	}
	return out
}

func (s GatewaySnapshot) hasInterface(name string) bool {
	if len(s.HostIfaces) == 0 {
		return false
	}
	return s.HostIfaces[name]
}

func (s *GatewaySnapshot) applyConfContent(content string) {
	readOnlyKeys, outsideLines, conflictKeys, conflicts := parseGatewayConfOwnership(content)
	s.ReadOnlyKeys = readOnlyKeys
	s.OutsideLines = outsideLines
	s.ConflictKeys = conflictKeys
	s.Conflicts = conflicts
	s.RouteLines = gatewayconf.ListRouteLines(content)
	s.ConfLoaded = true
}

// Injectable collectors for background refresh commands (swappable in tests).
var (
	gwCheckStatusFn        = checkGatewayStatus
	gwDetectDefaultWANFn   = gateway.DetectDefaultInterface
	gwListHostInterfacesFn = listHostInterfaces
	gwVerifyFn             = gateway.Verify
	gwReadStagingConfFn    = readStagingGatewayConf
)

func listHostInterfaces() (host map[string]bool, local []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	host = make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		host[iface.Name] = true
		switch iface.Name {
		case "lo", "proxya-tun", "path-tun":
			continue
		}
		local = append(local, iface.Name)
	}
	return host, local
}

type gatewayConfRefreshMsg struct {
	seq          uint64
	conflicts    []string
	conflictKeys map[string]bool
	readOnlyKeys map[string]bool
	outsideLines map[string]int
	routeLines   []gatewayconf.RouteLine
}

type gatewayRuntimeRefreshMsg struct {
	seq            uint64
	nft            bool
	tproxy         bool
	tun            bool
	fwd            bool
	defaultWAN     string
	hostIfaces     map[string]bool
	localIfaces    []string
	verifyProblems []string
}

func refreshGatewayConfCmd(seq uint64) tea.Cmd {
	readConf := gwReadStagingConfFn
	return func() tea.Msg {
		content := readConf()
		readOnlyKeys, outsideLines, conflictKeys, conflicts := parseGatewayConfOwnership(content)
		return gatewayConfRefreshMsg{
			seq:          seq,
			conflicts:    conflicts,
			conflictKeys: conflictKeys,
			readOnlyKeys: readOnlyKeys,
			outsideLines: outsideLines,
			routeLines:   gatewayconf.ListRouteLines(content),
		}
	}
}

func refreshGatewayRuntimeCmd(seq uint64, targetCfg *config.UserConfig) tea.Cmd {
	checkStatus := gwCheckStatusFn
	detectWAN := gwDetectDefaultWANFn
	listIfaces := gwListHostInterfacesFn
	verify := gwVerifyFn
	return func() tea.Msg {
		nft, tproxy, tun, fwd := checkStatus()
		defaultWAN := ""
		if name, err := detectWAN(); err == nil {
			defaultWAN = strings.TrimSpace(name)
		}
		hostIfaces, localIfaces := listIfaces()
		var problems []string
		if targetCfg != nil {
			problems = verify(targetCfg)
		}
		return gatewayRuntimeRefreshMsg{
			seq:            seq,
			nft:            nft,
			tproxy:         tproxy,
			tun:            tun,
			fwd:            fwd,
			defaultWAN:     defaultWAN,
			hostIfaces:     hostIfaces,
			localIfaces:    localIfaces,
			verifyProblems: problems,
		}
	}
}

func (m Model) isGatewayRole() bool {
	if m.staging != nil {
		return m.staging.Role == config.RoleGateway
	}
	if m.active != nil {
		return m.active.Role == config.RoleGateway
	}
	return false
}

func (m Model) gatewayVerifyTarget() *config.UserConfig {
	targetCfg := m.active
	if targetCfg == nil {
		targetCfg = m.staging
	}
	return cloneUserConfigForVerify(targetCfg)
}

func (m Model) gatewayLocalInterfaceNames() []string {
	if m.gwSnapshot.RuntimeLoaded {
		return append([]string(nil), m.gwSnapshot.LocalIfaces...)
	}
	return localInterfaceNames()
}

func (m *Model) triggerGatewayRefresh(refreshConf, refreshRuntime bool) tea.Cmd {
	if !m.isGatewayRole() && m.currentTab != tabGateway {
		return nil
	}
	var cmds []tea.Cmd
	if refreshConf {
		m.gwConfSeq++
		m.gwConfInFlight = true
		cmds = append(cmds, refreshGatewayConfCmd(m.gwConfSeq))
	}
	if refreshRuntime {
		m.gwRuntimeSeq++
		m.gwRuntimeInFlight = true
		cmds = append(cmds, refreshGatewayRuntimeCmd(m.gwRuntimeSeq, m.gatewayVerifyTarget()))
	}
	if len(cmds) == 0 {
		return nil
	}
	if len(cmds) == 1 {
		return cmds[0]
	}
	return tea.Batch(cmds...)
}

func (m *Model) triggerGatewayRefreshIfIdle() tea.Cmd {
	return m.triggerGatewayRefresh(!m.gwConfInFlight, !m.gwRuntimeInFlight)
}

// applyGatewayConfSnapshot applies freshly written gateway.conf content
// immediately in memory, invalidating any earlier in-flight conf refresh
// without stranding gwConfInFlight.
func (m *Model) applyGatewayConfSnapshot(content string) {
	m.gwSnapshot.applyConfContent(content)
	m.gwConfSeq++
	m.gwConfInFlight = false
	m.hasStaging = true
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneInterfaceValue(v interface{}) interface{} {
	switch tv := v.(type) {
	case map[string]interface{}:
		return cloneInterfaceMap(tv)
	case []interface{}:
		out := make([]interface{}, len(tv))
		for i, item := range tv {
			out[i] = cloneInterfaceValue(item)
		}
		return out
	case []string:
		return append([]string(nil), tv...)
	default:
		return v
	}
}

func cloneInterfaceMap(in map[string]interface{}) map[string]interface{} {
	if in == nil {
		return nil
	}
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = cloneInterfaceValue(v)
	}
	return out
}

// cloneUserConfig deep-copies UserConfig so staging edits never mutate active
// and background goroutines never race with UI mutations.
func cloneUserConfig(cfg *config.UserConfig) *config.UserConfig {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	if cfg.Presets != nil {
		cp.Presets = append([]config.ModeInfo(nil), cfg.Presets...)
	}
	if cfg.CustomOutbounds != nil {
		cp.CustomOutbounds = make([]config.CustomOutbound, len(cfg.CustomOutbounds))
		for i, co := range cfg.CustomOutbounds {
			coCopy := co
			coCopy.DNSServers = append([]string(nil), co.DNSServers...)
			if co.Path != nil {
				p := *co.Path
				coCopy.Path = &p
			}
			coCopy.Config = cloneInterfaceMap(co.Config)
			cp.CustomOutbounds[i] = coCopy
		}
	}
	cp.RelaySubs = cloneStringMap(cfg.RelaySubs)
	if cfg.Guests != nil {
		cp.Guests = make([]config.GuestConfig, len(cfg.Guests))
		for i, g := range cfg.Guests {
			gCopy := g
			gCopy.NotifyTrigger = append([]string(nil), g.NotifyTrigger...)
			gCopy.AlertedTriggers = append([]string(nil), g.AlertedTriggers...)
			gCopy.OutboundConf = cloneInterfaceMap(g.OutboundConf)
			cp.Guests[i] = gCopy
		}
	}
	gw := cfg.Gateway
	gw.LANInterfaces = append([]string(nil), cfg.Gateway.LANInterfaces...)
	gw.BypassDNS = append([]string(nil), cfg.Gateway.BypassDNS...)
	gw.BypassCountries = append([]string(nil), cfg.Gateway.BypassCountries...)
	gw.DNSServers = append([]string(nil), cfg.Gateway.DNSServers...)
	gw.IsolatedInterfaces = append([]string(nil), cfg.Gateway.IsolatedInterfaces...)
	gw.Rules = append([]config.GatewayRule(nil), cfg.Gateway.Rules...)
	gw.DomainRules = append([]config.GatewayDomainRule(nil), cfg.Gateway.DomainRules...)
	gw.DestRules = append([]config.GatewayDestRule(nil), cfg.Gateway.DestRules...)
	gw.PortForwards = append([]config.PortForwardRule(nil), cfg.Gateway.PortForwards...)
	gw.ZoneDefaultRelays = cloneStringMap(cfg.Gateway.ZoneDefaultRelays)
	gw.ZoneDefaultTCPRelays = cloneStringMap(cfg.Gateway.ZoneDefaultTCPRelays)
	gw.ZoneDefaultUDPRelays = cloneStringMap(cfg.Gateway.ZoneDefaultUDPRelays)
	gw.ZoneDefaultQUICPolicies = cloneStringMap(cfg.Gateway.ZoneDefaultQUICPolicies)
	gw.ZoneDefaultFallbacks = cloneStringMap(cfg.Gateway.ZoneDefaultFallbacks)
	if len(cfg.Gateway.DNSRecords) > 0 {
		gw.DNSRecords = make(map[string][]string, len(cfg.Gateway.DNSRecords))
		for k, v := range cfg.Gateway.DNSRecords {
			gw.DNSRecords[k] = append([]string(nil), v...)
		}
	}
	cp.Gateway = gw
	if len(cfg.SubscriptionInstances) > 0 {
		cp.SubscriptionInstances = make(map[string]config.AdminSubConfig, len(cfg.SubscriptionInstances))
		for k, v := range cfg.SubscriptionInstances {
			cp.SubscriptionInstances[k] = v
		}
	}
	if len(cfg.IPv6Rotations) > 0 {
		cp.IPv6Rotations = make(map[string]config.IPv6Config, len(cfg.IPv6Rotations))
		for k, v := range cfg.IPv6Rotations {
			cp.IPv6Rotations[k] = v
		}
	}
	if cfg.Subscriptions != nil {
		cp.Subscriptions = append([]config.Subscription(nil), cfg.Subscriptions...)
	}
	if len(cfg.Endpoints) > 0 {
		cp.Endpoints = make(map[string]config.EndpointConfig, len(cfg.Endpoints))
		for k, v := range cfg.Endpoints {
			cp.Endpoints[k] = v
		}
	}
	if cfg.Certs != nil {
		cp.Certs = append([]config.ManagedCert(nil), cfg.Certs...)
	}
	return &cp
}

// cloneUserConfigForVerify snapshots the fields inspected by gateway.Verify so
// background goroutines never race with UI mutations to m.staging / m.active.
func cloneUserConfigForVerify(cfg *config.UserConfig) *config.UserConfig {
	return cloneUserConfig(cfg)
}
