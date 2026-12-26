package tui

import (
	"net"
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
	Conflicts  []string
	RouteLines []gatewayconf.RouteLine
	ConfLoaded bool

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
		return k
	}
}

func (s GatewaySnapshot) conflictKeys() map[string]bool {
	if len(s.Conflicts) == 0 {
		return nil
	}
	keys := make(map[string]bool, len(s.Conflicts))
	for _, c := range s.Conflicts {
		// Messages look like: "line 4: set relay outside AUTO-CONFIG block"
		if idx := strings.Index(c, "set "); idx >= 0 {
			rest := c[idx+4:]
			if sp := strings.Index(rest, " "); sp >= 0 {
				keys[canonicalGatewayFieldKey(rest[:sp])] = true
			}
		}
	}
	return keys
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
	s.Conflicts = gatewayconf.DetectConflicts(content)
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
	seq        uint64
	conflicts  []string
	routeLines []gatewayconf.RouteLine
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
		return gatewayConfRefreshMsg{
			seq:        seq,
			conflicts:  gatewayconf.DetectConflicts(content),
			routeLines: gatewayconf.ListRouteLines(content),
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

// cloneUserConfigForVerify snapshots the fields inspected by gateway.Verify so
// background goroutines never race with UI mutations to m.staging / m.active.
func cloneUserConfigForVerify(cfg *config.UserConfig) *config.UserConfig {
	if cfg == nil {
		return nil
	}
	cp := *cfg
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
	cp.CustomOutbounds = append([]config.CustomOutbound(nil), cfg.CustomOutbounds...)
	return &cp
}
