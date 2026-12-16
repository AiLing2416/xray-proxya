package gatewayconf

import (
	"fmt"
	"sort"
	"strings"
	"xray-proxya/internal/config"
)

// Generate formats and exports a GatewayConfig into a human-readable, annotated gateway.conf text.
func Generate(gw *config.GatewayConfig) string {
	if gw == nil {
		return ""
	}

	var b strings.Builder
	b.WriteString("# ==============================================================================\n")
	b.WriteString("# Xray-Proxya Gateway Configuration (gateway.conf)\n")
	b.WriteString("# ==============================================================================\n")
	b.WriteString("# Quick Reference & Syntax Guide:\n")
	b.WriteString("#\n")
	b.WriteString("# 1. Zone Definitions:\n")
	b.WriteString("#    def zone wan <interface>                                     # WAN interface (e.g. eth0)\n")
	b.WriteString("#    def zone lan <interfaces...> [subnet=<cidr>] [isolate=true]  # LAN interfaces (e.g. eth1, vmbr0)\n")
	b.WriteString("#\n")
	b.WriteString("# 2. Device & Group Aliases:\n")
	b.WriteString("#    def device <name> mac=<mac> [zone=<zone>]    # Bind friendly alias to a MAC address\n")
	b.WriteString("#    def group  <name> <item1>, <item2>...        # Group multiple devices together\n")
	b.WriteString("#\n")
	b.WriteString("# 3. Outbound Routing Rules:\n")
	b.WriteString("#    local              -> <target> [tcp=<t>] [udp=<u>] [quic=<q>]   # Host machine outbound policy\n")
	b.WriteString("#    zone <name>        -> <target> [tcp=<t>] [udp=<u>] [quic=<q>]   # Zone default outbound policy (e.g. zone lan -> hk)\n")
	b.WriteString("#    device <name>      -> <target> [tcp=<t>] [udp=<u>] [quic=<q>]   # Specific device outbound (overrides zone default)\n")
	b.WriteString("#    group <name>       -> <target> [tcp=<t>] [udp=<u>] [quic=<q>]   # Group outbound policy\n")
	b.WriteString("#    mac <mac>          -> <target> [tcp=<t>] [udp=<u>] [quic=<q>]   # Single device rule by MAC\n")
	b.WriteString("#    interface <iface>  -> <target> [tcp=<t>] [udp=<u>] [quic=<q>]   # Interface default rule\n")
	b.WriteString("#    ip <ip/cidr>       -> <target> [tcp=<t>] [udp=<u>] [quic=<q>]   # Single IP or subnet rule\n")
	b.WriteString("#    domain <pattern>   -> <target>                                  # Destination-domain rule (bare, full:, keyword:, regexp:)\n")
	b.WriteString("#    * <target> can be 'direct', 'block', or an active relay alias.\n")
	b.WriteString("#    * <q> can be 'udp', 'tcp', 'block', 'direct', or an active relay alias.\n")
	b.WriteString("#    * Global split defaults: set tcp_relay <t>, set udp_relay <u>, set quic <udp|tcp|block>\n")
	b.WriteString("#    * Passive failover: set failover <passive|off>, set failover_probe_url <http(s)://url|off>\n")
	b.WriteString("#    * Graceful reload: set reload_drain <seconds> (0 = disabled, 1..86400)\n")
	b.WriteString("#\n")
	b.WriteString("# 4. Port Forwarding & Internal DNS / Hosts:\n")
	b.WriteString("#    forward <wan_port> -> <target>:<port> [proto=tcp|udp]\n")
	b.WriteString("#    forward wan:<wan_port> -> <target>:<port> [proto=tcp|udp]\n")
	b.WriteString("#    set bootstrap_dns <server>                   # Pre-proxy DNS for resolving proxy hostnames\n")
	b.WriteString("#    hosts <domain> <ip...> | hosts <ip> <domain...> # Internal-only hosts mapping (Xray dns.hosts)\n")
	b.WriteString("#\n")
	b.WriteString("# 5. Apply & Verify:\n")
	b.WriteString("#    After editing, run 'xray-proxya apply' to compile and apply changes.\n")
	b.WriteString("#    Run 'xray-proxya gateway check' to inspect active runtime rules.\n")
	b.WriteString("# ==============================================================================\n\n")

	// 1. Zone Definitions
	b.WriteString("# ------------------------------------------------------------------------------\n")
	b.WriteString("# Zone Definitions\n")
	b.WriteString("# ------------------------------------------------------------------------------\n")
	hasZones := false
	if gw.WANInterface != "" {
		b.WriteString(fmt.Sprintf("def zone wan %s\n", gw.WANInterface))
		hasZones = true
	}
	lanIfaces := gw.EffectiveLANInterfaces()
	isoSet := make(map[string]bool)
	for _, iface := range gw.EffectiveIsolatedInterfaces() {
		isoSet[iface] = true
	}

	var normalLAN []string
	var isoLAN []string
	for _, iface := range lanIfaces {
		if isoSet[iface] {
			isoLAN = append(isoLAN, iface)
		} else {
			normalLAN = append(normalLAN, iface)
		}
	}

	if len(normalLAN) > 0 {
		b.WriteString(fmt.Sprintf("def zone lan %s\n", strings.Join(normalLAN, ", ")))
		hasZones = true
	}
	if len(isoLAN) > 0 {
		zoneName := "guest"
		if len(normalLAN) == 0 {
			zoneName = "lan"
		}
		b.WriteString(fmt.Sprintf("def zone %s %s isolate=true\n", zoneName, strings.Join(isoLAN, ", ")))
		hasZones = true
	}
	if !hasZones {
		b.WriteString("# (no zones defined)\n")
	}
	b.WriteString("\n")

	// 2. Global Parameters
	b.WriteString("# ------------------------------------------------------------------------------\n")
	b.WriteString("# Global Parameters\n")
	b.WriteString("# ------------------------------------------------------------------------------\n")
	hasGlobal := false
	if gw.State != "" {
		b.WriteString(fmt.Sprintf("set state %s\n", gw.State))
		hasGlobal = true
	}
	mode := strings.ToLower(strings.TrimSpace(gw.Mode))
	if mode == "" {
		mode = "tproxy"
	}
	b.WriteString(fmt.Sprintf("set mode %s\n", mode))
	hasGlobal = true
	if gw.LocalEnabled {
		b.WriteString("set local true\n")
		hasGlobal = true
	} else {
		b.WriteString("set local false\n")
		hasGlobal = true
	}
	if gw.LANEnabled {
		b.WriteString("set lan true\n")
		hasGlobal = true
	} else {
		b.WriteString("set lan false\n")
		hasGlobal = true
	}
	if gw.RelayAlias != "" {
		b.WriteString(fmt.Sprintf("set relay %s\n", gw.RelayAlias))
		hasGlobal = true
	}
	if gw.RelayFallback != "" {
		b.WriteString(fmt.Sprintf("set relay_fallback %s\n", gw.RelayFallback))
		hasGlobal = true
	}
	if gw.TCPRelay != "" {
		b.WriteString(fmt.Sprintf("set tcp_relay %s\n", gw.TCPRelay))
		hasGlobal = true
	}
	if gw.UDPRelay != "" {
		b.WriteString(fmt.Sprintf("set udp_relay %s\n", gw.UDPRelay))
		hasGlobal = true
	}
	if gw.QUICPolicy != "" {
		b.WriteString(fmt.Sprintf("set quic %s\n", gw.QUICPolicy))
		hasGlobal = true
	}
	if gw.EffectiveFailoverMode() != config.FailoverModePassive {
		b.WriteString(fmt.Sprintf("set failover %s\n", gw.EffectiveFailoverMode()))
		hasGlobal = true
	}
	if probeURL := strings.TrimSpace(gw.FailoverProbeURL); probeURL != "" {
		b.WriteString(fmt.Sprintf("set failover_probe_url %s\n", probeURL))
		hasGlobal = true
	}
	if gw.TUNEnabled {
		b.WriteString("set tun true\n")
		hasGlobal = true
	}
	if gw.FailOpen {
		b.WriteString("set fail_open true\n")
		hasGlobal = true
	}
	if gw.NATDisabled {
		b.WriteString("set nat false\n")
		hasGlobal = true
	}
	if gw.TProxyPort > 0 && gw.TProxyPort != config.DefaultTProxyPort {
		b.WriteString(fmt.Sprintf("set tproxy_port %d\n", gw.TProxyPort))
		hasGlobal = true
	}
	if gw.ReloadDrain > 0 {
		b.WriteString(fmt.Sprintf("set reload_drain %d\n", gw.ReloadDrain))
		hasGlobal = true
	}
	if len(gw.BypassCountries) > 0 {
		b.WriteString(fmt.Sprintf("set bypass_countries %s\n", strings.Join(gw.BypassCountries, ",")))
		hasGlobal = true
	}
	if len(gw.BypassDNS) > 0 {
		b.WriteString(fmt.Sprintf("set bypass_dns %s\n", strings.Join(gw.BypassDNS, ",")))
		hasGlobal = true
	}
	if gw.DNSMode != "" {
		b.WriteString(fmt.Sprintf("set dns_mode %s\n", gw.DNSMode))
		hasGlobal = true
	}
	if gw.DNSListen != "" {
		b.WriteString(fmt.Sprintf("set dns_listen %s\n", gw.DNSListen))
		hasGlobal = true
	}
	if gw.DNSStrategy != "" {
		b.WriteString(fmt.Sprintf("set dns_strategy %s\n", gw.DNSStrategy))
		hasGlobal = true
	}
	if len(gw.DNSServers) > 0 {
		b.WriteString(fmt.Sprintf("set dns_servers %s\n", strings.Join(gw.DNSServers, ", ")))
		hasGlobal = true
	}
	if gw.BootstrapDNS != "" {
		b.WriteString(fmt.Sprintf("set bootstrap_dns %s\n", gw.BootstrapDNS))
		hasGlobal = true
	}
	if !hasGlobal {
		b.WriteString("# (defaults active)\n")
	}
	b.WriteString("\n")

	// 3. Outbound Rules
	b.WriteString("# ------------------------------------------------------------------------------\n")
	b.WriteString("# Outbound Routing Rules\n")
	b.WriteString("# ------------------------------------------------------------------------------\n")

	// Local rule
	if gw.LocalEnabled {
		if gw.HasExplicitLocalProfile() {
			primary := config.NormalizeGatewayTarget(gw.LocalRelay)
			tcpT := config.NormalizeGatewayTarget(gw.LocalTCPRelay)
			udpT := config.NormalizeGatewayTarget(gw.LocalUDPRelay)
			quicP := config.NormalizeRuleQUICPolicy(gw.LocalQUICPolicy)
			if primary == "" {
				lp := gw.EffectiveLocalProfile()
				if !lp.IsSplit() && lp.TCP != "" {
					primary = lp.TCP
					tcpT = ""
					udpT = ""
				} else {
					primary = "block"
					tcpT = lp.TCP
					udpT = lp.UDP
				}
			}
			b.WriteString(fmt.Sprintf("local -> %s%s\n", primary, formatRuleSuffix(tcpT, udpT, quicP, gw.LocalFallback)))
		} else {
			dp := gw.EffectiveDefaultProfile()
			if !dp.IsSplit() && config.IsRelayAliasTarget(dp.TCP) {
				b.WriteString(fmt.Sprintf("local -> %s\n", dp.TCP))
			} else if dp.Primary != "" && dp.UsesRelay() {
				b.WriteString(fmt.Sprintf("local -> %s%s\n", dp.Primary, formatProtoSuffix(gw.TCPRelay, gw.UDPRelay, "")))
			} else if !dp.UsesRelay() {
				b.WriteString("local -> direct\n")
			}
		}
	} else {
		b.WriteString("local -> direct\n")
	}

	// LAN rule
	if len(lanIfaces) > 0 {
		if gw.LANEnabled {
			dp := gw.EffectiveDefaultProfile()
			hasExplicitZones := len(gw.ZoneDefaultRelays) > 0 || len(gw.ZoneDefaultTCPRelays) > 0 || len(gw.ZoneDefaultUDPRelays) > 0 || len(gw.ZoneDefaultQUICPolicies) > 0 || len(gw.ZoneDefaultFallbacks) > 0
			if gw.RelayAlias != "" && (dp.UsesRelay() || dp.IsSplit()) {
				b.WriteString(fmt.Sprintf("zone lan -> %s%s\n", gw.RelayAlias, formatProtoSuffix(gw.TCPRelay, gw.UDPRelay, "")))
			} else if !dp.UsesRelay() && !dp.IsSplit() && !hasExplicitZones {
				b.WriteString("zone lan -> direct\n")
			}
		} else {
			b.WriteString("zone lan -> direct\n")
		}
	}
	b.WriteString("\n")

	// 4. Static DNS Records
	if len(gw.DNSRecords) > 0 {
		b.WriteString("# ------------------------------------------------------------------------------\n")
		b.WriteString("# Static DNS Records\n")
		b.WriteString("# ------------------------------------------------------------------------------\n")
		keys := make([]string, 0, len(gw.DNSRecords))
		for k := range gw.DNSRecords {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(fmt.Sprintf("dns %s -> %s\n", k, strings.Join(gw.DNSRecords[k], ", ")))
		}
		b.WriteString("\n")
	}

	// 5. Client & Interface Specific Rules
	b.WriteString("# ------------------------------------------------------------------------------\n")
	b.WriteString("# Client & Interface Specific Rules\n")
	b.WriteString("# ------------------------------------------------------------------------------\n")
	if len(gw.Rules) == 0 {
		b.WriteString("# (no client rules configured)\n")
	} else {
		for _, rule := range gw.Rules {
			target := rule.Target
			if target == "" {
				target = "direct"
			}
			protoSuffix := formatRuleSuffix(rule.TCPTarget, rule.UDPTarget, rule.QUICPolicy, rule.Fallback)

			if rule.MAC != "" && rule.IP != "" && rule.Interface != "" {
				b.WriteString(fmt.Sprintf("rule mac=%s ip=%s interface=%s -> %s%s\n", rule.MAC, rule.IP, rule.Interface, target, protoSuffix))
			} else if rule.MAC != "" && rule.IP != "" {
				b.WriteString(fmt.Sprintf("rule mac=%s ip=%s -> %s%s\n", rule.MAC, rule.IP, target, protoSuffix))
			} else if rule.MAC != "" && rule.Interface != "" {
				b.WriteString(fmt.Sprintf("mac %s -> %s interface=%s%s\n", rule.MAC, target, rule.Interface, protoSuffix))
			} else if rule.MAC != "" {
				b.WriteString(fmt.Sprintf("mac %s -> %s%s\n", rule.MAC, target, protoSuffix))
			} else if rule.IP != "" && rule.Interface != "" {
				b.WriteString(fmt.Sprintf("ip %s -> %s interface=%s%s\n", rule.IP, target, rule.Interface, protoSuffix))
			} else if rule.IP != "" {
				b.WriteString(fmt.Sprintf("ip %s -> %s%s\n", rule.IP, target, protoSuffix))
			} else if rule.Interface != "" {
				b.WriteString(fmt.Sprintf("interface %s -> %s%s\n", rule.Interface, target, protoSuffix))
			}
		}
	}

	// 6. Domain Routing Rules
	if len(gw.DomainRules) > 0 {
		b.WriteString("\n# ------------------------------------------------------------------------------\n")
		b.WriteString("# Domain Routing Rules\n")
		b.WriteString("# ------------------------------------------------------------------------------\n")
		for _, dr := range gw.DomainRules {
			target := dr.Target
			if target == "" {
				target = "direct"
			}
			fbSuffix := ""
			if fb := strings.TrimSpace(dr.Fallback); fb != "" {
				fbSuffix = " fallback=" + fb
			}
			b.WriteString(fmt.Sprintf("domain %s -> %s%s\n", dr.Domain, target, fbSuffix))
		}
	}

	// 6b. Destination-address Routing Rules
	if len(gw.DestRules) > 0 {
		b.WriteString("\n# ------------------------------------------------------------------------------\n")
		b.WriteString("# Destination Routing Rules\n")
		b.WriteString("# ------------------------------------------------------------------------------\n")
		for _, dr := range gw.DestRules {
			target := dr.Target
			if target == "" {
				target = "direct"
			}
			fbSuffix := ""
			if fb := strings.TrimSpace(dr.Fallback); fb != "" {
				fbSuffix = " fallback=" + fb
			}
			b.WriteString(fmt.Sprintf("dest %s -> %s%s\n", dr.Spec(), target, fbSuffix))
		}
	}

	// 7. Port Forwarding Rules
	if len(gw.PortForwards) > 0 {
		b.WriteString("\n# ------------------------------------------------------------------------------\n")
		b.WriteString("# Port Forwarding Rules\n")
		b.WriteString("# ------------------------------------------------------------------------------\n")
		for _, pf := range gw.PortForwards {
			proto := pf.Proto
			if proto == "" {
				proto = "tcp,udp"
			}
			target := fmt.Sprintf("%s:%d", pf.TargetIP, pf.TargetPort)
			if strings.Contains(pf.TargetIP, ":") {
				target = fmt.Sprintf("[%s]:%d", pf.TargetIP, pf.TargetPort)
			}
			b.WriteString(fmt.Sprintf("forward %d -> %s proto=%s\n", pf.WANPort, target, proto))
		}
	}

	return b.String()
}

func formatProtoSuffix(tcpTarget, udpTarget, quicPolicy string) string {
	return formatRuleSuffix(tcpTarget, udpTarget, quicPolicy, "")
}

func formatRuleSuffix(tcpTarget, udpTarget, quicPolicy, fallback string) string {
	var s strings.Builder
	if t := strings.TrimSpace(tcpTarget); t != "" {
		s.WriteString(" tcp=" + t)
	}
	if u := strings.TrimSpace(udpTarget); u != "" {
		s.WriteString(" udp=" + u)
	}
	if q := strings.TrimSpace(quicPolicy); q != "" {
		s.WriteString(" quic=" + q)
	}
	if fb := strings.TrimSpace(fallback); fb != "" {
		s.WriteString(" fallback=" + fb)
	}
	return s.String()
}

// GenerateFromUserConfig exports a gateway.conf formatted string from a UserConfig,
// including comments listing available relays.
func GenerateFromUserConfig(userCfg *config.UserConfig) string {
	if userCfg == nil {
		return ""
	}

	body := Generate(&userCfg.Gateway)
	if len(userCfg.CustomOutbounds) == 0 {
		return body
	}

	// Insert available outbounds list right after the quick reference header (before Zone Definitions)
	headerEnd := strings.Index(body, "# Zone Definitions")
	if headerEnd >= 0 {
		sepIdx := strings.LastIndex(body[:headerEnd], "# ---------")
		if sepIdx >= 0 {
			var b strings.Builder
			b.WriteString(body[:sepIdx])
			b.WriteString("# ------------------------------------------------------------------------------\n")
			b.WriteString("# Available Outbound Relays:\n")
			b.WriteString("# ------------------------------------------------------------------------------\n")
			for _, co := range userCfg.CustomOutbounds {
				status := "enabled"
				if !co.Enabled {
					status = "disabled"
				}
				b.WriteString(fmt.Sprintf("#   - %-16s (%s)\n", co.Alias, status))
			}
			b.WriteString("\n")
			b.WriteString(body[sepIdx:])
			return b.String()
		}
	}
	return body
}

// GenerateFromAST serializes a ConfigAST back into formatted declarative gateway.conf text.
func GenerateFromAST(ast *ConfigAST) string {
	if ast == nil {
		return ""
	}

	var b strings.Builder
	b.WriteString("# ==============================================================================\n")
	b.WriteString("# Xray-Proxya Declarative Gateway Configuration\n")
	b.WriteString("# ==============================================================================\n\n")

	if len(ast.Zones) > 0 {
		b.WriteString("# --- Zone Definitions ---\n")
		for _, z := range ast.Zones {
			b.WriteString(fmt.Sprintf("def zone %s %s", z.Name, strings.Join(z.Interfaces, ", ")))
			if len(z.Subnets) > 0 {
				b.WriteString(fmt.Sprintf(" subnet=%s", strings.Join(z.Subnets, ",")))
			}
			if z.Isolate {
				b.WriteString(" isolate=true")
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	if len(ast.Devices) > 0 {
		b.WriteString("# --- Device Definitions ---\n")
		for _, d := range ast.Devices {
			b.WriteString(fmt.Sprintf("def device %s mac=%s", d.Name, d.MAC))
			if d.Zone != "" {
				b.WriteString(fmt.Sprintf(" zone=%s", d.Zone))
			}
			if d.IP != "" {
				b.WriteString(fmt.Sprintf(" ip=%s", d.IP))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	if len(ast.Groups) > 0 {
		b.WriteString("# --- Group Definitions ---\n")
		for _, g := range ast.Groups {
			b.WriteString(fmt.Sprintf("def group %s %s\n", g.Name, strings.Join(g.Items, ", ")))
		}
		b.WriteString("\n")
	}

	if len(ast.Sets) > 0 {
		b.WriteString("# --- Global Parameters ---\n")
		for _, s := range ast.Sets {
			b.WriteString(fmt.Sprintf("set %s %s\n", s.Key, s.Value))
		}
		b.WriteString("\n")
	}

	if len(ast.DNSRecords) > 0 {
		b.WriteString("# --- Static DNS Records ---\n")
		for _, d := range ast.DNSRecords {
			b.WriteString(fmt.Sprintf("dns %s -> %s\n", d.Domain, strings.Join(d.IPs, ", ")))
		}
		b.WriteString("\n")
	}

	if len(ast.Rules) > 0 {
		b.WriteString("# --- Routing Rules ---\n")
		for _, r := range ast.Rules {
			var subject string
			switch r.Kind {
			case SubjectRule:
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
				subject = "rule " + strings.Join(parts, " ")
			case SubjectLocal:
				subject = "local"
			case SubjectZone:
				subject = "zone " + r.SubjectValue
			case SubjectDevice:
				subject = "device " + r.SubjectValue
			case SubjectGroup:
				subject = "group " + r.SubjectValue
			case SubjectMAC:
				subject = "mac " + r.SubjectValue
			case SubjectInterface:
				subject = "interface " + r.SubjectValue
			case SubjectIP:
				subject = "ip " + r.SubjectValue
			default:
				subject = string(r.Kind)
			}

			b.WriteString(fmt.Sprintf("%s -> %s", subject, r.Target))
			for _, opt := range r.Options {
				b.WriteString(fmt.Sprintf(" %s=%s", opt.Key, opt.Value))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	if len(ast.DomainRules) > 0 {
		b.WriteString("# --- Domain Routing Rules ---\n")
		for _, dr := range ast.DomainRules {
			b.WriteString(fmt.Sprintf("domain %s -> %s", dr.Domain, dr.Target))
			for _, opt := range dr.Options {
				b.WriteString(fmt.Sprintf(" %s=%s", opt.Key, opt.Value))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	if len(ast.DestRules) > 0 {
		b.WriteString("# --- Destination Routing Rules ---\n")
		for _, dr := range ast.DestRules {
			b.WriteString(fmt.Sprintf("dest %s -> %s", dr.Spec, dr.Target))
			for _, opt := range dr.Options {
				b.WriteString(fmt.Sprintf(" %s=%s", opt.Key, opt.Value))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	if len(ast.Forwards) > 0 {
		b.WriteString("# --- Port Forwarding Rules ---\n")
		for _, f := range ast.Forwards {
			proto := f.Proto
			if proto == "" {
				proto = "tcp,udp"
			}
			target := fmt.Sprintf("%s:%d", f.Target, f.TargetPort)
			if strings.Contains(f.Target, ":") {
				target = fmt.Sprintf("[%s]:%d", f.Target, f.TargetPort)
			}
			b.WriteString(fmt.Sprintf("forward %d -> %s proto=%s\n", f.WANPort, target, proto))
		}
	}

	return b.String()
}
