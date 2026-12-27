package gatewayconf

import (
	"fmt"
	"sort"
	"strings"
	"xray-proxya/internal/config"
)

// Generate formats and exports a GatewayConfig into an AUTO-CONFIG-based
// gateway.conf with a concise top header explanation and all TUI-configurable
// scalar settings and managed default routes inside `# >>> AUTO-CONFIG`.
func Generate(gw *config.GatewayConfig) string {
	return generateGatewayConf(gw, nil)
}

func generateGatewayConf(gw *config.GatewayConfig, outbounds []config.CustomOutbound) string {
	if gw == nil {
		return ""
	}

	var b strings.Builder
	b.WriteString("# Xray-Proxya Gateway Configuration (gateway.conf)\n")
	b.WriteString("#\n")
	b.WriteString("# Settings inside `# >>> AUTO-CONFIG` ... `# <<< AUTO-CONFIG` are managed by\n")
	b.WriteString("# CLI/TUI and may be rewritten automatically. Directives outside the block\n")
	b.WriteString("# (zones, devices, groups, rules, dns/hosts, forwards, or manual `set` lines)\n")
	b.WriteString("# are user-owned, preserved verbatim, and treated as READ ONLY in the TUI.\n")
	b.WriteString("#\n")
	b.WriteString("# Apply changes with `xray-proxya apply` and verify with `xray-proxya gateway check`.\n")
	if len(outbounds) > 0 {
		b.WriteString("#\n")
		b.WriteString("# Available Outbound Relays:\n")
		for _, co := range outbounds {
			status := "enabled"
			if !co.Enabled {
				status = "disabled"
			}
			b.WriteString(fmt.Sprintf("#   - %-16s (%s)\n", co.Alias, status))
		}
	}
	b.WriteString("\n")

	// Zone definitions stay outside AUTO-CONFIG.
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
	if hasZones {
		b.WriteString("\n")
	}

	// Managed AUTO-CONFIG block: all TUI-configurable scalar settings and
	// managed default local/zone routing lines.
	b.WriteString(AutoConfigHeader + "\n")
	for _, kv := range ManagedSetValues(gw) {
		b.WriteString(fmt.Sprintf("set %s %s\n", kv[0], kv[1]))
	}

	// Managed local route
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

	// Managed LAN zone route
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
	b.WriteString(AutoConfigEnd + "\n")

	// Non-managed declarative directives cleanly structured outside the block.
	if len(gw.DNSRecords) > 0 {
		b.WriteString("\n")
		keys := make([]string, 0, len(gw.DNSRecords))
		for k := range gw.DNSRecords {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(fmt.Sprintf("dns %s -> %s\n", k, strings.Join(gw.DNSRecords[k], ", ")))
		}
	}

	if len(gw.Rules) > 0 {
		b.WriteString("\n")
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

	if len(gw.DomainRules) > 0 {
		b.WriteString("\n")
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

	if len(gw.DestRules) > 0 {
		b.WriteString("\n")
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

	if len(gw.PortForwards) > 0 {
		b.WriteString("\n")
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
// including available outbound relays in the top header comment.
func GenerateFromUserConfig(userCfg *config.UserConfig) string {
	if userCfg == nil {
		return ""
	}
	return generateGatewayConf(&userCfg.Gateway, userCfg.CustomOutbounds)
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
