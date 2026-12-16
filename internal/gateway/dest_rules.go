package gateway

import (
	"strconv"
	"strings"

	"xray-proxya/internal/config"
)

// destMatch returns the nft match expression for a destination rule, together
// with whether the expression already pins the L4 protocol (so tproxy needs no
// extra "meta l4proto" clause).
func destMatch(r config.GatewayDestRule) (match string, hasL4 bool) {
	p := r.Prefix()
	family := "ip"
	if p.Addr().Is6() {
		family = "ip6"
	}
	addr := p.String()
	if p.Bits() == p.Addr().BitLen() {
		addr = p.Addr().String()
	}
	parts := []string{family, "daddr", addr}

	portExpr := ""
	if r.PortStart > 0 {
		portExpr = strconv.Itoa(r.PortStart)
		if r.PortEnd > r.PortStart {
			portExpr += "-" + strconv.Itoa(r.PortEnd)
		}
	}
	switch {
	case r.Proto != "" && portExpr != "":
		parts = append(parts, r.Proto, "dport", portExpr)
		hasL4 = true
	case r.Proto != "":
		parts = append(parts, "meta", "l4proto", r.Proto)
		hasL4 = true
	case portExpr != "":
		parts = append(parts, "meta", "l4proto", "{", "tcp,", "udp", "}", "th", "dport", portExpr)
		hasL4 = true
	}
	return strings.Join(parts, " "), hasL4
}

func destFamily(r config.GatewayDestRule) string {
	if r.IsIPv6() {
		return "ip6"
	}
	return "ip"
}

// destVerdict classifies a dest rule target. Relay rules without an allocated
// TProxy port fail closed to block.
type destAction struct {
	rule    config.GatewayDestRule
	match   string
	hasL4   bool
	verdict protoVerdict
	port    int
}

func planDestRules(cfg *config.UserConfig, tproxyPorts map[string]int) []destAction {
	if cfg == nil {
		return nil
	}
	actions := make([]destAction, 0, len(cfg.Gateway.DestRules))
	for _, r := range cfg.Gateway.DestRules {
		match, hasL4 := destMatch(r)
		a := destAction{rule: r, match: match, hasL4: hasL4, verdict: classifyProtoTarget(cfg, r.Target)}
		switch a.verdict {
		case protoVerdictRelay:
			a.port = tproxyPorts[config.GatewayTProxyBindingKeyForDestRule(cfg, r)]
			if a.port <= 0 {
				a.port = tproxyPorts[config.DestRuleProfile(r).ProfileKey()]
			}
			if a.port <= 0 {
				a.verdict = protoVerdictBlock
			}
		case protoVerdictDirect, protoVerdictBlock:
		default:
			a.verdict = protoVerdictBlock
		}
		actions = append(actions, a)
	}
	return actions
}

func (a destAction) tproxyRule() string {
	l4 := ""
	if !a.hasL4 {
		l4 = "meta l4proto { tcp, udp } "
	}
	return a.match + " " + l4 + "tproxy " + destFamily(a.rule) + " to :" + strconv.Itoa(a.port) + " meta mark set " + tunMark + " accept"
}

// writeDestPreroutingRules writes LAN-facing destination rules, evaluated
// before any per-client rule.
func writeDestPreroutingRules(b *strings.Builder, actions []destAction) {
	for _, a := range actions {
		switch a.verdict {
		case protoVerdictRelay:
			b.WriteString("        " + a.tproxyRule() + "\n")
		case protoVerdictDirect:
			b.WriteString("        " + a.match + " return\n")
		default:
			b.WriteString("        " + a.match + " drop\n")
		}
	}
}

// writeDestForwardRules lets direct destinations leave through WAN and drops
// blocked ones, before the per-client forward policy runs.
func writeDestForwardRules(b *strings.Builder, actions []destAction, wanIface string) {
	for _, a := range actions {
		switch a.verdict {
		case protoVerdictDirect:
			rule := a.match + " accept"
			if wanIface != "" {
				rule = a.match + " oifname " + quoteIface(wanIface) + " accept"
			}
			b.WriteString("        " + rule + "\n")
		case protoVerdictBlock:
			b.WriteString("        " + a.match + " drop\n")
		}
	}
}

// writeDestOutputRules handles gateway-host (local) traffic: relay destinations
// are marked so policy routing loops them through lo for TProxy.
func writeDestOutputRules(b *strings.Builder, actions []destAction) {
	for _, a := range actions {
		switch a.verdict {
		case protoVerdictRelay:
			b.WriteString("        " + a.match + " meta mark set " + tunMark + "\n")
			b.WriteString("        " + a.match + " accept\n")
		case protoVerdictDirect:
			b.WriteString("        " + a.match + " return\n")
		default:
			b.WriteString("        " + a.match + " drop\n")
		}
	}
}

// writeDestLoopbackRules redirects marked local traffic arriving on lo to the
// relay-specific TProxy port.
func writeDestLoopbackRules(b *strings.Builder, actions []destAction) {
	for _, a := range actions {
		if a.verdict != protoVerdictRelay {
			continue
		}
		b.WriteString("        iifname \"lo\" meta mark " + tunMark + " " + a.tproxyRule() + "\n")
	}
}

// writeDestFailClosedPreroutingRules mirrors writeDestPreroutingRules for the
// fail-closed table installed while the proxy is down: explicit direct dests
// return so the packet can proceed to the forward chain, while relay and block
// dests drop. It must run before the per-client fail-closed profile rules,
// otherwise a LAN client whose default policy is a relay would be dropped in
// prerouting before its direct dest could ever reach the forward chain.
func writeDestFailClosedPreroutingRules(b *strings.Builder, actions []destAction) {
	for _, a := range actions {
		if a.verdict == protoVerdictDirect {
			b.WriteString("        " + a.match + " return\n")
		} else {
			b.WriteString("        " + a.match + " drop\n")
		}
	}
}

// writeDestFailClosedForwardRules drops anything a dest rule would have sent
// through a relay (or blocked) while the proxy is down; direct dests stay open.
func writeDestFailClosedForwardRules(b *strings.Builder, actions []destAction) {
	for _, a := range actions {
		if a.verdict == protoVerdictDirect {
			b.WriteString("        " + a.match + " accept\n")
		} else {
			b.WriteString("        " + a.match + " drop\n")
		}
	}
}
