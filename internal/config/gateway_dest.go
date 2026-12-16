package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// GatewayDestRule routes traffic by its destination address (IP/CIDR), with an
// optional protocol (tcp/udp) and port or port range. Matching traffic is sent to
// "direct", "block", or a relay alias regardless of which LAN client (or the
// gateway host itself) originated it.
type GatewayDestRule struct {
	Proto     string `json:"proto,omitempty"`      // "", "tcp" or "udp"
	Addr      string `json:"addr"`                 // canonical masked prefix, e.g. "13.192.127.108/32"
	PortStart int    `json:"port_start,omitempty"` // 0 means any port
	PortEnd   int    `json:"port_end,omitempty"`   // equals PortStart for a single port
	Target    string `json:"target"`               // "direct", "block", or relay alias
	Fallback  string `json:"fallback,omitempty"`   // optional explicit fallback policy ([random:|order:]<target1>[,<target2>...])
}

// Prefix returns the parsed destination prefix (zero value on malformed input).
func (r GatewayDestRule) Prefix() netip.Prefix {
	p, _ := netip.ParsePrefix(r.Addr)
	return p
}

// IsIPv6 reports whether the rule matches an IPv6 destination.
func (r GatewayDestRule) IsIPv6() bool {
	return r.Prefix().Addr().Is6()
}

// Spec returns the canonical textual form used in gateway.conf, e.g.
// "udp:13.192.127.108:51820", "tcp:[2406:da14::1]:443" or "203.0.113.0/24".
func (r GatewayDestRule) Spec() string {
	p := r.Prefix()
	var addr string
	if p.IsValid() && p.Bits() == p.Addr().BitLen() {
		addr = p.Addr().String()
	} else {
		addr = r.Addr
	}
	var b strings.Builder
	if r.Proto != "" {
		b.WriteString(r.Proto)
		b.WriteString(":")
	}
	if r.PortStart == 0 {
		b.WriteString(addr)
		return b.String()
	}
	if p.IsValid() && p.Addr().Is6() {
		// Brackets must enclose the address and optional prefix length.
		b.WriteString("[" + addr + "]")
	} else {
		b.WriteString(addr)
	}
	b.WriteString(":" + strconv.Itoa(r.PortStart))
	if r.PortEnd > r.PortStart {
		b.WriteString("-" + strconv.Itoa(r.PortEnd))
	}
	return b.String()
}

var gatewayDestForbiddenPrefixes = mustParsePrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10", "ff00::/8",
)

func mustParsePrefixes(items ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(items))
	for _, s := range items {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// ParseGatewayDestSpec parses "[tcp:|udp:]<ip|cidr>[:port[-port]]" (IPv6 with a
// port must be bracketed: "[2406:da14::1]:443"). The returned rule has no Target.
func ParseGatewayDestSpec(raw string) (GatewayDestRule, error) {
	var rule GatewayDestRule
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return rule, errors.New("destination spec cannot be empty")
	}
	for _, r := range spec {
		if r <= 0x20 || r == 0x7f {
			return rule, fmt.Errorf("invalid destination spec %q: contains whitespace or control characters", raw)
		}
	}
	lower := strings.ToLower(spec)
	switch {
	case strings.HasPrefix(lower, "tcp:"):
		rule.Proto = "tcp"
		spec = spec[4:]
	case strings.HasPrefix(lower, "udp:"):
		rule.Proto = "udp"
		spec = spec[4:]
	}
	if spec == "" {
		return rule, fmt.Errorf("invalid destination spec %q: missing address", raw)
	}

	var addrPart, portPart string
	switch {
	case strings.HasPrefix(spec, "["):
		end := strings.Index(spec, "]")
		if end < 0 {
			return rule, fmt.Errorf("invalid destination spec %q: missing ']'", raw)
		}
		addrPart = spec[1:end]
		rest := spec[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return rule, fmt.Errorf("invalid destination spec %q: unexpected text after ']'", raw)
			}
			portPart = rest[1:]
			if portPart == "" {
				return rule, fmt.Errorf("invalid destination spec %q: empty port", raw)
			}
		}
	case strings.Count(spec, ":") > 1:
		// Bare IPv6 (no port possible without brackets).
		addrPart = spec
	case strings.Count(spec, ":") == 1:
		idx := strings.Index(spec, ":")
		addrPart, portPart = spec[:idx], spec[idx+1:]
		if portPart == "" {
			return rule, fmt.Errorf("invalid destination spec %q: empty port", raw)
		}
	default:
		addrPart = spec
	}

	prefix, err := parseDestPrefix(addrPart)
	if err != nil {
		return rule, fmt.Errorf("invalid destination spec %q: %w", raw, err)
	}
	if prefix.Addr().Is4In6() {
		return rule, fmt.Errorf("invalid destination spec %q: IPv4-mapped IPv6 addresses are not supported", raw)
	}
	for _, forbidden := range gatewayDestForbiddenPrefixes {
		if forbidden.Overlaps(prefix) {
			return rule, fmt.Errorf("invalid destination spec %q: %s overlaps private/loopback/link-local/multicast range %s, which the gateway never intercepts; use a public destination", raw, prefix, forbidden)
		}
	}
	rule.Addr = prefix.String()

	if portPart != "" {
		lo, hi, err := parseDestPortRange(portPart)
		if err != nil {
			return rule, fmt.Errorf("invalid destination spec %q: %w", raw, err)
		}
		if lo <= 53 && hi >= 53 {
			return rule, fmt.Errorf("invalid destination spec %q: port 53 is reserved for gateway DNS handling; use 'set dns_mode' or exclude it from the range", raw)
		}
		rule.PortStart, rule.PortEnd = lo, hi
	}
	return rule, nil
}

func parseDestPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP address %q", s)
	}
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("IPv6 zones are not supported in %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func parseDestPortRange(s string) (int, int, error) {
	loStr, hiStr, isRange := strings.Cut(s, "-")
	lo, err := strconv.Atoi(loStr)
	if err != nil || lo < 1 || lo > 65535 {
		return 0, 0, fmt.Errorf("invalid port %q (expected 1-65535)", s)
	}
	hi := lo
	if isRange {
		hi, err = strconv.Atoi(hiStr)
		if err != nil || hi < 1 || hi > 65535 {
			return 0, 0, fmt.Errorf("invalid port range %q (expected 1-65535)", s)
		}
		if hi < lo {
			return 0, 0, fmt.Errorf("invalid port range %q: start is greater than end", s)
		}
	}
	return lo, hi, nil
}

// ValidateGatewayDestRule normalizes the destination and target of a dest rule.
func ValidateGatewayDestRule(rule GatewayDestRule) (GatewayDestRule, error) {
	probe := rule
	probe.Target = ""
	parsed, err := ParseGatewayDestSpec(probe.Spec())
	if err != nil {
		return rule, err
	}
	target := strings.TrimSpace(rule.Target)
	if target == "" {
		return rule, errors.New("gateway dest rule target cannot be empty")
	}
	for _, r := range target {
		if r <= 0x20 || r == 0x7f {
			return rule, fmt.Errorf("invalid gateway dest rule target %q: contains whitespace or control characters", rule.Target)
		}
	}
	parsed.Target = NormalizeGatewayTarget(target)
	fbNorm, err := NormalizeGatewayFallback(rule.Fallback)
	if err != nil {
		return rule, err
	}
	parsed.Fallback = fbNorm
	return parsed, nil
}

// DestRuleProfile returns the routing profile a dest rule uses when it targets a relay.
func DestRuleProfile(rule GatewayDestRule) GatewayRouteProfile {
	return ResolveGatewayRouteProfile(rule.Target, "", "")
}

// NewGatewayDestRule parses spec and validates target in one step.
func NewGatewayDestRule(spec, target string) (GatewayDestRule, error) {
	rule, err := ParseGatewayDestSpec(spec)
	if err != nil {
		return rule, err
	}
	rule.Target = target
	return ValidateGatewayDestRule(rule)
}
