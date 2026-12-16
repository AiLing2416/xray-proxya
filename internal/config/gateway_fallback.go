package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	FallbackStrategyRandom = "random"
	FallbackStrategyOrder  = "order"
)

// GatewayFallback represents a parsed explicit fallback specification
// from rule-level `fallback=[random:|order:]<target1>[,<target2>...]` or
// global `set relay_fallback [random:|order:]<target1>[,<target2>...]`.
type GatewayFallback struct {
	Strategy   string   `json:"strategy,omitempty"`   // "random" (default) or "order"
	Candidates []string `json:"candidates,omitempty"` // deduplicated relay aliases
	Terminal   string   `json:"terminal,omitempty"`   // "block" (default) or "direct"
}

// FallbackChain represents a resolved, normalized fallback chain for a traffic path or protocol.
// Candidates contains the full deduplicated list of relay aliases to try; the first OrderedLen
// candidates are tried in strict order before applying Strategy ("order" or "random") to the
// remaining candidates, and Terminal ("block" or "direct") is used if all relay candidates fail.
type FallbackChain struct {
	Strategy   string   `json:"strategy"`              // "order" or "random"
	Candidates []string `json:"candidates,omitempty"`  // deduplicated relay aliases
	Terminal   string   `json:"terminal"`              // "block" or "direct"
	OrderedLen int      `json:"ordered_len,omitempty"` // leading candidates tried in order before Strategy applies
}

// IsEmpty reports whether no fallback configuration is set.
func (f GatewayFallback) IsEmpty() bool {
	return f.Strategy == "" && len(f.Candidates) == 0 && f.Terminal == ""
}

// String formats GatewayFallback into its canonical DSL representation.
func (f GatewayFallback) String() string {
	if f.IsEmpty() {
		return ""
	}
	if len(f.Candidates) == 0 {
		if f.Terminal != "" {
			return f.Terminal
		}
		return ""
	}
	var b strings.Builder
	if strings.EqualFold(f.Strategy, FallbackStrategyOrder) {
		b.WriteString(FallbackStrategyOrder)
		b.WriteByte(':')
	}
	b.WriteString(strings.Join(f.Candidates, ","))
	if strings.EqualFold(f.Terminal, "direct") {
		b.WriteString(",direct")
	}
	return b.String()
}

// RelayAliases returns a copy of the relay aliases referenced by this fallback spec.
func (f GatewayFallback) RelayAliases() []string {
	if len(f.Candidates) == 0 {
		return nil
	}
	out := make([]string, len(f.Candidates))
	copy(out, f.Candidates)
	return out
}

// ParseGatewayFallback parses and validates `[random:|order:]<target1>[,<target2>...]`.
// Rules:
//   - Default strategy when prefix is omitted is "random".
//   - "direct" or "block" may only appear as the final element; if omitted, Terminal is "block".
//   - Single-item "block" or "direct" is valid.
//   - Repeated relay candidates are deduplicated preserving first-seen order.
func ParseGatewayFallback(raw string) (GatewayFallback, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return GatewayFallback{}, fmt.Errorf("fallback cannot be empty")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return GatewayFallback{}, fmt.Errorf("invalid fallback %q: contains control characters", raw)
		}
	}

	strategy := FallbackStrategyRandom
	listPart := trimmed
	if colonIdx := strings.IndexByte(trimmed, ':'); colonIdx >= 0 {
		commaIdx := strings.IndexByte(trimmed, ',')
		if commaIdx < 0 || colonIdx < commaIdx {
			prefix := strings.ToLower(strings.TrimSpace(trimmed[:colonIdx]))
			switch prefix {
			case FallbackStrategyRandom:
				strategy = FallbackStrategyRandom
			case FallbackStrategyOrder:
				strategy = FallbackStrategyOrder
			default:
				return GatewayFallback{}, fmt.Errorf("invalid fallback strategy %q in %q: must be 'random' or 'order'", trimmed[:colonIdx], raw)
			}
			listPart = strings.TrimSpace(trimmed[colonIdx+1:])
			if listPart == "" {
				return GatewayFallback{}, fmt.Errorf("invalid fallback %q: missing target list after strategy prefix", raw)
			}
		}
	}

	parts := strings.Split(listPart, ",")
	var candidates []string
	seen := make(map[string]bool, len(parts))
	terminal := "block"

	for i, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			return GatewayFallback{}, fmt.Errorf("invalid fallback %q: empty target in list", raw)
		}
		for _, r := range item {
			if r <= 0x20 || r == 0x7f {
				return GatewayFallback{}, fmt.Errorf("invalid fallback target %q in %q: contains whitespace or control characters", item, raw)
			}
		}
		norm := NormalizeGatewayTarget(item)
		if norm == "direct" || norm == "block" {
			if i != len(parts)-1 {
				return GatewayFallback{}, fmt.Errorf("invalid fallback %q: terminal target %q may only appear as the final element", raw, norm)
			}
			terminal = norm
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			candidates = append(candidates, norm)
		}
	}

	return GatewayFallback{
		Strategy:   strategy,
		Candidates: candidates,
		Terminal:   terminal,
	}, nil
}

// NormalizeGatewayFallback validates raw and returns its canonical DSL string.
// An empty string returns "" with nil error.
func NormalizeGatewayFallback(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	fb, err := ParseGatewayFallback(raw)
	if err != nil {
		return "", err
	}
	return fb.String(), nil
}

// OrderedPrefix returns the leading candidates that must be tried in strict order
// before Strategy applies to Pool().
func (c FallbackChain) OrderedPrefix() []string {
	n := c.OrderedLen
	if n <= 0 || len(c.Candidates) == 0 {
		return nil
	}
	if n > len(c.Candidates) {
		n = len(c.Candidates)
	}
	return c.Candidates[:n]
}

// Pool returns the fallback candidates selected via Strategy ("random" or "order")
// after OrderedPrefix() candidates have been tried.
func (c FallbackChain) Pool() []string {
	n := c.OrderedLen
	if n < 0 {
		n = 0
	}
	if n >= len(c.Candidates) {
		return nil
	}
	return c.Candidates[n:]
}

// AfterPrimary returns the chain excluding the primary candidate (Candidates[0]),
// preserving Strategy, Terminal, and adjusted OrderedLen.
func (c FallbackChain) AfterPrimary() FallbackChain {
	if len(c.Candidates) == 0 {
		return c
	}
	orderedLen := c.OrderedLen - 1
	if orderedLen < 0 {
		orderedLen = 0
	}
	var rest []string
	if len(c.Candidates) > 1 {
		rest = append([]string(nil), c.Candidates[1:]...)
	}
	return FallbackChain{
		Strategy:   c.Strategy,
		Candidates: rest,
		Terminal:   c.Terminal,
		OrderedLen: orderedLen,
	}
}

// IsEmpty reports whether the chain has no relay candidates.
func (c FallbackChain) IsEmpty() bool {
	return len(c.Candidates) == 0
}

// UsesRelay reports whether the chain contains at least one relay candidate.
func (c FallbackChain) UsesRelay() bool {
	return len(c.Candidates) > 0
}

// HasDirectTerminal reports whether the terminal action of the chain is "direct".
func (c FallbackChain) HasDirectTerminal() bool {
	return c.Terminal == "direct"
}

// HasBlockTerminal reports whether the terminal action of the chain is "block" or unset.
func (c FallbackChain) HasBlockTerminal() bool {
	return c.Terminal == "" || c.Terminal == "block"
}

func resolveFallbackChain(protoTarget, primaryTarget, explicitFallback, parentTarget, globalRelay, globalFallback string) FallbackChain {
	var candidates []string
	seen := make(map[string]bool)
	appendRelay := func(t string) {
		t = NormalizeGatewayTarget(t)
		if IsRelayAliasTarget(t) && !seen[t] {
			seen[t] = true
			candidates = append(candidates, t)
		}
	}

	// 1. Protocol override (tcp=/udp=/quic=)
	if p := NormalizeGatewayTarget(protoTarget); p != "" {
		if p == "block" || p == "direct" {
			return FallbackChain{
				Strategy: FallbackStrategyOrder,
				Terminal: p,
			}
		}
		appendRelay(p)
	}

	// 2. Rule primary target
	if prim := NormalizeGatewayTarget(primaryTarget); prim != "" {
		if prim == "block" || prim == "direct" {
			return FallbackChain{
				Strategy:   FallbackStrategyOrder,
				Candidates: candidates,
				OrderedLen: len(candidates),
				Terminal:   prim,
			}
		}
		appendRelay(prim)
	}

	// 3. Explicit fallback= blocks implicit hierarchical fallback
	if strings.TrimSpace(explicitFallback) != "" {
		fb, err := ParseGatewayFallback(explicitFallback)
		if err != nil {
			return FallbackChain{
				Strategy:   FallbackStrategyOrder,
				Candidates: candidates,
				OrderedLen: len(candidates),
				Terminal:   "block",
			}
		}
		orderedLen := len(candidates)
		for _, c := range fb.Candidates {
			appendRelay(c)
		}
		strategy := fb.Strategy
		if strategy == "" {
			strategy = FallbackStrategyRandom
		}
		if strategy == FallbackStrategyOrder {
			orderedLen = len(candidates)
		}
		terminal := fb.Terminal
		if terminal == "" {
			terminal = "block"
		}
		return FallbackChain{
			Strategy:   strategy,
			Candidates: candidates,
			OrderedLen: orderedLen,
			Terminal:   terminal,
		}
	}

	// 4. Implicit hierarchical upward inheritance: parent zone/interface -> global set relay -> set relay_fallback -> block
	if par := NormalizeGatewayTarget(parentTarget); par != "" {
		if par == "block" || par == "direct" {
			return FallbackChain{
				Strategy:   FallbackStrategyOrder,
				Candidates: candidates,
				OrderedLen: len(candidates),
				Terminal:   par,
			}
		}
		appendRelay(par)
	}

	if gr := NormalizeGatewayTarget(globalRelay); gr != "" {
		if gr == "block" || gr == "direct" {
			return FallbackChain{
				Strategy:   FallbackStrategyOrder,
				Candidates: candidates,
				OrderedLen: len(candidates),
				Terminal:   gr,
			}
		}
		appendRelay(gr)
	}

	if strings.TrimSpace(globalFallback) != "" {
		fb, err := ParseGatewayFallback(globalFallback)
		if err != nil {
			return FallbackChain{
				Strategy:   FallbackStrategyOrder,
				Candidates: candidates,
				OrderedLen: len(candidates),
				Terminal:   "block",
			}
		}
		orderedLen := len(candidates)
		for _, c := range fb.Candidates {
			appendRelay(c)
		}
		strategy := fb.Strategy
		if strategy == "" {
			strategy = FallbackStrategyRandom
		}
		if strategy == FallbackStrategyOrder {
			orderedLen = len(candidates)
		}
		terminal := fb.Terminal
		if terminal == "" {
			terminal = "block"
		}
		return FallbackChain{
			Strategy:   strategy,
			Candidates: candidates,
			OrderedLen: orderedLen,
			Terminal:   terminal,
		}
	}

	return FallbackChain{
		Strategy:   FallbackStrategyOrder,
		Candidates: candidates,
		OrderedLen: len(candidates),
		Terminal:   "block",
	}
}

func resolveProfileProtoTarget(profile GatewayRouteProfile, proto, globalQUICPolicy string) (protoTarget string, resolvedProto string) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "tcp":
		if profile.TCP != "" && profile.TCP != profile.Primary {
			return profile.TCP, "tcp"
		}
		return "", "tcp"
	case "udp":
		if profile.UDP != "" && profile.UDP != profile.Primary {
			return profile.UDP, "udp"
		}
		return "", "udp"
	case "quic":
		action := profile.EffectiveQUICAction(globalQUICPolicy)
		switch action {
		case "", QUICPolicyUDP:
			if profile.UDP != "" && profile.UDP != profile.Primary {
				return profile.UDP, "udp"
			}
			return "", "udp"
		case QUICPolicyTCP:
			if profile.TCP != "" && profile.TCP != profile.Primary {
				return profile.TCP, "tcp"
			}
			return "", "tcp"
		default:
			// "block", "direct", or custom relay alias
			return action, "quic"
		}
	default:
		return "", ""
	}
}

// EffectiveGlobalFallback returns the parsed global `set relay_fallback` policy.
func (g GatewayConfig) EffectiveGlobalFallback() GatewayFallback {
	if strings.TrimSpace(g.RelayFallback) == "" {
		return GatewayFallback{}
	}
	fb, err := ParseGatewayFallback(g.RelayFallback)
	if err != nil {
		return GatewayFallback{}
	}
	return fb
}

// ResolveDefaultFallbackChain resolves the fallback chain for the global default profile
// for the given protocol ("tcp", "udp", "quic", or "" for primary).
func (g GatewayConfig) ResolveDefaultFallbackChain(proto string) FallbackChain {
	profile := g.EffectiveDefaultProfile()
	protoTarget, _ := resolveProfileProtoTarget(profile, proto, g.EffectiveQUICPolicy())
	return resolveFallbackChain(protoTarget, g.RelayAlias, g.RelayFallback, "", "", "")
}

// ResolveLocalFallbackChain resolves the fallback chain for local host traffic
// for the given protocol ("tcp", "udp", "quic", or "" for primary).
func (g GatewayConfig) ResolveLocalFallbackChain(proto string) FallbackChain {
	if !g.HasExplicitLocalProfile() {
		if !g.LocalEnabled {
			return FallbackChain{Strategy: FallbackStrategyOrder, Terminal: "direct"}
		}
		return g.ResolveDefaultFallbackChain(proto)
	}
	profile := g.EffectiveLocalProfile()
	protoTarget, _ := resolveProfileProtoTarget(profile, proto, g.EffectiveQUICPolicy())
	return resolveFallbackChain(protoTarget, g.LocalRelay, g.LocalFallback, "", g.RelayAlias, g.RelayFallback)
}

func (g GatewayConfig) parentInterfaceTarget(iface string) string {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return ""
	}
	if t := NormalizeGatewayTarget(g.ZoneDefaultRelays[iface]); t != "" {
		return t
	}
	for _, r := range g.Rules {
		if strings.TrimSpace(r.Interface) == iface && strings.TrimSpace(r.MAC) == "" && strings.TrimSpace(r.IP) == "" {
			if t := NormalizeGatewayTarget(r.Target); t != "" {
				return t
			}
		}
	}
	return ""
}

// ResolveZoneDefaultFallbackChain resolves the fallback chain for the given LAN interface's
// zone default for the given protocol ("tcp", "udp", "quic", or "" for primary).
func (g GatewayConfig) ResolveZoneDefaultFallbackChain(iface, proto string) FallbackChain {
	iface = strings.TrimSpace(iface)
	if iface != "" && g.HasExplicitZoneDefault(iface) {
		profile := g.EffectiveZoneDefaultProfile(iface)
		protoTarget, _ := resolveProfileProtoTarget(profile, proto, g.EffectiveQUICPolicy())
		return resolveFallbackChain(protoTarget, g.ZoneDefaultRelays[iface], g.ZoneDefaultFallbacks[iface], "", g.RelayAlias, g.RelayFallback)
	}
	if iface != "" {
		for _, r := range g.Rules {
			if strings.TrimSpace(r.Interface) == iface && strings.TrimSpace(r.MAC) == "" && strings.TrimSpace(r.IP) == "" {
				return g.ResolveRuleFallbackChain(r, proto)
			}
		}
	}
	return g.ResolveDefaultFallbackChain(proto)
}

// ResolveRuleFallbackChain resolves the fallback chain for a GatewayRule
// for the given protocol ("tcp", "udp", "quic", or "" for primary).
func (g GatewayConfig) ResolveRuleFallbackChain(rule GatewayRule, proto string) FallbackChain {
	profile := rule.EffectiveProfile()
	protoTarget, _ := resolveProfileProtoTarget(profile, proto, g.EffectiveQUICPolicy())
	parentTarget := ""
	// Only non-zone rules (those with MAC or IP) inherit from a parent zone/interface rule.
	if strings.TrimSpace(rule.Interface) != "" && (strings.TrimSpace(rule.MAC) != "" || strings.TrimSpace(rule.IP) != "") {
		parentTarget = g.parentInterfaceTarget(rule.Interface)
	}
	return resolveFallbackChain(protoTarget, rule.Target, rule.Fallback, parentTarget, g.RelayAlias, g.RelayFallback)
}

// ResolveFallbackChain resolves the fallback chain for a GatewayDomainRule.
// Domain rules do NOT participate in implicit hierarchical fallback (fail-closed by default).
func (r GatewayDomainRule) ResolveFallbackChain() FallbackChain {
	return resolveFallbackChain("", r.Target, r.Fallback, "", "", "")
}

// ResolveFallbackChain resolves the fallback chain for a GatewayDestRule.
// Dest rules do NOT participate in implicit hierarchical fallback (fail-closed by default).
func (r GatewayDestRule) ResolveFallbackChain() FallbackChain {
	return resolveFallbackChain("", r.Target, r.Fallback, "", "", "")
}

// GatewayTProxyBindingWithChains pairs a GatewayTProxyBinding with its resolved
// per-protocol fallback chains so Xray config generation and balancer specs can
// emit distinct balancers for profiles that share primary targets but differ in fallback.
type GatewayTProxyBindingWithChains struct {
	Binding            GatewayTProxyBinding
	TCPChain           FallbackChain
	UDPChain           FallbackChain
	QUICChain          FallbackChain
	DestOnlyNoFallback bool
	fullKey            string
}

func fallbackChainSig(c FallbackChain) string {
	return fmt.Sprintf("%s:%d:%s:%s", c.Strategy, c.OrderedLen, strings.Join(c.Candidates, ","), c.Terminal)
}

func fallbackSigHash(sig string) string {
	sum := sha256.Sum256([]byte(sig))
	return hex.EncodeToString(sum[:4])
}

func profileFullBindingKey(p GatewayRouteProfile, tcpC, udpC, quicC FallbackChain, failoverEnabled bool) (baseKey string, fbSig string, fullKey string) {
	baseKey = p.ProfileKey()
	if !failoverEnabled {
		return baseKey, "", baseKey
	}
	fbSig = fallbackChainSig(tcpC) + "|" + fallbackChainSig(udpC) + "|" + fallbackChainSig(quicC)
	return baseKey, fbSig, baseKey + "|" + fbSig
}

func resolveGatewayTProxyEntries(userCfg *UserConfig, basePort int) []GatewayTProxyBindingWithChains {
	if userCfg == nil {
		return nil
	}
	if basePort <= 0 {
		basePort = userCfg.Gateway.EffectiveTProxyPort()
	}
	gw := userCfg.Gateway
	globalQUIC := gw.EffectiveQUICPolicy()
	failoverEnabled := gw.EffectiveFailoverMode() != FailoverModeOff

	var entries []GatewayTProxyBindingWithChains
	seenFull := make(map[string]int)
	usedBaseKey := make(map[string]bool)

	addEntry := func(p GatewayRouteProfile, tcpC, udpC, quicC FallbackChain, destOnlyNoFallback bool) {
		if !p.NeedsTProxy(globalQUIC) {
			return
		}
		baseKey, fbSig, fullKey := profileFullBindingKey(p, tcpC, udpC, quicC, failoverEnabled)
		if existingIdx, ok := seenFull[fullKey]; ok {
			if !destOnlyNoFallback {
				entries[existingIdx].DestOnlyNoFallback = false
			}
			return
		}
		idx := len(entries)
		seenFull[fullKey] = idx
		key := baseKey
		if usedBaseKey[baseKey] {
			key = baseKey + "|fb:" + fallbackSigHash(fbSig)
		} else {
			usedBaseKey[baseKey] = true
		}
		entries = append(entries, GatewayTProxyBindingWithChains{
			Binding: GatewayTProxyBinding{
				Key:     key,
				Port:    basePort + idx,
				IsBase:  idx == 0,
				Profile: p,
			},
			TCPChain:           tcpC,
			UDPChain:           udpC,
			QUICChain:          quicC,
			DestOnlyNoFallback: destOnlyNoFallback,
			fullKey:            fullKey,
		})
	}

	addEntry(
		gw.EffectiveDefaultProfile(),
		gw.ResolveDefaultFallbackChain("tcp"),
		gw.ResolveDefaultFallbackChain("udp"),
		gw.ResolveDefaultFallbackChain("quic"),
		false,
	)
	if gw.LocalEnabled || gw.HasExplicitLocalProfile() {
		addEntry(
			gw.EffectiveLocalProfile(),
			gw.ResolveLocalFallbackChain("tcp"),
			gw.ResolveLocalFallbackChain("udp"),
			gw.ResolveLocalFallbackChain("quic"),
			false,
		)
	}
	for _, iface := range gw.sortedZoneDefaultInterfaces() {
		addEntry(
			gw.EffectiveZoneDefaultProfile(iface),
			gw.ResolveZoneDefaultFallbackChain(iface, "tcp"),
			gw.ResolveZoneDefaultFallbackChain(iface, "udp"),
			gw.ResolveZoneDefaultFallbackChain(iface, "quic"),
			false,
		)
	}
	for _, rule := range gw.Rules {
		addEntry(
			rule.EffectiveProfile(),
			gw.ResolveRuleFallbackChain(rule, "tcp"),
			gw.ResolveRuleFallbackChain(rule, "udp"),
			gw.ResolveRuleFallbackChain(rule, "quic"),
			false,
		)
	}
	for _, rule := range gw.DestRules {
		dc := rule.ResolveFallbackChain()
		addEntry(DestRuleProfile(rule), dc, dc, dc, strings.TrimSpace(rule.Fallback) == "")
	}
	return entries
}

// ResolveGatewayTProxyBindingsWithBase returns the deterministically ordered TProxy bindings
// along with their resolved per-protocol fallback chains.
func ResolveGatewayTProxyBindingsWithBase(userCfg *UserConfig, basePort int) []GatewayTProxyBindingWithChains {
	return resolveGatewayTProxyEntries(userCfg, basePort)
}

func lookupGatewayTProxyBindingKey(userCfg *UserConfig, p GatewayRouteProfile, tcpC, udpC, quicC FallbackChain) string {
	baseKey := p.ProfileKey()
	if userCfg == nil {
		return baseKey
	}
	failoverEnabled := userCfg.Gateway.EffectiveFailoverMode() != FailoverModeOff
	_, _, fullKey := profileFullBindingKey(p, tcpC, udpC, quicC, failoverEnabled)
	for _, e := range resolveGatewayTProxyEntries(userCfg, userCfg.Gateway.EffectiveTProxyPort()) {
		if e.fullKey == fullKey {
			return e.Binding.Key
		}
	}
	return baseKey
}

// GatewayTProxyBindingKeyForDefault returns the TProxy binding key for the global default profile.
func GatewayTProxyBindingKeyForDefault(userCfg *UserConfig) string {
	if userCfg == nil {
		return ""
	}
	gw := userCfg.Gateway
	return lookupGatewayTProxyBindingKey(userCfg, gw.EffectiveDefaultProfile(), gw.ResolveDefaultFallbackChain("tcp"), gw.ResolveDefaultFallbackChain("udp"), gw.ResolveDefaultFallbackChain("quic"))
}

// GatewayTProxyBindingKeyForLocal returns the TProxy binding key for the local host profile.
func GatewayTProxyBindingKeyForLocal(userCfg *UserConfig) string {
	if userCfg == nil {
		return ""
	}
	gw := userCfg.Gateway
	return lookupGatewayTProxyBindingKey(userCfg, gw.EffectiveLocalProfile(), gw.ResolveLocalFallbackChain("tcp"), gw.ResolveLocalFallbackChain("udp"), gw.ResolveLocalFallbackChain("quic"))
}

// GatewayTProxyBindingKeyForZone returns the TProxy binding key for the given LAN interface's zone default.
func GatewayTProxyBindingKeyForZone(userCfg *UserConfig, iface string) string {
	if userCfg == nil {
		return ""
	}
	gw := userCfg.Gateway
	return lookupGatewayTProxyBindingKey(userCfg, gw.EffectiveZoneDefaultProfile(iface), gw.ResolveZoneDefaultFallbackChain(iface, "tcp"), gw.ResolveZoneDefaultFallbackChain(iface, "udp"), gw.ResolveZoneDefaultFallbackChain(iface, "quic"))
}

// GatewayTProxyBindingKeyForRule returns the TProxy binding key for a GatewayRule.
func GatewayTProxyBindingKeyForRule(userCfg *UserConfig, rule GatewayRule) string {
	p := rule.EffectiveProfile()
	if userCfg == nil {
		return p.ProfileKey()
	}
	gw := userCfg.Gateway
	return lookupGatewayTProxyBindingKey(userCfg, p, gw.ResolveRuleFallbackChain(rule, "tcp"), gw.ResolveRuleFallbackChain(rule, "udp"), gw.ResolveRuleFallbackChain(rule, "quic"))
}

// GatewayTProxyBindingKeyForDestRule returns the TProxy binding key for a GatewayDestRule.
func GatewayTProxyBindingKeyForDestRule(userCfg *UserConfig, rule GatewayDestRule) string {
	p := DestRuleProfile(rule)
	if userCfg == nil {
		return p.ProfileKey()
	}
	dc := rule.ResolveFallbackChain()
	return lookupGatewayTProxyBindingKey(userCfg, p, dc, dc, dc)
}
