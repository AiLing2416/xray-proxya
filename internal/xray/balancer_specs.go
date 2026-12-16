package xray

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"xray-proxya/internal/config"
)

// GatewayBalancerSpec describes a single gateway fallback/split/QUIC override
// balancer emitted into Xray's routing.balancers and managed by passive failover.
type GatewayBalancerSpec struct {
	BalancerTag      string   // deterministic, deduplicated tag
	PrimaryAlias     string   // e.g. "hy2-relay"
	PrimaryOutbound  string   // e.g. "outbound-hy2-relay"
	Strategy         string   // "order" or "random"
	Candidates       []string // enabled fallback relay aliases after Primary (excluding terminal)
	OrderedPrefixLen int      // leading entries of Candidates tried in strict order before Strategy applies
	TerminalTarget   string   // "block" or "direct"
	TerminalOutbound string   // "blocked" or "direct"
	Protocol         string   // "tcp", "udp", or "quic" (or comma-joined if shared)

	// Legacy 2-level compatibility fields.
	OverrideAlias    string // same as PrimaryAlias
	OverrideOutbound string // same as PrimaryOutbound
	FallbackTarget   string // first candidate if any, else TerminalTarget
	FallbackOutbound string // "outbound-<first>" if any, else TerminalOutbound
}

type gatewayBalancerRegistry struct {
	userCfg          *config.UserConfig
	balancerByKey    map[string]int
	usedBalancerTags map[string]bool
	specs            []GatewayBalancerSpec
	protocols        []map[string]bool
}

func newGatewayBalancerRegistry(userCfg *config.UserConfig) *gatewayBalancerRegistry {
	return &gatewayBalancerRegistry{
		userCfg:          userCfg,
		balancerByKey:    make(map[string]int),
		usedBalancerTags: make(map[string]bool),
	}
}

func addProtocolTokens(dst map[string]bool, proto string) {
	for _, p := range strings.Split(proto, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			dst[p] = true
		}
	}
}

func computeBalancerSpecKey(userCfg *config.UserConfig, primary string, chain config.FallbackChain) (
	normPrimary string,
	strategy string,
	enabledCands []string,
	orderedPrefixLen int,
	termTarget string,
	termOutbound string,
	specKey string,
	ok bool,
) {
	normPrimary = config.NormalizeGatewayTarget(primary)
	if !isEnabledCustomOutbound(userCfg, normPrimary) {
		return "", "", nil, 0, "", "", "", false
	}

	after := chain
	if len(after.Candidates) > 0 && after.Candidates[0] == normPrimary {
		after = after.AfterPrimary()
	}

	seen := map[string]bool{normPrimary: true}
	for i, c := range after.Candidates {
		c = config.NormalizeGatewayTarget(c)
		if c == "" || seen[c] || !isEnabledCustomOutbound(userCfg, c) {
			continue
		}
		seen[c] = true
		enabledCands = append(enabledCands, c)
		if i < after.OrderedLen {
			orderedPrefixLen++
		}
	}

	strategy = strings.ToLower(strings.TrimSpace(after.Strategy))
	if strategy != config.FallbackStrategyRandom {
		strategy = config.FallbackStrategyOrder
		orderedPrefixLen = len(enabledCands)
	}

	termTarget = "block"
	termOutbound = "blocked"
	if strings.EqualFold(strings.TrimSpace(after.Terminal), "direct") {
		termTarget = "direct"
		termOutbound = "direct"
	}

	orderedPrefix := enabledCands[:orderedPrefixLen]
	pool := enabledCands[orderedPrefixLen:]
	specKey = fmt.Sprintf("%s|%s|%s|%s|%s",
		normPrimary, strategy, strings.Join(orderedPrefix, ","), strings.Join(pool, ","), termOutbound)
	return normPrimary, strategy, enabledCands, orderedPrefixLen, termTarget, termOutbound, specKey, true
}

func (r *gatewayBalancerRegistry) ensureFromChain(primary string, chain config.FallbackChain, proto string) (string, bool) {
	normPrimary, strategy, enabledCands, orderedPrefixLen, termTarget, termOutbound, specKey, ok := computeBalancerSpecKey(r.userCfg, primary, chain)
	if !ok {
		return "", false
	}

	if idx, ok := r.balancerByKey[specKey]; ok {
		addProtocolTokens(r.protocols[idx], proto)
		return r.specs[idx].BalancerTag, true
	}

	var baseTag string
	switch {
	case len(enabledCands) == 0:
		baseTag = "balancer-" + sanitizeTagComponent(normPrimary) + "-fallback-" + sanitizeTagComponent(termOutbound)
	case len(enabledCands) == 1 && strategy == config.FallbackStrategyOrder && termOutbound == "blocked":
		baseTag = "balancer-" + sanitizeTagComponent(normPrimary) + "-fallback-" + sanitizeTagComponent(enabledCands[0])
	default:
		sum := sha256.Sum256([]byte(specKey))
		baseTag = "balancer-" + sanitizeTagComponent(normPrimary) + "-fallback-" + sanitizeTagComponent(enabledCands[0]) + "-" + hex.EncodeToString(sum[:3])
	}

	tag := baseTag
	for n := 2; r.usedBalancerTags[tag]; n++ {
		tag = fmt.Sprintf("%s-%d", baseTag, n)
	}
	r.usedBalancerTags[tag] = true
	idx := len(r.specs)
	r.balancerByKey[specKey] = idx

	protos := make(map[string]bool)
	addProtocolTokens(protos, proto)
	r.protocols = append(r.protocols, protos)

	fbTarget := termTarget
	fbOutbound := termOutbound
	if len(enabledCands) > 0 {
		fbTarget = enabledCands[0]
		fbOutbound = "outbound-" + enabledCands[0]
	}

	r.specs = append(r.specs, GatewayBalancerSpec{
		BalancerTag:      tag,
		PrimaryAlias:     normPrimary,
		PrimaryOutbound:  "outbound-" + normPrimary,
		Strategy:         strategy,
		Candidates:       enabledCands,
		OrderedPrefixLen: orderedPrefixLen,
		TerminalTarget:   termTarget,
		TerminalOutbound: termOutbound,
		OverrideAlias:    normPrimary,
		OverrideOutbound: "outbound-" + normPrimary,
		FallbackTarget:   fbTarget,
		FallbackOutbound: fbOutbound,
	})
	return tag, true
}

func formatBalancerProtocols(protos map[string]bool) string {
	var ordered []string
	for _, p := range []string{"tcp", "udp", "quic"} {
		if protos[p] {
			ordered = append(ordered, p)
		}
	}
	return strings.Join(ordered, ",")
}

func (r *gatewayBalancerRegistry) Specs() []GatewayBalancerSpec {
	if len(r.specs) == 0 {
		return nil
	}
	out := make([]GatewayBalancerSpec, len(r.specs))
	for i, spec := range r.specs {
		spec.Protocol = formatBalancerProtocols(r.protocols[i])
		out[i] = spec
	}
	return out
}

func (r *gatewayBalancerRegistry) XrayBalancers() []interface{} {
	if len(r.specs) == 0 {
		return nil
	}
	balancers := make([]interface{}, 0, len(r.specs))
	for _, spec := range r.specs {
		// Omit fallbackTag: Xray requires an observatory block whenever fallbackTag is set.
		// Keeping single-selector balancers with distinct (primary, strategy, ordered_prefix, pool, terminal)
		// tags keeps zero background probes while enabling passive failover via gRPC OverrideBalancerTarget.
		balancers = append(balancers, map[string]interface{}{
			"tag":      spec.BalancerTag,
			"selector": []string{spec.PrimaryOutbound},
		})
	}
	return balancers
}

type activeGatewayRouteSpec struct {
	profile            config.GatewayRouteProfile
	tcpChain           config.FallbackChain
	udpChain           config.FallbackChain
	quicChain          config.FallbackChain
	destOnlyNoFallback bool
}

func collectActiveGatewayRouteSpecs(userCfg *config.UserConfig, disableGatewayTun bool) []activeGatewayRouteSpec {
	if userCfg == nil || userCfg.Role != config.RoleGateway || disableGatewayTun {
		return nil
	}
	gatewayState := userCfg.Gateway.State
	if gatewayState == "" {
		gatewayState = "proxy"
	}
	gatewayTunEnabled := gatewayState == "proxy" && (userCfg.Gateway.LocalEnabled || userCfg.Gateway.LANEnabled)
	gatewayTProxyEnabled := gatewayTunEnabled && userCfg.Gateway.EffectiveMode() == "tproxy"
	gatewayTUNActive := userCfg.Gateway.EffectiveTUNEnabled()
	quicPolicy := userCfg.Gateway.EffectiveQUICPolicy()

	var routes []activeGatewayRouteSpec
	if gatewayTProxyEnabled {
		for _, bc := range config.ResolveGatewayTProxyBindingsWithBase(userCfg, userCfg.Gateway.EffectiveTProxyPort()) {
			routes = append(routes, activeGatewayRouteSpec{
				profile:            bc.Binding.Profile,
				tcpChain:           bc.TCPChain,
				udpChain:           bc.UDPChain,
				quicChain:          bc.QUICChain,
				destOnlyNoFallback: bc.DestOnlyNoFallback,
			})
		}
	}
	if gatewayTUNActive {
		tunProfile := userCfg.Gateway.EffectiveDefaultProfile()
		if tunProfile.UsesRelay() || tunProfile.NeedsTProxy(quicPolicy) || tunProfile.IsSplit() || tunProfile.IsPureBlock() {
			routes = append(routes, activeGatewayRouteSpec{
				profile:   tunProfile,
				tcpChain:  userCfg.Gateway.ResolveDefaultFallbackChain("tcp"),
				udpChain:  userCfg.Gateway.ResolveDefaultFallbackChain("udp"),
				quicChain: userCfg.Gateway.ResolveDefaultFallbackChain("quic"),
			})
		}
	}
	return routes
}

// GatewayBalancerSpecs returns the deduplicated list of gateway failover
// balancers emitted by GenerateXrayJSON for userCfg, in deterministic
// order with identical balancer tags and fail-closed fallback resolution.
func GatewayBalancerSpecs(userCfg *config.UserConfig) []GatewayBalancerSpec {
	reg := buildGatewayBalancerRegistry(userCfg)
	if reg == nil {
		return nil
	}
	return reg.Specs()
}

// GatewayBalancerTagLookup returns a function that resolves the deterministic
// balancer tag assigned by GatewayBalancerSpecs for (primary, chain) in userCfg.
func GatewayBalancerTagLookup(userCfg *config.UserConfig) func(primary string, chain config.FallbackChain) string {
	reg := buildGatewayBalancerRegistry(userCfg)
	if reg == nil {
		return func(string, config.FallbackChain) string { return "" }
	}
	return func(primary string, chain config.FallbackChain) string {
		_, _, _, _, _, _, specKey, ok := computeBalancerSpecKey(userCfg, primary, chain)
		if !ok {
			return ""
		}
		if idx, exists := reg.balancerByKey[specKey]; exists {
			return reg.specs[idx].BalancerTag
		}
		return ""
	}
}

func buildGatewayBalancerRegistry(userCfg *config.UserConfig) *gatewayBalancerRegistry {
	if userCfg == nil || userCfg.Role != config.RoleGateway {
		return nil
	}
	if userCfg.Gateway.EffectiveFailoverMode() == config.FailoverModeOff {
		return nil
	}
	gatewayState := userCfg.Gateway.State
	if gatewayState == "" {
		gatewayState = "proxy"
	}
	if gatewayState != "proxy" || (!userCfg.Gateway.LocalEnabled && !userCfg.Gateway.LANEnabled) {
		return nil
	}

	routes := collectActiveGatewayRouteSpecs(userCfg, false)
	quicPolicy := userCfg.Gateway.EffectiveQUICPolicy()
	reg := newGatewayBalancerRegistry(userCfg)

	// 1. Port 53 DNS atomic follow on active TCP paths (when dns_mode != off) + dns-internal.
	if userCfg.Gateway.EffectiveDNSMode() != config.DNSModeOff {
		for _, r := range routes {
			if r.destOnlyNoFallback {
				continue
			}
			if isEnabledCustomOutbound(userCfg, r.profile.TCP) {
				reg.ensureFromChain(r.profile.TCP, r.tcpChain, "tcp")
			}
		}
	}
	if selectedAlias := resolveSelectedDNSAlias(userCfg); isEnabledCustomOutbound(userCfg, selectedAlias) {
		dnsChain := resolveDNSInternalFallbackChain(userCfg, selectedAlias, routes)
		reg.ensureFromChain(selectedAlias, dnsChain, "tcp")
	}

	// 2. Dest rules with explicit fallback=.
	for _, dr := range userCfg.Gateway.DestRules {
		if strings.TrimSpace(dr.Fallback) == "" {
			continue
		}
		if norm, err := config.ValidateGatewayDestRule(dr); err == nil && isEnabledCustomOutbound(userCfg, norm.Target) {
			reg.ensureFromChain(norm.Target, norm.ResolveFallbackChain(), norm.Proto)
		}
	}

	// 3. Source route profiles (QUIC, TCP, UDP).
	for _, r := range routes {
		if r.destOnlyNoFallback {
			continue
		}
		p := r.profile
		if p.NeedsQUICSniffing(quicPolicy) {
			action := p.EffectiveQUICAction(quicPolicy)
			switch action {
			case "", config.QUICPolicyUDP, config.QUICPolicyBlock, config.QUICPolicyDirect:
			case config.QUICPolicyTCP:
				if isEnabledCustomOutbound(userCfg, p.TCP) {
					reg.ensureFromChain(p.TCP, r.tcpChain, "quic")
				}
			default:
				if isEnabledCustomOutbound(userCfg, action) {
					reg.ensureFromChain(action, r.quicChain, "quic")
				}
			}
		}
		if p.IsSplit() {
			if isEnabledCustomOutbound(userCfg, p.TCP) {
				reg.ensureFromChain(p.TCP, r.tcpChain, "tcp")
			}
			if isEnabledCustomOutbound(userCfg, p.UDP) {
				reg.ensureFromChain(p.UDP, r.udpChain, "udp")
			}
		} else {
			if isEnabledCustomOutbound(userCfg, p.TCP) {
				reg.ensureFromChain(p.TCP, r.tcpChain, "")
			}
		}
	}

	// 4. Domain rules with explicit fallback=.
	for _, dr := range userCfg.Gateway.DomainRules {
		if strings.TrimSpace(dr.Fallback) == "" {
			continue
		}
		if norm, err := config.ValidateGatewayDomainRule(dr); err == nil && isEnabledCustomOutbound(userCfg, norm.Target) {
			reg.ensureFromChain(norm.Target, norm.ResolveFallbackChain(), "")
		}
	}

	return reg
}

func resolveSelectedDNSAlias(userCfg *config.UserConfig) string {
	if userCfg == nil || userCfg.Role != config.RoleGateway {
		return ""
	}
	defaultProfile := userCfg.Gateway.EffectiveDefaultProfile()
	if isEnabledCustomOutbound(userCfg, defaultProfile.TCP) {
		return defaultProfile.TCP
	}
	for _, b := range config.GatewayTProxyBindings(userCfg) {
		if isEnabledCustomOutbound(userCfg, b.Profile.TCP) {
			return b.Profile.TCP
		}
	}
	if isProxyOutboundAlias(defaultProfile.TCP) && findOutboundByAlias(userCfg, defaultProfile.TCP) == nil {
		return defaultProfile.TCP
	}
	return ""
}

func resolveDNSInternalFallbackChain(userCfg *config.UserConfig, selectedAlias string, routes []activeGatewayRouteSpec) config.FallbackChain {
	if userCfg.Gateway.EffectiveDefaultProfile().TCP == selectedAlias {
		return userCfg.Gateway.ResolveDefaultFallbackChain("tcp")
	}
	for _, r := range routes {
		if !r.destOnlyNoFallback && r.profile.TCP == selectedAlias {
			return r.tcpChain
		}
	}
	return userCfg.Gateway.ResolveDefaultFallbackChain("tcp")
}
