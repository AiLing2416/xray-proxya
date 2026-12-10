package xray

import (
	"fmt"
	"strings"
	"xray-proxya/internal/config"
)

// GatewayBalancerSpec describes a single gateway split/QUIC override balancer
// emitted into Xray's routing.balancers and managed by passive failover.
type GatewayBalancerSpec struct {
	BalancerTag      string // e.g. "balancer-hy2-relay-fallback-vless-relay"
	OverrideAlias    string // e.g. "hy2-relay"
	OverrideOutbound string // e.g. "outbound-hy2-relay"
	FallbackTarget   string // "direct", "block", or active relay alias
	FallbackOutbound string // "direct", "blocked", or "outbound-<primary>"
	Protocol         string // "tcp", "udp", or "quic" (or comma-joined if shared)
}

type gatewayBalancerRegistry struct {
	userCfg          *config.UserConfig
	balancerByPair   map[string]int
	usedBalancerTags map[string]bool
	specs            []GatewayBalancerSpec
	protocols        []map[string]bool
}

func newGatewayBalancerRegistry(userCfg *config.UserConfig) *gatewayBalancerRegistry {
	return &gatewayBalancerRegistry{
		userCfg:          userCfg,
		balancerByPair:   make(map[string]int),
		usedBalancerTags: make(map[string]bool),
	}
}

func resolveGatewayFallback(userCfg *config.UserConfig, primary string) (fallbackTarget string, fallbackOutbound string) {
	primary = config.NormalizeGatewayTarget(primary)
	switch {
	case primary == "direct":
		return "direct", "direct"
	case primary == "block" || primary == "":
		return "block", "blocked"
	case isEnabledCustomOutbound(userCfg, primary):
		return primary, "outbound-" + primary
	default:
		// Fail-closed: inactive or missing primary relay falls back to blocked, never direct.
		return "block", "blocked"
	}
}

func (r *gatewayBalancerRegistry) ensure(overrideAlias string, primary string, proto string) string {
	fallbackTarget, fallbackOutbound := resolveGatewayFallback(r.userCfg, primary)
	pairKey := overrideAlias + "|" + fallbackOutbound
	if idx, ok := r.balancerByPair[pairKey]; ok {
		if proto != "" {
			r.protocols[idx][proto] = true
		}
		return r.specs[idx].BalancerTag
	}
	fallbackSuffix := fallbackOutbound
	if strings.HasPrefix(fallbackOutbound, "outbound-") {
		fallbackSuffix = strings.TrimPrefix(fallbackOutbound, "outbound-")
	}
	baseTag := "balancer-" + sanitizeTagComponent(overrideAlias) + "-fallback-" + sanitizeTagComponent(fallbackSuffix)
	tag := baseTag
	for n := 2; r.usedBalancerTags[tag]; n++ {
		tag = fmt.Sprintf("%s-%d", baseTag, n)
	}
	r.usedBalancerTags[tag] = true
	idx := len(r.specs)
	r.balancerByPair[pairKey] = idx
	protos := make(map[string]bool)
	if proto != "" {
		protos[proto] = true
	}
	r.protocols = append(r.protocols, protos)
	r.specs = append(r.specs, GatewayBalancerSpec{
		BalancerTag:      tag,
		OverrideAlias:    overrideAlias,
		OverrideOutbound: "outbound-" + overrideAlias,
		FallbackTarget:   fallbackTarget,
		FallbackOutbound: fallbackOutbound,
	})
	return tag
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
		// Keeping single-selector balancers with distinct (override, fallback) tags keeps
		// zero background probes while enabling passive failover via gRPC OverrideBalancerTarget.
		balancers = append(balancers, map[string]interface{}{
			"tag":      spec.BalancerTag,
			"selector": []string{spec.OverrideOutbound},
		})
	}
	return balancers
}

func collectActiveGatewayProfiles(userCfg *config.UserConfig, disableGatewayTun bool) []config.GatewayRouteProfile {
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

	var profiles []config.GatewayRouteProfile
	if gatewayTProxyEnabled {
		for _, b := range config.GatewayTProxyBindings(userCfg) {
			profiles = append(profiles, b.Profile)
		}
	}
	if gatewayTUNActive {
		tunProfile := userCfg.Gateway.EffectiveDefaultProfile()
		if tunProfile.NeedsTProxy(quicPolicy) || tunProfile.IsSplit() || tunProfile.IsPureBlock() {
			profiles = append(profiles, tunProfile)
		}
	}
	return profiles
}

// GatewayBalancerSpecs returns the deduplicated list of gateway split/QUIC
// override balancers emitted by GenerateXrayJSON for userCfg, in deterministic
// order with identical balancer tags and fail-closed fallback resolution.
func GatewayBalancerSpecs(userCfg *config.UserConfig) []GatewayBalancerSpec {
	profiles := collectActiveGatewayProfiles(userCfg, false)
	if len(profiles) == 0 {
		return nil
	}
	quicPolicy := userCfg.Gateway.EffectiveQUICPolicy()
	reg := newGatewayBalancerRegistry(userCfg)
	for _, p := range profiles {
		if !p.IsSplit() && !p.NeedsQUICSniffing(quicPolicy) {
			continue
		}
		if p.NeedsQUICSniffing(quicPolicy) {
			action := p.EffectiveQUICAction(quicPolicy)
			switch action {
			case "", config.QUICPolicyUDP, config.QUICPolicyBlock, config.QUICPolicyDirect:
			case config.QUICPolicyTCP:
				if p.IsSplit() && p.TCP != p.Primary && isEnabledCustomOutbound(userCfg, p.TCP) {
					reg.ensure(p.TCP, p.Primary, "quic")
				}
			default:
				if action != p.Primary && isEnabledCustomOutbound(userCfg, action) {
					reg.ensure(action, p.Primary, "quic")
				}
			}
		}
		if p.IsSplit() {
			if p.TCP != p.Primary && isEnabledCustomOutbound(userCfg, p.TCP) {
				reg.ensure(p.TCP, p.Primary, "tcp")
			}
			if p.UDP != p.Primary && isEnabledCustomOutbound(userCfg, p.UDP) {
				reg.ensure(p.UDP, p.Primary, "udp")
			}
		}
	}
	return reg.Specs()
}
