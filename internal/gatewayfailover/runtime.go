package gatewayfailover

import (
	"fmt"
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"
)

// FromXraySpecs converts xray.GatewayBalancerSpec values into normalized gatewayfailover Specs.
func FromXraySpecs(in []xray.GatewayBalancerSpec) []Spec {
	if len(in) == 0 {
		return nil
	}
	out := make([]Spec, 0, len(in))
	for _, s := range in {
		out = append(out, normalizeSpec(Spec{
			BalancerTag:      s.BalancerTag,
			PrimaryAlias:     s.PrimaryAlias,
			PrimaryOutbound:  s.PrimaryOutbound,
			Strategy:         s.Strategy,
			Candidates:       append([]string(nil), s.Candidates...),
			OrderedPrefixLen: s.OrderedPrefixLen,
			TerminalTarget:   s.TerminalTarget,
			TerminalOutbound: s.TerminalOutbound,
			OverrideAlias:    s.OverrideAlias,
			OverrideOutbound: s.OverrideOutbound,
			FallbackTarget:   s.FallbackTarget,
			FallbackOutbound: s.FallbackOutbound,
			Protocol:         s.Protocol,
		}))
	}
	return out
}

// ShouldActivate reports whether the passive failover controller should run for userCfg,
// returning the resolved balancer specs when active.
func ShouldActivate(userCfg *config.UserConfig) ([]Spec, bool) {
	if userCfg == nil || userCfg.Role != config.RoleGateway {
		return nil, false
	}
	state := userCfg.Gateway.State
	if state == "" {
		state = "proxy"
	}
	if state != "proxy" {
		return nil, false
	}
	if userCfg.Gateway.EffectiveFailoverMode() != config.FailoverModePassive {
		return nil, false
	}
	specs := FromXraySpecs(xray.GatewayBalancerSpecs(userCfg))
	if len(specs) == 0 {
		return nil, false
	}
	return specs, true
}

// NewRuntimeController builds a production passive failover Controller wired to Xray's
// local RoutingService/StatsService API and relaytest prober. Returns nil when failover
// is disabled (`set failover off`), not a gateway, or no balancers are configured.
func NewRuntimeController(userCfg *config.UserConfig, apiPort int, logger func(string)) *Controller {
	specs, ok := ShouldActivate(userCfg)
	if !ok {
		return nil
	}
	return NewController(Options{
		Mode:        userCfg.Gateway.EffectiveFailoverMode(),
		ProbeURL:    userCfg.Gateway.EffectiveFailoverProbeURL(),
		Specs:       specs,
		Prober:      &RelayTestProber{UserConfig: userCfg},
		BalancerAPI: &XrayCLIBalancerAPI{APIPort: apiPort},
		Stats:       &XrayStatsQuerier{APIPort: apiPort},
		StatePath:   DefaultStatePath(),
		Logger:      logger,
	})
}

// BuildStatusForConfig returns the live failover runtime snapshot if present, or an inactive
// snapshot derived from userCfg when balancers are configured while the controller is not running.
// Returns nil when no balancers are configured and no live snapshot exists.
func BuildStatusForConfig(userCfg *config.UserConfig, statePath string) *Snapshot {
	if live, ok := ReadLiveSnapshot(statePath); ok && live != nil {
		if len(live.Balancers) > 0 {
			return live
		}
	}
	if userCfg == nil || userCfg.Role != config.RoleGateway {
		return nil
	}
	specs := FromXraySpecs(xray.GatewayBalancerSpecs(userCfg))
	if len(specs) == 0 {
		return nil
	}
	statuses := make([]BalancerStatus, 0, len(specs))
	for _, sp := range specs {
		sp = normalizeSpec(sp)
		statuses = append(statuses, BalancerStatus{
			BalancerTag:      sp.BalancerTag,
			PrimaryAlias:     sp.PrimaryAlias,
			PrimaryOutbound:  sp.PrimaryOutbound,
			Strategy:         sp.Strategy,
			Candidates:       append([]string(nil), sp.Candidates...),
			OrderedPrefixLen: sp.OrderedPrefixLen,
			TerminalTarget:   sp.TerminalTarget,
			TerminalOutbound: sp.TerminalOutbound,
			OverrideAlias:    sp.OverrideAlias,
			OverrideOutbound: sp.OverrideOutbound,
			FallbackTarget:   sp.FallbackTarget,
			FallbackOutbound: sp.FallbackOutbound,
			Protocol:         sp.Protocol,
			State:            StateInactive,
			CurrentTarget:    sp.PrimaryAlias,
			CurrentOutbound:  sp.PrimaryOutbound,
		})
	}
	return &Snapshot{
		Running:   false,
		Mode:      userCfg.Gateway.EffectiveFailoverMode(),
		ProbeURL:  userCfg.Gateway.EffectiveFailoverProbeURL(),
		Balancers: statuses,
	}
}

// DescribeBalancerSummary formats a compact single-line summary for logs or diagnostics.
func DescribeBalancerSummary(b BalancerStatus) string {
	switch b.State {
	case StateFallback:
		if b.Reason != "" {
			return fmt.Sprintf("fallback -> %s (%s)", b.CurrentTarget, b.Reason)
		}
		return fmt.Sprintf("fallback -> %s", b.CurrentTarget)
	case StateCooldown:
		if b.Reason != "" {
			return fmt.Sprintf("cooldown -> %s (%s)", b.CurrentTarget, b.Reason)
		}
		return fmt.Sprintf("cooldown -> %s", b.CurrentTarget)
	case StateConfirming:
		return fmt.Sprintf("confirming (%s)", b.CurrentTarget)
	case StateInactive:
		return "inactive"
	default:
		return fmt.Sprintf("active (%s)", b.CurrentTarget)
	}
}
