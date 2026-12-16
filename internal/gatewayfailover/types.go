package gatewayfailover

import (
	"strings"
	"time"
)

// State represents the runtime failover state of a gateway balancer.
type State string

const (
	// StateActive is the Normal state: traffic routes to PrimaryOutbound with zero background probes.
	StateActive State = "active"
	// StateConfirming means the failure threshold was reached and 1 active confirmation probe is running.
	StateConfirming State = "confirming"
	// StateFallback means Xray's RoutingService has hot-switched the balancer to a fallback candidate.
	StateFallback State = "fallback"
	// StateCooldown means Primary and all candidates failed; the balancer is on TerminalOutbound resting.
	StateCooldown State = "cooldown"
	// StateInactive is reported by CLI status when failover is configured but the runtime controller is not running.
	StateInactive State = "inactive"
)

const (
	StrategyOrder  = "order"
	StrategyRandom = "random"

	DefaultProbeURL               = "https://www.gstatic.com/generate_204"
	DefaultFailureThreshold       = 3
	DefaultFailureWindow          = 15 * time.Second
	DefaultProbeTimeout           = 5 * time.Second
	DefaultSwitchJitterMin        = 1 * time.Second
	DefaultSwitchJitterMax        = 5 * time.Second
	DefaultBackoffJitterFraction  = 0.15
	DefaultCooldownDuration       = 1 * time.Hour
	DefaultCooldownJitterFraction = 0.10
)

// DefaultBackoffIntervals defines the exponential recovery probe backoff schedule while in Fallback.
var DefaultBackoffIntervals = []time.Duration{
	1 * time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	10 * time.Minute,
}

// Spec describes a single gateway balancer managed by the passive failover controller.
//
// PrimaryAlias/PrimaryOutbound identify the primary relay. OverrideAlias/OverrideOutbound
// are retained as legacy compatibility aliases when Primary* are unset.
// Strategy is "order" (default) or "random".
// Candidates lists fallback relay aliases/outbounds after Primary (excluding terminal).
// TerminalTarget/TerminalOutbound specify "block"/"blocked" (fail-closed default) or "direct"/"direct".
type Spec struct {
	BalancerTag      string
	PrimaryAlias     string
	PrimaryOutbound  string
	Strategy         string
	Candidates       []string
	OrderedPrefixLen int
	TerminalTarget   string
	TerminalOutbound string
	Protocol         string

	// Legacy 2-level compatibility fields (used when Primary*/Candidates/Terminal* are unset).
	OverrideAlias    string
	OverrideOutbound string
	FallbackTarget   string
	FallbackOutbound string
}

// BalancerStatus is the persisted runtime status of a single balancer.
type BalancerStatus struct {
	BalancerTag      string    `json:"balancer_tag"`
	PrimaryAlias     string    `json:"primary_alias,omitempty"`
	PrimaryOutbound  string    `json:"primary_outbound,omitempty"`
	Strategy         string    `json:"strategy,omitempty"`
	Candidates       []string  `json:"candidates,omitempty"`
	OrderedPrefixLen int       `json:"ordered_prefix_len,omitempty"`
	TerminalTarget   string    `json:"terminal_target,omitempty"`
	TerminalOutbound string    `json:"terminal_outbound,omitempty"`
	OverrideAlias    string    `json:"override_alias"`
	OverrideOutbound string    `json:"override_outbound"`
	FallbackTarget   string    `json:"fallback_target"`
	FallbackOutbound string    `json:"fallback_outbound"`
	Protocol         string    `json:"protocol,omitempty"`
	State            State     `json:"state"`
	CurrentTarget    string    `json:"current_target"`
	CurrentOutbound  string    `json:"current_outbound"`
	Since            time.Time `json:"since,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	NextProbeAt      time.Time `json:"next_probe_at,omitempty"`
	CooldownUntil    time.Time `json:"cooldown_until,omitempty"`
	RecoveryAttempts int       `json:"recovery_attempts,omitempty"`
	Probing          bool      `json:"probing,omitempty"`
}

// Snapshot is the atomic runtime state persisted to failover.runtime.json for CLI inspection.
type Snapshot struct {
	PID       int              `json:"pid,omitempty"`
	Running   bool             `json:"running"`
	Mode      string           `json:"mode"`
	ProbeURL  string           `json:"probe_url,omitempty"`
	UpdatedAt time.Time        `json:"updated_at,omitempty"`
	Balancers []BalancerStatus `json:"balancers"`
}

func resolveTargetPair(target string) (alias string, outbound string) {
	t := strings.TrimSpace(target)
	switch strings.ToLower(t) {
	case "", "block", "blocked":
		return "block", "blocked"
	case "direct":
		return "direct", "direct"
	}
	if strings.HasPrefix(t, "outbound-") {
		return strings.TrimPrefix(t, "outbound-"), t
	}
	return t, "outbound-" + t
}

func normalizeSpec(sp Spec) Spec {
	primaryAlias := strings.TrimSpace(sp.PrimaryAlias)
	if primaryAlias == "" {
		primaryAlias = strings.TrimSpace(sp.OverrideAlias)
	}
	primaryOutbound := strings.TrimSpace(sp.PrimaryOutbound)
	if primaryOutbound == "" {
		primaryOutbound = strings.TrimSpace(sp.OverrideOutbound)
	}
	if primaryAlias != "" && primaryOutbound == "" {
		primaryAlias, primaryOutbound = resolveTargetPair(primaryAlias)
	} else if primaryOutbound != "" && primaryAlias == "" {
		primaryAlias, primaryOutbound = resolveTargetPair(primaryOutbound)
	}

	strategy := strings.ToLower(strings.TrimSpace(sp.Strategy))
	if strategy != StrategyRandom {
		strategy = StrategyOrder
	}

	termTarget := strings.TrimSpace(sp.TerminalTarget)
	termOutbound := strings.TrimSpace(sp.TerminalOutbound)
	if termOutbound == "" && termTarget != "" {
		termTarget, termOutbound = resolveTargetPair(termTarget)
	} else if termTarget == "" && termOutbound != "" {
		termTarget, termOutbound = resolveTargetPair(termOutbound)
	}

	var rawCandidates []string
	if len(sp.Candidates) > 0 {
		rawCandidates = sp.Candidates
	} else if termOutbound == "" && (strings.TrimSpace(sp.FallbackTarget) != "" || strings.TrimSpace(sp.FallbackOutbound) != "") {
		fbRaw := strings.TrimSpace(sp.FallbackOutbound)
		if fbRaw == "" {
			fbRaw = strings.TrimSpace(sp.FallbackTarget)
		}
		fbAlias, fbOut := resolveTargetPair(fbRaw)
		if fbOut == "blocked" || fbOut == "direct" {
			termTarget, termOutbound = fbAlias, fbOut
		} else {
			rawCandidates = []string{fbAlias}
		}
	}

	if termOutbound != "direct" {
		termTarget = "block"
		termOutbound = "blocked"
	} else {
		termTarget = "direct"
	}

	seen := make(map[string]bool, len(rawCandidates)+1)
	if primaryOutbound != "" {
		seen[primaryOutbound] = true
	}
	var candidates []string
	orderedPrefixLen := 0
	for i, raw := range rawCandidates {
		alias, out := resolveTargetPair(raw)
		if out == "blocked" || out == "direct" || seen[out] {
			continue
		}
		seen[out] = true
		candidates = append(candidates, alias)
		if i < sp.OrderedPrefixLen {
			orderedPrefixLen++
		}
	}
	if strategy != StrategyRandom {
		orderedPrefixLen = len(candidates)
	}

	sp.PrimaryAlias = primaryAlias
	sp.PrimaryOutbound = primaryOutbound
	sp.OverrideAlias = primaryAlias
	sp.OverrideOutbound = primaryOutbound
	sp.Strategy = strategy
	sp.Candidates = candidates
	sp.OrderedPrefixLen = orderedPrefixLen
	sp.TerminalTarget = termTarget
	sp.TerminalOutbound = termOutbound

	if len(candidates) > 0 {
		sp.FallbackTarget = candidates[0]
		_, sp.FallbackOutbound = resolveTargetPair(candidates[0])
	} else {
		sp.FallbackTarget = termTarget
		sp.FallbackOutbound = termOutbound
	}
	return sp
}
