package gatewayfailover

import (
	"time"
)

// State represents the runtime failover state of a gateway balancer.
type State string

const (
	// StateActive is the Normal state: traffic routes to OverrideOutbound with zero background probes.
	StateActive State = "active"
	// StateConfirming means the failure threshold was reached and 1 active confirmation probe is running.
	StateConfirming State = "confirming"
	// StateFallback means Xray's RoutingService has hot-switched the balancer to FallbackOutbound.
	StateFallback State = "fallback"
	// StateInactive is reported by CLI status when failover is configured but the runtime controller is not running.
	StateInactive State = "inactive"
)

const (
	DefaultProbeURL         = "https://www.gstatic.com/generate_204"
	DefaultFailureThreshold = 3
	DefaultFailureWindow    = 15 * time.Second
	DefaultProbeTimeout     = 5 * time.Second
)

// DefaultBackoffIntervals defines the exponential recovery probe backoff schedule while in Fallback.
var DefaultBackoffIntervals = []time.Duration{
	1 * time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	10 * time.Minute,
}

// Spec describes a single gateway balancer managed by the passive failover controller.
type Spec struct {
	BalancerTag      string
	OverrideAlias    string
	OverrideOutbound string
	FallbackTarget   string
	FallbackOutbound string
	Protocol         string
}

// BalancerStatus is the persisted runtime status of a single balancer.
type BalancerStatus struct {
	BalancerTag      string    `json:"balancer_tag"`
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
