package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseGatewayFallback(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		want     GatewayFallback
		wantStr  string
		wantErr  bool
	}{
		{
			name:    "default_random_implicit",
			input:   "r1,r2",
			want:    GatewayFallback{Strategy: FallbackStrategyRandom, Candidates: []string{"r1", "r2"}, Terminal: "block"},
			wantStr: "r1,r2",
		},
		{
			name:    "explicit_random",
			input:   "random:r1,r2",
			want:    GatewayFallback{Strategy: FallbackStrategyRandom, Candidates: []string{"r1", "r2"}, Terminal: "block"},
			wantStr: "r1,r2",
		},
		{
			name:    "explicit_order_with_spaces_and_direct",
			input:   "order:r1, r2, DIRECT",
			want:    GatewayFallback{Strategy: FallbackStrategyOrder, Candidates: []string{"r1", "r2"}, Terminal: "direct"},
			wantStr: "order:r1,r2,direct",
		},
		{
			name:    "single_block",
			input:   "BLOCK",
			want:    GatewayFallback{Strategy: FallbackStrategyRandom, Terminal: "block"},
			wantStr: "block",
		},
		{
			name:    "single_direct",
			input:   "direct",
			want:    GatewayFallback{Strategy: FallbackStrategyRandom, Terminal: "direct"},
			wantStr: "direct",
		},
		{
			name:    "dedup_candidates_preserve_case",
			input:   "order:US-Relay,JP-Relay,US-Relay,block",
			want:    GatewayFallback{Strategy: FallbackStrategyOrder, Candidates: []string{"US-Relay", "JP-Relay"}, Terminal: "block"},
			wantStr: "order:US-Relay,JP-Relay",
		},
		{name: "empty", input: "   ", wantErr: true},
		{name: "unknown_strategy", input: "roundrobin:r1,r2", wantErr: true},
		{name: "missing_list_after_prefix", input: "order:", wantErr: true},
		{name: "block_before_end", input: "block,r1", wantErr: true},
		{name: "direct_before_end", input: "r1,direct,r2", wantErr: true},
		{name: "empty_element", input: "r1,,r2", wantErr: true},
		{name: "trailing_comma", input: "r1,", wantErr: true},
		{name: "leading_comma", input: ",r1", wantErr: true},
		{name: "space_inside_target", input: "r1 r2", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseGatewayFallback(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseGatewayFallback(%q) expected error, got %+v", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseGatewayFallback(%q) unexpected error: %v", tc.input, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseGatewayFallback(%q) = %+v, want %+v", tc.input, got, tc.want)
			}
			if s := got.String(); s != tc.wantStr {
				t.Fatalf("GatewayFallback.String() = %q, want %q", s, tc.wantStr)
			}
		})
	}
}

func TestResolveRuleFallbackChain_ImplicitHierarchy(t *testing.T) {
	t.Run("proto_override_truncates_at_rule_block", func(t *testing.T) {
		gw := GatewayConfig{
			RelayAlias:        "jp-relay",
			ZoneDefaultRelays: map[string]string{"eth1": "sg-relay"},
		}
		rule := GatewayRule{
			MAC:       "52:54:00:00:00:01",
			Interface: "eth1",
			Target:    "block",
			TCPTarget: "us-relay",
			UDPTarget: "us-relay",
		}
		for _, proto := range []string{"tcp", "udp"} {
			got := gw.ResolveRuleFallbackChain(rule, proto)
			want := FallbackChain{
				Strategy:   FallbackStrategyOrder,
				Candidates: []string{"us-relay"},
				OrderedLen: 1,
				Terminal:   "block",
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("proto=%s: got %+v, want %+v", proto, got, want)
			}
		}
	})

	t.Run("proto_override_truncates_at_rule_direct", func(t *testing.T) {
		gw := GatewayConfig{
			RelayAlias: "jp-relay",
		}
		rule := GatewayRule{
			MAC:       "52:54:00:00:00:01",
			Target:    "direct",
			TCPTarget: "us-relay",
		}
		got := gw.ResolveRuleFallbackChain(rule, "tcp")
		want := FallbackChain{
			Strategy:   FallbackStrategyOrder,
			Candidates: []string{"us-relay"},
			OrderedLen: 1,
			Terminal:   "direct",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		gotUDP := gw.ResolveRuleFallbackChain(rule, "udp")
		if gotUDP.Terminal != "direct" || len(gotUDP.Candidates) != 0 {
			t.Fatalf("expected direct terminal with no candidates for udp, got %+v", gotUDP)
		}
	})

	t.Run("zone_block_truncates_device_inheritance", func(t *testing.T) {
		gw := GatewayConfig{
			RelayAlias: "jp-relay",
			Rules: []GatewayRule{
				{Interface: "eth1", Target: "block"},
			},
		}
		devRule := GatewayRule{
			MAC:       "52:54:00:00:00:01",
			Interface: "eth1",
			Target:    "us-relay",
		}
		got := gw.ResolveRuleFallbackChain(devRule, "tcp")
		want := FallbackChain{
			Strategy:   FallbackStrategyOrder,
			Candidates: []string{"us-relay"},
			OrderedLen: 1,
			Terminal:   "block",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("full_hierarchy_with_dedup_and_global_fallback", func(t *testing.T) {
		gw := GatewayConfig{
			RelayAlias:        "us-relay",
			RelayFallback:     "random:sg-relay,tw-relay,direct",
			ZoneDefaultRelays: map[string]string{"eth1": "jp-relay"},
		}
		devRule := GatewayRule{
			MAC:        "52:54:00:00:00:01",
			Interface:  "eth1",
			Target:     "hk-relay",
			TCPTarget:  "hk-relay", // same as primary -> deduped
			QUICPolicy: "quic-relay",
		}
		gotTCP := gw.ResolveRuleFallbackChain(devRule, "tcp")
		wantTCP := FallbackChain{
			Strategy:   FallbackStrategyRandom,
			Candidates: []string{"hk-relay", "jp-relay", "us-relay", "sg-relay", "tw-relay"},
			OrderedLen: 3,
			Terminal:   "direct",
		}
		if !reflect.DeepEqual(gotTCP, wantTCP) {
			t.Fatalf("tcp: got %+v, want %+v", gotTCP, wantTCP)
		}
		if !reflect.DeepEqual(gotTCP.OrderedPrefix(), []string{"hk-relay", "jp-relay", "us-relay"}) {
			t.Fatalf("OrderedPrefix = %v", gotTCP.OrderedPrefix())
		}
		if !reflect.DeepEqual(gotTCP.Pool(), []string{"sg-relay", "tw-relay"}) {
			t.Fatalf("Pool = %v", gotTCP.Pool())
		}

		gotQUIC := gw.ResolveRuleFallbackChain(devRule, "quic")
		wantQUIC := FallbackChain{
			Strategy:   FallbackStrategyRandom,
			Candidates: []string{"quic-relay", "hk-relay", "jp-relay", "us-relay", "sg-relay", "tw-relay"},
			OrderedLen: 4,
			Terminal:   "direct",
		}
		if !reflect.DeepEqual(gotQUIC, wantQUIC) {
			t.Fatalf("quic: got %+v, want %+v", gotQUIC, wantQUIC)
		}
	})

	t.Run("bare_mac_and_local_skip_zone_inherit_global", func(t *testing.T) {
		gw := GatewayConfig{
			RelayAlias:        "us-relay",
			LocalEnabled:      true,
			LocalRelay:        "hk-relay",
			ZoneDefaultRelays: map[string]string{"eth1": "jp-relay"},
		}
		bareMAC := GatewayRule{MAC: "52:54:00:00:00:02", Target: "sg-relay"}
		gotMAC := gw.ResolveRuleFallbackChain(bareMAC, "tcp")
		wantMAC := FallbackChain{
			Strategy:   FallbackStrategyOrder,
			Candidates: []string{"sg-relay", "us-relay"},
			OrderedLen: 2,
			Terminal:   "block",
		}
		if !reflect.DeepEqual(gotMAC, wantMAC) {
			t.Fatalf("bare mac: got %+v, want %+v", gotMAC, wantMAC)
		}

		gotLocal := gw.ResolveLocalFallbackChain("tcp")
		wantLocal := FallbackChain{
			Strategy:   FallbackStrategyOrder,
			Candidates: []string{"hk-relay", "us-relay"},
			OrderedLen: 2,
			Terminal:   "block",
		}
		if !reflect.DeepEqual(gotLocal, wantLocal) {
			t.Fatalf("local: got %+v, want %+v", gotLocal, wantLocal)
		}
	})
}

func TestResolveFallbackChain_ExplicitBlocksImplicitAndCombinesProto(t *testing.T) {
	gw := GatewayConfig{
		RelayAlias:        "us-relay",
		RelayFallback:     "sg-relay,direct",
		ZoneDefaultRelays: map[string]string{"eth1": "jp-relay"},
	}
	rule := GatewayRule{
		MAC:       "52:54:00:00:00:01",
		Interface: "eth1",
		Target:    "hk-relay",
		UDPTarget: "hy2-relay",
		Fallback:  "tw-relay,kr-relay",
	}

	gotTCP := gw.ResolveRuleFallbackChain(rule, "tcp")
	wantTCP := FallbackChain{
		Strategy:   FallbackStrategyRandom,
		Candidates: []string{"hk-relay", "tw-relay", "kr-relay"},
		OrderedLen: 1,
		Terminal:   "block",
	}
	if !reflect.DeepEqual(gotTCP, wantTCP) {
		t.Fatalf("tcp: got %+v, want %+v", gotTCP, wantTCP)
	}

	gotUDP := gw.ResolveRuleFallbackChain(rule, "udp")
	wantUDP := FallbackChain{
		Strategy:   FallbackStrategyRandom,
		Candidates: []string{"hy2-relay", "hk-relay", "tw-relay", "kr-relay"},
		OrderedLen: 2,
		Terminal:   "block",
	}
	if !reflect.DeepEqual(gotUDP, wantUDP) {
		t.Fatalf("udp: got %+v, want %+v", gotUDP, wantUDP)
	}

	after := gotUDP.AfterPrimary()
	wantAfter := FallbackChain{
		Strategy:   FallbackStrategyRandom,
		Candidates: []string{"hk-relay", "tw-relay", "kr-relay"},
		OrderedLen: 1,
		Terminal:   "block",
	}
	if !reflect.DeepEqual(after, wantAfter) {
		t.Fatalf("AfterPrimary: got %+v, want %+v", after, wantAfter)
	}
}

func TestDomainAndDestResolveFallbackChain(t *testing.T) {
	dNoFB := GatewayDomainRule{Domain: "example.com", Target: "hk-relay"}
	if got := dNoFB.ResolveFallbackChain(); !reflect.DeepEqual(got, FallbackChain{
		Strategy: FallbackStrategyOrder, Candidates: []string{"hk-relay"}, OrderedLen: 1, Terminal: "block",
	}) {
		t.Fatalf("domain without fallback: got %+v", got)
	}

	dWithFB := GatewayDomainRule{Domain: "example.com", Target: "hk-relay", Fallback: "order:jp-relay,direct"}
	if got := dWithFB.ResolveFallbackChain(); !reflect.DeepEqual(got, FallbackChain{
		Strategy: FallbackStrategyOrder, Candidates: []string{"hk-relay", "jp-relay"}, OrderedLen: 2, Terminal: "direct",
	}) {
		t.Fatalf("domain with fallback: got %+v", got)
	}

	destNoFB := GatewayDestRule{Addr: "1.1.1.1/32", Target: "hk-relay"}
	if got := destNoFB.ResolveFallbackChain(); !reflect.DeepEqual(got, FallbackChain{
		Strategy: FallbackStrategyOrder, Candidates: []string{"hk-relay"}, OrderedLen: 1, Terminal: "block",
	}) {
		t.Fatalf("dest without fallback: got %+v", got)
	}

	destWithFB := GatewayDestRule{Addr: "1.1.1.1/32", Target: "hk-relay", Fallback: "jp-relay,sg-relay"}
	if got := destWithFB.ResolveFallbackChain(); !reflect.DeepEqual(got, FallbackChain{
		Strategy: FallbackStrategyRandom, Candidates: []string{"hk-relay", "jp-relay", "sg-relay"}, OrderedLen: 1, Terminal: "block",
	}) {
		t.Fatalf("dest with fallback: got %+v", got)
	}
}

func TestValidateGatewayRuleTargets_FallbackValidation(t *testing.T) {
	base := UserConfig{
		Role: RoleGateway,
		CustomOutbounds: []CustomOutbound{
			{Alias: "r1", Enabled: true},
			{Alias: "r2", Enabled: true},
			{Alias: "disabled-r", Enabled: false},
		},
		Gateway: GatewayConfig{
			RelayAlias:    "r1",
			RelayFallback: "order:r2,direct",
			LocalEnabled:  true,
			LocalRelay:    "r1",
			LocalFallback: "r2",
			ZoneDefaultRelays: map[string]string{
				"eth1": "r1",
			},
			ZoneDefaultFallbacks: map[string]string{
				"eth1": "r2",
			},
			Rules: []GatewayRule{
				{MAC: "52:54:00:00:00:01", Target: "r1", Fallback: "r2"},
			},
			DomainRules: []GatewayDomainRule{
				{Domain: "example.com", Target: "r1", Fallback: "r2"},
			},
			DestRules: []GatewayDestRule{
				{Addr: "1.1.1.1/32", Target: "r1", Fallback: "r2"},
			},
		},
	}

	if err := ValidateGatewayRuleTargets(&base); err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}

	bad := base
	bad.Gateway.RelayFallback = "disabled-r"
	if err := ValidateGatewayRuleTargets(&bad); err == nil {
		t.Fatalf("expected error for disabled relay in RelayFallback")
	}

	bad = base
	bad.Gateway.Rules = []GatewayRule{{MAC: "52:54:00:00:00:01", Target: "r1", Fallback: "missing-r"}}
	if err := ValidateGatewayRuleTargets(&bad); err == nil {
		t.Fatalf("expected error for missing relay in rule Fallback")
	}

	bad = base
	bad.Gateway.DomainRules = []GatewayDomainRule{{Domain: "example.com", Target: "r1", Fallback: "missing-r"}}
	if err := ValidateGatewayRuleTargets(&bad); err == nil {
		t.Fatalf("expected error for missing relay in domain Fallback")
	}

	bad = base
	bad.Gateway.DestRules = []GatewayDestRule{{Addr: "1.1.1.1/32", Target: "r1", Fallback: "missing-r"}}
	if err := ValidateGatewayRuleTargets(&bad); err == nil {
		t.Fatalf("expected error for missing relay in dest Fallback")
	}
}

func TestDiffUserConfig_Fallback(t *testing.T) {
	a := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			RelayAlias:    "r1",
			RelayFallback: "r2",
		},
	}
	b := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			RelayAlias:    "r1",
			RelayFallback: "order:r2,direct",
			DomainRules:   []GatewayDomainRule{{Domain: "example.com", Target: "r1", Fallback: "r2"}},
		},
	}
	diffText := strings.Join(DiffUserConfig(a, b), "\n")
	if !strings.Contains(diffText, "Relay Fallback: r2 -> order:r2,direct") {
		t.Fatalf("expected Relay Fallback diff, got:\n%s", diffText)
	}
	if !strings.Contains(diffText, "fallback=r2") {
		t.Fatalf("expected domain fallback diff, got:\n%s", diffText)
	}
}
