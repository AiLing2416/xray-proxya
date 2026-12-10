package gatewayconf

import (
	"reflect"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestCompile_GlobalSplitSetsAndQUIC(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1

set relay r1
set tcp_relay r2
set udp_relay r3
set quic tcp
set local true
set lan true
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw, err := Compile(ast, WithValidRelays([]string{"r1", "r2", "r3"}))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if gw.RelayAlias != "r1" || gw.TCPRelay != "r2" || gw.UDPRelay != "r3" || gw.QUICPolicy != config.QUICPolicyTCP {
		t.Fatalf("unexpected global split config: relay=%q tcp=%q udp=%q quic=%q", gw.RelayAlias, gw.TCPRelay, gw.UDPRelay, gw.QUICPolicy)
	}
	wantDef := config.GatewayRouteProfile{Primary: "r1", TCP: "r2", UDP: "r3"}
	if got := gw.EffectiveDefaultProfile(); got != wantDef {
		t.Fatalf("EffectiveDefaultProfile = %+v, want %+v", got, wantDef)
	}
	if got := gw.EffectiveLocalProfile(); got != wantDef {
		t.Fatalf("EffectiveLocalProfile (no explicit local rule) = %+v, want %+v", got, wantDef)
	}
	if got := gw.EffectiveZoneDefaultProfile("eth1"); got != wantDef {
		t.Fatalf("EffectiveZoneDefaultProfile(eth1) = %+v, want %+v", got, wantDef)
	}

	// Valid: both set tcp_relay and set udp_relay without set relay
	bothInput := `
def zone lan eth1
set tcp_relay r1
set udp_relay r2
set quic block
set local true
set lan true
`
	astBoth, err := Parse(bothInput)
	if err != nil {
		t.Fatalf("Parse bothInput failed: %v", err)
	}
	gwBoth, err := Compile(astBoth, WithValidRelays([]string{"r1", "r2"}))
	if err != nil {
		t.Fatalf("Compile bothInput failed: %v", err)
	}
	if got := gwBoth.EffectiveDefaultProfile(); got != (config.GatewayRouteProfile{Primary: "", TCP: "r1", UDP: "r2"}) {
		t.Fatalf("EffectiveDefaultProfile = %+v", got)
	}
	if gwBoth.EffectiveQUICPolicy() != config.QUICPolicyBlock {
		t.Fatalf("EffectiveQUICPolicy = %q, want block", gwBoth.EffectiveQUICPolicy())
	}

	// Valid: set relay direct + set tcp_relay r1
	directBase := `
def zone lan eth1
set relay direct
set tcp_relay r1
`
	astDir, err := Parse(directBase)
	if err != nil {
		t.Fatalf("Parse directBase failed: %v", err)
	}
	gwDir, err := Compile(astDir, WithValidRelays([]string{"r1"}))
	if err != nil {
		t.Fatalf("Compile directBase failed: %v", err)
	}
	if got := gwDir.EffectiveDefaultProfile(); got != (config.GatewayRouteProfile{Primary: "direct", TCP: "r1", UDP: "direct"}) {
		t.Fatalf("EffectiveDefaultProfile = %+v", got)
	}

	// Valid: set relay block + set udp_relay r1 (when local is disabled)
	blockBase := `
def zone lan eth1
set relay block
set udp_relay r1
`
	astBlk, err := Parse(blockBase)
	if err != nil {
		t.Fatalf("Parse blockBase failed: %v", err)
	}
	gwBlk, err := Compile(astBlk, WithValidRelays([]string{"r1"}))
	if err != nil {
		t.Fatalf("Compile blockBase failed: %v", err)
	}
	if got := gwBlk.EffectiveDefaultProfile(); got != (config.GatewayRouteProfile{Primary: "block", TCP: "block", UDP: "r1"}) {
		t.Fatalf("EffectiveDefaultProfile = %+v", got)
	}
}

func TestCompile_NoImplicitInheritanceIntoExplicitRules(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def zone guest eth2
def device tv mac=52:54:00:84:00:11 zone=lan
def group media tv

set relay r1
set tcp_relay r2
set udp_relay r3

local -> r4
zone lan -> r1
device tv -> r1
group media -> r2
mac 52:54:00:84:00:12 -> r1
ip 10.0.83.10 -> r1
interface eth2 -> r1
rule ip=10.0.83.20 interface=eth1 -> r1
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw, err := Compile(ast, WithValidRelays([]string{"r1", "r2", "r3", "r4"}))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// Global default is split
	if got := gw.EffectiveDefaultProfile(); got != (config.GatewayRouteProfile{Primary: "r1", TCP: "r2", UDP: "r3"}) {
		t.Fatalf("EffectiveDefaultProfile = %+v", got)
	}
	// Explicit local -> r4 must NOT inherit r2/r3
	if got := gw.EffectiveLocalProfile(); got != (config.GatewayRouteProfile{Primary: "r4", TCP: "r4", UDP: "r4"}) {
		t.Fatalf("local must not inherit global tcp_relay/udp_relay: got %+v", got)
	}
	// Explicit zone lan -> r1 must NOT inherit r2/r3
	if got := gw.EffectiveZoneDefaultProfile("eth1"); got != (config.GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r1"}) {
		t.Fatalf("zone lan must not inherit global tcp_relay/udp_relay: got %+v", got)
	}
	// And zone lan -> r1 differs from global default {r1, r2, r3}, so an explicit rule for eth1 was emitted too
	foundEth1Rule := false
	for _, r := range gw.Rules {
		if r.TCPTarget != "" || r.UDPTarget != "" {
			t.Fatalf("explicit rule unexpectedly inherited tcp/udp override: %+v", r)
		}
		if r.Interface == "eth1" && r.MAC == "" && r.IP == "" && r.Target == "r1" {
			foundEth1Rule = true
		}
	}
	if !foundEth1Rule {
		t.Fatalf("expected explicit eth1 -> r1 rule emitted when zone lan differs from split global default; rules=%+v", gw.Rules)
	}
}

func TestCompile_RuleLevelSplitOnAllSourceRuleKinds(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def zone guest eth2
def device tv mac=52:54:00:84:00:11 zone=lan
def device box mac=52:54:00:84:00:12 zone=lan
def group media tv, box

local -> r1 tcp=r2 udp=r3
zone lan -> r1 udp=r2
zone guest -> direct tcp = r2 udp = BLOCK
device tv -> block tcp=r2 udp=r1
group media -> r1 tcp=direct udp=r3
mac 52:54:00:84:00:99 -> r1 tcp=r2
ip 10.0.83.55 -> direct udp=r2
interface eth2 -> block tcp=r1 udp=direct
rule mac=52:54:00:84:00:88 ip=10.0.83.88 interface=eth1 -> r1 tcp=r2 udp=r3
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw, err := Compile(ast, WithValidRelays([]string{"r1", "r2", "r3"}))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	if !gw.LocalEnabled || gw.EffectiveLocalProfile() != (config.GatewayRouteProfile{Primary: "r1", TCP: "r2", UDP: "r3"}) {
		t.Fatalf("unexpected local profile: enabled=%v profile=%+v", gw.LocalEnabled, gw.EffectiveLocalProfile())
	}
	if gw.EffectiveZoneDefaultProfile("eth1") != (config.GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r2"}) {
		t.Fatalf("unexpected eth1 zone default: %+v", gw.EffectiveZoneDefaultProfile("eth1"))
	}
	if gw.EffectiveZoneDefaultProfile("eth2") != (config.GatewayRouteProfile{Primary: "direct", TCP: "r2", UDP: "block"}) {
		t.Fatalf("unexpected eth2 zone default: %+v", gw.EffectiveZoneDefaultProfile("eth2"))
	}

	wantRules := []config.GatewayRule{
		{Interface: "eth1", Target: "r1", UDPTarget: "r2"},
		{Interface: "eth2", Target: "direct", TCPTarget: "r2", UDPTarget: "block"},
		{MAC: "52:54:00:84:00:11", Interface: "eth1", Target: "block", TCPTarget: "r2", UDPTarget: "r1"},
		{MAC: "52:54:00:84:00:11", Interface: "eth1", Target: "r1", TCPTarget: "direct", UDPTarget: "r3"},
		{MAC: "52:54:00:84:00:12", Interface: "eth1", Target: "r1", TCPTarget: "direct", UDPTarget: "r3"},
		{MAC: "52:54:00:84:00:99", Target: "r1", TCPTarget: "r2"},
		{IP: "10.0.83.55", Target: "direct", UDPTarget: "r2"},
		{Interface: "eth2", Target: "block", TCPTarget: "r1", UDPTarget: "direct"},
		{MAC: "52:54:00:84:00:88", IP: "10.0.83.88", Interface: "eth1", Target: "r1", TCPTarget: "r2", UDPTarget: "r3"},
	}
	if !reflect.DeepEqual(gw.Rules, wantRules) {
		t.Fatalf("compiled rules mismatch:\ngot:  %+v\nwant: %+v", gw.Rules, wantRules)
	}
}

func TestCompile_AdvancedLocalRules(t *testing.T) {
	relays := []string{"proxy1", "proxy2"}

	// 1. local -> block udp=proxy1 tcp=proxy2 (fail-closed primary, both protocols routed)
	ast1, err := Parse("local -> block udp=proxy1 tcp=proxy2\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw1, err := Compile(ast1, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile local -> block udp=proxy1 tcp=proxy2 failed: %v", err)
	}
	if !gw1.LocalEnabled {
		t.Fatalf("expected LocalEnabled=true")
	}
	if gw1.LocalRelay != "block" || gw1.LocalTCPRelay != "proxy2" || gw1.LocalUDPRelay != "proxy1" {
		t.Fatalf("unexpected local fields: primary=%q tcp=%q udp=%q", gw1.LocalRelay, gw1.LocalTCPRelay, gw1.LocalUDPRelay)
	}
	if got := gw1.EffectiveLocalProfile(); got != (config.GatewayRouteProfile{Primary: "block", TCP: "proxy2", UDP: "proxy1"}) {
		t.Fatalf("EffectiveLocalProfile = %+v", got)
	}

	// 2. local -> direct udp=proxy1 tcp=proxy2 (direct fallback, LocalEnabled MUST be true)
	ast2, err := Parse("local -> direct udp=proxy1 tcp=proxy2\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw2, err := Compile(ast2, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile local -> direct udp=proxy1 tcp=proxy2 failed: %v", err)
	}
	if !gw2.LocalEnabled {
		t.Fatalf("expected LocalEnabled=true for local -> direct udp=proxy1 tcp=proxy2")
	}
	if got := gw2.EffectiveLocalProfile(); got != (config.GatewayRouteProfile{Primary: "direct", TCP: "proxy2", UDP: "proxy1"}) {
		t.Fatalf("EffectiveLocalProfile = %+v", got)
	}

	// 3. local -> direct udp=proxy1 (TCP direct, UDP proxied -> LocalEnabled=true)
	ast3, err := Parse("local -> direct udp=proxy1\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw3, err := Compile(ast3, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile local -> direct udp=proxy1 failed: %v", err)
	}
	if !gw3.LocalEnabled || gw3.EffectiveLocalProfile() != (config.GatewayRouteProfile{Primary: "direct", TCP: "direct", UDP: "proxy1"}) {
		t.Fatalf("unexpected local state: enabled=%v profile=%+v", gw3.LocalEnabled, gw3.EffectiveLocalProfile())
	}

	// 4. local -> block tcp=proxy2 (TCP proxied, UDP blocked -> allowed)
	ast4, err := Parse("local -> block tcp=proxy2\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw4, err := Compile(ast4, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile local -> block tcp=proxy2 failed: %v", err)
	}
	if !gw4.LocalEnabled || gw4.EffectiveLocalProfile() != (config.GatewayRouteProfile{Primary: "block", TCP: "proxy2", UDP: "block"}) {
		t.Fatalf("unexpected local state: enabled=%v profile=%+v", gw4.LocalEnabled, gw4.EffectiveLocalProfile())
	}

	// 5. local -> proxy1 tcp=direct udp=direct (both effective TCP and UDP are direct -> LocalEnabled=false)
	ast5, err := Parse("local -> proxy1 tcp=direct udp=direct\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw5, err := Compile(ast5, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if gw5.LocalEnabled || gw5.LocalRelay != "" || gw5.LocalTCPRelay != "" || gw5.LocalUDPRelay != "" {
		t.Fatalf("expected LocalEnabled=false and cleared Local* when both TCP and UDP are direct: %+v", gw5)
	}
}

func TestCompile_SplitValidationErrors(t *testing.T) {
	relays := []string{"r1", "r2"}
	tests := []struct {
		name        string
		input       string
		errContains string
	}{
		{
			name:        "set tcp_relay without primary or udp_relay",
			input:       "set tcp_relay r1\n",
			errContains: "set tcp_relay requires 'set relay <target>'",
		},
		{
			name:        "set udp_relay without primary or tcp_relay",
			input:       "set udp_relay r1\n",
			errContains: "set udp_relay requires 'set relay <target>'",
		},
		{
			name:        "invalid set quic",
			input:       "set relay r1\nset quic drop\n",
			errContains: "invalid quic policy",
		},
		{
			name:        "unknown relay in set tcp_relay",
			input:       "set relay r1\nset tcp_relay missing\n",
			errContains: "does not exist or is disabled",
		},
		{
			name:        "unknown relay in set udp_relay",
			input:       "set relay r1\nset udp_relay missing\n",
			errContains: "does not exist or is disabled",
		},
		{
			name:        "unknown relay in rule tcp=",
			input:       "mac 52:54:00:00:00:01 -> r1 tcp=missing\n",
			errContains: "does not exist or is disabled",
		},
		{
			name:        "unknown relay in rule udp=",
			input:       "mac 52:54:00:00:00:01 -> r1 udp=missing\n",
			errContains: "does not exist or is disabled",
		},
		{
			name:        "duplicate tcp= option",
			input:       "mac 52:54:00:00:00:01 -> r1 tcp=r1 tcp=r2\n",
			errContains: "duplicate tcp= option",
		},
		{
			name:        "duplicate udp= option",
			input:       "mac 52:54:00:00:00:01 -> r1 udp=r1 udp=r2\n",
			errContains: "duplicate udp= option",
		},
		{
			name:        "empty tcp= option",
			input:       "mac 52:54:00:00:00:01 -> r1 tcp=\n",
			errContains: "tcp= option cannot be empty",
		},
		{
			name:        "bare local -> block",
			input:       "local -> block\n",
			errContains: "local -> direct",
		},
		{
			name:        "local -> block udp=r1 (effective TCP is block)",
			input:       "local -> block udp=r1\n",
			errContains: "local -> direct",
		},
		{
			name:        "local -> r1 tcp=block",
			input:       "local -> r1 tcp=block\n",
			errContains: "local -> direct",
		},
		{
			name:        "local enabled with set relay block and no tcp_relay",
			input:       "set relay block\nset local true\n",
			errContains: "local -> direct",
		},
		{
			name:        "domain rule with tcp= rejected with CompileError",
			input:       "domain example.com -> r1 tcp=r2\n",
			errContains: "not supported on domain rules",
		},
		{
			name:        "domain rule with udp= rejected with CompileError",
			input:       "domain example.com -> r1 udp=direct\n",
			errContains: "not supported on domain rules",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ast, err := Parse(tc.input)
			if err != nil {
				t.Fatalf("expected Parse to succeed for %q, got ParseError: %v", tc.input, err)
			}
			_, err = Compile(ast, WithValidRelays(relays))
			if err == nil {
				t.Fatalf("expected CompileError containing %q, got nil", tc.errContains)
			}
			if _, ok := err.(*CompileError); !ok {
				t.Fatalf("expected *CompileError, got %T: %v", err, err)
			}
			if !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.errContains)
			}
		})
	}

	// Bare tcp/udp without '=' fails at Parse
	if _, err := Parse("local -> r1 tcp\n"); err == nil {
		t.Fatal("expected ParseError for bare tcp option without '='")
	}
	if _, err := Parse("local -> r1 udp\n"); err == nil {
		t.Fatal("expected ParseError for bare udp option without '='")
	}
}

func TestGenerateAndUpdater_SplitProxyRoundTrip(t *testing.T) {
	orig := &config.GatewayConfig{
		WANInterface:  "eth0",
		LANInterfaces: []string{"eth1"},
		Mode:          "tproxy",
		LocalEnabled:  true,
		LANEnabled:    true,
		RelayAlias:    "r1",
		TCPRelay:      "r2",
		UDPRelay:      "r3",
		QUICPolicy:    config.QUICPolicyTCP,
		LocalRelay:    "block",
		LocalTCPRelay: "r2",
		LocalUDPRelay: "r1",
		Rules: []config.GatewayRule{
			{MAC: "52:54:00:84:00:11", Target: "r1", TCPTarget: "r2", UDPTarget: "direct"},
			{IP: "10.0.83.0/24", Interface: "eth1", Target: "direct", UDPTarget: "r3"},
			{MAC: "52:54:00:84:00:22", IP: "10.0.83.22", Interface: "eth1", Target: "block", TCPTarget: "r1", UDPTarget: "r2"},
		},
	}

	text := Generate(orig)
	for _, want := range []string{
		"set relay r1",
		"set tcp_relay r2",
		"set udp_relay r3",
		"set quic tcp",
		"local -> block tcp=r2 udp=r1",
		"zone lan -> r1 tcp=r2 udp=r3",
		"mac 52:54:00:84:00:11 -> r1 tcp=r2 udp=direct",
		"ip 10.0.83.0/24 -> direct interface=eth1 udp=r3",
		"rule mac=52:54:00:84:00:22 ip=10.0.83.22 interface=eth1 -> block tcp=r1 udp=r2",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Generate output missing %q:\n%s", want, text)
		}
	}

	ast, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse(Generate) failed: %v\n%s", err, text)
	}
	recompiled, err := Compile(ast, WithValidRelays([]string{"r1", "r2", "r3"}))
	if err != nil {
		t.Fatalf("Compile(Parse(Generate)) failed: %v\n%s", err, text)
	}

	if recompiled.RelayAlias != orig.RelayAlias ||
		recompiled.TCPRelay != orig.TCPRelay ||
		recompiled.UDPRelay != orig.UDPRelay ||
		recompiled.QUICPolicy != orig.QUICPolicy ||
		recompiled.LocalEnabled != orig.LocalEnabled ||
		recompiled.LocalRelay != orig.LocalRelay ||
		recompiled.LocalTCPRelay != orig.LocalTCPRelay ||
		recompiled.LocalUDPRelay != orig.LocalUDPRelay {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", recompiled, orig)
	}
	if !reflect.DeepEqual(recompiled.Rules, orig.Rules) {
		t.Fatalf("round-trip Rules mismatch:\ngot:  %+v\nwant: %+v", recompiled.Rules, orig.Rules)
	}

	// Updater tests for tcp_relay, udp_relay, quic, and rule with tcp/udp
	base := `def zone lan eth1
set relay r1
set tcp_relay r2
set quic udp
mac 52:54:00:84:00:11 -> r1
`
	u1 := UpdateSet(base, "tcp_relay_alias", "r3")
	if !strings.Contains(u1, "set tcp_relay r3") {
		t.Fatalf("expected canonical tcp_relay update, got:\n%s", u1)
	}
	u2 := UpdateSet(u1, "quic_policy", "block")
	if !strings.Contains(u2, "set quic block") {
		t.Fatalf("expected canonical quic update, got:\n%s", u2)
	}
	u3 := UpdateRule(u2, config.GatewayRule{
		MAC:       "52:54:00:84:00:11",
		Target:    "r1",
		TCPTarget: "r2",
		UDPTarget: "direct",
	})
	if !strings.Contains(u3, "mac 52:54:00:84:00:11 -> r1 tcp=r2 udp=direct") {
		t.Fatalf("expected rule updated with tcp/udp options, got:\n%s", u3)
	}

	// updateGatewayContent syncs quic/tcp_relay/udp_relay
	synced := updateGatewayContent(base, &config.GatewayConfig{
		RelayAlias: "r1",
		TCPRelay:   "r3",
		QUICPolicy: config.QUICPolicyBlock,
		Rules: []config.GatewayRule{
			{MAC: "52:54:00:84:00:11", Target: "r1", UDPTarget: "r2"},
		},
	})
	if !strings.Contains(synced, "set tcp_relay r3") || !strings.Contains(synced, "set quic block") || !strings.Contains(synced, "mac 52:54:00:84:00:11 -> r1 udp=r2") {
		t.Fatalf("unexpected updateGatewayContent output:\n%s", synced)
	}
}

func TestCompile_RuleLevelQUIC_AllEightSourceRules(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1 subnet=10.0.83.0/24
def zone guest eth2
def device pc1 mac=52:54:00:83:00:11 zone=lan ip=10.0.83.11
def device pc2 mac=52:54:00:83:00:12 zone=lan
def group gamers pc2

set quic block

local -> r1 quic = BLOCK
zone lan -> r1 udp=direct quic=udp
zone guest -> direct quic=block
device pc1 -> r1 quic=direct
group gamers -> r1 udp=r2 quic=TCP
mac 52:54:00:83:00:13 -> direct quic=HK-Relay
ip 10.0.83.50 -> r1 quic=block
interface eth2 -> r1 quic=r2
rule mac=52:54:00:83:00:14 ip=10.0.83.14 interface=eth1 -> direct quic=r1
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw, err := Compile(ast, WithValidRelays([]string{"r1", "r2", "HK-Relay"}))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// 1. local
	if !gw.LocalEnabled || gw.LocalRelay != "r1" || gw.LocalQUICPolicy != config.QUICPolicyBlock {
		t.Fatalf("unexpected local config: enabled=%v relay=%q quic=%q", gw.LocalEnabled, gw.LocalRelay, gw.LocalQUICPolicy)
	}
	if got := gw.EffectiveLocalProfile(); got != (config.GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r1", QUIC: "block"}) {
		t.Fatalf("EffectiveLocalProfile = %+v", got)
	}

	// 2. zone lan & zone guest
	if gw.RelayAlias != "" {
		t.Fatalf("expected RelayAlias not inferred when zone lan has udp=/quic=, got %q", gw.RelayAlias)
	}
	if got := gw.EffectiveZoneDefaultProfile("eth1"); got != (config.GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "direct", QUIC: "udp"}) {
		t.Fatalf("EffectiveZoneDefaultProfile(eth1) = %+v", got)
	}
	if got := gw.EffectiveZoneDefaultProfile("eth2"); got != (config.GatewayRouteProfile{Primary: "direct", TCP: "direct", UDP: "direct", QUIC: "block"}) {
		t.Fatalf("EffectiveZoneDefaultProfile(eth2) = %+v", got)
	}
	if !gw.LANEnabled {
		t.Fatalf("expected LANEnabled=true")
	}

	// 3-8. Verify all expanded GatewayRule entries preserve QUICPolicy
	wantRules := []config.GatewayRule{
		{Interface: "eth1", Target: "r1", UDPTarget: "direct", QUICPolicy: "udp"},
		{Interface: "eth2", Target: "direct", QUICPolicy: "block"},
		{MAC: "52:54:00:83:00:11", Interface: "eth1", Target: "r1", QUICPolicy: "direct"},
		{MAC: "52:54:00:83:00:12", Interface: "eth1", Target: "r1", UDPTarget: "r2", QUICPolicy: "tcp"},
		{MAC: "52:54:00:83:00:13", Target: "direct", QUICPolicy: "HK-Relay"},
		{IP: "10.0.83.50", Interface: "eth1", Target: "r1", QUICPolicy: "block"},
		{Interface: "eth2", Target: "r1", QUICPolicy: "r2"},
		{MAC: "52:54:00:83:00:14", IP: "10.0.83.14", Interface: "eth1", Target: "direct", QUICPolicy: "r1"},
	}
	if !reflect.DeepEqual(gw.Rules, wantRules) {
		t.Fatalf("Rules mismatch:\ngot:  %+v\nwant: %+v", gw.Rules, wantRules)
	}
	if !gw.NeedsQUICSniffing() {
		t.Fatal("expected gw.NeedsQUICSniffing() = true")
	}
}

func TestCompile_RuleLevelQUIC_LocalAndZoneDirectSemantics(t *testing.T) {
	relays := []string{"r1", "r2"}

	// local -> direct quic=block enables local interception
	ast1, err := Parse("local -> direct quic=block\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw1, err := Compile(ast1, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile local -> direct quic=block failed: %v", err)
	}
	if !gw1.LocalEnabled || gw1.LocalRelay != "direct" || gw1.LocalQUICPolicy != config.QUICPolicyBlock {
		t.Fatalf("unexpected local config for direct quic=block: %+v", gw1)
	}
	if !gw1.NeedsQUICSniffing() {
		t.Fatal("expected NeedsQUICSniffing=true for local -> direct quic=block")
	}

	// local -> direct quic=r1 enables local interception
	ast2, err := Parse("local -> direct quic=r1\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw2, err := Compile(ast2, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile local -> direct quic=r1 failed: %v", err)
	}
	if !gw2.LocalEnabled || gw2.LocalRelay != "direct" || gw2.LocalQUICPolicy != "r1" {
		t.Fatalf("unexpected local config for direct quic=r1: %+v", gw2)
	}

	// local -> direct quic=udp is still pure direct -> LocalEnabled=false
	ast3, err := Parse("local -> direct quic=udp\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw3, err := Compile(ast3, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if gw3.LocalEnabled || gw3.LocalQUICPolicy != "" {
		t.Fatalf("expected LocalEnabled=false and cleared LocalQUICPolicy for local -> direct quic=udp: %+v", gw3)
	}

	// zone lan -> direct quic=block enables LAN and sets ZoneDefaultQUICPolicies
	ast4, err := Parse("def zone lan eth1\nzone lan -> direct quic=block\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw4, err := Compile(ast4, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile zone lan -> direct quic=block failed: %v", err)
	}
	if !gw4.LANEnabled || gw4.ZoneDefaultRelays["eth1"] != "direct" || gw4.ZoneDefaultQUICPolicies["eth1"] != config.QUICPolicyBlock {
		t.Fatalf("unexpected zone lan direct quic=block config: %+v", gw4)
	}
	if !gw4.NeedsQUICSniffing() {
		t.Fatal("expected NeedsQUICSniffing=true for zone lan -> direct quic=block")
	}

	// zone lan -> r1 quic=block (non-split, no set relay) does not pollute RelayAlias
	ast5, err := Parse("def zone lan eth1\nzone lan -> r1 quic=block\n")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw5, err := Compile(ast5, WithValidRelays(relays))
	if err != nil {
		t.Fatalf("Compile zone lan -> r1 quic=block failed: %v", err)
	}
	if gw5.RelayAlias != "" || gw5.ZoneDefaultRelays["eth1"] != "r1" || gw5.ZoneDefaultQUICPolicies["eth1"] != config.QUICPolicyBlock {
		t.Fatalf("unexpected zone lan r1 quic=block config: %+v", gw5)
	}
}

func TestCompile_RuleLevelQUIC_ValidationErrors(t *testing.T) {
	relays := []string{"r1", "r2"}
	tests := []struct {
		name        string
		input       string
		wantParse   bool
		errContains string
	}{
		{
			name:        "domain rule rejects quic=block",
			input:       "domain example.com -> r1 quic=block\n",
			errContains: "quic=",
		},
		{
			name:        "domain rule rejects spaced quic = direct",
			input:       "domain example.com -> r1 quic = direct\n",
			errContains: "not supported on domain rules",
		},
		{
			name:        "duplicate quic option on rule",
			input:       "mac 52:54:00:83:00:11 -> r1 quic=block quic=direct\n",
			errContains: "duplicate quic=",
		},
		{
			name:        "empty quic option value",
			input:       "mac 52:54:00:83:00:11 -> r1 quic=\n",
			errContains: "quic= option cannot be empty",
		},
		{
			name:        "bare quic option without equals",
			input:       "mac 52:54:00:83:00:11 -> r1 quic\n",
			wantParse:   true,
			errContains: "requires a value",
		},
		{
			name:        "unknown relay alias in rule quic=",
			input:       "mac 52:54:00:83:00:11 -> r1 quic=r-disabled\n",
			errContains: "not a valid policy",
		},
		{
			name:        "local block with quic=direct still rejects TCP=block",
			input:       "local -> block quic=direct\n",
			errContains: "cannot resolve TCP target to 'block'",
		},
		{
			name:        "global set quic still rejects direct",
			input:       "set quic direct\n",
			errContains: "invalid quic policy",
		},
		{
			name:        "global set quic still rejects relay alias",
			input:       "set quic r1\n",
			errContains: "invalid quic policy",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ast, err := Parse(tc.input)
			if tc.wantParse {
				if err == nil || !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("expected ParseError containing %q, got: %v", tc.errContains, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected Parse error: %v", err)
			}
			_, err = Compile(ast, WithValidRelays(relays))
			if err == nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("expected CompileError containing %q, got: %v", tc.errContains, err)
			}
		})
	}
}

func TestGenerateAndUpdate_RuleLevelQUICRoundTrip(t *testing.T) {
	orig := &config.GatewayConfig{
		State:           "proxy",
		Mode:            "tproxy",
		LocalEnabled:    true,
		LANEnabled:      true,
		WANInterface:    "eth0",
		LANInterface:    "eth1",
		LANInterfaces:   []string{"eth1"},
		RelayAlias:      "r1",
		UDPRelay:        "r2",
		QUICPolicy:      config.QUICPolicyBlock,
		LocalRelay:      "direct",
		LocalQUICPolicy: config.QUICPolicyBlock,
		Rules: []config.GatewayRule{
			{MAC: "52:54:00:84:00:11", Target: "r1", UDPTarget: "r2", QUICPolicy: config.QUICPolicyUDP},
			{IP: "10.0.83.50", Interface: "eth1", Target: "direct", QUICPolicy: "r2"},
			{MAC: "52:54:00:84:00:22", IP: "10.0.83.22", Interface: "eth1", Target: "r1", TCPTarget: "r2", UDPTarget: "direct", QUICPolicy: config.QUICPolicyDirect},
		},
	}

	text := Generate(orig)
	for _, want := range []string{
		"local -> direct quic=block",
		"mac 52:54:00:84:00:11 -> r1 udp=r2 quic=udp",
		"ip 10.0.83.50 -> direct interface=eth1 quic=r2",
		"rule mac=52:54:00:84:00:22 ip=10.0.83.22 interface=eth1 -> r1 tcp=r2 udp=direct quic=direct",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Generate output missing %q:\n%s", want, text)
		}
	}

	ast, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse(Generate) failed: %v\n%s", err, text)
	}
	recompiled, err := Compile(ast, WithValidRelays([]string{"r1", "r2"}))
	if err != nil {
		t.Fatalf("Compile(Parse(Generate)) failed: %v\n%s", err, text)
	}
	if recompiled.LocalEnabled != orig.LocalEnabled ||
		recompiled.LocalRelay != orig.LocalRelay ||
		recompiled.LocalQUICPolicy != orig.LocalQUICPolicy {
		t.Fatalf("round-trip local mismatch: got %+v, want %+v", recompiled, orig)
	}
	if !reflect.DeepEqual(recompiled.Rules, orig.Rules) {
		t.Fatalf("round-trip Rules mismatch:\ngot:  %+v\nwant: %+v", recompiled.Rules, orig.Rules)
	}

	// Updater preserves and updates quic=
	base := "def zone lan eth1\nset relay r1\nmac 52:54:00:84:00:11 -> r1\n"
	u := UpdateRule(base, config.GatewayRule{
		MAC:        "52:54:00:84:00:11",
		Target:     "r1",
		QUICPolicy: config.QUICPolicyBlock,
	})
	if !strings.Contains(u, "mac 52:54:00:84:00:11 -> r1 quic=block") {
		t.Fatalf("UpdateRule missing quic=block:\n%s", u)
	}

	synced := updateGatewayContent(base, &config.GatewayConfig{
		RelayAlias: "r1",
		Rules: []config.GatewayRule{
			{MAC: "52:54:00:84:00:11", Target: "direct", QUICPolicy: "r2"},
		},
	})
	if !strings.Contains(synced, "mac 52:54:00:84:00:11 -> direct quic=r2") {
		t.Fatalf("updateGatewayContent missing quic=r2:\n%s", synced)
	}
}
