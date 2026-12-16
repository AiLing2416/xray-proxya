package gatewayconf

import (
	"reflect"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestFallback_ParseAndCompileAllRules(t *testing.T) {
	conf := `
def zone wan eth0
def zone lan eth1
def zone guest eth2
def device tv mac=52:54:00:00:00:01 zone=lan
def device phone mac=52:54:00:00:00:02 zone=guest
def group media tv, phone

set relay us-relay
set relay_fallback random:sg-relay, tw-relay, direct

local -> hk-relay fallback=jp-relay
zone lan -> hk-relay udp=hy2-relay fallback=jp-relay
device tv -> hk-relay fallback=order:jp-relay,direct
group media -> hk-relay fallback=block
mac 52:54:00:00:00:03 -> hk-relay fallback=direct
interface eth2 -> hk-relay fallback=sg-relay,tw-relay
ip 192.168.10.5 -> hk-relay fallback=order:sg-relay
rule mac=52:54:00:00:00:04 ip=192.168.10.6 -> hk-relay fallback=jp-relay,block

domain example.com -> hk-relay fallback=jp-relay,sg-relay
dest tcp:1.1.1.1:443 -> hk-relay fallback=order:jp-relay,direct
`
	ast, err := Parse(conf)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw, err := Compile(ast, WithValidRelays([]string{"us-relay", "sg-relay", "tw-relay", "hk-relay", "jp-relay", "hy2-relay"}))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	if gw.RelayFallback != "sg-relay,tw-relay,direct" {
		t.Fatalf("RelayFallback = %q, want %q", gw.RelayFallback, "sg-relay,tw-relay,direct")
	}
	if gw.LocalFallback != "jp-relay" {
		t.Fatalf("LocalFallback = %q, want %q", gw.LocalFallback, "jp-relay")
	}
	if gw.ZoneDefaultFallbacks["eth1"] != "jp-relay" {
		t.Fatalf("ZoneDefaultFallbacks[eth1] = %q, want %q", gw.ZoneDefaultFallbacks["eth1"], "jp-relay")
	}

	// Verify zone lan UDP combined with fallback=
	zoneUDP := gw.ResolveZoneDefaultFallbackChain("eth1", "udp")
	wantZoneUDP := config.FallbackChain{
		Strategy:   config.FallbackStrategyRandom,
		Candidates: []string{"hy2-relay", "hk-relay", "jp-relay"},
		OrderedLen: 2,
		Terminal:   "block",
	}
	if !reflect.DeepEqual(zoneUDP, wantZoneUDP) {
		t.Fatalf("zone lan udp chain = %+v, want %+v", zoneUDP, wantZoneUDP)
	}

	if len(gw.DomainRules) != 1 || gw.DomainRules[0].Fallback != "jp-relay,sg-relay" {
		t.Fatalf("unexpected domain rules: %+v", gw.DomainRules)
	}
	if len(gw.DestRules) != 1 || gw.DestRules[0].Fallback != "order:jp-relay,direct" {
		t.Fatalf("unexpected dest rules: %+v", gw.DestRules)
	}
}

func TestFallback_ImplicitHierarchyEndToEnd(t *testing.T) {
	conf := `
def zone wan eth0
def zone lan eth1
def zone guest eth2
def device tv mac=52:54:00:00:00:01 zone=lan
def device phone mac=52:54:00:00:00:02 zone=guest
def group media tv, phone

set relay us-relay
set relay_fallback order:sg-relay,direct

zone lan -> jp-relay
zone guest -> block
group media -> hk-relay
`
	ast, err := Parse(conf)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw, err := Compile(ast, WithValidRelays([]string{"us-relay", "sg-relay", "jp-relay", "hk-relay"}))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	var tvRule, phoneRule *config.GatewayRule
	for i := range gw.Rules {
		switch gw.Rules[i].MAC {
		case "52:54:00:00:00:01":
			tvRule = &gw.Rules[i]
		case "52:54:00:00:00:02":
			phoneRule = &gw.Rules[i]
		}
	}
	if tvRule == nil || phoneRule == nil {
		t.Fatalf("expected expanded rules for tv and phone, got %+v", gw.Rules)
	}

	// tv is in zone lan (jp-relay) -> inherits jp-relay -> us-relay -> sg-relay -> direct
	gotTV := gw.ResolveRuleFallbackChain(*tvRule, "tcp")
	wantTV := config.FallbackChain{
		Strategy:   config.FallbackStrategyOrder,
		Candidates: []string{"hk-relay", "jp-relay", "us-relay", "sg-relay"},
		OrderedLen: 4,
		Terminal:   "direct",
	}
	if !reflect.DeepEqual(gotTV, wantTV) {
		t.Fatalf("tv chain = %+v, want %+v", gotTV, wantTV)
	}

	// phone is in zone guest (block) -> truncated at block!
	gotPhone := gw.ResolveRuleFallbackChain(*phoneRule, "tcp")
	wantPhone := config.FallbackChain{
		Strategy:   config.FallbackStrategyOrder,
		Candidates: []string{"hk-relay"},
		OrderedLen: 1,
		Terminal:   "block",
	}
	if !reflect.DeepEqual(gotPhone, wantPhone) {
		t.Fatalf("phone chain = %+v, want %+v", gotPhone, wantPhone)
	}
}

func TestFallback_ValidationErrors(t *testing.T) {
	validRelays := WithValidRelays([]string{"r1", "r2"})

	parseErrCases := []struct {
		name string
		conf string
	}{
		{"bare_fallback", "local -> r1 fallback\n"},
		{"empty_fallback", "local -> r1 fallback=\n"},
		{"block_before_end", "local -> r1 fallback=block,r2\n"},
		{"direct_before_end", "local -> r1 fallback=direct,block\n"},
		{"unknown_strategy", "local -> r1 fallback=roundrobin:r2\n"},
		{"domain_bad_fallback", "domain example.com -> r1 fallback=block,r2\n"},
		{"dest_bad_fallback", "dest 1.1.1.1 -> r1 fallback=direct,r2\n"},
	}
	for _, tc := range parseErrCases {
		t.Run("parse_"+tc.name, func(t *testing.T) {
			if _, err := Parse(tc.conf); err == nil {
				t.Fatalf("expected Parse error for %q", tc.conf)
			}
		})
	}

	compileErrCases := []struct {
		name string
		conf string
	}{
		{"duplicate_fallback", "local -> r1 fallback=r2 fallback=block\n"},
		{"unknown_relay_in_rule_fallback", "local -> r1 fallback=nonexistent\n"},
		{"unknown_relay_in_global_fallback", "set relay r1\nset relay_fallback r2, nonexistent\n"},
		{"bad_global_fallback", "set relay_fallback block, r1\n"},
		{"unknown_relay_in_domain_fallback", "domain example.com -> r1 fallback=nonexistent\n"},
		{"unknown_relay_in_dest_fallback", "dest 1.1.1.1 -> r1 fallback=nonexistent\n"},
	}
	for _, tc := range compileErrCases {
		t.Run("compile_"+tc.name, func(t *testing.T) {
			ast, err := Parse(tc.conf)
			if err != nil {
				t.Fatalf("unexpected Parse error: %v", err)
			}
			if _, err := Compile(ast, validRelays); err == nil {
				t.Fatalf("expected Compile error for %q", tc.conf)
			}
		})
	}
}

func TestFallback_GeneratorAndUpdaterRoundTrip(t *testing.T) {
	orig := &config.GatewayConfig{
		Mode:          "tproxy",
		LocalEnabled:  true,
		LocalRelay:    "r1",
		LocalFallback: "order:r2,direct",
		LANEnabled:    true,
		LANInterface:  "eth1",
		LANInterfaces: []string{"eth1"},
		RelayAlias:    "r1",
		RelayFallback: "r2,r3",
		Rules: []config.GatewayRule{
			{MAC: "52:54:00:00:00:01", Target: "r1", Fallback: "order:r2"},
		},
		DomainRules: []config.GatewayDomainRule{
			{Domain: "example.com", Target: "r1", Fallback: "r2,direct"},
		},
		DestRules: []config.GatewayDestRule{
			{Proto: "udp", Addr: "1.1.1.1/32", PortStart: 443, PortEnd: 443, Target: "r1", Fallback: "order:r2"},
		},
	}

	generated := Generate(orig)
	if !strings.Contains(generated, "set relay_fallback r2,r3\n") {
		t.Fatalf("expected set relay_fallback in generated conf:\n%s", generated)
	}

	ast, err := Parse(generated)
	if err != nil {
		t.Fatalf("Parse(Generate) failed: %v\n%s", err, generated)
	}
	recompiled, err := Compile(ast, WithValidRelays([]string{"r1", "r2", "r3"}))
	if err != nil {
		t.Fatalf("Compile(Parse(Generate)) failed: %v", err)
	}

	if recompiled.RelayFallback != orig.RelayFallback ||
		recompiled.LocalFallback != orig.LocalFallback ||
		len(recompiled.Rules) != 1 || recompiled.Rules[0].Fallback != orig.Rules[0].Fallback ||
		len(recompiled.DomainRules) != 1 || recompiled.DomainRules[0].Fallback != orig.DomainRules[0].Fallback ||
		len(recompiled.DestRules) != 1 || recompiled.DestRules[0].Fallback != orig.DestRules[0].Fallback {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", recompiled, orig)
	}

	// GenerateFromAST round-trip
	astText := GenerateFromAST(ast)
	if !strings.Contains(astText, "domain example.com -> r1 fallback=r2,direct") {
		t.Fatalf("GenerateFromAST missing domain fallback:\n%s", astText)
	}
	if !strings.Contains(astText, "dest udp:1.1.1.1:443 -> r1 fallback=order:r2") {
		t.Fatalf("GenerateFromAST missing dest fallback:\n%s", astText)
	}

	// Updater round-trip
	u := UpdateSet(generated, "relay_fallback", "order:r3,direct")
	u = UpdateRule(u, config.GatewayRule{MAC: "52:54:00:00:00:01", Target: "r1", Fallback: "r3"})
	u = UpdateDomainRule(u, config.GatewayDomainRule{Domain: "example.com", Target: "r1", Fallback: "order:r3"})
	u = UpdateDestRule(u, config.GatewayDestRule{Proto: "udp", Addr: "1.1.1.1/32", PortStart: 443, PortEnd: 443, Target: "r1", Fallback: "direct"})

	uAST, err := Parse(u)
	if err != nil {
		t.Fatalf("Parse(Updated) failed: %v\n%s", err, u)
	}
	uGW, err := Compile(uAST, WithValidRelays([]string{"r1", "r2", "r3"}))
	if err != nil {
		t.Fatalf("Compile(Updated) failed: %v", err)
	}
	if uGW.RelayFallback != "order:r3,direct" ||
		uGW.Rules[0].Fallback != "r3" ||
		uGW.DomainRules[0].Fallback != "order:r3" ||
		uGW.DestRules[0].Fallback != "direct" {
		t.Fatalf("updater round-trip mismatch: %+v", uGW)
	}
}
