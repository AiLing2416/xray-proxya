package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGatewayRouteProfile_ResolutionAndKey(t *testing.T) {
	// Non-split single-relay profile keeps backward-compatible alias key
	p1 := ResolveGatewayRouteProfile("r1", "", "")
	if p1.Primary != "r1" || p1.TCP != "r1" || p1.UDP != "r1" {
		t.Fatalf("unexpected profile: %+v", p1)
	}
	if p1.IsSplit() || !p1.UsesRelay() || p1.IsPureDirect() || p1.IsPureBlock() || p1.IsEmpty() {
		t.Fatalf("unexpected predicates for %+v", p1)
	}
	if got := p1.ProfileKey(); got != "r1" {
		t.Fatalf("ProfileKey = %q, want r1", got)
	}
	if !reflect.DeepEqual(p1.RelayAliases(), []string{"r1"}) {
		t.Fatalf("RelayAliases = %v, want [r1]", p1.RelayAliases())
	}

	// Split profile with primary fallback
	p2 := ResolveGatewayRouteProfile("r1", "", "r2")
	if p2.Primary != "r1" || p2.TCP != "r1" || p2.UDP != "r2" {
		t.Fatalf("unexpected split profile: %+v", p2)
	}
	if !p2.IsSplit() || !p2.UsesRelay() || p2.IsPureDirect() || p2.IsPureBlock() {
		t.Fatalf("unexpected predicates for %+v", p2)
	}
	if got := p2.ProfileKey(); got != "p:r1|t:r1|u:r2" {
		t.Fatalf("ProfileKey = %q, want p:r1|t:r1|u:r2", got)
	}
	if !reflect.DeepEqual(p2.RelayAliases(), []string{"r1", "r2"}) {
		t.Fatalf("RelayAliases = %v, want [r1 r2]", p2.RelayAliases())
	}

	// Advanced fail-closed primary with both overrides
	p3 := ResolveGatewayRouteProfile("BLOCK", "r2", "r1")
	if p3.Primary != "block" || p3.TCP != "r2" || p3.UDP != "r1" {
		t.Fatalf("unexpected block-primary profile: %+v", p3)
	}
	if !p3.IsSplit() || !p3.UsesRelay() || p3.IsPureBlock() {
		t.Fatalf("unexpected predicates for %+v", p3)
	}
	if got := p3.ProfileKey(); got != "p:block|t:r2|u:r1" {
		t.Fatalf("ProfileKey = %q, want p:block|t:r2|u:r1", got)
	}

	// Pure direct / block split (no proxy relay)
	p4 := ResolveGatewayRouteProfile("DIRECT", "", "BLOCK")
	if p4.Primary != "direct" || p4.TCP != "direct" || p4.UDP != "block" {
		t.Fatalf("unexpected direct/block profile: %+v", p4)
	}
	if !p4.IsSplit() || p4.UsesRelay() || p4.IsPureDirect() || p4.IsPureBlock() {
		t.Fatalf("unexpected predicates for %+v", p4)
	}
	if len(p4.RelayAliases()) != 0 {
		t.Fatalf("expected no relay aliases, got %v", p4.RelayAliases())
	}

	// Pure direct and pure block
	pDirect := ResolveGatewayRouteProfile("direct", "DIRECT", "")
	if !pDirect.IsPureDirect() || pDirect.IsSplit() || pDirect.UsesRelay() {
		t.Fatalf("expected pure direct: %+v", pDirect)
	}
	pBlock := ResolveGatewayRouteProfile("block", "", "BLOCK")
	if !pBlock.IsPureBlock() || pBlock.IsSplit() || pBlock.UsesRelay() {
		t.Fatalf("expected pure block: %+v", pBlock)
	}

	// Empty primary with identical TCP/UDP relay
	pSameNoPrimary := ResolveGatewayRouteProfile("", "r1", "r1")
	if pSameNoPrimary.ProfileKey() != "r1" {
		t.Fatalf("expected alias key r1 when Primary is empty and TCP==UDP==r1, got %q", pSameNoPrimary.ProfileKey())
	}

	// Explicit block primary with identical TCP/UDP relay keeps distinct key from plain r1
	pBlockPrimarySame := ResolveGatewayRouteProfile("block", "r1", "r1")
	if pBlockPrimarySame.ProfileKey() != "p:block|t:r1|u:r1" {
		t.Fatalf("expected distinct key when Primary differs from TCP/UDP, got %q", pBlockPrimarySame.ProfileKey())
	}
}

func TestGatewayConfig_QUICPolicyAndNoImplicitInheritance(t *testing.T) {
	if got, err := NormalizeQUICPolicy("UDP"); err != nil || got != QUICPolicyUDP {
		t.Fatalf("NormalizeQUICPolicy(UDP) = %q, %v", got, err)
	}
	if got, err := NormalizeQUICPolicy("tcp"); err != nil || got != QUICPolicyTCP {
		t.Fatalf("NormalizeQUICPolicy(tcp) = %q, %v", got, err)
	}
	if got, err := NormalizeQUICPolicy("BLOCK"); err != nil || got != QUICPolicyBlock {
		t.Fatalf("NormalizeQUICPolicy(BLOCK) = %q, %v", got, err)
	}
	if _, err := NormalizeQUICPolicy("invalid"); err == nil {
		t.Fatal("expected error for invalid QUIC policy")
	}

	gw := GatewayConfig{
		RelayAlias:        "r1",
		TCPRelay:          "r2",
		UDPRelay:          "r3",
		LocalEnabled:      true,
		LocalRelay:        "r4", // explicit local -> must NOT inherit r2/r3
		ZoneDefaultRelays: map[string]string{"eth1": "r1"}, // explicit zone -> must NOT inherit r2/r3
		Rules: []GatewayRule{
			{Interface: "eth2", Target: "r5"},
		},
	}

	if gw.EffectiveQUICPolicy() != QUICPolicyUDP {
		t.Fatalf("default EffectiveQUICPolicy = %q, want udp", gw.EffectiveQUICPolicy())
	}
	gw.QUICPolicy = "tcp"
	if gw.EffectiveQUICPolicy() != QUICPolicyTCP {
		t.Fatalf("EffectiveQUICPolicy = %q, want tcp", gw.EffectiveQUICPolicy())
	}

	wantDef := GatewayRouteProfile{Primary: "r1", TCP: "r2", UDP: "r3"}
	if got := gw.EffectiveDefaultProfile(); got != wantDef {
		t.Fatalf("EffectiveDefaultProfile = %+v, want %+v", got, wantDef)
	}

	wantLocal := GatewayRouteProfile{Primary: "r4", TCP: "r4", UDP: "r4"}
	if got := gw.EffectiveLocalProfile(); got != wantLocal {
		t.Fatalf("EffectiveLocalProfile = %+v, want %+v (must not inherit global tcp_relay/udp_relay)", got, wantLocal)
	}

	if !gw.HasExplicitZoneDefault("eth1") || gw.HasExplicitZoneDefault("eth2") {
		t.Fatalf("HasExplicitZoneDefault mismatch: eth1=%v eth2=%v", gw.HasExplicitZoneDefault("eth1"), gw.HasExplicitZoneDefault("eth2"))
	}
	wantEth1 := GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r1"}
	if got := gw.EffectiveZoneDefaultProfile("eth1"); got != wantEth1 {
		t.Fatalf("EffectiveZoneDefaultProfile(eth1) = %+v, want %+v", got, wantEth1)
	}
	// eth2 has no explicit ZoneDefault*, so EffectiveZoneDefaultProfile falls back to global default,
	// while EffectiveProfileForInterface finds the interface-only rule for eth2.
	if got := gw.EffectiveZoneDefaultProfile("eth2"); got != wantDef {
		t.Fatalf("EffectiveZoneDefaultProfile(eth2) = %+v, want %+v", got, wantDef)
	}
	wantEth2Rule := GatewayRouteProfile{Primary: "r5", TCP: "r5", UDP: "r5"}
	if got := gw.EffectiveProfileForInterface("eth2"); got != wantEth2Rule {
		t.Fatalf("EffectiveProfileForInterface(eth2) = %+v, want %+v", got, wantEth2Rule)
	}
	if !gw.HasAnySplitProfile() {
		t.Fatal("expected HasAnySplitProfile = true")
	}

	// When LocalEnabled is false and no Local* fields are set, EffectiveLocalProfile is empty
	gwNoLocal := GatewayConfig{
		RelayAlias:   "r1",
		UDPRelay:     "r2",
		LocalEnabled: false,
	}
	if got := gwNoLocal.EffectiveLocalProfile(); !got.IsEmpty() {
		t.Fatalf("expected empty EffectiveLocalProfile when LocalEnabled=false and no Local* fields, got %+v", got)
	}
	// When LocalEnabled is true and no Local* fields are set, EffectiveLocalProfile falls back to global default
	gwNoLocal.LocalEnabled = true
	if got := gwNoLocal.EffectiveLocalProfile(); got != (GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r2"}) {
		t.Fatalf("expected fallback to global default, got %+v", got)
	}
}

func TestGatewayTProxyBindings_SplitProfilesAndDeduplication(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			TProxyPort:    12345,
			RelayAlias:    "r1",
			UDPRelay:      "r2", // global split -> basePort (12345)
			LocalEnabled:  true,
			LocalRelay:    "block",
			LocalTCPRelay: "r2",
			LocalUDPRelay: "r1", // distinct split -> 12346
			ZoneDefaultRelays: map[string]string{
				"eth1": "r1", // non-split -> 12347, key "r1"
			},
			Rules: []GatewayRule{
				{MAC: "52:54:00:00:00:01", Target: "direct", UDPTarget: "block"}, // pure direct/block -> NO TProxy port
				{MAC: "52:54:00:00:00:02", Target: "r1", UDPTarget: "r2"},        // duplicate of global -> deduplicated
				{MAC: "52:54:00:00:00:03", Target: "direct", TCPTarget: "r3"},    // mixed direct/relay -> 12348
			},
		},
	}

	bindings := GatewayTProxyBindings(cfg)
	if len(bindings) != 4 {
		t.Fatalf("expected 4 bindings, got %d: %+v", len(bindings), bindings)
	}

	want := []GatewayTProxyBinding{
		{Key: "p:r1|t:r1|u:r2", Port: 12345, IsBase: true, Profile: GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r2"}},
		{Key: "p:block|t:r2|u:r1", Port: 12346, IsBase: false, Profile: GatewayRouteProfile{Primary: "block", TCP: "r2", UDP: "r1"}},
		{Key: "r1", Port: 12347, IsBase: false, Profile: GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r1"}},
		{Key: "p:direct|t:r3|u:direct", Port: 12348, IsBase: false, Profile: GatewayRouteProfile{Primary: "direct", TCP: "r3", UDP: "direct"}},
	}
	if !reflect.DeepEqual(bindings, want) {
		t.Fatalf("bindings mismatch:\ngot:  %+v\nwant: %+v", bindings, want)
	}

	ports := GatewayTProxyPorts(cfg)
	if len(ports) != 4 || ports["p:r1|t:r1|u:r2"] != 12345 || ports["r1"] != 12347 {
		t.Fatalf("unexpected GatewayTProxyPorts: %+v", ports)
	}
}

func TestValidateGatewayRuleTargets_SplitTargetsAndQUIC(t *testing.T) {
	base := func() *UserConfig {
		return &UserConfig{
			Role: RoleGateway,
			CustomOutbounds: []CustomOutbound{
				{Alias: "r1", Enabled: true},
				{Alias: "r2", Enabled: true},
				{Alias: "r-off", Enabled: false},
			},
			Gateway: GatewayConfig{
				RelayAlias: "r1",
			},
		}
	}

	// Valid split config
	okCfg := base()
	okCfg.Gateway.TCPRelay = "r1"
	okCfg.Gateway.UDPRelay = "r2"
	okCfg.Gateway.QUICPolicy = "tcp"
	okCfg.Gateway.LocalEnabled = true
	okCfg.Gateway.LocalRelay = "block"
	okCfg.Gateway.LocalTCPRelay = "r2"
	okCfg.Gateway.LocalUDPRelay = "r1"
	okCfg.Gateway.ZoneDefaultRelays = map[string]string{"eth1": "direct"}
	okCfg.Gateway.ZoneDefaultUDPRelays = map[string]string{"eth1": "r2"}
	okCfg.Gateway.Rules = []GatewayRule{{MAC: "52:54:00:00:00:01", Target: "r1", TCPTarget: "r2", UDPTarget: "direct"}}
	if err := ValidateGatewayRuleTargets(okCfg); err != nil {
		t.Fatalf("expected valid split config, got error: %v", err)
	}

	// Valid: both TCPRelay and UDPRelay set without RelayAlias
	bothNoPrimary := base()
	bothNoPrimary.Gateway.RelayAlias = ""
	bothNoPrimary.Gateway.TCPRelay = "r1"
	bothNoPrimary.Gateway.UDPRelay = "r2"
	if err := ValidateGatewayRuleTargets(bothNoPrimary); err != nil {
		t.Fatalf("expected valid config with both tcp_relay and udp_relay without relay_alias, got: %v", err)
	}

	// Error cases
	cases := []struct {
		name    string
		mutate  func(*UserConfig)
		wantErr string
	}{
		{
			name:    "invalid quic policy",
			mutate:  func(c *UserConfig) { c.Gateway.QUICPolicy = "drop" },
			wantErr: "invalid quic policy",
		},
		{
			name: "tcp_relay without relay_alias or udp_relay",
			mutate: func(c *UserConfig) {
				c.Gateway.RelayAlias = ""
				c.Gateway.TCPRelay = "r1"
			},
			wantErr: "requires a primary relay_alias",
		},
		{
			name:    "disabled tcp_relay",
			mutate:  func(c *UserConfig) { c.Gateway.TCPRelay = "r-off" },
			wantErr: "tcp_relay",
		},
		{
			name:    "missing udp_relay",
			mutate:  func(c *UserConfig) { c.Gateway.UDPRelay = "r-missing" },
			wantErr: "udp_relay",
		},
		{
			name:    "disabled local tcp relay",
			mutate:  func(c *UserConfig) { c.Gateway.LocalTCPRelay = "r-off" },
			wantErr: "local tcp relay",
		},
		{
			name:    "disabled local udp relay",
			mutate:  func(c *UserConfig) { c.Gateway.LocalUDPRelay = "r-off" },
			wantErr: "local udp relay",
		},
		{
			name: "local effective TCP is block",
			mutate: func(c *UserConfig) {
				c.Gateway.LocalEnabled = true
				c.Gateway.LocalRelay = "block"
				c.Gateway.LocalUDPRelay = "r1"
			},
			wantErr: "cannot resolve TCP target to 'block'",
		},
		{
			name: "disabled zone tcp relay",
			mutate: func(c *UserConfig) {
				c.Gateway.ZoneDefaultRelays = map[string]string{"eth1": "r1"}
				c.Gateway.ZoneDefaultTCPRelays = map[string]string{"eth1": "r-off"}
			},
			wantErr: "zone \"eth1\" tcp relay",
		},
		{
			name: "disabled zone udp relay",
			mutate: func(c *UserConfig) {
				c.Gateway.ZoneDefaultRelays = map[string]string{"eth1": "r1"}
				c.Gateway.ZoneDefaultUDPRelays = map[string]string{"eth1": "r-off"}
			},
			wantErr: "zone \"eth1\" udp relay",
		},
		{
			name: "disabled rule tcp target",
			mutate: func(c *UserConfig) {
				c.Gateway.Rules = []GatewayRule{{Interface: "eth1", Target: "r1", TCPTarget: "r-off"}}
			},
			wantErr: "r-off",
		},
		{
			name: "disabled rule udp target",
			mutate: func(c *UserConfig) {
				c.Gateway.Rules = []GatewayRule{{Interface: "eth1", Target: "r1", UDPTarget: "r-off"}}
			},
			wantErr: "r-off",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mutate(cfg)
			err := ValidateGatewayRuleTargets(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestGatewayRule_ValidateAndJSONBackwardCompat(t *testing.T) {
	norm, err := ValidateGatewayRule(GatewayRule{
		MAC:       "52-54-00-83-00-11",
		Target:    "DIRECT",
		TCPTarget: "r1",
		UDPTarget: "BLOCK",
	})
	if err != nil {
		t.Fatalf("ValidateGatewayRule failed: %v", err)
	}
	if norm.MAC != "52:54:00:83:00:11" || norm.Target != "direct" || norm.TCPTarget != "r1" || norm.UDPTarget != "block" {
		t.Fatalf("unexpected normalized rule: %+v", norm)
	}

	// Legacy JSON without new fields unmarshals cleanly with default QUICPolicy == "udp"
	legacyJSON := `{"local_enabled":true,"lan_enabled":true,"relay_alias":"r1","lan_interface":"eth1","rules":[{"mac":"52:54:00:83:00:11","target":"r2"}]}`
	var gw GatewayConfig
	if err := json.Unmarshal([]byte(legacyJSON), &gw); err != nil {
		t.Fatalf("unmarshal legacy JSON failed: %v", err)
	}
	if gw.EffectiveQUICPolicy() != QUICPolicyUDP || gw.TCPRelay != "" || gw.UDPRelay != "" {
		t.Fatalf("unexpected legacy defaults: %+v", gw)
	}
	if gw.Rules[0].EffectiveProfile() != (GatewayRouteProfile{Primary: "r2", TCP: "r2", UDP: "r2"}) {
		t.Fatalf("unexpected legacy rule profile: %+v", gw.Rules[0].EffectiveProfile())
	}

	// Marshal omits empty split fields
	out, err := json.Marshal(&gw)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	outStr := string(out)
	for _, omitted := range []string{"tcp_relay", "udp_relay", "quic_policy", "local_tcp_relay", "local_udp_relay", "tcp_target", "udp_target"} {
		if strings.Contains(outStr, omitted) {
			t.Errorf("expected %q omitted in JSON for legacy config, got: %s", omitted, outStr)
		}
	}
}
