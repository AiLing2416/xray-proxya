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
	for _, omitted := range []string{"tcp_relay", "udp_relay", "quic_policy", "local_tcp_relay", "local_udp_relay", "local_quic_policy", "zone_default_quic_policies", "tcp_target", "udp_target"} {
		if strings.Contains(outStr, omitted) {
			t.Errorf("expected %q omitted in JSON for legacy config, got: %s", omitted, outStr)
		}
	}
}

func TestGatewayRouteProfile_RuleLevelQUIC(t *testing.T) {
	// Normalization preserves relay alias case while lowercasing built-in keywords
	if got := NormalizeRuleQUICPolicy(" BLOCK "); got != QUICPolicyBlock {
		t.Fatalf("NormalizeRuleQUICPolicy(BLOCK) = %q, want block", got)
	}
	if got := NormalizeRuleQUICPolicy("DIRECT"); got != QUICPolicyDirect {
		t.Fatalf("NormalizeRuleQUICPolicy(DIRECT) = %q, want direct", got)
	}
	if got := NormalizeRuleQUICPolicy("UDP"); got != QUICPolicyUDP {
		t.Fatalf("NormalizeRuleQUICPolicy(UDP) = %q, want udp", got)
	}
	if got := NormalizeRuleQUICPolicy("TCP"); got != QUICPolicyTCP {
		t.Fatalf("NormalizeRuleQUICPolicy(TCP) = %q, want tcp", got)
	}
	if got := NormalizeRuleQUICPolicy("HK-Relay1"); got != "HK-Relay1" {
		t.Fatalf("NormalizeRuleQUICPolicy(HK-Relay1) = %q, want HK-Relay1", got)
	}
	if !IsRelayAliasQUICTarget("HK-Relay1") || IsRelayAliasQUICTarget("block") || IsRelayAliasQUICTarget("direct") || IsRelayAliasQUICTarget("udp") || IsRelayAliasQUICTarget("tcp") || IsRelayAliasQUICTarget("") {
		t.Fatalf("unexpected IsRelayAliasQUICTarget classification")
	}

	// 1. Non-split relay with explicit quic=block
	pNonSplitBlock := ResolveGatewayRouteProfileWithQUIC("r1", "", "", "block")
	if pNonSplitBlock.IsSplit() || !pNonSplitBlock.UsesRelay() || pNonSplitBlock.IsPureDirect() || pNonSplitBlock.IsPureBlock() {
		t.Fatalf("unexpected predicates for %+v", pNonSplitBlock)
	}
	if got := pNonSplitBlock.EffectiveQUICAction(QUICPolicyUDP); got != QUICPolicyBlock {
		t.Fatalf("EffectiveQUICAction = %q, want block", got)
	}
	if !pNonSplitBlock.NeedsQUICSniffing(QUICPolicyUDP) || !pNonSplitBlock.NeedsTProxy(QUICPolicyUDP) {
		t.Fatalf("expected NeedsQUICSniffing=true and NeedsTProxy=true for %+v", pNonSplitBlock)
	}
	if got := pNonSplitBlock.ProfileKey(); got != "p:r1|t:r1|u:r1|q:block" {
		t.Fatalf("ProfileKey = %q, want p:r1|t:r1|u:r1|q:block", got)
	}

	// 2. Non-split direct with explicit quic=block (no relay, but MUST need TProxy & QUIC sniffing!)
	pDirectBlock := ResolveGatewayRouteProfileWithQUIC("direct", "", "", "block")
	if pDirectBlock.UsesRelay() || pDirectBlock.IsPureDirect() || pDirectBlock.IsPureBlock() {
		t.Fatalf("unexpected predicates for %+v", pDirectBlock)
	}
	if got := pDirectBlock.EffectiveQUICAction(QUICPolicyUDP); got != QUICPolicyBlock {
		t.Fatalf("EffectiveQUICAction = %q, want block", got)
	}
	if !pDirectBlock.NeedsQUICSniffing(QUICPolicyUDP) || !pDirectBlock.NeedsTProxy(QUICPolicyUDP) {
		t.Fatalf("direct quic=block must require QUIC sniffing and TProxy")
	}
	if got := pDirectBlock.ProfileKey(); got != "p:direct|t:direct|u:direct|q:block" {
		t.Fatalf("ProfileKey = %q, want p:direct|t:direct|u:direct|q:block", got)
	}

	// 3. Non-split direct with explicit quic=<relay> (uses relay AND needs TProxy & sniffing)
	pDirectRelay := ResolveGatewayRouteProfileWithQUIC("direct", "", "", "r2")
	if !pDirectRelay.UsesRelay() || pDirectRelay.IsPureDirect() {
		t.Fatalf("direct quic=r2 must report UsesRelay=true and IsPureDirect=false: %+v", pDirectRelay)
	}
	if !reflect.DeepEqual(pDirectRelay.RelayAliases(), []string{"r2"}) {
		t.Fatalf("RelayAliases = %v, want [r2]", pDirectRelay.RelayAliases())
	}
	if !pDirectRelay.NeedsQUICSniffing(QUICPolicyUDP) || !pDirectRelay.NeedsTProxy(QUICPolicyUDP) {
		t.Fatalf("direct quic=r2 must require QUIC sniffing and TProxy")
	}

	// 4. Non-split direct with redundant quic=direct (still pure direct, no TProxy/sniffing needed)
	pDirectDirect := ResolveGatewayRouteProfileWithQUIC("direct", "", "", "direct")
	if !pDirectDirect.IsPureDirect() || pDirectDirect.UsesRelay() || pDirectDirect.NeedsQUICSniffing(QUICPolicyUDP) || pDirectDirect.NeedsTProxy(QUICPolicyUDP) {
		t.Fatalf("direct quic=direct must stay pure direct without TProxy/sniffing: %+v", pDirectDirect)
	}

	// 5. Split profile with explicit quic=udp overrides global set quic block!
	pSplitOptOut := ResolveGatewayRouteProfileWithQUIC("r1", "", "direct", "udp")
	if got := pSplitOptOut.EffectiveQUICAction(QUICPolicyBlock); got != QUICPolicyUDP {
		t.Fatalf("EffectiveQUICAction = %q, want udp", got)
	}
	if pSplitOptOut.NeedsQUICSniffing(QUICPolicyBlock) {
		t.Fatalf("split profile with explicit quic=udp must NOT need QUIC sniffing even under global set quic block")
	}
	if !pSplitOptOut.NeedsTProxy(QUICPolicyBlock) {
		t.Fatalf("split profile with TCP=r1 must still need TProxy")
	}
	pSplitInherit := ResolveGatewayRouteProfileWithQUIC("r1", "", "direct", "")
	if pSplitOptOut.ProfileKey() == pSplitInherit.ProfileKey() {
		t.Fatalf("quic=udp profile key (%q) must be distinct from unset quic profile key (%q)", pSplitOptOut.ProfileKey(), pSplitInherit.ProfileKey())
	}
	if got := pSplitInherit.EffectiveQUICAction(QUICPolicyBlock); got != QUICPolicyBlock || !pSplitInherit.NeedsQUICSniffing(QUICPolicyBlock) {
		t.Fatalf("split profile without explicit quic must inherit global set quic block")
	}

	// 6. Non-split profile with quic=tcp is a no-op (TCP == UDP)
	pNonSplitTCP := ResolveGatewayRouteProfileWithQUIC("r1", "", "", "tcp")
	if got := pNonSplitTCP.EffectiveQUICAction(QUICPolicyUDP); got != "" {
		t.Fatalf("non-split quic=tcp EffectiveQUICAction = %q, want empty", got)
	}
	if pNonSplitTCP.NeedsQUICSniffing(QUICPolicyUDP) {
		t.Fatalf("non-split quic=tcp must not need QUIC sniffing")
	}

	// 7. Split direct/block profile: global set quic tcp needs TProxy; set quic udp/block does not
	pDirBlk := ResolveGatewayRouteProfile("direct", "", "block")
	if pDirBlk.NeedsTProxy(QUICPolicyUDP) || pDirBlk.NeedsTProxy(QUICPolicyBlock) {
		t.Fatalf("direct udp=block should not need TProxy under global quic udp/block")
	}
	if !pDirBlk.NeedsTProxy(QUICPolicyTCP) || !pDirBlk.NeedsQUICSniffing(QUICPolicyTCP) {
		t.Fatalf("direct udp=block must need TProxy and sniffing under global quic tcp")
	}

	// 8. Pure block profile with quic=r1 stays pure block (no TProxy, no sniffing)
	pPureBlock := ResolveGatewayRouteProfileWithQUIC("block", "", "", "r1")
	if !pPureBlock.IsPureBlock() || pPureBlock.UsesRelay() || pPureBlock.NeedsTProxy(QUICPolicyUDP) || pPureBlock.NeedsQUICSniffing(QUICPolicyUDP) {
		t.Fatalf("pure block profile must never use relay/TProxy/sniffing: %+v", pPureBlock)
	}
}

func TestGatewayConfig_NeedsQUICSniffingAndTProxyBindingsWithRuleQUIC(t *testing.T) {
	// Non-split only with global set quic block -> NeedsQUICSniffing is false
	gwNoSniff := GatewayConfig{
		RelayAlias: "r1",
		QUICPolicy: QUICPolicyBlock,
	}
	if gwNoSniff.NeedsQUICSniffing() {
		t.Fatal("expected NeedsQUICSniffing=false for non-split config with global set quic block")
	}

	// Split rule opted out via quic=udp under global set quic block -> NeedsQUICSniffing is false
	gwOptOut := GatewayConfig{
		RelayAlias: "r1",
		QUICPolicy: QUICPolicyBlock,
		Rules: []GatewayRule{
			{MAC: "52:54:00:00:00:01", Target: "r1", UDPTarget: "direct", QUICPolicy: QUICPolicyUDP},
		},
	}
	if gwOptOut.NeedsQUICSniffing() {
		t.Fatal("expected NeedsQUICSniffing=false when only split path opts out with quic=udp")
	}

	// Non-split local rule with quic=block -> NeedsQUICSniffing is true
	gwLocal := GatewayConfig{
		RelayAlias:      "direct",
		LocalEnabled:    true,
		LocalRelay:      "direct",
		LocalQUICPolicy: QUICPolicyBlock,
	}
	if !gwLocal.NeedsQUICSniffing() {
		t.Fatal("expected NeedsQUICSniffing=true for local -> direct quic=block")
	}

	// TProxy bindings allocate distinct ports for distinct QUIC policies, including direct quic=block
	cfg := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			TProxyPort:      12345,
			RelayAlias:      "r1",
			UDPRelay:        "r2",
			QUICPolicy:      QUICPolicyBlock,
			LocalEnabled:    true,
			LocalRelay:      "r1",
			LocalQUICPolicy: QUICPolicyBlock,
			ZoneDefaultRelays: map[string]string{
				"eth1": "direct",
			},
			ZoneDefaultQUICPolicies: map[string]string{
				"eth1": QUICPolicyBlock,
			},
			Rules: []GatewayRule{
				{MAC: "52:54:00:00:00:01", Target: "r1", UDPTarget: "r2", QUICPolicy: QUICPolicyUDP}, // distinct from global split!
				{MAC: "52:54:00:00:00:02", Target: "direct", QUICPolicy: "r3"},                       // direct + quic=r3 -> needs TProxy
				{MAC: "52:54:00:00:00:03", Target: "direct", QUICPolicy: QUICPolicyDirect},           // redundant -> NO TProxy
				{MAC: "52:54:00:00:00:04", Target: "r1"},                                             // plain r1 -> backward compat key "r1"
			},
		},
	}

	bindings := GatewayTProxyBindings(cfg)
	want := []GatewayTProxyBinding{
		{Key: "p:r1|t:r1|u:r2", Port: 12345, IsBase: true, Profile: GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r2"}},
		{Key: "p:r1|t:r1|u:r1|q:block", Port: 12346, IsBase: false, Profile: GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r1", QUIC: "block"}},
		{Key: "p:direct|t:direct|u:direct|q:block", Port: 12347, IsBase: false, Profile: GatewayRouteProfile{Primary: "direct", TCP: "direct", UDP: "direct", QUIC: "block"}},
		{Key: "p:r1|t:r1|u:r2|q:udp", Port: 12348, IsBase: false, Profile: GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r2", QUIC: "udp"}},
		{Key: "p:direct|t:direct|u:direct|q:r3", Port: 12349, IsBase: false, Profile: GatewayRouteProfile{Primary: "direct", TCP: "direct", UDP: "direct", QUIC: "r3"}},
		{Key: "r1", Port: 12350, IsBase: false, Profile: GatewayRouteProfile{Primary: "r1", TCP: "r1", UDP: "r1"}},
	}
	if !reflect.DeepEqual(bindings, want) {
		t.Fatalf("bindings mismatch:\ngot:  %+v\nwant: %+v", bindings, want)
	}
}

func TestValidateGatewayRuleTargets_RuleLevelQUIC(t *testing.T) {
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

	// Valid: local quic=block, zone quic=direct, rule quic=r2/udp/tcp/block
	okCfg := base()
	okCfg.Gateway.LocalEnabled = true
	okCfg.Gateway.LocalRelay = "r1"
	okCfg.Gateway.LocalQUICPolicy = QUICPolicyBlock
	okCfg.Gateway.ZoneDefaultRelays = map[string]string{"eth1": "r1"}
	okCfg.Gateway.ZoneDefaultQUICPolicies = map[string]string{"eth1": QUICPolicyDirect}
	okCfg.Gateway.Rules = []GatewayRule{
		{MAC: "52:54:00:00:00:01", Target: "direct", QUICPolicy: "r2"},
		{MAC: "52:54:00:00:00:02", Target: "r1", UDPTarget: "direct", QUICPolicy: QUICPolicyUDP},
		{MAC: "52:54:00:00:00:03", Target: "r1", UDPTarget: "direct", QUICPolicy: QUICPolicyTCP},
		{MAC: "52:54:00:00:00:04", Target: "direct", QUICPolicy: QUICPolicyBlock},
	}
	if err := ValidateGatewayRuleTargets(okCfg); err != nil {
		t.Fatalf("expected valid rule-level QUIC config, got: %v", err)
	}

	// Valid: local -> direct quic=block
	localDirectBlock := base()
	localDirectBlock.Gateway.LocalEnabled = true
	localDirectBlock.Gateway.LocalRelay = "direct"
	localDirectBlock.Gateway.LocalQUICPolicy = QUICPolicyBlock
	if err := ValidateGatewayRuleTargets(localDirectBlock); err != nil {
		t.Fatalf("expected local -> direct quic=block valid, got: %v", err)
	}

	// Error cases
	cases := []struct {
		name    string
		mutate  func(*UserConfig)
		wantErr string
	}{
		{
			name:    "disabled local quic relay",
			mutate:  func(c *UserConfig) { c.Gateway.LocalRelay = "r1"; c.Gateway.LocalQUICPolicy = "r-off" },
			wantErr: "local quic relay",
		},
		{
			name: "disabled zone quic relay",
			mutate: func(c *UserConfig) {
				c.Gateway.ZoneDefaultRelays = map[string]string{"eth1": "r1"}
				c.Gateway.ZoneDefaultQUICPolicies = map[string]string{"eth1": "r-off"}
			},
			wantErr: "zone \"eth1\" quic relay",
		},
		{
			name: "missing rule quic relay",
			mutate: func(c *UserConfig) {
				c.Gateway.Rules = []GatewayRule{{MAC: "52:54:00:00:00:01", Target: "r1", QUICPolicy: "r-missing"}}
			},
			wantErr: "quic targets relay",
		},
		{
			name: "whitespace in rule quic policy",
			mutate: func(c *UserConfig) {
				c.Gateway.Rules = []GatewayRule{{MAC: "52:54:00:00:00:01", Target: "r1", QUICPolicy: "bad val"}}
			},
			wantErr: "invalid rule quic policy",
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
