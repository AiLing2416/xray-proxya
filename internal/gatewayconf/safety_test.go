package gatewayconf

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func TestCompile_RejectsDuplicateSetExactAndAllAliasesWithBothLineNumbers(t *testing.T) {
	// 1. All 14 alias pairs (tested in both orders, same and different values)
	aliasPairs := []struct {
		k1, v1 string
		k2, v2 string
	}{
		{"nat", "false", "nat_disabled", "true"},
		{"nat", "true", "nat_disabled", "true"},
		{"tun", "true", "tun_enabled", "false"},
		{"wan", "eth0", "wan_interface", "eth1"},
		{"tproxy_port", "12345", "tproxy", "12345"},
		{"relay", "hk", "relay_alias", "jp"},
		{"tcp_relay", "hk", "tcp_relay_alias", "hk"},
		{"udp_relay", "hk", "udp_relay_alias", "jp"},
		{"quic", "udp", "quic_policy", "block"},
		{"failover", "passive", "failover_mode", "off"},
		{"local", "true", "local_enabled", "true"},
		{"lan", "true", "lan_enabled", "false"},
		{"lan_interfaces", "eth1", "lan_interface", "eth2"},
		{"fail_open", "true", "failopen", "false"},
		{"bootstrap_dns", "1.1.1.1", "dns_bootstrap", "8.8.8.8"},
	}

	for _, tc := range aliasPairs {
		for _, reversed := range []bool{false, true} {
			firstK, firstV := tc.k1, tc.v1
			secondK, secondV := tc.k2, tc.v2
			if reversed {
				firstK, firstV = tc.k2, tc.v2
				secondK, secondV = tc.k1, tc.v1
			}
			name := fmt.Sprintf("alias_%s_then_%s", firstK, secondK)
			t.Run(name, func(t *testing.T) {
				// Line 1: comment
				// Line 2: first set
				// Line 3: blank
				// Line 4: comment
				// Line 5: duplicate set
				conf := fmt.Sprintf("# header\nset %s %s\n\n# middle\nset %s %s\n", firstK, firstV, secondK, secondV)
				ast, err := Parse(conf)
				if err != nil {
					t.Fatalf("Parse failed: %v", err)
				}
				_, err = Compile(ast)
				if err == nil {
					t.Fatalf("expected CompileError for duplicate %s/%s, got nil", firstK, secondK)
				}
				var ce *CompileError
				if !errors.As(err, &ce) {
					t.Fatalf("expected *CompileError, got %T: %v", err, err)
				}
				if ce.Line != 5 {
					t.Fatalf("expected CompileError.Line=5, got %d (err=%v)", ce.Line, err)
				}
				msg := err.Error()
				if !strings.Contains(msg, "line 5") || !strings.Contains(msg, "line 2") {
					t.Fatalf("error must include BOTH line numbers (line 5 and line 2), got: %s", msg)
				}
				if !strings.Contains(msg, secondK) || !strings.Contains(msg, firstK) {
					t.Fatalf("error should mention both keys %q and %q, got: %s", firstK, secondK, msg)
				}
			})
		}
	}

	// 2. Exact duplicates (same value and different value) across EVERY set key handled by Compile
	allKeys := []struct {
		key    string
		v1, v2 string
	}{
		{"state", "proxy", "disabled"},
		{"mode", "tproxy", "tproxy"},
		{"tun", "true", "true"},
		{"nat", "false", "true"},
		{"nat_disabled", "true", "true"},
		{"wan", "eth0", "eth1"},
		{"tproxy_port", "12345", "12346"},
		{"reload_drain", "30", "60"},
		{"bypass_countries", "CN", "CN,JP"},
		{"bypass_dns", "1.1.1.1", "8.8.8.8"},
		{"dns_mode", "local", "intercept"},
		{"dns_listen", ":53", "127.0.0.1:5353"},
		{"dns_strategy", "UseIP", "UseIPv4"},
		{"dns_servers", "1.1.1.1", "8.8.8.8"},
		{"bootstrap_dns", "1.1.1.1", "8.8.8.8"},
		{"relay", "hk", "hk"},
		{"relay_fallback", "direct", "jp"},
		{"tcp_relay", "hk", "jp"},
		{"udp_relay", "hk", "jp"},
		{"quic", "udp", "block"},
		{"failover", "passive", "off"},
		{"failover_probe_url", "https://example.com/204", "off"},
		{"local", "true", "false"},
		{"lan", "true", "true"},
		{"fail_open", "true", "false"},
		{"lan_interfaces", "eth1", "eth2"},
	}

	for _, tc := range allKeys {
		t.Run("exact_"+tc.key, func(t *testing.T) {
			// Line 1: def zone wan eth0
			// Line 2: def zone lan eth1
			// Line 3: first set
			// Line 4: comment
			// Line 5: comment
			// Line 6: duplicate set
			conf := fmt.Sprintf("def zone wan eth0\ndef zone lan eth1\nset %s %s\n# a\n# b\nset %s %s\n", tc.key, tc.v1, tc.key, tc.v2)
			ast, err := Parse(conf)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			_, err = Compile(ast)
			if err == nil {
				t.Fatalf("expected duplicate CompileError for %q, got nil", tc.key)
			}
			var ce *CompileError
			if !errors.As(err, &ce) {
				t.Fatalf("expected *CompileError, got %T: %v", err, err)
			}
			if ce.Line != 6 {
				t.Fatalf("expected CompileError.Line=6, got %d (err=%v)", ce.Line, err)
			}
			msg := err.Error()
			if !strings.Contains(msg, "line 6") || !strings.Contains(msg, "line 3") {
				t.Fatalf("error must report both line 6 and line 3, got: %s", msg)
			}
		})
	}
}

func TestNatAndNatDisabledAliasConsistency(t *testing.T) {
	if !matchSetKey("nat", "nat_disabled") || !matchSetKey("nat_disabled", "nat") {
		t.Fatal("matchSetKey must treat nat and nat_disabled as aliases")
	}
	if !IsManagedSetKey("nat") || !IsManagedSetKey("nat_disabled") {
		t.Fatal("IsManagedSetKey must be true for both nat and nat_disabled")
	}
	if canonicalManagedKey("nat_disabled") != "nat" {
		t.Fatalf("canonicalManagedKey(nat_disabled) = %q, want nat", canonicalManagedKey("nat_disabled"))
	}

	// 1. DetectConflicts catches set nat_disabled outside AUTO-CONFIG and puts canonical "set nat " first for TUI matching
	adopted := SyncAutoConfig("def zone wan eth0\n", &config.GatewayConfig{State: "proxy", Mode: "tproxy", NATDisabled: true})
	conflicted := adopted + "\nset nat_disabled true\n"
	conflicts := DetectConflicts(conflicted)
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "set nat (via nat_disabled)") {
		t.Fatalf("DetectConflicts must report canonical 'set nat (via nat_disabled)' outside AUTO-CONFIG, got %v", conflicts)
	}

	// 2. SyncAutoConfig NEVER kidnaps outside set nat_disabled into AUTO-CONFIG and never duplicates it
	preBlock := "# user file\ndef zone wan eth0\nset state proxy\nset nat_disabled true\n"
	synced := SyncAutoConfig(preBlock, &config.GatewayConfig{State: "proxy", Mode: "tproxy", NATDisabled: true, QUICPolicy: "block"})
	if !strings.Contains(synced, "set nat_disabled true") || !strings.Contains(synced, "set state proxy") {
		t.Fatalf("outside user set lines must stay verbatim:\n%s", synced)
	}
	if strings.Contains(synced, "set nat false") {
		t.Fatalf("SyncAutoConfig must not duplicate outside set nat_disabled as set nat inside AUTO-CONFIG:\n%s", synced)
	}
	if !strings.Contains(synced, "set quic block") {
		t.Fatalf("SyncAutoConfig should write newly set unset key quic inside AUTO-CONFIG:\n%s", synced)
	}
	if c := DetectConflicts(synced); len(c) != 0 {
		t.Fatalf("outside-only nat_disabled must not be reported as conflict: %v\n%s", c, synced)
	}
	if !ReadOnlySetKeys(synced)["nat"] {
		t.Fatalf("expected nat_disabled outside AUTO-CONFIG to be marked read-only as canonical 'nat'")
	}
	// UpdateSet must refuse duplicating outside nat_disabled inside AUTO-CONFIG.
	if skipped := UpdateSet(synced, "nat", "true"); skipped != synced {
		t.Fatalf("UpdateSet(nat) must skip when nat_disabled already exists outside AUTO-CONFIG:\n%s", skipped)
	}
	ast, err := Parse(synced)
	if err != nil {
		t.Fatalf("Parse after SyncAutoConfig failed: %v", err)
	}
	compiled, err := Compile(ast)
	if err != nil || !compiled.NATDisabled || compiled.QUICPolicy != "block" {
		t.Fatalf("Compile after SyncAutoConfig failed: err=%v gw=%+v", err, compiled)
	}

	// 3. UpdateSet on adopted block (when nat is inside block and NOT outside) handles nat_disabled with polarity inversion
	u1 := UpdateSet(adopted, "nat_disabled", "false")
	if !strings.Contains(u1, "set nat true") || strings.Contains(u1, "set nat false") || strings.Contains(u1, "nat_disabled") {
		t.Fatalf("UpdateSet(nat_disabled=false) inside block should rewrite to set nat true:\n%s", u1)
	}
	if _, err := compileText(u1); err != nil {
		t.Fatalf("adopted UpdateSet(nat_disabled) produced invalid config: %v\n%s", err, u1)
	}

	// 4. DeleteSet(nat_disabled) deletes set nat inside AUTO-CONFIG
	d1 := DeleteSet(u1, "nat_disabled")
	if strings.Contains(d1, "set nat") {
		t.Fatalf("DeleteSet(nat_disabled) should delete set nat inside AUTO-CONFIG:\n%s", d1)
	}

	// 5. Unadopted file: UpdateSet/UpdateSetIfExists invert polarity and comment out duplicates
	unadoptedDup := "set state proxy\nset nat true\nset nat_disabled false\n"
	u2 := UpdateSet(unadoptedDup, "nat", "false")
	if !strings.Contains(u2, "set nat false") || !strings.Contains(u2, "# set nat_disabled false") {
		t.Fatalf("UpdateSet should update first match and comment out duplicate outside AUTO-CONFIG:\n%s", u2)
	}
	if gw2, err := compileText(u2); err != nil || !gw2.NATDisabled {
		t.Fatalf("compiled unadopted UpdateSet failed: err=%v gw=%+v\n%s", err, gw2, u2)
	}

	// Legacy updateGatewayContent with set nat true + NATDisabled=true does NOT double-invert
	legacyNat := "def zone lan eth1\nset state proxy\nset nat true\n"
	uLegacy1 := updateGatewayContent(legacyNat, &config.GatewayConfig{State: "proxy", Mode: "tproxy", NATDisabled: true})
	if !strings.Contains(uLegacy1, "set nat false") || strings.Contains(uLegacy1, "nat_disabled") {
		t.Fatalf("legacy updateGatewayContent(NATDisabled=true) broke set nat:\n%s", uLegacy1)
	}
	if gwL1, err := compileText(uLegacy1); err != nil || !gwL1.NATDisabled {
		t.Fatalf("legacy set nat compile mismatch: err=%v gw=%+v", err, gwL1)
	}

	// Legacy updateGatewayContent with set nat_disabled true + NATDisabled=false inverts cleanly
	legacyNatDis := "def zone lan eth1\nset state proxy\nset nat_disabled true\n"
	uLegacy2 := updateGatewayContent(legacyNatDis, &config.GatewayConfig{State: "proxy", Mode: "tproxy", NATDisabled: false})
	if !strings.Contains(uLegacy2, "set nat_disabled false") || strings.Contains(uLegacy2, "set nat ") {
		t.Fatalf("legacy updateGatewayContent(NATDisabled=false) broke set nat_disabled:\n%s", uLegacy2)
	}
	if gwL2, err := compileText(uLegacy2); err != nil || gwL2.NATDisabled {
		t.Fatalf("legacy set nat_disabled compile mismatch: err=%v gw=%+v", err, gwL2)
	}
}

func TestCommentOutOutsideAutoConfig_DeleteAllowedInsideAutoConfig(t *testing.T) {
	// Combined file containing directives both OUTSIDE and strictly INSIDE AUTO-CONFIG
	conf := `# User header
def zone wan eth0 # wan comment
def zone lan eth1 subnet=10.0.82.0/24 # lan comment
def device tv mac=52:54:00:11:22:33 zone=lan

set wan eth0
mac 52:54:00:11:22:33 -> hk-relay
dns outside.lan -> 10.0.82.10
hosts 10.0.82.11 host-outside.lan
domain outside.example.com -> hk-relay
dest 1.1.1.1:443 -> direct

# >>> AUTO-CONFIG (managed by xray-proxya)
set state proxy
set relay hk-relay
zone lan -> hk-relay
dns inside.lan -> 10.0.82.20
domain inside.example.com -> hk-relay
dest 8.8.8.8:443 -> direct
# <<< AUTO-CONFIG
`

	// 1. DeleteSet: deletes inside AUTO-CONFIG, comments out outside (unmanaged key)
	afterDelSet := DeleteSet(DeleteSet(conf, "relay"), "wan")
	if strings.Contains(afterDelSet, "set relay hk-relay") {
		t.Fatalf("DeleteSet should delete managed set inside AUTO-CONFIG:\n%s", afterDelSet)
	}
	if !strings.Contains(afterDelSet, "# set wan eth0") {
		t.Fatalf("DeleteSet should comment out set outside AUTO-CONFIG:\n%s", afterDelSet)
	}

	// 2. ClearRules: deletes zone rule inside AUTO-CONFIG, comments out mac rule outside
	afterClearRules := ClearRules(conf)
	if strings.Contains(afterClearRules, "zone lan -> hk-relay") {
		t.Fatalf("ClearRules should delete rule strictly inside AUTO-CONFIG:\n%s", afterClearRules)
	}
	if !strings.Contains(afterClearRules, "# mac 52:54:00:11:22:33 -> hk-relay") {
		t.Fatalf("ClearRules should comment out rule outside AUTO-CONFIG:\n%s", afterClearRules)
	}
	if !strings.Contains(afterClearRules, "def zone lan eth1 subnet=10.0.82.0/24 # lan comment") {
		t.Fatalf("ClearRules must never touch def lines:\n%s", afterClearRules)
	}

	// 3. ClearDNSRecords: deletes inside AUTO-CONFIG, comments out outside
	afterClearDNS := ClearDNSRecords(conf)
	if strings.Contains(afterClearDNS, "dns inside.lan -> 10.0.82.20") {
		t.Fatalf("ClearDNSRecords should delete dns strictly inside AUTO-CONFIG:\n%s", afterClearDNS)
	}
	if !strings.Contains(afterClearDNS, "# dns outside.lan -> 10.0.82.10") ||
		!strings.Contains(afterClearDNS, "# hosts 10.0.82.11 host-outside.lan") {
		t.Fatalf("ClearDNSRecords should comment out dns/hosts outside AUTO-CONFIG:\n%s", afterClearDNS)
	}

	// 4. ClearDomainRules: deletes inside AUTO-CONFIG, comments out outside
	afterClearDom := ClearDomainRules(conf)
	if strings.Contains(afterClearDom, "domain inside.example.com -> hk-relay") {
		t.Fatalf("ClearDomainRules should delete domain strictly inside AUTO-CONFIG:\n%s", afterClearDom)
	}
	if !strings.Contains(afterClearDom, "# domain outside.example.com -> hk-relay") {
		t.Fatalf("ClearDomainRules should comment out domain outside AUTO-CONFIG:\n%s", afterClearDom)
	}

	// 5. ClearDestRules: deletes inside AUTO-CONFIG, comments out outside
	afterClearDest := ClearDestRules(conf)
	if strings.Contains(afterClearDest, "dest 8.8.8.8:443 -> direct") {
		t.Fatalf("ClearDestRules should delete dest strictly inside AUTO-CONFIG:\n%s", afterClearDest)
	}
	if !strings.Contains(afterClearDest, "# dest 1.1.1.1:443 -> direct") {
		t.Fatalf("ClearDestRules should comment out dest outside AUTO-CONFIG:\n%s", afterClearDest)
	}
}

func TestUpsertZoneInterfaces_PreservesSubnetCommentsCustomZonesAndCommentsOutOutside(t *testing.T) {
	base := `# Zones
def zone wan eth0 # fiber uplink
  def zone lan eth1 subnet=10.0.82.0/24 # main lan
def zone iot eth2 subnet=10.0.83.0/24 isolate=true # iot vlan

# >>> AUTO-CONFIG
set state proxy
# <<< AUTO-CONFIG
`

	// 1. Unchanged zone interfaces: exact no-op (nothing rewritten)
	unchanged := UpsertZoneInterfaces(base, &config.GatewayConfig{
		WANInterface:       "eth0",
		LANInterfaces:      []string{"eth1", "eth2"},
		IsolatedInterfaces: []string{"eth2"},
	})
	if unchanged != base {
		t.Fatalf("UpsertZoneInterfaces must be a no-op when zones are unchanged:\ngot:\n%s\nwant:\n%s", unchanged, base)
	}

	// 2. Adding a LAN interface updates def zone lan in place, preserving subnet=, indentation, inline comment, and NOT hijacking eth2 from iot!
	addedLAN := UpsertZoneInterfaces(base, &config.GatewayConfig{
		WANInterface:       "pppoe-wan",
		LANInterfaces:      []string{"eth1", "eth3", "eth2"},
		IsolatedInterfaces: []string{"eth2"},
	})
	if !strings.Contains(addedLAN, "def zone wan pppoe-wan # fiber uplink") {
		t.Fatalf("wan update dropped inline comment:\n%s", addedLAN)
	}
	if !strings.Contains(addedLAN, "  def zone lan eth1, eth3 subnet=10.0.82.0/24 # main lan") {
		t.Fatalf("lan update dropped subnet=, indentation, or comment (or hijacked iot):\n%s", addedLAN)
	}
	if !strings.Contains(addedLAN, "def zone iot eth2 subnet=10.0.83.0/24 isolate=true # iot vlan") {
		t.Fatalf("custom iot zone was altered:\n%s", addedLAN)
	}

	// 3. Clearing WAN & LAN outside AUTO-CONFIG comments them out instead of deleting
	cleared := UpsertZoneInterfaces(base, &config.GatewayConfig{})
	if !strings.Contains(cleared, "# def zone wan eth0 # fiber uplink") {
		t.Fatalf("clearing wan outside AUTO-CONFIG must comment out, not delete:\n%s", cleared)
	}
	if !strings.Contains(cleared, "  # def zone lan eth1 subnet=10.0.82.0/24 # main lan") {
		t.Fatalf("clearing lan outside AUTO-CONFIG must comment out preserving subnet=:\n%s", cleared)
	}

	// 4. Switching sole LAN zone to isolated updates in place preserving subnet=
	soleLAN := "def zone wan eth0\ndef zone lan eth1 subnet=10.0.82.0/24 # office\n"
	isoOnly := UpsertZoneInterfaces(soleLAN, &config.GatewayConfig{
		WANInterface:       "eth0",
		LANInterfaces:      []string{"eth1"},
		IsolatedInterfaces: []string{"eth1"},
	})
	if !strings.Contains(isoOnly, "def zone lan eth1 subnet=10.0.82.0/24 isolate=true # office") {
		t.Fatalf("isolating sole lan zone should update in place preserving subnet=:\n%s", isoOnly)
	}

	// 5. Clearing def zone inside AUTO-CONFIG IS allowed to delete
	inBlock := "# >>> AUTO-CONFIG\ndef zone wan eth0\nset state proxy\n# <<< AUTO-CONFIG\n"
	clearedInBlock := UpsertZoneInterfaces(inBlock, &config.GatewayConfig{})
	if strings.Contains(clearedInBlock, "def zone wan eth0") {
		t.Fatalf("clearing def zone strictly inside AUTO-CONFIG should delete it:\n%s", clearedInBlock)
	}
}

func TestUpdateGatewayContent_NonDestructiveOnEmptySlicesAndParseErrors(t *testing.T) {
	// 1. Hand-written v0.5.8 config without AUTO-CONFIG: empty non-nil slices must NOT clear zone rules
	conf := `# v0.5.8 hand-written gateway.conf
def zone wan eth0
def zone lan eth1 subnet=10.0.82.0/24
set state proxy
set mode tproxy
set lan true
set relay hk-relay
set nat false
zone lan -> hk-relay
`
	gw, err := compileText(conf)
	if err != nil {
		t.Fatalf("compileText failed: %v", err)
	}
	// Simulate JSON unmarshaling producing empty non-nil slices/maps
	gw.Rules = []config.GatewayRule{}
	gw.DNSRecords = map[string][]string{}
	gw.DomainRules = []config.GatewayDomainRule{}
	gw.DestRules = []config.GatewayDestRule{}

	updated := updateGatewayContent(conf, gw)
	if updated != conf {
		t.Fatalf("empty non-nil slices/maps should not modify hand-written gateway.conf:\ngot:\n%s\nwant:\n%s", updated, conf)
	}

	// 2. Uncompilable content (e.g. syntax error / unknown directive) must NOT wipe or comment out rules
	broken := `def zone lan eth1
set unknown_future_key foo
mac 52:54:00:11:22:33 -> direct
domain openai.com -> hk-relay
`
	afterBroken := updateGatewayContent(broken, &config.GatewayConfig{State: "proxy", NATDisabled: true})
	if !strings.Contains(afterBroken, "\nmac 52:54:00:11:22:33 -> direct") ||
		!strings.Contains(afterBroken, "\ndomain openai.com -> hk-relay") {
		t.Fatalf("updateGatewayContent must not clear rules when content has a compile error:\n%s", afterBroken)
	}

	// 3. Duplicate set in unadopted file gets deduplicated (commented out) cleanly by legacy updater
	dupNat := `def zone lan eth1
set nat false
set nat true
mac 52:54:00:11:22:33 -> direct
`
	afterDup := updateGatewayContent(dupNat, &config.GatewayConfig{
		NATDisabled: true,
		Rules:       []config.GatewayRule{{MAC: "52:54:00:11:22:33", Target: "direct"}},
	})
	if !strings.Contains(afterDup, "\nset nat false\n") || !strings.Contains(afterDup, "\n# set nat true\n") {
		t.Fatalf("expected duplicate set nat outside AUTO-CONFIG to be commented out:\n%s", afterDup)
	}
	if _, err := compileText(afterDup); err != nil {
		t.Fatalf("deduplicated content should compile cleanly, got: %v\n%s", err, afterDup)
	}
}

func compileText(conf string) (*config.GatewayConfig, error) {
	ast, err := Parse(conf)
	if err != nil {
		return nil, err
	}
	return Compile(ast)
}
