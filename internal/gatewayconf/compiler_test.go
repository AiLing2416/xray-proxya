package gatewayconf

import (
	"reflect"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestCompile_Basic(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1, eth2
local -> relay-main
zone lan -> relay-main
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if cfg.WANInterface != "eth0" {
		t.Errorf("WANInterface = %q, want eth0", cfg.WANInterface)
	}
	if len(cfg.LANInterfaces) != 2 || cfg.LANInterfaces[0] != "eth1" || cfg.LANInterfaces[1] != "eth2" {
		t.Errorf("LANInterfaces = %v, want [eth1 eth2]", cfg.LANInterfaces)
	}
	if !cfg.LocalEnabled {
		t.Errorf("LocalEnabled = false, want true")
	}
	if !cfg.LANEnabled {
		t.Errorf("LANEnabled = false, want true")
	}
	if cfg.RelayAlias != "relay-main" {
		t.Errorf("RelayAlias = %q, want relay-main", cfg.RelayAlias)
	}
	if len(cfg.Rules) != 0 {
		t.Errorf("expected 0 specific rules, got %d", len(cfg.Rules))
	}
}

func TestCompile_DeviceAliasExpansion(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def device tv mac=52:54:00:84:00:11 zone=lan
def device pad mac=52:54:00:84:00:12

device tv -> relay-jp
device pad -> direct interface=eth1
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(cfg.Rules))
	}

	r0 := cfg.Rules[0]
	if r0.MAC != "52:54:00:84:00:11" || r0.Interface != "eth1" || r0.Target != "relay-jp" {
		t.Errorf("r0 = %+v, want MAC=52:54:00:84:00:11, Interface='eth1', Target=relay-jp", r0)
	}

	r1 := cfg.Rules[1]
	if r1.MAC != "52:54:00:84:00:12" || r1.Interface != "eth1" || r1.Target != "direct" {
		t.Errorf("r1 = %+v, want MAC=52:54:00:84:00:12, Interface=eth1, Target=direct", r1)
	}
}

func TestCompile_GroupExpansion(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def device tv mac=52:54:00:84:00:11
def device pad mac=52:54:00:84:00:12
def group streaming tv, pad

group streaming -> relay-hk
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules expanded from group, got %d", len(cfg.Rules))
	}

	if cfg.Rules[0].MAC != "52:54:00:84:00:11" || cfg.Rules[0].Target != "relay-hk" {
		t.Errorf("rule[0] = %+v", cfg.Rules[0])
	}
	if cfg.Rules[1].MAC != "52:54:00:84:00:12" || cfg.Rules[1].Target != "relay-hk" {
		t.Errorf("rule[1] = %+v", cfg.Rules[1])
	}
}

func TestCompile_NestedAndDeduplicatedGroupExpansion(t *testing.T) {
	input := `
def zone lan eth1
def device dev1 mac=52:54:00:84:00:01
def device dev2 mac=52:54:00:84:00:02
def device dev3 mac=52:54:00:84:00:03

def group sub1 dev1, dev2
def group all_devs sub1, dev2, dev3

group all_devs -> block
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	// dev2 is present in both sub1 and all_devs, so deduplicated to 3 rules
	if len(cfg.Rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(cfg.Rules))
	}
	expectedMACs := []string{"52:54:00:84:00:01", "52:54:00:84:00:02", "52:54:00:84:00:03"}
	for i, mac := range expectedMACs {
		if cfg.Rules[i].MAC != mac || cfg.Rules[i].Target != "block" {
			t.Errorf("rule[%d] = %+v, want MAC=%s, Target=block", i, cfg.Rules[i], mac)
		}
	}
}

func TestCompile_CircularGroupDetection(t *testing.T) {
	input := `
def device tv mac=52:54:00:84:00:11
def group groupA groupB
def group groupB groupA

group groupA -> block
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	_, err = Compile(ast)
	if err == nil {
		t.Fatalf("expected circular group error, got nil")
	}

	if !strings.Contains(err.Error(), "circular group reference") {
		t.Errorf("expected circular reference error, got %q", err.Error())
	}
}

func TestCompile_TargetValidation(t *testing.T) {
	inputValid := `
def zone lan eth1
local -> relay-us
zone lan -> direct
`
	astValid, _ := Parse(inputValid)
	_, err := Compile(astValid, WithValidRelays([]string{"relay-us"}))
	if err != nil {
		t.Fatalf("expected valid compile, got error: %v", err)
	}

	inputInvalid := `
def zone lan eth1
local -> non-existent-relay
`
	astInvalid, _ := Parse(inputInvalid)
	_, err = Compile(astInvalid, WithValidRelays([]string{"relay-us"}))
	if err == nil {
		t.Fatalf("expected invalid relay error, got nil")
	}
	if !strings.Contains(err.Error(), "target relay \"non-existent-relay\" does not exist or is disabled") {
		t.Errorf("expected missing relay error, got: %v", err)
	}
}

func TestCompile_UserConfigValidation(t *testing.T) {
	userCfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode: "tproxy",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-jp", Enabled: true},
			{Alias: "relay-disabled", Enabled: false},
		},
	}

	input := `
def zone lan eth1
local -> relay-disabled
`
	ast, _ := Parse(input)
	_, err := Compile(ast, WithUserConfig(userCfg))
	if err == nil {
		t.Fatalf("expected error referencing disabled relay, got nil")
	}
	if !strings.Contains(err.Error(), "does not exist or is disabled") {
		t.Errorf("expected disabled relay error, got: %v", err)
	}
}

func TestCompile_ZoneRules(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def zone guest eth2
def zone iot eth3

local -> relay-main
zone lan -> relay-main
zone guest -> direct
zone iot -> block
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules for guest and iot, got %d", len(cfg.Rules))
	}

	if cfg.Rules[0].Interface != "eth2" || cfg.Rules[0].Target != "direct" {
		t.Errorf("guest rule = %+v, want eth2 -> direct", cfg.Rules[0])
	}
	if cfg.Rules[1].Interface != "eth3" || cfg.Rules[1].Target != "block" {
		t.Errorf("iot rule = %+v, want eth3 -> block", cfg.Rules[1])
	}
}

func TestCompile_IPRules(t *testing.T) {
	input := `
def zone lan eth1 subnet=192.168.1.0/24
def zone iot eth2 subnet=192.168.2.0/24
def device tv mac=52:54:00:84:00:11 ip=192.168.1.50
def device printer mac=52:54:00:84:00:22 ip=192.168.2.80

# 1. IP matches device tv
ip 192.168.1.50 -> relay-jp
# 2. IP matches zone iot subnet
ip 192.168.2.0/24 -> block
# 3. Native L3 IP rule (unbound to device/zone)
ip 192.168.1.95 -> direct
# 4. Native L3 CIDR rule
ip 10.0.0.0/24 -> relay-hk
# 5. Native L3 IP rule with interface
ip 192.168.1.96 -> direct interface=eth1
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if len(cfg.Rules) != 5 {
		t.Fatalf("expected 5 rules, got %d", len(cfg.Rules))
	}

	if cfg.Rules[0].MAC != "52:54:00:84:00:11" || cfg.Rules[0].Target != "relay-jp" {
		t.Errorf("rule[0] = %+v, want tv MAC", cfg.Rules[0])
	}
	if cfg.Rules[1].Interface != "eth2" || cfg.Rules[1].IP != "192.168.2.0/24" || cfg.Rules[1].Target != "block" {
		t.Errorf("rule[1] = %+v, want eth2 and 192.168.2.0/24 from iot subnet", cfg.Rules[1])
	}
	if cfg.Rules[2].IP != "192.168.1.95" || cfg.Rules[2].Target != "direct" {
		t.Errorf("rule[2] = %+v, want pure IP direct", cfg.Rules[2])
	}
	if cfg.Rules[3].IP != "10.0.0.0/24" || cfg.Rules[3].Target != "relay-hk" {
		t.Errorf("rule[3] = %+v, want pure CIDR relay-hk", cfg.Rules[3])
	}
	if cfg.Rules[4].IP != "192.168.1.96" || cfg.Rules[4].Interface != "eth1" || cfg.Rules[4].Target != "direct" {
		t.Errorf("rule[4] = %+v, want IP+Interface direct", cfg.Rules[4])
	}
}

func TestCompile_CIDRDoesNotDegradeToMAC(t *testing.T) {
	input := `
def zone lan eth1
def device tv mac=52:54:00:84:00:11 ip=10.0.82.50
def device pad mac=52:54:00:84:00:12 ip=10.0.82.60

ip 10.0.82.0/24 -> direct
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if len(cfg.Rules) != 1 {
		t.Fatalf("expected 1 native CIDR rule, got %d rules: %+v", len(cfg.Rules), cfg.Rules)
	}
	if cfg.Rules[0].IP != "10.0.82.0/24" || cfg.Rules[0].Target != "direct" {
		t.Errorf("rule = %+v, want IP=10.0.82.0/24 -> direct", cfg.Rules[0])
	}
}

func TestCompile_CompileErrors(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		errContains string
	}{
		{
			name: "device undefined zone",
			input: `
def zone lan eth1
def device tv mac=52:54:00:84:00:11 zone=nonexistent
`,
			errContains: "references undefined zone \"nonexistent\"",
		},
		{
			name: "device in WAN zone",
			input: `
def zone wan eth0
def device tv mac=52:54:00:84:00:11 zone=wan
`,
			errContains: "cannot belong to WAN zone",
		},
		{
			name: "WAN and LAN interface collision",
			input: `
def zone wan eth0
def zone lan eth0, eth1
`,
			errContains: "WAN interface \"eth0\" cannot also be configured as a LAN interface",
		},
		{
			name: "rule references undefined device",
			input: `
def zone lan eth1
device unknown_dev -> direct
`,
			errContains: "undefined device \"unknown_dev\"",
		},
		{
			name: "rule references undefined group",
			input: `
def zone lan eth1
group unknown_grp -> direct
`,
			errContains: "undefined group \"unknown_grp\"",
		},
		{
			name: "group references undefined item",
			input: `
def group g1 nonexistent
`,
			errContains: "references undefined item \"nonexistent\"",
		},
		{
			name: "rule references undefined zone",
			input: `
zone nonexistent -> direct
`,
			errContains: "references undefined zone \"nonexistent\"",
		},
		{
			name: "zone rule on WAN zone",
			input: `
def zone wan eth0
zone wan -> direct
`,
			errContains: "cannot apply gateway routing rule to WAN zone",
		},
		{
			name: "invalid interface on IP rule",
			input: `
def zone lan eth1
ip 10.99.99.99 -> direct interface=inv@lid
`,
			errContains: "invalid interface name",
		},
		{
			name: "device in port forward without ip",
			input: `
def device nas mac=52:54:00:84:00:11
forward 8080 -> nas:80
`,
			errContains: "has no ip configured (add ip=<address> to def device)",
		},
		{
			name: "target neither device nor valid ip",
			input: `
forward 8080 -> unknown-nas:80
`,
			errContains: "neither a defined device nor a valid IP address",
		},
		{
			name: "duplicate wan port and proto conflict",
			input: `
forward 8080 -> 192.168.1.100:80 proto=tcp
forward 8080 -> 192.168.1.200:80 proto=tcp
`,
			errContains: "duplicate port forward on WAN port 8080 with conflicting proto",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ast, err := Parse(tc.input)
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			_, err = Compile(ast)
			if err == nil {
				t.Fatalf("expected compile error containing %q, got nil", tc.errContains)
			}
			if !strings.Contains(err.Error(), tc.errContains) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.errContains)
			}
		})
	}
}

func TestCompile_PortForwarding(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def device nas mac=52:54:00:84:00:11 ip=192.168.1.100

forward 80 -> nas:80 proto=tcp
forward 80 -> 192.168.1.200:80 proto=udp
forward 53 -> 192.168.1.53:53
forward wan:2222 -> 10.0.0.2:22 proto=tcp
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if len(cfg.PortForwards) != 4 {
		t.Fatalf("expected 4 port forwards, got %d", len(cfg.PortForwards))
	}

	pf0 := cfg.PortForwards[0]
	if pf0.WANPort != 80 || pf0.TargetIP != "192.168.1.100" || pf0.TargetPort != 80 || pf0.Proto != "tcp" {
		t.Errorf("pf0 mismatch: %+v", pf0)
	}

	pf1 := cfg.PortForwards[1]
	if pf1.WANPort != 80 || pf1.TargetIP != "192.168.1.200" || pf1.TargetPort != 80 || pf1.Proto != "udp" {
		t.Errorf("pf1 mismatch: %+v", pf1)
	}

	pf2 := cfg.PortForwards[2]
	if pf2.WANPort != 53 || pf2.TargetIP != "192.168.1.53" || pf2.TargetPort != 53 || pf2.Proto != "tcp,udp" {
		t.Errorf("pf2 mismatch: %+v", pf2)
	}

	pf3 := cfg.PortForwards[3]
	if pf3.WANPort != 2222 || pf3.TargetIP != "10.0.0.2" || pf3.TargetPort != 22 || pf3.Proto != "tcp" {
		t.Errorf("pf3 mismatch: %+v", pf3)
	}
}

func TestCompile_PortForwarding_UserConfigPortCollision(t *testing.T) {
	input := `
def zone wan eth0
forward 10085 -> 192.168.1.100:80 proto=tcp
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	userCfg := &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway: config.GatewayConfig{
			Mode: "tun",
		},
	}

	_, err = Compile(ast, WithUserConfig(userCfg))
	if err == nil {
		t.Fatal("expected collision error with APIInbound 10085, got nil")
	}
	if !strings.Contains(err.Error(), "port 10085 is used by both") {
		t.Errorf("expected collision message, got: %v", err)
	}
}

func TestCompile_ZoneIsolation(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def zone guest vmbr1 isolate=true
def zone iot eth2
zone guest -> relay-main
zone iot -> relay-main isolate=true
interface eth3 -> direct isolate=true
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	cfg, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	wantIsolated := []string{"eth2", "eth3", "vmbr1"}
	eff := cfg.EffectiveIsolatedInterfaces()
	if !reflect.DeepEqual(eff, wantIsolated) {
		t.Errorf("IsolatedInterfaces = %v, want %v", eff, wantIsolated)
	}

	// WAN zone cannot be isolated
	badWAN := `
def zone wan eth0 isolate=true
def zone lan eth1
`
	astWAN, _ := Parse(badWAN)
	if _, err := Compile(astWAN); err == nil || !strings.Contains(err.Error(), "WAN zone cannot be configured as an isolated zone") {
		t.Errorf("expected error isolating WAN zone, got: %v", err)
	}

	// WAN rule cannot be isolated
	badWANRule := `
def zone wan eth0
def zone lan eth1
zone wan -> direct isolate=true
`
	astWANRule, _ := Parse(badWANRule)
	if _, err := Compile(astWANRule); err == nil || !strings.Contains(err.Error(), "cannot apply isolate to WAN zone") {
		t.Errorf("expected error isolating WAN zone rule, got: %v", err)
	}
}

func TestCompile_DoesNotResurrectRemovedSettings(t *testing.T) {
	input := `
def zone lan eth1
local -> direct
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	userCfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:            "tproxy",
			TUNEnabled:      true,
			NATDisabled:     true,
			State:           "forward-only",
			TProxyPort:      12345,
			BypassCountries: []string{"CN"},
			BypassDNS:       []string{"1.1.1.1"},
			DNSListen:       "127.0.0.1:5353",
			DNSServers:      []string{"8.8.8.8"},
			DNSRecords:      map[string][]string{"old.lan": {"10.0.0.2"}},
		},
	}

	compiled, err := Compile(ast, WithUserConfig(userCfg))
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}
	if compiled.TUNEnabled || compiled.NATDisabled || compiled.State != "" || compiled.TProxyPort != 0 {
		t.Fatalf("stale scalar settings resurrected from orig: %+v", compiled)
	}
	if len(compiled.BypassCountries) != 0 || len(compiled.BypassDNS) != 0 || compiled.DNSListen != "" || len(compiled.DNSServers) != 0 || len(compiled.DNSRecords) != 0 {
		t.Fatalf("stale slice/map settings resurrected from orig: %+v", compiled)
	}
}

func TestCompile_SetsAndDNSAndRules(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1

set state proxy
set mode tproxy
set tun true
set nat false
set wan eth0
set tproxy_port 12345
set bypass_countries CN,RU
set bypass_dns 1.1.1.1, 8.8.8.8
set dns_listen :53
set dns_strategy UseIPv4
set dns_servers 1.1.1.1, https://1.1.1.1/dns-query

dns admin.lan -> 10.0.1.1
dns multi.lan -> 10.0.1.2, 10.0.1.3

rule ip=10.0.0.1 mac=52:54:00:83:00:11 interface=eth1 -> relay-node1
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	userCfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-node1", Enabled: true},
		},
	}

	gw, err := Compile(ast, WithUserConfig(userCfg))
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if gw.State != "proxy" {
		t.Errorf("expected State=proxy, got %s", gw.State)
	}
	if !gw.TUNEnabled {
		t.Errorf("expected TUNEnabled=true")
	}
	if !gw.NATDisabled {
		t.Errorf("expected NATDisabled=true")
	}
	if gw.TProxyPort != 12345 {
		t.Errorf("expected TProxyPort=12345, got %d", gw.TProxyPort)
	}
	if len(gw.BypassCountries) != 2 || gw.BypassCountries[0] != "CN" || gw.BypassCountries[1] != "RU" {
		t.Errorf("unexpected BypassCountries: %v", gw.BypassCountries)
	}
	if len(gw.DNSRecords) != 2 {
		t.Fatalf("expected 2 dns records, got %d", len(gw.DNSRecords))
	}
	if len(gw.DNSRecords["admin.lan"]) != 1 || gw.DNSRecords["admin.lan"][0] != "10.0.1.1" {
		t.Errorf("unexpected admin.lan record: %v", gw.DNSRecords["admin.lan"])
	}
	if len(gw.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(gw.Rules))
	}
	r := gw.Rules[0]
	if r.IP != "10.0.0.1" || r.MAC != "52:54:00:83:00:11" || r.Interface != "eth1" || r.Target != "relay-node1" {
		t.Errorf("unexpected compiled rule: %+v", r)
	}
}

func TestCompile_ZoneOutboundOverridesDefaultRelay(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eno1

set state proxy
set mode tproxy
set local true
set lan true
set relay sub/DI-55-HY
set tun true

local -> sub/RB-94-RL
zone lan -> sub/RB-94-RL
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	validRelays := []string{"sub/DI-55-HY", "sub/RB-94-RL"}
	gw, err := Compile(ast, WithValidRelays(validRelays))
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}

	if gw.RelayAlias != "sub/DI-55-HY" {
		t.Errorf("expected default RelayAlias = sub/DI-55-HY, got %q", gw.RelayAlias)
	}
	if !gw.LANEnabled {
		t.Errorf("expected LANEnabled = true")
	}
	if !gw.LocalEnabled {
		t.Errorf("expected LocalEnabled = true")
	}
	if len(gw.Rules) != 1 {
		t.Fatalf("expected 1 rule overriding default relay for lan zone, got %d: %+v", len(gw.Rules), gw.Rules)
	}
	r := gw.Rules[0]
	if r.Interface != "eno1" || r.Target != "sub/RB-94-RL" {
		t.Errorf("expected rule Interface=eno1 Target=sub/RB-94-RL, got: %+v", r)
	}
}

func TestCompile_SetRelayTargetValidation(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
set relay invalid-relay
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	validRelays := []string{"relay-ok"}
	_, err = Compile(ast, WithValidRelays(validRelays))
	if err == nil {
		t.Fatalf("expected error for non-existent relay in set relay, got nil")
	}
	if !strings.Contains(err.Error(), "target relay \"invalid-relay\" does not exist") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestCompile_ForbidsLocalBlock(t *testing.T) {
	input := `
def zone lan eth1
local -> block
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	_, err = Compile(ast)
	if err == nil || !strings.Contains(err.Error(), "local -> direct") {
		t.Fatalf("expected compile error recommending local -> direct, got: %v", err)
	}
}

func TestCompile_TwoPhaseOrderIndependenceAndLocalRelay(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
def zone guest eth2
set fail_open true

# Declared before zone lan -> r1
zone guest -> r2
local -> r3
mac 52:54:00:11:22:33 -> r4 interface=eth1
zone lan -> r1
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	gw, err := Compile(ast, WithValidRelays([]string{"r1", "r2", "r3", "r4"}))
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}
	if !gw.FailOpen {
		t.Errorf("FailOpen = false, want true")
	}
	if gw.RelayAlias != "r1" {
		t.Errorf("RelayAlias = %q, want r1", gw.RelayAlias)
	}
	if gw.LocalRelay != "r3" || !gw.LocalEnabled {
		t.Errorf("LocalRelay=%q LocalEnabled=%v, want r3 / true", gw.LocalRelay, gw.LocalEnabled)
	}
	if gw.ZoneDefaultRelays["eth1"] != "r1" || gw.ZoneDefaultRelays["eth2"] != "r2" {
		t.Errorf("ZoneDefaultRelays = %+v, want eth1:r1 eth2:r2", gw.ZoneDefaultRelays)
	}
	if !gw.LANEnabled {
		t.Errorf("LANEnabled = false, want true")
	}
	if len(gw.Rules) != 2 {
		t.Fatalf("expected 2 rules (guest zone override + mac rule), got %d: %+v", len(gw.Rules), gw.Rules)
	}
	if gw.Rules[0].Interface != "eth2" || gw.Rules[0].Target != "r2" {
		t.Errorf("rules[0] = %+v, want eth2 -> r2", gw.Rules[0])
	}
}

func TestCompile_SubjectIPKeepsIPAndSubnetCIDRContains(t *testing.T) {
	input := `
def zone lan eth1 subnet=10.10.0.0/16
def device srv mac=52:54:00:aa:bb:cc ip=10.10.1.5 zone=lan
ip 10.10.1.5 -> direct
ip 10.10.2.0/24 -> block
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	gw, err := Compile(ast)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}
	if len(gw.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(gw.Rules))
	}
	if gw.Rules[0].MAC != "52:54:00:aa:bb:cc" || gw.Rules[0].IP != "10.10.1.5" || gw.Rules[0].Interface != "eth1" {
		t.Errorf("device IP rule lost IP/MAC/Interface: %+v", gw.Rules[0])
	}
	if gw.Rules[1].IP != "10.10.2.0/24" || gw.Rules[1].Interface != "eth1" || gw.Rules[1].Target != "block" {
		t.Errorf("subnet containment rule mismatch: %+v", gw.Rules[1])
	}
}

func TestCompile_DNSModeValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{"default unset", "def zone lan eth1\n", "", false},
		{"intercept", "def zone lan eth1\nset dns_mode intercept\n", "intercept", false},
		{"local", "def zone lan eth1\nset dns_mode local\n", "local", false},
		{"off", "def zone lan eth1\nset dns_mode off\n", "off", false},
		{"local with dns_listen off", "def zone lan eth1\nset dns_mode local\nset dns_listen off\n", "local", false},
		{"unknown", "def zone lan eth1\nset dns_mode bogus\n", "", true},
		{"local with dns_listen", "def zone lan eth1\nset dns_mode local\nset dns_listen :53\n", "", true},
		{"off with dns_listen", "def zone lan eth1\nset dns_mode off\nset dns_listen 127.0.0.1:5353\n", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ast, err := Parse(tc.input)
			if err != nil {
				t.Fatalf("Parse error: %v", err)
			}
			gw, err := Compile(ast)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Compile err = %v, wantErr = %v", err, tc.wantErr)
			}
			if !tc.wantErr && gw.DNSMode != tc.want {
				t.Errorf("gw.DNSMode = %q, want %q", gw.DNSMode, tc.want)
			}
		})
	}
}

func TestCompile_BootstrapDNSAndHosts(t *testing.T) {
	t.Run("bootstrap_dns protocols and single-entry constraint", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			val     string
			want    string
			wantErr bool
		}{
			{"plain IPv4", "223.5.5.5", "223.5.5.5", false},
			{"IPv4 with port", "223.5.5.5:5353", "223.5.5.5:5353", false},
			{"udp scheme normalized", "udp://223.5.5.5:53", "223.5.5.5:53", false},
			{"tcp scheme", "tcp://223.5.5.5:53", "tcp://223.5.5.5:53", false},
			{"DoH IP", "https://223.5.5.5/dns-query", "https://223.5.5.5/dns-query", false},
			{"DoH domain", "https://dns.alidns.com/dns-query", "https://dns.alidns.com/dns-query", false},
			{"DoT", "tls://223.5.5.5:853", "tls://223.5.5.5:853", false},
			{"DoQ", "quic://dns.adguard.com:853", "quic://dns.adguard.com:853", false},
			{"clear with off", "off", "", false},
			{"reject multiple comma", "223.5.5.5, 1.1.1.1", "", true},
			{"reject multiple spaces", "223.5.5.5 1.1.1.1", "", true},
			{"reject invalid", "ftp://223.5.5.5", "", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input := "def zone lan eth1\nset bootstrap_dns " + tc.val + "\n"
				ast, err := Parse(input)
				if err != nil {
					t.Fatalf("Parse error: %v", err)
				}
				gw, err := Compile(ast)
				if (err != nil) != tc.wantErr {
					t.Fatalf("Compile err = %v, wantErr = %v", err, tc.wantErr)
				}
				if !tc.wantErr && gw.BootstrapDNS != tc.want {
					t.Errorf("BootstrapDNS = %q, want %q", gw.BootstrapDNS, tc.want)
				}
			})
		}
	})

	t.Run("hosts directive forms and merging", func(t *testing.T) {
		input := `
def zone lan br-lan
set bootstrap_dns https://dns.alidns.com/dns-query
hosts dns.alidns.com 223.5.5.5 223.6.6.6
hosts 1.2.3.4 proxy-a.example.com proxy-b.example.com
host 2001:db8::4 proxy-a.example.com
hosts proxy-c.example.com -> 5.6.7.8
`
		ast, err := Parse(input)
		if err != nil {
			t.Fatalf("Parse error: %v", err)
		}
		gw, err := Compile(ast)
		if err != nil {
			t.Fatalf("Compile error: %v", err)
		}
		if gw.BootstrapDNS != "https://dns.alidns.com/dns-query" {
			t.Fatalf("BootstrapDNS = %q", gw.BootstrapDNS)
		}
		wantRecords := map[string][]string{
			"dns.alidns.com":      {"223.5.5.5", "223.6.6.6"},
			"proxy-a.example.com": {"1.2.3.4", "2001:db8::4"},
			"proxy-b.example.com": {"1.2.3.4"},
			"proxy-c.example.com": {"5.6.7.8"},
		}
		for dom, wantIPs := range wantRecords {
			got := gw.DNSRecords[dom]
			if len(got) != len(wantIPs) {
				t.Errorf("DNSRecords[%q] = %v, want %v", dom, got, wantIPs)
				continue
			}
			for i := range wantIPs {
				if got[i] != wantIPs[i] {
					t.Errorf("DNSRecords[%q][%d] = %q, want %q", dom, i, got[i], wantIPs[i])
				}
			}
		}
	})
}


