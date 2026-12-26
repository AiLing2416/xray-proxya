package gatewayconf

import (
	"reflect"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestParseAndCompile_DomainRules(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1

set state proxy
set mode tproxy

zone lan -> relay-b

domain OpenAI.com. -> relay-c # comment
domain full:api.example.com => direct
domain keyword:DoubleClick --to block
domain regexp:^CDN[0-9]+\.test$ -> relay-c
`
	ast, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(ast.DomainRules) != 4 {
		t.Fatalf("expected 4 parsed domain rules, got %d: %+v", len(ast.DomainRules), ast.DomainRules)
	}

	userCfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-b", Enabled: true},
			{Alias: "relay-c", Enabled: true},
		},
	}
	gw, err := Compile(ast, WithUserConfig(userCfg))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	want := []config.GatewayDomainRule{
		{Domain: "openai.com", Target: "relay-c"},
		{Domain: "full:api.example.com", Target: "direct"},
		{Domain: "keyword:doubleclick", Target: "block"},
		{Domain: `regexp:^CDN[0-9]+\.test$`, Target: "relay-c"},
	}
	if !reflect.DeepEqual(gw.DomainRules, want) {
		t.Fatalf("compiled DomainRules mismatch:\ngot:  %+v\nwant: %+v", gw.DomainRules, want)
	}

	// Round-trip Generate -> Parse -> Compile
	generated := Generate(gw)
	if !strings.Contains(generated, "domain openai.com -> relay-c") {
		t.Errorf("Generate output missing domain rule:\n%s", generated)
	}
	ast2, err := Parse(generated)
	if err != nil {
		t.Fatalf("Parse(Generate) failed: %v\n%s", err, generated)
	}
	gw2, err := Compile(ast2, WithUserConfig(userCfg))
	if err != nil {
		t.Fatalf("Compile(Parse(Generate)) failed: %v", err)
	}
	if !reflect.DeepEqual(gw2.DomainRules, want) {
		t.Fatalf("round-trip DomainRules mismatch:\ngot:  %+v\nwant: %+v", gw2.DomainRules, want)
	}

	// GenerateFromAST round-trip
	genAST := GenerateFromAST(ast)
	ast3, err := Parse(genAST)
	if err != nil {
		t.Fatalf("Parse(GenerateFromAST) failed: %v\n%s", err, genAST)
	}
	gw3, err := Compile(ast3, WithUserConfig(userCfg))
	if err != nil {
		t.Fatalf("Compile(Parse(GenerateFromAST)) failed: %v", err)
	}
	if !reflect.DeepEqual(gw3.DomainRules, want) {
		t.Fatalf("GenerateFromAST round-trip mismatch:\ngot:  %+v\nwant: %+v", gw3.DomainRules, want)
	}
}

func TestParse_DomainRuleErrors(t *testing.T) {
	badInputs := []string{
		"domain",
		"domain example.com",
		"domain example.com ->",
		"domain a b -> direct",
		"domain example.com -> direct extra",
		"domain geosite:cn -> direct",
		"domain ext:geosite.dat:cn -> direct",
		"domain *.example.com -> direct",
		"domain 127.0.0.1 -> direct",
		"domain full:127.0.0.1 -> direct",
		"domain regexp:[bad -> direct",
	}
	for _, in := range badInputs {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", in)
		}
	}
}

func TestCompile_DomainRuleValidationAndZeroRelays(t *testing.T) {
	// Duplicate canonical domain (bare vs domain: prefix)
	dupInput := `
domain example.com -> relay-c
domain domain:Example.COM. -> direct
`
	ast, err := Parse(dupInput)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if _, err := Compile(ast); err == nil || !strings.Contains(err.Error(), "duplicate domain rule") {
		t.Fatalf("expected duplicate domain rule error, got: %v", err)
	}

	// Zero enabled relays with WithUserConfig must STILL reject dangling relay targets!
	danglingInput := `
def zone wan eth0
def zone lan eth1
domain openai.com -> deleted-relay
`
	ast2, err := Parse(danglingInput)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	zeroRelayCfg := &config.UserConfig{
		Role:            config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{{Alias: "deleted-relay", Enabled: false}},
	}
	if _, err := Compile(ast2, WithUserConfig(zeroRelayCfg)); err == nil || !strings.Contains(err.Error(), "deleted-relay") {
		t.Fatalf("expected error for dangling relay when all relays are disabled, got: %v", err)
	}

	// When CustomOutbounds is empty (e.g. before relays are added or after deleting all relays),
	// Compile still permits loading gateway.conf so CLI inspection/cleanup never deadlocks,
	// while config.ValidateGatewayRuleTargets (enforced by apply) rejects the dangling target.
	emptyRelayCfg := &config.UserConfig{Role: config.RoleGateway}
	compiledEmpty, err := Compile(ast2, WithUserConfig(emptyRelayCfg))
	if err != nil {
		t.Fatalf("expected Compile with empty CustomOutbounds to allow loading for inspection/cleanup, got: %v", err)
	}
	emptyRelayCfg.Gateway = *compiledEmpty
	if err := config.ValidateGatewayRuleTargets(emptyRelayCfg); err == nil || !strings.Contains(err.Error(), "deleted-relay") {
		t.Fatalf("expected ValidateGatewayRuleTargets to reject dangling relay when CustomOutbounds is empty, got: %v", err)
	}

	// Direct / block remain valid even with zero relays
	directInput := `
domain openai.com -> direct
domain ads.test -> block
`
	ast3, err := Parse(directInput)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if _, err := Compile(ast3, WithUserConfig(emptyRelayCfg)); err != nil {
		t.Fatalf("expected direct/block domain rules to compile with zero relays, got: %v", err)
	}
}

func TestUpdater_DomainRulesCanonicalAndIsolation(t *testing.T) {
	base := `# Gateway config
def zone wan eth0
def zone lan eth1
set state proxy
local -> relay-b
zone lan -> relay-b
dns router.lan -> 10.0.82.1
mac 52:54:00:83:00:11 -> direct
  domain domain:Example.COM. -> relay-b
domain example.com -> block
domain full:api.example.com -> direct
`

	// UpdateDomainRule matches canonical domain, updates first in-place keeping indentation, and strips duplicates
	updated := UpdateDomainRule(base, config.GatewayDomainRule{Domain: "EXAMPLE.com", Target: "relay-c"})
	if strings.Count(updated, "example.com") != 2 { // "example.com" + "full:api.example.com"
		t.Fatalf("expected duplicate example.com stripped, got:\n%s", updated)
	}
	if !strings.Contains(updated, "  domain example.com -> relay-c\n") {
		t.Fatalf("expected in-place replacement preserving indentation, got:\n%s", updated)
	}

	// Appending a new domain rule
	updated = UpdateDomainRule(updated, config.GatewayDomainRule{Domain: "openai.com", Target: "relay-c"})
	if !strings.Contains(updated, "domain openai.com -> relay-c\n") {
		t.Fatalf("expected appended openai.com rule, got:\n%s", updated)
	}

	// ClearRules must NOT touch domain rules
	afterClearRules := ClearRules(updated)
	if !strings.Contains(afterClearRules, "domain example.com -> relay-c") ||
		!strings.Contains(afterClearRules, "domain full:api.example.com -> direct") ||
		!strings.Contains(afterClearRules, "domain openai.com -> relay-c") {
		t.Fatalf("ClearRules unexpectedly removed domain rules:\n%s", afterClearRules)
	}
	if !strings.Contains(afterClearRules, "# mac 52:54:00:83:00:11 -> direct") {
		t.Fatalf("ClearRules should have commented out mac rule outside AUTO-CONFIG:\n%s", afterClearRules)
	}
	if ast, err := Parse(afterClearRules); err != nil || len(ast.Rules) != 1 || ast.Rules[0].Kind != SubjectLocal {
		t.Fatalf("ClearRules should leave only local rule active, err=%v rules=%+v", err, ast)
	}

	// DeleteDomainRule canonical matching
	afterDel := DeleteDomainRule(updated, "domain:EXAMPLE.COM.")
	if strings.Contains(afterDel, "domain example.com ->") {
		t.Fatalf("DeleteDomainRule failed to remove canonical match:\n%s", afterDel)
	}
	if !strings.Contains(afterDel, "domain full:api.example.com -> direct") {
		t.Fatalf("DeleteDomainRule unexpectedly removed full:api.example.com:\n%s", afterDel)
	}

	// ClearDomainRules comments out domain rules outside AUTO-CONFIG, preserving defs, sets, dns, client rules
	afterClearDom := ClearDomainRules(updated)
	if !strings.Contains(afterClearDom, "# domain example.com -> relay-c") ||
		!strings.Contains(afterClearDom, "# domain full:api.example.com -> direct") ||
		!strings.Contains(afterClearDom, "# domain openai.com -> relay-c") {
		t.Fatalf("ClearDomainRules should comment out domain lines outside AUTO-CONFIG:\n%s", afterClearDom)
	}
	if ast, err := Parse(afterClearDom); err != nil || len(ast.DomainRules) != 0 {
		t.Fatalf("ClearDomainRules left active domain rules, err=%v rules=%+v", err, ast)
	}
	for _, keep := range []string{
		"# Gateway config",
		"def zone wan eth0",
		"local -> relay-b",
		"dns router.lan -> 10.0.82.1",
		"mac 52:54:00:83:00:11 -> direct",
	} {
		if !strings.Contains(afterClearDom, keep) {
			t.Fatalf("ClearDomainRules unexpectedly removed %q:\n%s", keep, afterClearDom)
		}
	}
}

func TestUpdateGatewayContent_SyncsDomainRules(t *testing.T) {
	initial := `def zone wan eth0
def zone lan eth1
set state proxy
set mode tproxy
set lan true
set relay relay-b
zone lan -> relay-b
domain openai.com -> relay-c
`
	ast, err := Parse(initial)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	gw, err := Compile(ast)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// Unchanged DomainRules -> content must remain untouched
	same := updateGatewayContent(initial, gw)
	if same != initial {
		t.Fatalf("expected unchanged content, got:\n%s", same)
	}

	// Changed DomainRules -> rewritten cleanly
	gw.DomainRules = append(gw.DomainRules, config.GatewayDomainRule{Domain: "full:ip.sb", Target: "direct"})
	modified := updateGatewayContent(initial, gw)
	ast2, err := Parse(modified)
	if err != nil {
		t.Fatalf("Parse(modified) failed: %v\n%s", err, modified)
	}
	gw2, err := Compile(ast2)
	if err != nil {
		t.Fatalf("Compile(modified) failed: %v", err)
	}
	if !reflect.DeepEqual(gw2.DomainRules, gw.DomainRules) {
		t.Fatalf("synced DomainRules mismatch:\ngot:  %+v\nwant: %+v", gw2.DomainRules, gw.DomainRules)
	}
}
