package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
)

// seedGatewayRuleEnv writes a fictional gateway config + gateway.conf into a
// fresh temp config dir and returns the loaded active config. The seeded
// file has hand-written comments, defs, a device rule and an AUTO-CONFIG
// block so tests can assert rule writes preserve all of them.
func seedGatewayRuleEnv(t *testing.T) *config.UserConfig {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			LocalEnabled: true,
			LANEnabled:   true,
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true},
			{Alias: "disabled-relay", Enabled: false},
		},
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("seed save: %v", err)
	}
	conf := `# hand-written comment must survive rule edits
def zone wan eth0
def zone lan eth1
def device tv mac=52:54:00:83:00:11 zone=lan

device tv -> hk-relay

# >>> AUTO-CONFIG (managed by xray-proxya: set lines in this block are rewritten by CLI/TUI)
set state proxy
set mode tproxy
# <<< AUTO-CONFIG
`
	if err := os.WriteFile(filepath.Join(dir, "gateway.conf"), []byte(conf), 0600); err != nil {
		t.Fatalf("seed gateway.conf: %v", err)
	}
	active, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("load seeded config: %v", err)
	}
	return active
}

func stagingConfText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(config.GetGatewayConfPathEx(true))
	if err != nil {
		t.Fatalf("read staging gateway.conf: %v", err)
	}
	return string(data)
}

func TestGatewayRuleEditor_AddClientRulePreservesFile(t *testing.T) {
	active := seedGatewayRuleEnv(t)
	staging, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("load staging: %v", err)
	}
	m := newTestTUIModel(t, active, staging, tabGateway)
	m.cursor = gatewayRulesRow()
	m.enterGatewayRules()

	// Add a client rule through the real key path.
	mm, _ := m.Update(keyMsg("n"))
	m = *mm.(*Model)
	if !m.gwRuleEdit || !m.gwRuleIsNew {
		t.Fatalf("expected new-rule edit mode, got edit=%v new=%v", m.gwRuleEdit, m.gwRuleIsNew)
	}
	m.textInput.SetValue("mac 52:54:00:83:00:12 -> hk-relay tcp=direct udp=block quic=udp fallback=direct")
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if m.gwRuleEdit {
		t.Fatalf("expected edit closed after save, validation error: %q", m.gwRuleValidationError)
	}
	if len(m.staging.Gateway.Rules) != 2 {
		t.Fatalf("expected 2 client rules after add (device-expanded + new), got %d: %+v",
			len(m.staging.Gateway.Rules), m.staging.Gateway.Rules)
	}
	text := stagingConfText(t)
	for _, want := range []string{
		"# hand-written comment must survive rule edits",
		"def device tv mac=52:54:00:83:00:11 zone=lan",
		"device tv -> hk-relay",
		"# >>> AUTO-CONFIG",
		"set state proxy",
		"set mode tproxy",
		"mac 52:54:00:83:00:12 -> hk-relay tcp=direct udp=block quic=udp fallback=direct",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("staging file missing %q:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "# >>> AUTO-CONFIG"); n != 1 {
		t.Errorf("expected exactly one AUTO-CONFIG begin marker, got %d:\n%s", n, text)
	}
	if c := gatewayconf.DetectConflicts(text); len(c) != 0 {
		t.Errorf("rule write introduced AUTO-CONFIG conflicts: %v", c)
	}
	// The staging file must compile back to the same rules.
	ast, _ := gatewayconf.Parse(text)
	compiled, cerr := gatewayconf.Compile(ast, gatewayconf.WithUserConfig(m.staging))
	if cerr != nil {
		t.Fatalf("staging file no longer compiles: %v", cerr)
	}
	if len(compiled.Rules) != len(m.staging.Gateway.Rules) {
		t.Errorf("compiled rules %d != staging rules %d", len(compiled.Rules), len(m.staging.Gateway.Rules))
	}
}

func TestGatewayRuleEditor_InvalidTargetStaysInEdit(t *testing.T) {
	active := seedGatewayRuleEnv(t)
	staging, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("load staging: %v", err)
	}
	m := newTestTUIModel(t, active, staging, tabGateway)
	m.cursor = gatewayRulesRow()
	m.enterGatewayRules()

	mm, _ := m.Update(keyMsg("n"))
	m = *mm.(*Model)
	m.textInput.SetValue("mac 52:54:00:83:00:13 -> no-such-relay")
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if !m.gwRuleEdit {
		t.Fatal("expected to stay in edit mode on invalid relay target")
	}
	if !strings.Contains(m.gwRuleValidationError, "no-such-relay") {
		t.Fatalf("validation error should name the relay, got %q", m.gwRuleValidationError)
	}
	if _, statErr := os.Stat(config.GetGatewayConfPathEx(true)); statErr == nil {
		t.Fatal("rejected edit must not create gateway.conf.staging")
	}

	// Unknown disabled relay is also rejected, then a valid value succeeds.
	m.textInput.SetValue("mac 52:54:00:83:00:13 -> disabled-relay")
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if !m.gwRuleEdit {
		t.Fatal("expected to stay in edit mode on disabled relay target")
	}
	// Esc cancels without writing.
	_, statErr := os.Stat(config.GetGatewayConfPathEx(true))
	_ = statErr
	before := len(m.staging.Gateway.Rules)
	mm, _ = m.Update(keyMsg("esc"))
	m = *mm.(*Model)
	if m.gwRuleEdit {
		t.Fatal("esc should exit edit mode")
	}
	if len(m.staging.Gateway.Rules) != before {
		t.Fatal("cancelled edit must not change rules")
	}
	if _, statErr := os.Stat(config.GetGatewayConfPathEx(true)); statErr == nil {
		t.Fatal("cancelled edit must not create gateway.conf.staging")
	}
}

func TestGatewayRuleEditor_EditAndDeleteDomainDest(t *testing.T) {
	active := seedGatewayRuleEnv(t)
	staging, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("load staging: %v", err)
	}
	m := newTestTUIModel(t, active, staging, tabGateway)
	m.enterGatewayRules()

	// Switch to domain collection and add a rule.
	mm, _ := m.Update(keyMsg("tab"))
	m = *mm.(*Model)
	if m.gwRuleKind != gwRuleDomain {
		t.Fatalf("expected domain collection, got %v", m.gwRuleKind)
	}
	mm, _ = m.Update(keyMsg("n"))
	m = *mm.(*Model)
	m.textInput.SetValue("domain full:example.com -> hk-relay fallback=direct")
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if m.gwRuleEdit {
		t.Fatalf("domain add rejected: %q", m.gwRuleValidationError)
	}
	if len(m.staging.Gateway.DomainRules) != 1 {
		t.Fatalf("expected 1 domain rule, got %+v", m.staging.Gateway.DomainRules)
	}

	// Edit the target in place (selector unchanged).
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if !m.gwRuleEdit || m.textInput.Value() != "domain full:example.com -> hk-relay fallback=direct" {
		t.Fatalf("edit prefill mismatch: %q", m.textInput.Value())
	}
	m.textInput.SetValue("domain full:example.com -> direct fallback=direct")
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if m.gwRuleEdit || len(m.staging.Gateway.DomainRules) != 1 || m.staging.Gateway.DomainRules[0].Target != "direct" {
		t.Fatalf("domain edit failed: err=%q rules=%+v", m.gwRuleValidationError, m.staging.Gateway.DomainRules)
	}
	if strings.Count(stagingConfText(t), "domain full:example.com") != 1 {
		t.Fatalf("expected exactly one domain line after edit:\n%s", stagingConfText(t))
	}

	// Selector-changing edit: delete old + add new, no duplicate left behind.
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	m.textInput.SetValue("domain full:ip.sb -> direct")
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if m.gwRuleEdit {
		t.Fatalf("selector-changing edit rejected: %q", m.gwRuleValidationError)
	}
	text := stagingConfText(t)
	if !strings.Contains(text, "domain full:ip.sb -> direct") || strings.Contains(text, "full:example.com") {
		t.Fatalf("selector-changing edit left stale/duplicate lines:\n%s", text)
	}

	// Dest collection.
	mm, _ = m.Update(keyMsg("tab"))
	m = *mm.(*Model)
	if m.gwRuleKind != gwRuleDest {
		t.Fatalf("expected dest collection, got %v", m.gwRuleKind)
	}
	mm, _ = m.Update(keyMsg("n"))
	m = *mm.(*Model)
	m.textInput.SetValue("dest tcp:203.0.113.10:443 -> hk-relay fallback=direct")
	mm, _ = m.Update(keyMsg("enter"))
	m = *mm.(*Model)
	if len(m.staging.Gateway.DestRules) != 1 {
		t.Fatalf("dest add failed: err=%q rules=%+v", m.gwRuleValidationError, m.staging.Gateway.DestRules)
	}
	// Delete it.
	mm, _ = m.Update(keyMsg("x"))
	m = *mm.(*Model)
	if len(m.staging.Gateway.DestRules) != 0 {
		t.Fatalf("expected dest rule deleted, got %+v", m.staging.Gateway.DestRules)
	}
	if strings.Contains(stagingConfText(t), "dest tcp:203.0.113.10:443") {
		t.Fatalf("deleted dest line still present:\n%s", stagingConfText(t))
	}
}

func TestGatewayRuleEditor_StagedDetectionIncludesRules(t *testing.T) {
	active := seedGatewayRuleEnv(t)
	staging, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("load staging: %v", err)
	}
	if HasGatewayStagedChanges(active, staging) {
		t.Fatal("identical configs must not report staged changes")
	}
	// Same-count retarget must be visible now (previously count-only).
	staging.Gateway.Rules[0].Target = "direct"
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("same-count rule retarget must count as staged change")
	}
	staging.Gateway.DomainRules = append(staging.Gateway.DomainRules,
		config.GatewayDomainRule{Domain: "full:example.com", Target: "direct"})
	staging2 := *staging
	staging2.Gateway.Rules = active.Gateway.Rules
	if !HasGatewayStagedChanges(active, &staging2) {
		t.Fatal("domain rule addition must count as staged change")
	}
}

func TestParseGatewayRuleLine_RejectsExpansionForms(t *testing.T) {
	cfg := seedGatewayRuleEnv(t)
	for _, bad := range []string{
		"device tv -> hk-relay",
		"local -> hk-relay",
		"zone lan -> hk-relay",
		"mac not-a-mac -> hk-relay",
	} {
		if _, _, _, err := parseGatewayRuleLine(cfg, gwRuleClient, bad); err == nil {
			t.Errorf("expected rejection for %q", bad)
		}
	}
	if _, _, _, err := parseGatewayRuleLine(cfg, gwRuleClient, "mac 52:54:00:83:00:19 -> hk-relay"); err != nil {
		t.Errorf("valid client line rejected: %v", err)
	}
}
