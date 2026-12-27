package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"

	"github.com/charmbracelet/bubbles/textinput"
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

func TestGatewayRulesInfoPaneRedesign_TitleOnlyActiveCategoryAndSimpleEmptyState(t *testing.T) {
	trapAllGatewayCollectors(t)

	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.Rules = nil
	staging.Gateway.DomainRules = nil
	staging.Gateway.DestRules = nil

	m := Model{
		active:        active,
		staging:       staging,
		currentTab:    tabGateway,
		cursor:        gatewayRulesRow(),
		width:         80,
		height:        24,
		flash:         NewFlashManager(),
		relayViewMode: make(map[string]string),
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
	}

	// Idle report on Rules row: pure data only, simple (no rules), no "Press Enter" hint.
	idleReport := BuildGatewayReport(active, staging, gatewayRulesRow(), false, false, false, false, "", "", GatewaySnapshot{})
	if !strings.Contains(idleReport, "(no rules)") {
		t.Fatalf("idle Rules report should contain (no rules):\n%s", idleReport)
	}
	if strings.Contains(strings.ToLower(idleReport), "press enter") || strings.Contains(idleReport, "Manage:") {
		t.Fatalf("idle Rules report must not contain keybinding hint:\n%s", idleReport)
	}

	// Open Rules Info Pane.
	m.enterGatewayRules()

	checkCategoryPane := func(wantActive string, hidden []string) {
		t.Helper()
		pane := m.renderDetailPane("", 6)
		lines := strings.Split(pane, "\n")
		header := lines[0]
		body := strings.Join(lines[1:], "\n")

		wantTitle := "Rules · " + wantActive + " ([←/→] switch)"
		if !strings.Contains(header, wantTitle) {
			t.Errorf("header missing %q:\n%s", wantTitle, header)
		}
		for _, inactive := range hidden {
			if strings.Contains(pane, inactive) {
				t.Errorf("inactive category %q must be hidden from Rules Info Pane:\n%s", inactive, pane)
			}
		}
		if !strings.Contains(body, "(no rules)") {
			t.Errorf("empty Rules body missing (no rules):\n%s", body)
		}
		lowerBody := strings.ToLower(body)
		for _, forbidden := range []string{"press n", "add a", "mac 52:54", "domain full:", "dest tcp:", "[client", "[domain", "[dest"} {
			if strings.Contains(lowerBody, forbidden) {
				t.Errorf("empty Rules body must not contain %q:\n%s", forbidden, body)
			}
		}
		// Full 80x24 View() must fit bounds.
		assertFrameFits80x24(t, m.View(), 80, 24)
	}

	// Default active category: Client.
	checkCategoryPane("Client", []string{"Domain", "Dest"})

	// Switch with Right arrow -> Domain.
	mm, _ := m.Update(keyMsg("right"))
	m = asModel(mm)
	checkCategoryPane("Domain", []string{"Client", "Dest"})

	// Switch with Right arrow -> Dest.
	mm, _ = m.Update(keyMsg("right"))
	m = asModel(mm)
	checkCategoryPane("Dest", []string{"Client", "Domain"})

	// Switch with Left arrow -> back to Domain.
	mm, _ = m.Update(keyMsg("left"))
	m = asModel(mm)
	checkCategoryPane("Domain", []string{"Client", "Dest"})

	// Switch with Shift+Tab -> back to Client.
	mm, _ = m.Update(keyMsg("shift+tab"))
	m = asModel(mm)
	checkCategoryPane("Client", []string{"Domain", "Dest"})
}

func TestGatewayRulesInfoPaneRedesign_EditModeHasNoRulePreviewOrTabs(t *testing.T) {
	trapAllGatewayCollectors(t)

	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.Rules = []config.GatewayRule{
		{MAC: "52:54:00:83:00:11", Target: "direct"},
	}

	m := Model{
		active:        active,
		staging:       staging,
		currentTab:    tabGateway,
		cursor:        gatewayRulesRow(),
		width:         80,
		height:        24,
		textInput:     textinput.New(),
		flash:         NewFlashManager(),
		relayViewMode: make(map[string]string),
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
	}
	m.enterGatewayRules()

	// List mode displays the rule without any category tab bar line in the body.
	listLines := m.renderGatewayRuleLines(78, 4)
	if len(listLines) != 1 || !strings.Contains(listLines[0], "mac 52:54:00:83:00:11 -> direct") {
		t.Fatalf("expected 1 rule line in body (no tab bar), got %d: %v", len(listLines), listLines)
	}

	// Press Enter to edit: body must render ONLY the single textInput line
	// (no placeholder/example rule line, no separate preview of currently-edited rule, no tabs).
	mm, _ := m.Update(keyMsg("enter"))
	m = asModel(mm)
	if !m.gwRuleEdit {
		t.Fatal("expected edit mode open after Enter")
	}
	editLines := m.renderGatewayRuleLines(78, 4)
	if len(editLines) != 1 {
		t.Fatalf("edit body must have exactly 1 line (text input only), got %d: %v", len(editLines), editLines)
	}
	pane := m.renderDetailPane("", 5)
	header := strings.Split(pane, "\n")[0]
	if !strings.Contains(header, "Rules · Client › Edit") {
		t.Fatalf("unexpected edit header: %q", header)
	}
	for _, hidden := range []string{"Domain", "Dest", "hk-relay tcp=direct"} {
		if strings.Contains(pane, hidden) {
			t.Fatalf("edit Info Pane must not contain %q:\n%s", hidden, pane)
		}
	}
	assertFrameFits80x24(t, m.View(), 80, 24)

	// Press Esc then N (new rule): body must still have ONLY the single textInput line.
	mm, _ = m.Update(keyMsg("esc"))
	m = asModel(mm)
	mm, _ = m.Update(keyMsg("n"))
	m = asModel(mm)
	newLines := m.renderGatewayRuleLines(78, 4)
	if len(newLines) != 1 {
		t.Fatalf("new-rule body must have exactly 1 line (text input only), got %d: %v", len(newLines), newLines)
	}
	newPane := m.renderDetailPane("", 5)
	if strings.Contains(newPane, "hk-relay") || strings.Contains(newPane, "Domain") || strings.Contains(newPane, "Dest") {
		t.Fatalf("new-rule Info Pane must not show placeholder example or inactive categories:\n%s", newPane)
	}
	assertFrameFits80x24(t, m.View(), 80, 24)
}
