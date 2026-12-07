package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func setupGatewayDomainTestConfig(t *testing.T) *config.UserConfig {
	t.Helper()
	setupTestConfigDir(t)

	origRequireRoot := gatewayRequireRoot
	gatewayRequireRoot = func(op string) error { return nil }
	t.Cleanup(func() {
		gatewayRequireRoot = origRequireRoot
	})

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-b", Enabled: true},
			{Alias: "relay-c", Enabled: true},
			{Alias: "relay-off", Enabled: false},
		},
		Gateway: config.GatewayConfig{
			Mode:       "tproxy",
			State:      "proxy",
			RelayAlias: "relay-b",
		},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx(false) failed: %v", err)
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx(true) failed: %v", err)
	}
	return cfg
}

func TestGatewayDomainSetListRemoveClear(t *testing.T) {
	setupGatewayDomainTestConfig(t)

	// 1. Set via --to
	var out bytes.Buffer
	gatewayDomainSetCmd.SetOut(&out)
	domainSetTo = "relay-c"
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com"}); err != nil {
		t.Fatalf("set --to failed: %v", err)
	}
	if !strings.Contains(out.String(), "example.com → relay-c") {
		t.Errorf("expected canonical arrow output, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "▸ Run 'xray-proxya apply' to commit changes.") {
		t.Errorf("expected canonical next-step prompt, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), "🚀") || strings.Contains(out.String(), "->") {
		t.Errorf("output violates cli-style (emoji or ASCII arrow):\n%s", out.String())
	}

	// 2. Set via positional target (exact match + keyword + regexp)
	out.Reset()
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"full:api.example.com", "direct"}); err != nil {
		t.Fatalf("set positional failed: %v", err)
	}
	out.Reset()
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"keyword:openai", "relay-c"}); err != nil {
		t.Fatalf("set keyword failed: %v", err)
	}
	out.Reset()
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{`regexp:^ads\.`, "block"}); err != nil {
		t.Fatalf("set regexp failed: %v", err)
	}

	// 3. Canonical in-place update: domain:Example.COM. should update example.com in place
	out.Reset()
	domainSetTo = "direct"
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"domain:Example.COM."}); err != nil {
		t.Fatalf("canonical update failed: %v", err)
	}

	stgCfg, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx(true) failed: %v", err)
	}
	if len(stgCfg.Gateway.DomainRules) != 4 {
		t.Fatalf("expected 4 staging domain rules, got %d: %+v", len(stgCfg.Gateway.DomainRules), stgCfg.Gateway.DomainRules)
	}
	if stgCfg.Gateway.DomainRules[0].Domain != "example.com" || stgCfg.Gateway.DomainRules[0].Target != "direct" {
		t.Errorf("expected first rule updated in-place to example.com -> direct, got %+v", stgCfg.Gateway.DomainRules[0])
	}

	// 4. List text output
	out.Reset()
	gatewayDomainListCmd.SetOut(&out)
	gatewayDomainListJSON = false
	if err := gatewayDomainListCmd.RunE(gatewayDomainListCmd, nil); err != nil {
		t.Fatalf("list text failed: %v", err)
	}
	listText := out.String()
	for _, want := range []string{"── GATEWAY DOMAIN RULES ──", "▸ ACTIVE", "▸ STAGING", "example.com", "full:api.example.com", "keyword:openai", `regexp:^ads\.`, "suffix", "exact", "keyword", "regexp", "relay-c", "direct", "block"} {
		if !strings.Contains(listText, want) {
			t.Errorf("list text missing %q:\n%s", want, listText)
		}
	}
	for _, forbidden := range []string{"🛰️", "🚀", "📋", "----", "->", "\x1b["} {
		if strings.Contains(listText, forbidden) {
			t.Errorf("list text contains forbidden token %q:\n%s", forbidden, listText)
		}
	}

	// 5. List JSON output
	out.Reset()
	gatewayDomainListJSON = true
	if err := gatewayDomainListCmd.RunE(gatewayDomainListCmd, nil); err != nil {
		t.Fatalf("list json failed: %v", err)
	}
	var statusJSON GatewayDomainRulesStatusJSON
	if err := json.Unmarshal(out.Bytes(), &statusJSON); err != nil {
		t.Fatalf("list json unmarshal failed: %v\nraw:\n%s", err, out.String())
	}
	if len(statusJSON.Active) != 0 {
		t.Errorf("expected 0 active domain rules, got %d", len(statusJSON.Active))
	}
	if len(statusJSON.Staging) != 4 {
		t.Fatalf("expected 4 staging domain rules in JSON, got %d", len(statusJSON.Staging))
	}
	if statusJSON.Staging[1].Match != "exact" || statusJSON.Staging[2].Match != "keyword" || statusJSON.Staging[3].Match != "regexp" {
		t.Errorf("unexpected JSON match types: %+v", statusJSON.Staging)
	}

	// 6. Remove by non-canonical pattern
	out.Reset()
	gatewayDomainRemoveCmd.SetOut(&out)
	if err := gatewayDomainRemoveCmd.RunE(gatewayDomainRemoveCmd, []string{"domain:Example.COM."}); err != nil {
		t.Fatalf("remove by pattern failed: %v", err)
	}
	if !strings.Contains(out.String(), "Removed domain rule from STAGING: example.com → direct") {
		t.Errorf("unexpected remove output:\n%s", out.String())
	}

	// 7. Remove by 1-based index (#2 -> keyword:openai)
	out.Reset()
	if err := gatewayDomainRemoveCmd.RunE(gatewayDomainRemoveCmd, []string{"#2"}); err != nil {
		t.Fatalf("remove by #index failed: %v", err)
	}
	if !strings.Contains(out.String(), "keyword:openai → relay-c") {
		t.Errorf("expected keyword:openai removed, got:\n%s", out.String())
	}

	// 8. Remove out-of-range index & missing pattern
	if err := gatewayDomainRemoveCmd.RunE(gatewayDomainRemoveCmd, []string{"99"}); err == nil {
		t.Errorf("expected out-of-range index error")
	}
	if err := gatewayDomainRemoveCmd.RunE(gatewayDomainRemoveCmd, []string{"nonexistent.example.com"}); err == nil {
		t.Errorf("expected not-found error")
	}

	// 9. Clear
	out.Reset()
	gatewayDomainClearCmd.SetOut(&out)
	if err := gatewayDomainClearCmd.RunE(gatewayDomainClearCmd, nil); err != nil {
		t.Fatalf("clear failed: %v", err)
	}
	stgCfg, err = config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx(true) after clear failed: %v", err)
	}
	if len(stgCfg.Gateway.DomainRules) != 0 {
		t.Errorf("expected 0 staging domain rules after clear, got %d", len(stgCfg.Gateway.DomainRules))
	}
}

func TestGatewayDomainSetValidationErrors(t *testing.T) {
	setupGatewayDomainTestConfig(t)

	var out bytes.Buffer
	gatewayDomainSetCmd.SetOut(&out)

	// Missing target
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com"}); err == nil {
		t.Errorf("expected error when no target specified")
	}

	// Conflicting positional + --to
	domainSetTo = "direct"
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com", "block"}); err == nil {
		t.Errorf("expected error when both positional target and --to specified")
	}

	// Unknown relay
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com", "no-such-relay"}); err == nil {
		t.Errorf("expected error for unknown relay")
	}

	// Disabled relay
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com", "relay-off"}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Errorf("expected disabled relay error, got: %v", err)
	}

	// Invalid patterns (geosite, wildcard, IP literal)
	for _, pat := range []string{"geosite:cn", "*.example.com", "127.0.0.1", "full:127.0.0.1"} {
		if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{pat, "direct"}); err == nil {
			t.Errorf("expected error for invalid pattern %q", pat)
		}
	}
}

func TestGatewayDomainNoDeadlockOnDanglingRelay(t *testing.T) {
	cfg := setupGatewayDomainTestConfig(t)

	var out bytes.Buffer
	gatewayDomainSetCmd.SetOut(&out)
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com", "relay-c"}); err != nil {
		t.Fatalf("initial set failed: %v", err)
	}
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"other.com", "relay-c"}); err != nil {
		t.Fatalf("second set failed: %v", err)
	}

	// Simulate removing relay-c from staging config.json while gateway.conf.staging still references it.
	cfg.CustomOutbounds = []config.CustomOutbound{
		{Alias: "relay-b", Enabled: true},
	}
	rawJSON, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if err := os.WriteFile(config.GetConfigPathEx(true), rawJSON, 0600); err != nil {
		t.Fatalf("write staging config.json failed: %v", err)
	}

	// Confirm LoadConfigEx(true) fails due to dangling relay-c.
	if _, err := config.LoadConfigEx(true); err == nil {
		t.Fatalf("expected LoadConfigEx(true) to fail with dangling relay-c")
	}

	// 1. list still works (text + JSON)
	out.Reset()
	gatewayDomainListCmd.SetOut(&out)
	gatewayDomainListJSON = false
	if err := gatewayDomainListCmd.RunE(gatewayDomainListCmd, nil); err != nil {
		t.Fatalf("list deadlocked on dangling relay: %v", err)
	}
	if !strings.Contains(out.String(), "example.com") || !strings.Contains(out.String(), "relay-c") {
		t.Errorf("expected dangling rule visible in list, got:\n%s", out.String())
	}

	out.Reset()
	gatewayDomainListJSON = true
	if err := gatewayDomainListCmd.RunE(gatewayDomainListCmd, nil); err != nil {
		t.Fatalf("list --json deadlocked on dangling relay: %v", err)
	}

	// 2. set can re-target a dangling domain rule to a valid target
	out.Reset()
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com", "direct"}); err != nil {
		t.Fatalf("set deadlocked when re-targeting dangling rule: %v", err)
	}

	// 3. remove can delete the remaining dangling rule
	out.Reset()
	gatewayDomainRemoveCmd.SetOut(&out)
	if err := gatewayDomainRemoveCmd.RunE(gatewayDomainRemoveCmd, []string{"other.com"}); err != nil {
		t.Fatalf("remove deadlocked on dangling rule: %v", err)
	}

	// Now LoadConfigEx(true) should succeed cleanly again!
	recovered, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("expected LoadConfigEx(true) to recover after fixing dangling rules, got: %v", err)
	}
	if len(recovered.Gateway.DomainRules) != 1 || recovered.Gateway.DomainRules[0].Domain != "example.com" || recovered.Gateway.DomainRules[0].Target != "direct" {
		t.Errorf("unexpected recovered rules: %+v", recovered.Gateway.DomainRules)
	}
}

func TestGatewayDomainCompletion(t *testing.T) {
	setupGatewayDomainTestConfig(t)

	var out bytes.Buffer
	gatewayDomainSetCmd.SetOut(&out)
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com", "relay-c"}); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	targets, _ := completeDomainRuleTargets(gatewayDomainSetCmd, nil, "")
	joined := strings.Join(targets, ",")
	if !strings.Contains(joined, "direct") || !strings.Contains(joined, "block") || !strings.Contains(joined, "relay-c") {
		t.Errorf("expected direct, block, relay-c in targets, got %v", targets)
	}
	if strings.Contains(joined, "relay-off") {
		t.Errorf("disabled relay-off should not be suggested in completions: %v", targets)
	}

	setArg0, _ := completeDomainRuleSetArgs(gatewayDomainSetCmd, nil, "")
	if len(setArg0) != 1 || !strings.HasPrefix(setArg0[0], "example.com\t") {
		t.Errorf("unexpected set arg0 completions: %v", setArg0)
	}

	setArg1, _ := completeDomainRuleSetArgs(gatewayDomainSetCmd, []string{"example.com"}, "")
	if len(setArg1) < 3 {
		t.Errorf("expected target completions for set arg1, got: %v", setArg1)
	}

	rmArgs, _ := completeDomainRuleRemoveArgs(gatewayDomainRemoveCmd, nil, "")
	if len(rmArgs) != 1 || !strings.HasPrefix(rmArgs[0], "example.com\t") {
		t.Errorf("unexpected remove arg completions: %v", rmArgs)
	}
}

func TestGatewayStatusIncludesDomainRules(t *testing.T) {
	setupGatewayDomainTestConfig(t)

	var out bytes.Buffer
	gatewayDomainSetCmd.SetOut(&out)
	if err := gatewayDomainSetCmd.RunE(gatewayDomainSetCmd, []string{"example.com", "relay-c"}); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// Capture gateway status --json
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	gatewayStatusJSON = true
	err := gatewayStatusCmd.RunE(gatewayStatusCmd, nil)
	_ = w.Close()
	os.Stdout = oldStdout
	gatewayStatusJSON = false
	if err != nil {
		t.Fatalf("gateway status --json failed: %v", err)
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	var st GatewayStatusJSON
	if err := json.Unmarshal(buf.Bytes(), &st); err != nil {
		t.Fatalf("gateway status JSON unmarshal failed: %v\nraw:\n%s", err, buf.String())
	}
	if st.Staging == nil || len(st.Staging.DomainRules) != 1 || st.Staging.DomainRules[0].Domain != "example.com" {
		t.Errorf("expected staging domain_rules in gateway status JSON, got: %+v", st.Staging)
	}
}
