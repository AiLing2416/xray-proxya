package config

import (
	"strings"
	"testing"
)

func TestNormalizeGatewayDomainPattern(t *testing.T) {
	validCases := []struct {
		raw      string
		wantNorm string
		wantXray string
	}{
		{"example.com", "example.com", "domain:example.com"},
		{"  Example.COM.  ", "example.com", "domain:example.com"},
		{"sub.api-1.example.com", "sub.api-1.example.com", "domain:sub.api-1.example.com"},
		{"intranet", "intranet", "domain:intranet"},
		{"domain:Example.COM.", "example.com", "domain:example.com"},
		{"DOMAIN:openai.com", "openai.com", "domain:openai.com"},
		{"full:API.Example.com.", "full:api.example.com", "full:api.example.com"},
		{"FULL:ip.sb", "full:ip.sb", "full:ip.sb"},
		{"keyword:DoubleClick", "keyword:doubleclick", "doubleclick"},
		{"KEYWORD:google-ads", "keyword:google-ads", "google-ads"},
		{`regexp:^CDN[0-9]+\.example\.com$`, `regexp:^CDN[0-9]+\.example\.com$`, `regexp:^CDN[0-9]+\.example\.com$`},
		{`REGEXP:^FooBar\.test$`, `regexp:^FooBar\.test$`, `regexp:^FooBar\.test$`},
	}

	for _, tc := range validCases {
		got, err := NormalizeGatewayDomainPattern(tc.raw)
		if err != nil {
			t.Errorf("NormalizeGatewayDomainPattern(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.wantNorm {
			t.Errorf("NormalizeGatewayDomainPattern(%q) = %q, want %q", tc.raw, got, tc.wantNorm)
		}
		if gotXray := ToXrayDomainPattern(got); gotXray != tc.wantXray {
			t.Errorf("ToXrayDomainPattern(%q) = %q, want %q", got, gotXray, tc.wantXray)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"example .com",
		"example.com\nfoo",
		"example.com/path",
		"geosite:cn",
		"GEOSITE:google",
		"ext:geosite.dat:cn",
		"EXT:custom.dat:ads",
		"unknown:example.com",
		"*.example.com",
		".example.com",
		"..",
		"a..example.com",
		"-example.com",
		"example-.com",
		"bad_underscore.example.com",
		"127.0.0.1",
		"10.0.82.1",
		"::1",
		"[::1]",
		"domain:",
		"domain:127.0.0.1",
		"domain:*.example.com",
		"domain:.example.com",
		"full:",
		"full:127.0.0.1",
		"full:[::1]",
		"full:a..b.com",
		"keyword:",
		"keyword:   ",
		"keyword:foo:bar",
		"regexp:",
		"regexp:[unclosed",
	}

	for _, raw := range invalidCases {
		if got, err := NormalizeGatewayDomainPattern(raw); err == nil {
			t.Errorf("NormalizeGatewayDomainPattern(%q) expected error, got %q", raw, got)
		}
	}
}

func TestValidateGatewayDomainRule(t *testing.T) {
	got, err := ValidateGatewayDomainRule(GatewayDomainRule{Domain: "domain:OpenAI.COM.", Target: " DIRECT "})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Domain != "openai.com" || got.Target != "direct" {
		t.Fatalf("got %+v, want {Domain:openai.com Target:direct}", got)
	}

	got, err = ValidateGatewayDomainRule(GatewayDomainRule{Domain: "full:ads.test", Target: "Block"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Domain != "full:ads.test" || got.Target != "block" {
		t.Fatalf("got %+v, want {Domain:full:ads.test Target:block}", got)
	}

	got, err = ValidateGatewayDomainRule(GatewayDomainRule{Domain: "example.com", Target: "Relay-C"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Target != "Relay-C" {
		t.Fatalf("expected relay alias case preserved, got %q", got.Target)
	}

	if _, err := ValidateGatewayDomainRule(GatewayDomainRule{Domain: "example.com", Target: ""}); err == nil {
		t.Fatal("expected error for empty target")
	}
	if _, err := ValidateGatewayDomainRule(GatewayDomainRule{Domain: "example.com", Target: "bad target"}); err == nil {
		t.Fatal("expected error for target with whitespace")
	}
}

func TestValidateGatewayRuleTargets_DomainRules(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleGateway,
		CustomOutbounds: []CustomOutbound{
			{Alias: "relay-b", Enabled: true},
			{Alias: "relay-c", Enabled: true},
			{Alias: "relay-off", Enabled: false},
		},
		Gateway: GatewayConfig{
			RelayAlias: "relay-b",
			DomainRules: []GatewayDomainRule{
				{Domain: "openai.com", Target: "relay-c"},
				{Domain: "full:ip.sb", Target: "direct"},
				{Domain: "ads.example.com", Target: "block"},
			},
		},
	}

	if err := ValidateGatewayRuleTargets(cfg); err != nil {
		t.Fatalf("expected valid targets, got error: %v", err)
	}

	cfg.Gateway.DomainRules = append(cfg.Gateway.DomainRules, GatewayDomainRule{
		Domain: "broken.example.com",
		Target: "relay-off",
	})
	if err := ValidateGatewayRuleTargets(cfg); err == nil || !strings.Contains(err.Error(), "relay-off") {
		t.Fatalf("expected error mentioning disabled relay-off, got: %v", err)
	}

	cfg.Gateway.DomainRules[len(cfg.Gateway.DomainRules)-1].Target = "relay-missing"
	if err := ValidateGatewayRuleTargets(cfg); err == nil || !strings.Contains(err.Error(), "relay-missing") {
		t.Fatalf("expected error mentioning missing relay-missing, got: %v", err)
	}
}

func TestBackfillDefaults_NormalizesDomainRules(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			DomainRules: []GatewayDomainRule{
				{Domain: "domain:OpenAI.COM.", Target: "relay-c"},
				{Domain: "openai.com", Target: "direct"}, // duplicate after normalization
				{Domain: "geosite:cn", Target: "direct"}, // invalid, dropped
				{Domain: "FULL:IP.SB", Target: "DIRECT"},
			},
		},
	}

	changes := cfg.BackfillDefaults()
	if len(cfg.Gateway.DomainRules) != 2 {
		t.Fatalf("expected 2 normalized domain rules, got %d: %+v", len(cfg.Gateway.DomainRules), cfg.Gateway.DomainRules)
	}
	if cfg.Gateway.DomainRules[0] != (GatewayDomainRule{Domain: "openai.com", Target: "relay-c"}) {
		t.Errorf("unexpected rule 0: %+v", cfg.Gateway.DomainRules[0])
	}
	if cfg.Gateway.DomainRules[1] != (GatewayDomainRule{Domain: "full:ip.sb", Target: "direct"}) {
		t.Errorf("unexpected rule 1: %+v", cfg.Gateway.DomainRules[1])
	}
	foundChange := false
	for _, ch := range changes {
		if ch == "normalized gateway.domain_rules" {
			foundChange = true
			break
		}
	}
	if !foundChange {
		t.Errorf("expected 'normalized gateway.domain_rules' in changes, got %v", changes)
	}
}

func TestDiffUserConfig_DomainRules(t *testing.T) {
	active := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			DomainRules: []GatewayDomainRule{
				{Domain: "openai.com", Target: "relay-b"},
				{Domain: "old.example.com", Target: "block"},
			},
		},
	}
	staging := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			DomainRules: []GatewayDomainRule{
				{Domain: "openai.com", Target: "relay-c"},
				{Domain: "full:ip.sb", Target: "direct"},
			},
		},
	}

	diff := strings.Join(DiffUserConfig(active, staging), "\n")
	for _, want := range []string{
		"[Gateway]",
		"Domain Rules: 2 rule(s) -> 2 rule(s)",
		"~ Domain: openai.com (target: relay-b -> relay-c)",
		"+ Domain: full:ip.sb -> direct",
		"- Domain: old.example.com -> block",
	} {
		if !strings.Contains(diff, want) {
			t.Errorf("expected diff to contain %q, got:\n%s", want, diff)
		}
	}

	// Order change only
	reordered := &UserConfig{
		Role: RoleGateway,
		Gateway: GatewayConfig{
			DomainRules: []GatewayDomainRule{
				{Domain: "old.example.com", Target: "block"},
				{Domain: "openai.com", Target: "relay-b"},
			},
		},
	}
	orderDiff := strings.Join(DiffUserConfig(active, reordered), "\n")
	if !strings.Contains(orderDiff, "Domain rule order changed") {
		t.Errorf("expected order change diff, got:\n%s", orderDiff)
	}
}
