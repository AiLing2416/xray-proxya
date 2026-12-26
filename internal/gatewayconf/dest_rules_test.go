package gatewayconf

import (
	"reflect"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestParseAndCompile_DestRules(t *testing.T) {
	input := `
def zone wan eth0
def zone lan eth1
set state proxy
set mode tproxy
zone lan -> relay-b

dest udp:13.192.127.108:51820 -> relay-c # wireguard via TKY
dest tcp:[2406:da14::1]:443 => relay-c
dest 203.0.113.0/24 --to direct
`
	ast, err := Parse(strings.Replace(input, "--to direct", "-> direct", 1))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(ast.DestRules) != 3 {
		t.Fatalf("expected 3 dest rules, got %+v", ast.DestRules)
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
	want := []string{"udp:13.192.127.108:51820", "tcp:[2406:da14::1]:443", "203.0.113.0/24"}
	var got []string
	for _, r := range gw.DestRules {
		got = append(got, r.Spec())
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("specs mismatch: got %v want %v", got, want)
	}

	generated := Generate(gw)
	for _, line := range []string{
		"dest udp:13.192.127.108:51820 -> relay-c",
		"dest tcp:[2406:da14::1]:443 -> relay-c",
		"dest 203.0.113.0/24 -> direct",
	} {
		if !strings.Contains(generated, line) {
			t.Errorf("Generate output missing %q:\n%s", line, generated)
		}
	}
	ast2, err := Parse(generated)
	if err != nil {
		t.Fatalf("re-Parse failed: %v", err)
	}
	gw2, err := Compile(ast2, WithUserConfig(userCfg))
	if err != nil {
		t.Fatalf("re-Compile failed: %v", err)
	}
	if !reflect.DeepEqual(gw.DestRules, gw2.DestRules) {
		t.Fatalf("round trip mismatch:\n%+v\n%+v", gw.DestRules, gw2.DestRules)
	}
}

func TestParse_DestRuleErrors(t *testing.T) {
	cases := map[string]string{
		"dest 13.192.127.108":          "missing '->'",
		"dest -> direct":               "invalid dest directive",
		"dest 10.0.0.1 -> direct":      "private",
		"dest 1.2.3.4 ->":              "missing target",
		"dest 1.2.3.4 -> direct bogus": "unexpected tokens",
		"dest a b -> direct":           "invalid dest directive",
		"dest example.com -> direct":   "invalid IP address",
		"dest 1.2.3.4:53 -> direct":    "port 53",
	}
	for in, wantMsg := range cases {
		if _, err := Parse(in); err == nil || !strings.Contains(err.Error(), wantMsg) {
			t.Errorf("%q: want error containing %q, got %v", in, wantMsg, err)
		}
	}
}

func TestCompile_DestRuleRejections(t *testing.T) {
	for _, tc := range []struct{ in, msg string }{
		{"dest 1.2.3.4 -> direct tcp=block", "not supported on dest rules"},
		{"dest 1.2.3.4 -> direct\ndest 1.2.3.4 -> block", "duplicate dest rule"},
	} {
		ast, err := Parse(tc.in)
		if err != nil {
			t.Fatalf("%q: parse: %v", tc.in, err)
		}
		if _, err := Compile(ast); err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%q: want %q, got %v", tc.in, tc.msg, err)
		}
	}
	// Unknown relay target fails when a user config is supplied.
	ast, _ := Parse("dest 1.2.3.4 -> ghost")
	if _, err := Compile(ast, WithUserConfig(&config.UserConfig{Role: config.RoleGateway, CustomOutbounds: []config.CustomOutbound{{Alias: "real", Enabled: true}}})); err == nil {
		t.Error("unknown relay must fail compile")
	}
}

func TestUpdater_DestRules(t *testing.T) {
	content := "# header\ndest udp:13.192.127.108:51820 -> a\nzone lan -> direct\n"
	rule, _ := config.NewGatewayDestRule("UDP:13.192.127.108:51820", "b")
	updated := UpdateDestRule(content, rule)
	if strings.Count(updated, "dest ") != 1 || !strings.Contains(updated, "dest udp:13.192.127.108:51820 -> b") {
		t.Fatalf("update must replace in place:\n%s", updated)
	}
	added, _ := config.NewGatewayDestRule("8.8.8.8:443", "direct")
	updated = UpdateDestRule(updated, added)
	if !strings.Contains(updated, "dest 8.8.8.8:443 -> direct") || !strings.Contains(updated, "# header") {
		t.Fatalf("append failed:\n%s", updated)
	}
	deleted := DeleteDestRule(updated, "udp:13.192.127.108:51820")
	if strings.Contains(deleted, "13.192.127.108") || !strings.Contains(deleted, "8.8.8.8:443") {
		t.Fatalf("delete failed:\n%s", deleted)
	}
	cleared := ClearDestRules(updated)
	if !strings.Contains(cleared, "# dest udp:13.192.127.108:51820 -> b") || !strings.Contains(cleared, "# dest 8.8.8.8:443 -> direct") || !strings.Contains(cleared, "zone lan -> direct") {
		t.Fatalf("clear outside AUTO-CONFIG should comment out dest lines:\n%s", cleared)
	}
	if ast, err := Parse(cleared); err != nil || len(ast.DestRules) != 0 {
		t.Fatalf("expected zero active dest rules after clear, err=%v rules=%+v", err, ast)
	}
}
