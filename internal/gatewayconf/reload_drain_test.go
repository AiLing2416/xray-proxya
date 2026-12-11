package gatewayconf

import (
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestCompileReloadDrain(t *testing.T) {
	tests := []struct {
		name    string
		conf    string
		want    int
		wantErr bool
	}{
		{name: "zero_disabled", conf: "set reload_drain 0\n", want: 0},
		{name: "valid_300", conf: "set reload_drain 300\n", want: 300},
		{name: "valid_max", conf: "set reload_drain 86400\n", want: 86400},
		{name: "reject_negative", conf: "set reload_drain -1\n", wantErr: true},
		{name: "reject_above_max", conf: "set reload_drain 86401\n", wantErr: true},
		{name: "reject_duration_suffix", conf: "set reload_drain 300s\n", wantErr: true},
		{name: "reject_bool", conf: "set reload_drain true\n", wantErr: true},
		{name: "reject_alias_drain", conf: "set drain 300\n", wantErr: true},
		{name: "reject_alias_reload_drain_seconds", conf: "set reload_drain_seconds 300\n", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ast, err := Parse(tc.conf)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			gw, err := Compile(ast)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected Compile error for %q, got nil (ReloadDrain=%d)", tc.conf, gw.ReloadDrain)
				}
				return
			}
			if err != nil {
				t.Fatalf("Compile failed: %v", err)
			}
			if gw.ReloadDrain != tc.want {
				t.Fatalf("ReloadDrain = %d, want %d", gw.ReloadDrain, tc.want)
			}
		})
	}
}

func TestGenerateAndUpdateReloadDrain(t *testing.T) {
	gwZero := &config.GatewayConfig{Mode: "tproxy", ReloadDrain: 0}
	outZero := Generate(gwZero)
	if strings.Contains(outZero, "\nset reload_drain ") {
		t.Fatalf("expected Generate to omit reload_drain when 0, got:\n%s", outZero)
	}

	gwOn := &config.GatewayConfig{Mode: "tproxy", ReloadDrain: 180}
	outOn := Generate(gwOn)
	if !strings.Contains(outOn, "set reload_drain 180\n") {
		t.Fatalf("expected Generate to emit 'set reload_drain 180', got:\n%s", outOn)
	}

	updated := UpdateSet(outOn, "reload_drain", "600")
	if !strings.Contains(updated, "set reload_drain 600") || strings.Contains(updated, "set reload_drain 180") {
		t.Fatalf("UpdateSet failed to replace reload_drain in-place:\n%s", updated)
	}
}
