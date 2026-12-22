package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestNormalizePresetListen(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr string
	}{
		{name: "empty defaults to implicit wildcard", input: "", want: ""},
		{name: "default keyword clears override", input: "default", want: ""},
		{name: "reset keyword clears override", input: "RESET", want: ""},
		{name: "dash clears override", input: "-", want: ""},
		{name: "single wildcard ipv6 normalizes to empty", input: "::", want: ""},
		{name: "bracketed wildcard ipv6 normalizes to empty", input: "[::]", want: ""},
		{name: "single ipv4 wildcard", input: "0.0.0.0", want: "0.0.0.0"},
		{name: "localhost normalizes to 127.0.0.1", input: "localhost", want: "127.0.0.1"},
		{name: "multi ipv4", input: "127.0.0.1, 10.10.0.2", want: "127.0.0.1,10.10.0.2"},
		{name: "multi ipv4 deduplicates exact repeat", input: "127.0.0.1,localhost,10.10.0.2", want: "127.0.0.1,10.10.0.2"},
		{name: "dual stack specific ipv4 and ipv6", input: "10.10.0.2,[fd00:82::20]", want: "10.10.0.2,fd00:82::20"},
		{name: "empty entry rejected", input: "127.0.0.1,,10.10.0.2", wantErr: "empty entry"},
		{name: "default combined with ip rejected", input: "default,127.0.0.1", wantErr: "cannot combine"},
		{name: "invalid hostname rejected", input: "example.com", wantErr: "valid IPv4/IPv6"},
		{name: "overlapping wildcard ipv4 and specific ipv4 rejected", input: "0.0.0.0,127.0.0.1", wantErr: "overlapping listen addresses"},
		{name: "overlapping wildcard ipv6 and specific ip rejected", input: "::,10.10.0.2", wantErr: "overlapping listen addresses"},
		{name: "overlapping wildcard ipv4 and wildcard ipv6 rejected", input: "0.0.0.0,::", wantErr: "overlapping listen addresses"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizePresetListen(tc.input)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("NormalizePresetListen(%q) expected error containing %q, got nil (val=%q)", tc.input, tc.wantErr, got)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("NormalizePresetListen(%q) error = %q, want substring %q", tc.input, err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizePresetListen(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizePresetListen(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestModeInfoEffectiveListenHelpers(t *testing.T) {
	def := ModeInfo{Mode: ModeVLESSVision}
	if !reflect.DeepEqual(def.EffectiveListenAddrs(), []string{"::"}) {
		t.Fatalf("default EffectiveListenAddrs() = %v, want [::]", def.EffectiveListenAddrs())
	}
	if def.EffectiveListenDisplay() != "::" {
		t.Fatalf("default EffectiveListenDisplay() = %q, want ::", def.EffectiveListenDisplay())
	}
	if !def.CoversAllIPv6() {
		t.Fatalf("default CoversAllIPv6() = false, want true")
	}

	multi := ModeInfo{Mode: ModeVLESSVision, Listen: "127.0.0.1,10.10.0.2"}
	if !reflect.DeepEqual(multi.EffectiveListenAddrs(), []string{"127.0.0.1", "10.10.0.2"}) {
		t.Fatalf("multi EffectiveListenAddrs() = %v", multi.EffectiveListenAddrs())
	}
	if multi.EffectiveListenDisplay() != "127.0.0.1,10.10.0.2" {
		t.Fatalf("multi EffectiveListenDisplay() = %q", multi.EffectiveListenDisplay())
	}
	if multi.CoversAllIPv6() {
		t.Fatalf("multi CoversAllIPv6() = true, want false")
	}
}

func TestCheckProxyPortConflictRespectsPresetListen(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{Mode: ModeVLESSVision, Enabled: true, Port: 8443, Listen: "10.10.0.2"},
		},
	}

	// Non-overlapping listen IP (127.0.0.1 vs 10.10.0.2) must NOT conflict
	if err := CheckProxyPortConflict(cfg, "r1", "127.0.0.1", 8443, 0); err != nil {
		t.Fatalf("expected non-overlapping relay listen 127.0.0.1:8443 not to conflict with preset 10.10.0.2:8443, got: %v", err)
	}

	// Same listen IP (10.10.0.2 vs 10.10.0.2) MUST conflict
	if err := CheckProxyPortConflict(cfg, "r1", "10.10.0.2", 8443, 0); err == nil {
		t.Fatalf("expected conflict on 10.10.0.2:8443, got nil")
	}

	// Wildcard relay listen (0.0.0.0 vs 10.10.0.2) MUST conflict
	if err := CheckProxyPortConflict(cfg, "r1", "0.0.0.0", 8443, 0); err == nil {
		t.Fatalf("expected conflict when relay listens on 0.0.0.0:8443 and preset on 10.10.0.2:8443, got nil")
	}

	// Multi-listen preset including 127.0.0.1 MUST conflict with 127.0.0.1 relay
	cfg.Presets[0].Listen = "10.10.0.2,127.0.0.1"
	if err := CheckProxyPortConflict(cfg, "r1", "127.0.0.1", 8443, 0); err == nil {
		t.Fatalf("expected conflict when multi-listen preset includes 127.0.0.1:8443, got nil")
	}
}

func TestDiffUserConfigReportsPresetListenChange(t *testing.T) {
	active := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{Mode: ModeVLESSVision, Enabled: true, Port: 443},
		},
	}
	staging := &UserConfig{
		Role: RoleServer,
		Presets: []ModeInfo{
			{Mode: ModeVLESSVision, Enabled: true, Port: 443, Listen: "127.0.0.1,10.10.0.2"},
		},
	}

	diffs := DiffUserConfig(active, staging)
	joined := strings.Join(diffs, "\n")
	if !strings.Contains(joined, "Listen :: -> 127.0.0.1,10.10.0.2") {
		t.Fatalf("expected diff to include preset listen change, got:\n%s", joined)
	}
}
