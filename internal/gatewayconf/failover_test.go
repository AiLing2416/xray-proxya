package gatewayconf

import (
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func TestCompileFailoverDirectives(t *testing.T) {
	cases := []struct {
		name      string
		conf      string
		wantMode  string
		wantProbe string
		wantErr   bool
	}{
		{
			name:      "default_omitted",
			conf:      "set state proxy\n",
			wantMode:  "",
			wantProbe: "",
		},
		{
			name:      "passive_and_custom_url",
			conf:      "set failover passive\nset failover_probe_url http://10.0.82.1:18080/ip/plain\n",
			wantMode:  config.FailoverModePassive,
			wantProbe: "http://10.0.82.1:18080/ip/plain",
		},
		{
			name:      "alias_on",
			conf:      "set failover on\n",
			wantMode:  config.FailoverModePassive,
			wantProbe: "",
		},
		{
			name:      "alias_auto",
			conf:      "set failover auto\n",
			wantMode:  config.FailoverModePassive,
			wantProbe: "",
		},
		{
			name:      "off_and_aliases",
			conf:      "set failover_mode disabled\nset failover_probe_url off\n",
			wantMode:  config.FailoverModeOff,
			wantProbe: "",
		},
		{
			name:      "reset_probe_url_quoted_empty",
			conf:      "set failover_probe_url \"\"\n",
			wantMode:  "",
			wantProbe: "",
		},
		{
			name:      "reset_probe_url_none",
			conf:      "set failover_probe_url none\n",
			wantMode:  "",
			wantProbe: "",
		},
		{
			name:    "invalid_failover_mode",
			conf:    "set failover active\n",
			wantErr: true,
		},
		{
			name:    "invalid_probe_url_scheme",
			conf:    "set failover_probe_url ftp://10.0.82.1/204\n",
			wantErr: true,
		},
		{
			name:    "invalid_probe_url_no_host",
			conf:    "set failover_probe_url https:///204\n",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ast, err := Parse(tc.conf)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			gw, err := Compile(ast)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected compile error, got nil (gw=%+v)", gw)
				}
				return
			}
			if err != nil {
				t.Fatalf("Compile failed: %v", err)
			}
			if gw.FailoverMode != tc.wantMode {
				t.Errorf("FailoverMode = %q, want %q", gw.FailoverMode, tc.wantMode)
			}
			if gw.FailoverProbeURL != tc.wantProbe {
				t.Errorf("FailoverProbeURL = %q, want %q", gw.FailoverProbeURL, tc.wantProbe)
			}
		})
	}
}

func TestGenerateFailoverDefaultsAndNonDefaults(t *testing.T) {
	// Default (empty or explicit passive, empty probe URL) must NOT emit set failover / set failover_probe_url.
	for _, mode := range []string{"", config.FailoverModePassive} {
		text := Generate(&config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			FailoverMode: mode,
		})
		if strings.Contains(text, "\nset failover ") {
			t.Errorf("default FailoverMode=%q should not emit 'set failover', got:\n%s", mode, text)
		}
		if strings.Contains(text, "\nset failover_probe_url ") {
			t.Errorf("empty FailoverProbeURL should not emit 'set failover_probe_url', got:\n%s", text)
		}
	}

	// Non-default values must be emitted and round-trip cleanly through Parse + Compile.
	orig := &config.GatewayConfig{
		State:            "proxy",
		Mode:             "tproxy",
		FailoverMode:     config.FailoverModeOff,
		FailoverProbeURL: "http://10.0.82.1:18080/ip/plain",
	}
	text := Generate(orig)
	if !strings.Contains(text, "\nset failover off\n") {
		t.Errorf("expected 'set failover off' in generated conf:\n%s", text)
	}
	if !strings.Contains(text, "\nset failover_probe_url http://10.0.82.1:18080/ip/plain\n") {
		t.Errorf("expected 'set failover_probe_url' in generated conf:\n%s", text)
	}

	ast, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse generated conf failed: %v", err)
	}
	compiled, err := Compile(ast)
	if err != nil {
		t.Fatalf("Compile generated conf failed: %v", err)
	}
	if compiled.FailoverMode != config.FailoverModeOff {
		t.Errorf("round-trip FailoverMode = %q, want off", compiled.FailoverMode)
	}
	if compiled.FailoverProbeURL != "http://10.0.82.1:18080/ip/plain" {
		t.Errorf("round-trip FailoverProbeURL = %q, want http://10.0.82.1:18080/ip/plain", compiled.FailoverProbeURL)
	}
}

func TestUpdaterFailoverSetKeyAliases(t *testing.T) {
	orig := "# header\nset failover_mode passive\nset failover_probe_url https://example.com/204\n"
	updated := UpdateSet(orig, "failover", "off")
	if !strings.Contains(updated, "set failover_mode off") {
		t.Fatalf("expected in-place replacement of failover_mode, got:\n%s", updated)
	}
	if strings.Count(updated, "failover_mode") != 1 || strings.Contains(updated, "set failover ") {
		t.Fatalf("expected single failover directive, got:\n%s", updated)
	}

	updated = UpdateSet(updated, "failover_probe_url", "http://10.0.82.1:18080/ip/plain")
	if !strings.Contains(updated, "set failover_probe_url http://10.0.82.1:18080/ip/plain") {
		t.Fatalf("expected updated probe url, got:\n%s", updated)
	}

	deleted := DeleteSet(updated, "failover")
	if !strings.Contains(deleted, "# set failover_mode off") {
		t.Fatalf("expected failover_mode outside AUTO-CONFIG to be commented out via alias 'failover', got:\n%s", deleted)
	}
	if ast, err := Parse(deleted); err != nil || len(ast.Sets) != 1 || ast.Sets[0].Key != "failover_probe_url" {
		t.Fatalf("expected commented-out failover_mode to be inactive on parse, err=%v sets=%+v", err, ast)
	}
}
