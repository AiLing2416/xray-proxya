package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xray-proxya/internal/config"

	"github.com/spf13/cobra"
)

func TestRelayListInternalHttpPortDisplay(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:             "node-both",
				Enabled:           true,
				InternalProxyPort: 10808,
				InternalHttpPort:  10815,
				Config:            map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:             "node-socks-only",
				Enabled:           true,
				InternalProxyPort: 20808,
				InternalHttpPort:  0,
				Config:            map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:             "node-http-only",
				Enabled:           true,
				InternalProxyPort: 0,
				InternalHttpPort:  20809,
				Config:            map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:   "node-off",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.json.staging"), cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	// 1. Test JSON output
	oldJSON := relayListJSON
	relayListJSON = true
	defer func() { relayListJSON = oldJSON }()

	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err = runListOutbound(listOutboundCmd, []string{})
	w.Close()
	os.Stdout = oldStdout

	if err != nil {
		t.Fatalf("runListOutbound error: %v", err)
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	var items []RelayListItemJSON
	if err := json.Unmarshal(buf.Bytes(), &items); err != nil {
		t.Fatalf("unmarshal JSON error: %v", err)
	}
	if len(items) != 4 {
		t.Fatalf("expected 4 items, got %d", len(items))
	}
	if items[0].InternalProxy != "socks:10808 http:10815" {
		t.Errorf("node-both InternalProxy = %q, want %q", items[0].InternalProxy, "socks:10808 http:10815")
	}
	if items[1].InternalProxy != "socks:20808" {
		t.Errorf("node-socks-only InternalProxy = %q, want %q", items[1].InternalProxy, "socks:20808")
	}
	if items[2].InternalProxy != "http:20809" {
		t.Errorf("node-http-only InternalProxy = %q, want %q", items[2].InternalProxy, "http:20809")
	}
	if items[3].InternalProxy != "-" {
		t.Errorf("node-off InternalProxy = %q, want %q", items[3].InternalProxy, "-")
	}

	// 2. Test Table output
	relayListJSON = false
	r2, w2, _ := os.Pipe()
	os.Stdout = w2

	err = runListOutbound(listOutboundCmd, []string{})
	w2.Close()
	os.Stdout = oldStdout

	if err != nil {
		t.Fatalf("runListOutbound table error: %v", err)
	}
	var buf2 bytes.Buffer
	_, _ = io.Copy(&buf2, r2)
	tableOut := buf2.String()
	for _, want := range []string{"socks:10808 http:10815", "socks:20808", "http:20809"} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("table output missing %q\noutput:\n%s", want, tableOut)
		}
	}
	if strings.Contains(tableOut, "socks:20808 http:20809") {
		t.Errorf("table output should not combine socks:20808 with derived http:20809\noutput:\n%s", tableOut)
	}
}

func TestRelayProbeLocalTargetAddress(t *testing.T) {
	testCases := []struct {
		name          string
		co            config.CustomOutbound
		expectedSocks string
		expectedHttp  string
	}{
		{
			name: "wildcard listen with both",
			co: config.CustomOutbound{
				InternalProxyPort:  10808,
				InternalHttpPort:   10815,
				InternalListenAddr: "0.0.0.0",
			},
			expectedSocks: "127.0.0.1:10808",
			expectedHttp:  "127.0.0.1:10815",
		},
		{
			name: "empty listen socks-only",
			co: config.CustomOutbound{
				InternalProxyPort:  10808,
				InternalHttpPort:   0,
				InternalListenAddr: "",
			},
			expectedSocks: "127.0.0.1:10808",
			expectedHttp:  "",
		},
		{
			name: "empty listen http-only",
			co: config.CustomOutbound{
				InternalProxyPort:  0,
				InternalHttpPort:   10809,
				InternalListenAddr: "",
			},
			expectedSocks: "",
			expectedHttp:  "127.0.0.1:10809",
		},
		{
			name: "lan IP listen with both",
			co: config.CustomOutbound{
				InternalProxyPort:  10810,
				InternalHttpPort:   10820,
				InternalListenAddr: "192.168.1.50",
			},
			expectedSocks: "192.168.1.50:10810",
			expectedHttp:  "192.168.1.50:10820",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			socksTarget, httpTarget := resolveProxyTargets(tc.co)
			if socksTarget != tc.expectedSocks {
				t.Errorf("socksTarget = %q, want %q", socksTarget, tc.expectedSocks)
			}
			if httpTarget != tc.expectedHttp {
				t.Errorf("httpTarget = %q, want %q", httpTarget, tc.expectedHttp)
			}
		})
	}
}

func TestRelayEmptyJSONOutput(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	cfg := &config.UserConfig{Role: config.RoleServer}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	relayTestJSON = true
	relayInfoJSON = true
	relaySpeedJSON = true
	t.Cleanup(func() {
		relayTestJSON = false
		relayInfoJSON = false
		relaySpeedJSON = false
	})

	for _, tc := range []struct {
		name string
		cmd  *cobra.Command
		run  func() error
	}{
		{"relay test --json", testOutboundCmd, func() error { return testOutboundCmd.RunE(testOutboundCmd, nil) }},
		{"relay info --json", infoOutboundCmd, func() error { return infoOutboundCmd.RunE(infoOutboundCmd, nil) }},
		{"relay speed --json", speedOutboundCmd, func() error { return speedOutboundCmd.RunE(speedOutboundCmd, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tc.cmd.SetOut(&buf)
			tc.cmd.SetErr(&buf)
			defer tc.cmd.SetOut(os.Stdout)
			defer tc.cmd.SetErr(os.Stderr)
			if err := tc.run(); err != nil {
				t.Fatalf("%s returned error: %v", tc.name, err)
			}
			if strings.TrimSpace(buf.String()) != "[]" {
				t.Errorf("%s output = %q, want %q", tc.name, strings.TrimSpace(buf.String()), "[]")
			}
		})
	}
}

func TestRelayConcurrencyValidation(t *testing.T) {
	oldTestConc := relayTestConcurrency
	oldInfoConc := relayInfoConcurrency
	defer func() {
		relayTestConcurrency = oldTestConc
		relayInfoConcurrency = oldInfoConc
	}()

	relayTestConcurrency = 0
	if err := testOutboundCmd.RunE(testOutboundCmd, nil); err == nil || !strings.Contains(err.Error(), "Invalid concurrency") {
		t.Errorf("relay test concurrency=0 err = %v, want Invalid concurrency", err)
	}

	relayInfoConcurrency = 17
	if err := infoOutboundCmd.RunE(infoOutboundCmd, nil); err == nil || !strings.Contains(err.Error(), "Invalid concurrency") {
		t.Errorf("relay info concurrency=17 err = %v, want Invalid concurrency", err)
	}
}
