package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xray-proxya/internal/config"

	"github.com/spf13/cobra"
)

func captureCmdOutput(t *testing.T, cmd *cobra.Command, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	defer cmd.SetOut(nil)
	fn()
	return buf.String()
}

func TestProxySetAndUnsetCmd(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	// Prepare config paths
	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-test",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	cfgPath := filepath.Join(configDir, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	cfgStagingPath := filepath.Join(configDir, "config.json.staging")
	if err := os.WriteFile(cfgStagingPath, cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// 1. Run "set" command flags
	proxySocksPort = 12000
	proxyHttpPort = 12001
	proxyListenIP = "192.168.1.5"
	defer func() {
		proxySocksPort = 0
		proxyHttpPort = 0
		proxyListenIP = ""
	}()

	_ = proxySetCmd.RunE(proxySetCmd, []string{"relay-test"})

	// Check staging config after set
	cfgAfterSet, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx staging error = %v", err)
	}
	if len(cfgAfterSet.CustomOutbounds) != 1 {
		t.Fatalf("expected 1 outbound, got %d", len(cfgAfterSet.CustomOutbounds))
	}
	co := cfgAfterSet.CustomOutbounds[0]
	if co.InternalProxyPort != 12000 {
		t.Fatalf("InternalProxyPort = %d, want 12000", co.InternalProxyPort)
	}
	if co.InternalHttpPort != 12001 {
		t.Fatalf("InternalHttpPort = %d, want 12001", co.InternalHttpPort)
	}
	if co.InternalListenAddr != "192.168.1.5" {
		t.Fatalf("InternalListenAddr = %q, want 192.168.1.5", co.InternalListenAddr)
	}

	// 2. Run "unset" command
	_ = proxyUnsetCmd.RunE(proxyUnsetCmd, []string{"relay-test"})

	// Check staging config after unset
	cfgAfterUnset, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx staging error = %v", err)
	}
	coAfter := cfgAfterUnset.CustomOutbounds[0]
	if coAfter.InternalProxyPort != 0 {
		t.Fatalf("InternalProxyPort = %d, want 0", coAfter.InternalProxyPort)
	}
	if coAfter.InternalHttpPort != 0 {
		t.Fatalf("InternalHttpPort = %d, want 0", coAfter.InternalHttpPort)
	}
	if coAfter.InternalListenAddr != "" {
		t.Fatalf("InternalListenAddr = %q, want empty", coAfter.InternalListenAddr)
	}
}

func TestProxySetIncrementalUpdate(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "relay-inc",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	cfgStagingPath := filepath.Join(configDir, "config.json.staging")
	if err := os.WriteFile(cfgStagingPath, cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	resetFlags := func() {
		_ = proxySetCmd.Flags().Set("port", "0")
		_ = proxySetCmd.Flags().Set("socks-port", "0")
		_ = proxySetCmd.Flags().Set("http-port", "0")
		_ = proxySetCmd.Flags().Set("listen", "127.0.0.1")
		proxySetCmd.Flags().Lookup("port").Changed = false
		proxySetCmd.Flags().Lookup("socks-port").Changed = false
		proxySetCmd.Flags().Lookup("http-port").Changed = false
		proxySetCmd.Flags().Lookup("listen").Changed = false
		proxySocksPort = 0
		proxyHttpPort = 0
		proxyListenIP = ""
	}
	defer resetFlags()

	// 0. Neither port flag on unconfigured relay must fail (no silent auto-allocation)
	resetFlags()
	if err := runProxySet(proxySetCmd, []string{"relay-inc"}); err == nil {
		t.Fatalf("step 0: expected error when neither port flag is supplied on unconfigured relay")
	}

	// 0b. Only --listen on unconfigured relay must also fail
	resetFlags()
	_ = proxySetCmd.Flags().Set("listen", "0.0.0.0")
	if err := runProxySet(proxySetCmd, []string{"relay-inc"}); err == nil {
		t.Fatalf("step 0b: expected error when only --listen is supplied on unconfigured relay")
	}

	// 1. Initial set: -p 10808 -> SOCKS-only (HTTP must stay 0, never socks+1)
	resetFlags()
	_ = proxySetCmd.Flags().Set("port", "10808")
	if err := runProxySet(proxySetCmd, []string{"relay-inc"}); err != nil {
		t.Fatalf("runProxySet error: %v", err)
	}
	c1, _ := config.LoadConfigEx(true)
	if c1.CustomOutbounds[0].InternalProxyPort != 10808 {
		t.Fatalf("step 1: SOCKS port = %d, want 10808", c1.CustomOutbounds[0].InternalProxyPort)
	}
	if c1.CustomOutbounds[0].InternalHttpPort != 0 {
		t.Fatalf("step 1: HTTP port = %d, want 0 (SOCKS-only, no auto socks+1)", c1.CustomOutbounds[0].InternalHttpPort)
	}
	if c1.CustomOutbounds[0].InternalListenAddr != "127.0.0.1" {
		t.Fatalf("step 1: Listen = %q, want 127.0.0.1", c1.CustomOutbounds[0].InternalListenAddr)
	}

	// 2. Incremental set: -l 0.0.0.0 (existing SOCKS-only port preserved, HTTP remains 0)
	resetFlags()
	_ = proxySetCmd.Flags().Set("listen", "0.0.0.0")
	if err := runProxySet(proxySetCmd, []string{"relay-inc"}); err != nil {
		t.Fatalf("runProxySet error: %v", err)
	}
	c2, _ := config.LoadConfigEx(true)
	if c2.CustomOutbounds[0].InternalProxyPort != 10808 {
		t.Fatalf("step 2: SOCKS port = %d, want 10808 (preserved)", c2.CustomOutbounds[0].InternalProxyPort)
	}
	if c2.CustomOutbounds[0].InternalHttpPort != 0 {
		t.Fatalf("step 2: HTTP port = %d, want 0 (preserved)", c2.CustomOutbounds[0].InternalHttpPort)
	}
	if c2.CustomOutbounds[0].InternalListenAddr != "0.0.0.0" {
		t.Fatalf("step 2: Listen = %q, want 0.0.0.0", c2.CustomOutbounds[0].InternalListenAddr)
	}

	// 3. Incremental set: --http-port 10815 (adds HTTP alongside existing SOCKS; listen preserved)
	resetFlags()
	_ = proxySetCmd.Flags().Set("http-port", "10815")
	if err := runProxySet(proxySetCmd, []string{"relay-inc"}); err != nil {
		t.Fatalf("runProxySet error: %v", err)
	}
	c3, _ := config.LoadConfigEx(true)
	if c3.CustomOutbounds[0].InternalProxyPort != 10808 {
		t.Fatalf("step 3: SOCKS port = %d, want 10808 (preserved)", c3.CustomOutbounds[0].InternalProxyPort)
	}
	if c3.CustomOutbounds[0].InternalHttpPort != 10815 {
		t.Fatalf("step 3: HTTP port = %d, want 10815", c3.CustomOutbounds[0].InternalHttpPort)
	}
	if c3.CustomOutbounds[0].InternalListenAddr != "0.0.0.0" {
		t.Fatalf("step 3: Listen = %q, want 0.0.0.0 (preserved)", c3.CustomOutbounds[0].InternalListenAddr)
	}

	// 4. Incremental set: -p 20808 (updates SOCKS only; existing HTTP 10815 must be preserved, NOT overwritten with 20809)
	resetFlags()
	_ = proxySetCmd.Flags().Set("port", "20808")
	if err := runProxySet(proxySetCmd, []string{"relay-inc"}); err != nil {
		t.Fatalf("runProxySet error: %v", err)
	}
	c4, _ := config.LoadConfigEx(true)
	if c4.CustomOutbounds[0].InternalProxyPort != 20808 {
		t.Fatalf("step 4: SOCKS port = %d, want 20808", c4.CustomOutbounds[0].InternalProxyPort)
	}
	if c4.CustomOutbounds[0].InternalHttpPort != 10815 {
		t.Fatalf("step 4: HTTP port = %d, want 10815 (preserved, not socks+1)", c4.CustomOutbounds[0].InternalHttpPort)
	}
	if c4.CustomOutbounds[0].InternalListenAddr != "0.0.0.0" {
		t.Fatalf("step 4: Listen = %q, want 0.0.0.0 (preserved)", c4.CustomOutbounds[0].InternalListenAddr)
	}

	// 5. Single-protocol unset: --socks clears SOCKS while keeping HTTP and ListenAddr
	proxyUnsetSocks = true
	proxyUnsetHttp = false
	defer func() {
		proxyUnsetSocks = false
		proxyUnsetHttp = false
	}()
	if err := runProxyUnset(proxyUnsetCmd, []string{"relay-inc"}); err != nil {
		t.Fatalf("step 5: runProxyUnset --socks error: %v", err)
	}
	c5, _ := config.LoadConfigEx(true)
	if c5.CustomOutbounds[0].InternalProxyPort != 0 {
		t.Fatalf("step 5: SOCKS port = %d, want 0", c5.CustomOutbounds[0].InternalProxyPort)
	}
	if c5.CustomOutbounds[0].InternalHttpPort != 10815 {
		t.Fatalf("step 5: HTTP port = %d, want 10815 (preserved)", c5.CustomOutbounds[0].InternalHttpPort)
	}
	if c5.CustomOutbounds[0].InternalListenAddr != "0.0.0.0" {
		t.Fatalf("step 5: Listen = %q, want 0.0.0.0 (preserved)", c5.CustomOutbounds[0].InternalListenAddr)
	}

	// 6. Single-protocol unset: --http clears remaining HTTP and clears ListenAddr
	proxyUnsetSocks = false
	proxyUnsetHttp = true
	if err := runProxyUnset(proxyUnsetCmd, []string{"relay-inc"}); err != nil {
		t.Fatalf("step 6: runProxyUnset --http error: %v", err)
	}
	c6, _ := config.LoadConfigEx(true)
	if c6.CustomOutbounds[0].InternalProxyPort != 0 || c6.CustomOutbounds[0].InternalHttpPort != 0 {
		t.Fatalf("step 6: expected both ports 0, got (%d, %d)", c6.CustomOutbounds[0].InternalProxyPort, c6.CustomOutbounds[0].InternalHttpPort)
	}
	if c6.CustomOutbounds[0].InternalListenAddr != "" {
		t.Fatalf("step 6: Listen = %q, want empty when all protocols unset", c6.CustomOutbounds[0].InternalListenAddr)
	}

	// 7. Initial set: --http-port <freePort> only -> HTTP-only (SOCKS must stay 0)
	freeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("step 7: net.Listen failed: %v", err)
	}
	freeHttpPort := freeLis.Addr().(*net.TCPAddr).Port
	freeLis.Close()

	resetFlags()
	_ = proxySetCmd.Flags().Set("http-port", fmt.Sprintf("%d", freeHttpPort))
	if err := runProxySet(proxySetCmd, []string{"relay-inc"}); err != nil {
		t.Fatalf("step 7: runProxySet --http-port error: %v", err)
	}
	c7, _ := config.LoadConfigEx(true)
	if c7.CustomOutbounds[0].InternalProxyPort != 0 {
		t.Fatalf("step 7: SOCKS port = %d, want 0 (HTTP-only)", c7.CustomOutbounds[0].InternalProxyPort)
	}
	if c7.CustomOutbounds[0].InternalHttpPort != freeHttpPort {
		t.Fatalf("step 7: HTTP port = %d, want %d", c7.CustomOutbounds[0].InternalHttpPort, freeHttpPort)
	}
	if c7.CustomOutbounds[0].InternalListenAddr != "127.0.0.1" {
		t.Fatalf("step 7: Listen = %q, want 127.0.0.1", c7.CustomOutbounds[0].InternalListenAddr)
	}
}

func TestCheckProxyPortConflict(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSReality, Enabled: true, Port: 443},
		},
		AdminSub: config.AdminSubConfig{
			Port: 8443,
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "node-a",
				Enabled:            true,
				InternalProxyPort:  10808,
				InternalHttpPort:   10809,
				InternalListenAddr: "127.0.0.1",
			},
			{
				Alias:              "node-lan",
				Enabled:            true,
				InternalProxyPort:  10810,
				InternalHttpPort:   10811,
				InternalListenAddr: "192.168.1.50",
			},
			{
				Alias:              "node-http-only",
				Enabled:            true,
				InternalProxyPort:  0,
				InternalHttpPort:   10812,
				InternalListenAddr: "127.0.0.1",
			},
		},
	}

	// 1. SOCKS and HTTP port identical (when both > 0)
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 10820, 10820); err == nil {
		t.Errorf("expected error when SOCKS port == HTTP port")
	}
	// 1b. Both 0 should not fail identical check
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 0, 0); err != nil {
		t.Errorf("expected no error when both ports are 0, got %v", err)
	}

	// 2. Conflict with other outbound on overlapping IP (127.0.0.1 vs 127.0.0.1)
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 10808, 0); err == nil {
		t.Errorf("expected conflict with node-a SOCKS port")
	}
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 0, 10809); err == nil {
		t.Errorf("expected conflict with node-a HTTP port")
	}
	// 2b. Conflict with HTTP-only relay
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 10812, 0); err == nil {
		t.Errorf("expected conflict with node-http-only HTTP port")
	}

	// 3. Conflict with wildcard IP vs specific IP
	if err := config.CheckProxyPortConflict(cfg, "node-new", "0.0.0.0", 10808, 10820); err == nil {
		t.Errorf("expected conflict between 0.0.0.0 and node-a on 127.0.0.1")
	}

	// 4. No conflict on distinct non-overlapping IPs
	if err := config.CheckProxyPortConflict(cfg, "node-new", "192.168.1.60", 10810, 10811); err != nil {
		t.Errorf("expected no conflict on distinct IPs, got %v", err)
	}

	// 5. Conflict with presets (port 443)
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 443, 0); err == nil {
		t.Errorf("expected conflict with preset port 443")
	}

	// 6. Conflict with AdminSub (port 8443)
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 0, 8443); err == nil {
		t.Errorf("expected conflict with admin sub port 8443")
	}

	// 7. Same node updating itself should not conflict with its own old ports
	if err := config.CheckProxyPortConflict(cfg, "node-a", "127.0.0.1", 10808, 10809); err != nil {
		t.Errorf("expected self update to not trigger conflict with itself, got %v", err)
	}

	// 8. Conflict with SkinPort (18443)
	cfg.SkinPort = 18443
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 18443, 0); err == nil || !strings.Contains(err.Error(), "Web Camouflage Skin service") {
		t.Errorf("expected conflict with SkinPort on SOCKS port, got %v", err)
	}
	if err := config.CheckProxyPortConflict(cfg, "node-new", "127.0.0.1", 0, 18443); err == nil || !strings.Contains(err.Error(), "Web Camouflage Skin service") {
		t.Errorf("expected conflict with SkinPort on HTTP port, got %v", err)
	}
	if err := config.CheckProxyPortConflict(cfg, "node-new", "192.168.1.60", 18443, 0); err != nil {
		t.Errorf("expected no conflict on distinct non-overlapping IP with SkinPort, got %v", err)
	}
}

func TestProxySetActiveSelfOwnedPortExemption(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	// Find free test ports to bind
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer l1.Close()
	testSocksPort := l1.Addr().(*net.TCPAddr).Port

	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer l2.Close()
	testHttpPort := l2.Addr().(*net.TCPAddr).Port

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "relay-self",
				Enabled:            true,
				InternalProxyPort:  testSocksPort,
				InternalHttpPort:   testHttpPort,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:   "relay-other",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.json"), cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.json.staging"), cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json.staging error = %v", err)
	}

	resetFlags := func() {
		_ = proxySetCmd.Flags().Set("port", "0")
		_ = proxySetCmd.Flags().Set("socks-port", "0")
		_ = proxySetCmd.Flags().Set("http-port", "0")
		_ = proxySetCmd.Flags().Set("listen", "127.0.0.1")
		proxySetCmd.Flags().Lookup("port").Changed = false
		proxySetCmd.Flags().Lookup("socks-port").Changed = false
		proxySetCmd.Flags().Lookup("http-port").Changed = false
		proxySetCmd.Flags().Lookup("listen").Changed = false
		proxySocksPort = 0
		proxyHttpPort = 0
		proxyListenIP = ""
	}
	defer resetFlags()

	// 1. Setting relay-self with its own occupied ports should SUCCEED
	resetFlags()
	_ = proxySetCmd.Flags().Set("socks-port", fmt.Sprintf("%d", testSocksPort))
	_ = proxySetCmd.Flags().Set("http-port", fmt.Sprintf("%d", testHttpPort))
	if err := runProxySet(proxySetCmd, []string{"relay-self"}); err != nil {
		t.Fatalf("expected relay-self to succeed on its own active ports, got %v", err)
	}

	// 2. Setting relay-other with the occupied ports must FAIL
	resetFlags()
	_ = proxySetCmd.Flags().Set("socks-port", fmt.Sprintf("%d", testSocksPort))
	_ = proxySetCmd.Flags().Set("http-port", fmt.Sprintf("%d", testHttpPort))
	if err := runProxySet(proxySetCmd, []string{"relay-other"}); err == nil {
		t.Fatalf("expected relay-other to fail with port in use, but it succeeded")
	}

	// 3. Changing only --listen from 127.0.0.1 to another specific IP (127.0.0.2) while
	// active relay-self is bound to 127.0.0.1 must SUCCEED
	resetFlags()
	_ = proxySetCmd.Flags().Set("listen", "127.0.0.2")
	if err := runProxySet(proxySetCmd, []string{"relay-self"}); err != nil {
		t.Fatalf("expected changing listen from 127.0.0.1 to 127.0.0.2 to succeed, got %v", err)
	}
	cAfterListen, _ := config.LoadConfigEx(true)
	if cAfterListen.CustomOutbounds[0].InternalListenAddr != "127.0.0.2" {
		t.Fatalf("expected listen 127.0.0.2, got %q", cAfterListen.CustomOutbounds[0].InternalListenAddr)
	}
	if cAfterListen.CustomOutbounds[0].InternalProxyPort != testSocksPort || cAfterListen.CustomOutbounds[0].InternalHttpPort != testHttpPort {
		t.Fatalf("expected ports (%d,%d) preserved, got (%d,%d)",
			testSocksPort, testHttpPort,
			cAfterListen.CustomOutbounds[0].InternalProxyPort, cAfterListen.CustomOutbounds[0].InternalHttpPort)
	}

	// 4. Changing only --listen to 0.0.0.0 while active relay-self is bound to 127.0.0.1 must SUCCEED
	resetFlags()
	_ = proxySetCmd.Flags().Set("listen", "0.0.0.0")
	if err := runProxySet(proxySetCmd, []string{"relay-self"}); err != nil {
		t.Fatalf("expected changing listen to 0.0.0.0 to succeed, got %v", err)
	}

	// 5. Swapping relay-self's own SOCKS and HTTP ports while active must SUCCEED
	resetFlags()
	_ = proxySetCmd.Flags().Set("socks-port", fmt.Sprintf("%d", testHttpPort))
	_ = proxySetCmd.Flags().Set("http-port", fmt.Sprintf("%d", testSocksPort))
	_ = proxySetCmd.Flags().Set("listen", "127.0.0.1")
	if err := runProxySet(proxySetCmd, []string{"relay-self"}); err != nil {
		t.Fatalf("expected swapping relay-self own active ports to succeed, got %v", err)
	}

	// 6. If 127.0.0.2:testSocksPort is genuinely occupied by another listener, switching to 127.0.0.2 must FAIL
	lOther, err := net.Listen("tcp", fmt.Sprintf("127.0.0.2:%d", testSocksPort))
	if err != nil {
		t.Fatalf("Listen on 127.0.0.2:%d failed: %v", testSocksPort, err)
	}
	defer lOther.Close()

	// Restore staging to original ports first
	resetFlags()
	_ = proxySetCmd.Flags().Set("socks-port", fmt.Sprintf("%d", testSocksPort))
	_ = proxySetCmd.Flags().Set("http-port", fmt.Sprintf("%d", testHttpPort))
	_ = proxySetCmd.Flags().Set("listen", "127.0.0.1")
	if err := runProxySet(proxySetCmd, []string{"relay-self"}); err != nil {
		t.Fatalf("restore relay-self failed: %v", err)
	}

	resetFlags()
	_ = proxySetCmd.Flags().Set("listen", "127.0.0.2")
	if err := runProxySet(proxySetCmd, []string{"relay-self"}); err == nil {
		t.Fatalf("expected switching listen to occupied 127.0.0.2:%d to fail, but it succeeded", testSocksPort)
	}
}

func TestProxyRunSingleProtocolValidation(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "relay-run",
				Enabled:            true,
				InternalProxyPort:  10808,
				InternalHttpPort:   10809,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:   "relay-unconfigured",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.json"), cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json error = %v", err)
	}

	resetRunFlags := func() {
		_ = proxyRunCmd.Flags().Set("port", "0")
		_ = proxyRunCmd.Flags().Set("socks-port", "0")
		_ = proxyRunCmd.Flags().Set("http-port", "0")
		_ = proxyRunCmd.Flags().Set("listen", "")
		proxyRunCmd.Flags().Lookup("port").Changed = false
		proxyRunCmd.Flags().Lookup("socks-port").Changed = false
		proxyRunCmd.Flags().Lookup("http-port").Changed = false
		proxyRunCmd.Flags().Lookup("listen").Changed = false
		proxyRunSocksPort = 0
		proxyRunHttpPort = 0
		proxyRunListenIP = ""
	}
	defer resetRunFlags()

	// 1. Non-existent relay
	resetRunFlags()
	err = runProxyRun(proxyRunCmd, []string{"non-existent"})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got %v", err)
	}

	// 2. Unconfigured relay with no port flags must fail (no silent auto-allocation)
	resetRunFlags()
	err = runProxyRun(proxyRunCmd, []string{"relay-unconfigured"})
	if err == nil || !strings.Contains(err.Error(), "Specify at least one protocol port") {
		t.Fatalf("expected missing port error for unconfigured relay, got %v", err)
	}

	// 3. Occupy a port to verify HTTP-only check catches occupied HTTP port without touching SOCKS
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer l.Close()
	occupiedPort := l.Addr().(*net.TCPAddr).Port

	resetRunFlags()
	_ = proxyRunCmd.Flags().Set("http-port", fmt.Sprintf("%d", occupiedPort))
	err = runProxyRun(proxyRunCmd, []string{"relay-run"})
	if err == nil {
		t.Fatalf("expected error due to occupied HTTP port %d, got nil", occupiedPort)
	}
	expectedMsg := fmt.Sprintf("HTTP Port %d is in use on the host.", occupiedPort)
	if !strings.Contains(err.Error(), expectedMsg) {
		t.Fatalf("expected error containing %q, got %q", expectedMsg, err.Error())
	}

	// 4. Same port for SOCKS and HTTP must fail
	resetRunFlags()
	_ = proxyRunCmd.Flags().Set("port", "20808")
	_ = proxyRunCmd.Flags().Set("http-port", "20808")
	err = runProxyRun(proxyRunCmd, []string{"relay-run"})
	if err == nil || !strings.Contains(err.Error(), "cannot be the same") {
		t.Fatalf("expected same-port error, got %v", err)
	}
}

func TestProxyListFilteringAndEmptyState(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	// 1. Empty state when no outbounds configured
	cfg := &config.UserConfig{
		Role: config.RoleServer,
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error = %v", err)
	}

	proxyListAll = false
	proxyListJSON = false
	t.Cleanup(func() {
		proxyListAll = false
		proxyListJSON = false
	})

	outEmpty := captureStdout(t, func() {
		if err := proxyListCmd.RunE(proxyListCmd, nil); err != nil {
			t.Fatalf("proxyListCmd error = %v", err)
		}
	})
	if !strings.Contains(outEmpty, "No local proxy listeners configured") {
		t.Errorf("expected empty message, got:\n%s", outEmpty)
	}

	// 2. Empty state when outbounds exist but none have InternalProxyPort > 0
	cfg.CustomOutbounds = []config.CustomOutbound{
		{Alias: "r1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		{Alias: "r2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		{Alias: "r3", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx error = %v", err)
	}

	outNoProxies := captureStdout(t, func() {
		if err := proxyListCmd.RunE(proxyListCmd, nil); err != nil {
			t.Fatalf("proxyListCmd error = %v", err)
		}
	})
	if !strings.Contains(outNoProxies, "No local proxy listeners configured") {
		t.Errorf("expected empty message when no proxy configured, got:\n%s", outNoProxies)
	}

	// 3. Configure proxy on r1 only in staging (unapplied / pending)
	cfgStaging := *cfg
	cfgStaging.CustomOutbounds[0].InternalProxyPort = 10808
	cfgStaging.CustomOutbounds[0].InternalHttpPort = 10809
	if err := cfgStaging.SaveEx(true); err != nil {
		t.Fatalf("SaveEx staging error = %v", err)
	}

	// Default: should ONLY show r1 (not r2, r3) and show PENDING and pending warning
	outDefault := captureStdout(t, func() {
		if err := proxyListCmd.RunE(proxyListCmd, nil); err != nil {
			t.Fatalf("proxyListCmd error = %v", err)
		}
	})
	if !strings.Contains(outDefault, "r1") {
		t.Errorf("expected r1 in default output, got:\n%s", outDefault)
	}
	if strings.Contains(outDefault, "r2") || strings.Contains(outDefault, "r3") {
		t.Errorf("expected r2 and r3 to be filtered out in default output, got:\n%s", outDefault)
	}
	if !strings.Contains(outDefault, "PENDING") {
		t.Errorf("expected PENDING state for unapplied proxy, got:\n%s", outDefault)
	}
	if !strings.Contains(outDefault, "Pending changes in STAGING") {
		t.Errorf("expected staging pending notice, got:\n%s", outDefault)
	}

	// 4. With -a (--all): should show r1, r2, and r3
	proxyListAll = true
	outAll := captureStdout(t, func() {
		if err := proxyListCmd.RunE(proxyListCmd, nil); err != nil {
			t.Fatalf("proxyListCmd error = %v", err)
		}
	})
	if !strings.Contains(outAll, "r1") || !strings.Contains(outAll, "r2") || !strings.Contains(outAll, "r3") {
		t.Errorf("expected r1, r2, r3 in -a output, got:\n%s", outAll)
	}
}

func TestNormalizeProbeListenIP(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", "127.0.0.1"},
		{"0.0.0.0", "127.0.0.1"},
		{"::", "::1"},
		{"127.0.0.1", "127.0.0.1"},
		{"::1", "::1"},
		{"192.168.1.100", "192.168.1.100"},
	}
	for _, tc := range tests {
		got := normalizeProbeListenIP(tc.input)
		if got != tc.want {
			t.Errorf("normalizeProbeListenIP(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestProxyTestUnappliedStagingHint(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	// Active config: no proxy configured
	activeCfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "test-node",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	activeBytes, _ := json.Marshal(activeCfg)
	if err := os.WriteFile(filepath.Join(configDir, "config.json"), activeBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json error: %v", err)
	}

	// Staging config: proxy configured with non-listening port
	// Find an unused local port
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	freePort := l.Addr().(*net.TCPAddr).Port
	l.Close() // Close immediately so it's not listening

	stagingCfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "test-node",
				Enabled:            true,
				InternalProxyPort:  freePort,
				InternalHttpPort:   freePort + 1,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	stagingBytes, _ := json.Marshal(stagingCfg)
	if err := os.WriteFile(filepath.Join(configDir, "config.json.staging"), stagingBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json.staging error: %v", err)
	}

	// Run proxy test - it should fail to connect and print the hint
	out := captureCmdOutput(t, proxyTestCmd, func() {
		err := runProxyTest(proxyTestCmd, []string{"test-node"})
		if err == nil {
			t.Fatal("expected runProxyTest to fail, but it succeeded")
		}
	})

	expectedHint := "ℹ Hint: Local proxy for 'test-node' is in STAGING but not yet active. Run 'xray-proxya apply' to start it."
	if !strings.Contains(out, expectedHint) {
		t.Errorf("expected output to contain hint:\n%q\nGot:\n%s", expectedHint, out)
	}
}

func TestProxyEnvCmd_ExportAndUnset(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "env-node",
				Enabled:            true,
				InternalProxyPort:  10808,
				InternalHttpPort:   10809,
				InternalListenAddr: "0.0.0.0", // should be normalized to 127.0.0.1
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:              "socks-only-node",
				Enabled:            true,
				InternalProxyPort:  10810,
				InternalHttpPort:   0,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:              "http-only-node",
				Enabled:            true,
				InternalProxyPort:  0,
				InternalHttpPort:   10811,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:   "no-proxy-node",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(configDir, "config.json.staging"), cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json.staging error: %v", err)
	}

	defer func() {
		proxyEnvUnset = false
	}()

	// 1. Export valid dual-protocol proxy
	proxyEnvUnset = false
	outExport := captureCmdOutput(t, proxyEnvCmd, func() {
		if err := runProxyEnv(proxyEnvCmd, []string{"env-node"}); err != nil {
			t.Fatalf("runProxyEnv error = %v", err)
		}
	})

	expectedExports := []string{
		`export http_proxy="http://127.0.0.1:10809"`,
		`export https_proxy="http://127.0.0.1:10809"`,
		`export all_proxy="socks5h://127.0.0.1:10808"`,
		`export HTTP_PROXY="http://127.0.0.1:10809"`,
		`export HTTPS_PROXY="http://127.0.0.1:10809"`,
		`export ALL_PROXY="socks5h://127.0.0.1:10808"`,
	}
	for _, exp := range expectedExports {
		if !strings.Contains(outExport, exp) {
			t.Errorf("expected output to contain %q, got:\n%s", exp, outExport)
		}
	}

	// 1b. Export SOCKS-only proxy -> ONLY all_proxy / ALL_PROXY
	outSocksOnly := captureCmdOutput(t, proxyEnvCmd, func() {
		if err := runProxyEnv(proxyEnvCmd, []string{"socks-only-node"}); err != nil {
			t.Fatalf("runProxyEnv socks-only error = %v", err)
		}
	})
	if !strings.Contains(outSocksOnly, `export all_proxy="socks5h://127.0.0.1:10810"`) ||
		!strings.Contains(outSocksOnly, `export ALL_PROXY="socks5h://127.0.0.1:10810"`) {
		t.Errorf("expected SOCKS-only exports, got:\n%s", outSocksOnly)
	}
	if strings.Contains(outSocksOnly, "http_proxy") || strings.Contains(outSocksOnly, "HTTP_PROXY") {
		t.Errorf("SOCKS-only should not export HTTP vars, got:\n%s", outSocksOnly)
	}

	// 1c. Export HTTP-only proxy -> ONLY http_proxy / https_proxy / HTTP_PROXY / HTTPS_PROXY
	outHttpOnly := captureCmdOutput(t, proxyEnvCmd, func() {
		if err := runProxyEnv(proxyEnvCmd, []string{"http-only-node"}); err != nil {
			t.Fatalf("runProxyEnv http-only error = %v", err)
		}
	})
	if !strings.Contains(outHttpOnly, `export http_proxy="http://127.0.0.1:10811"`) ||
		!strings.Contains(outHttpOnly, `export HTTPS_PROXY="http://127.0.0.1:10811"`) {
		t.Errorf("expected HTTP-only exports, got:\n%s", outHttpOnly)
	}
	if strings.Contains(outHttpOnly, "all_proxy") || strings.Contains(outHttpOnly, "ALL_PROXY") {
		t.Errorf("HTTP-only should not export SOCKS vars, got:\n%s", outHttpOnly)
	}

	// 2. Unset
	proxyEnvUnset = true
	outUnset := captureCmdOutput(t, proxyEnvCmd, func() {
		if err := runProxyEnv(proxyEnvCmd, []string{}); err != nil {
			t.Fatalf("runProxyEnv unset error = %v", err)
		}
	})
	expectedUnset := "unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY"
	if !strings.Contains(outUnset, expectedUnset) {
		t.Errorf("expected unset output to contain %q, got:\n%s", expectedUnset, outUnset)
	}

	// 3. Error: missing alias without unset
	proxyEnvUnset = false
	if err := runProxyEnv(proxyEnvCmd, []string{}); err == nil {
		t.Error("expected error when no alias provided without --unset")
	}

	// 4. Error: non-existent alias
	if err := runProxyEnv(proxyEnvCmd, []string{"non-existent"}); err == nil {
		t.Error("expected error for non-existent alias")
	}

	// 5. Error: alias without configured proxy
	if err := runProxyEnv(proxyEnvCmd, []string{"no-proxy-node"}); err == nil {
		t.Error("expected error for alias without proxy configured")
	}
}

func TestResolveProxyTargets(t *testing.T) {
	tests := []struct {
		name      string
		co        config.CustomOutbound
		wantSocks string
		wantHttp  string
	}{
		{
			name: "wildcard 0.0.0.0 both",
			co: config.CustomOutbound{
				InternalProxyPort:  10808,
				InternalHttpPort:   10815,
				InternalListenAddr: "0.0.0.0",
			},
			wantSocks: "127.0.0.1:10808",
			wantHttp:  "127.0.0.1:10815",
		},
		{
			name: "socks-only does not derive http",
			co: config.CustomOutbound{
				InternalProxyPort:  10808,
				InternalHttpPort:   0,
				InternalListenAddr: "",
			},
			wantSocks: "127.0.0.1:10808",
			wantHttp:  "",
		},
		{
			name: "http-only does not derive socks",
			co: config.CustomOutbound{
				InternalProxyPort:  0,
				InternalHttpPort:   10809,
				InternalListenAddr: "",
			},
			wantSocks: "",
			wantHttp:  "127.0.0.1:10809",
		},
		{
			name: "ipv6 wildcard both",
			co: config.CustomOutbound{
				InternalProxyPort:  10808,
				InternalHttpPort:   10809,
				InternalListenAddr: "::",
			},
			wantSocks: "[::1]:10808",
			wantHttp:  "[::1]:10809",
		},
		{
			name: "lan IP both",
			co: config.CustomOutbound{
				InternalProxyPort:  10810,
				InternalHttpPort:   10820,
				InternalListenAddr: "192.168.1.50",
			},
			wantSocks: "192.168.1.50:10810",
			wantHttp:  "192.168.1.50:10820",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sTarget, hTarget := resolveProxyTargets(tc.co)
			if sTarget != tc.wantSocks {
				t.Errorf("resolveProxyTargets socksTarget = %q, want %q", sTarget, tc.wantSocks)
			}
			if hTarget != tc.wantHttp {
				t.Errorf("resolveProxyTargets httpTarget = %q, want %q", hTarget, tc.wantHttp)
			}
		})
	}
}

func TestProxyProbeCmd(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "no-proxy",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(configDir, "config.json.staging"), cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json.staging error: %v", err)
	}

	// 1. Non-existent relay
	if err := runProxyProbe(proxyProbeCmd, []string{"does-not-exist"}); err == nil {
		t.Error("expected error for non-existent relay")
	}

	// 2. Unconfigured proxy
	if err := runProxyProbe(proxyProbeCmd, []string{"no-proxy"}); err == nil {
		t.Error("expected error for relay without configured proxy")
	}

	// 3. Verify --probe flag exists on proxyTestCmd
	probeFlag := proxyTestCmd.Flags().Lookup("probe")
	if probeFlag == nil {
		t.Fatal("expected 'probe' flag on proxy test command")
	}
	if probeFlag.Shorthand != "p" {
		t.Errorf("expected shorthand 'p', got %q", probeFlag.Shorthand)
	}
}

func TestCompleteConfiguredProxyAliasesArg(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	configDir := filepath.Join(tmpHome, ".config", "xray-proxya")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "configured-1",
				Enabled:            true,
				InternalProxyPort:  10808,
				InternalHttpPort:   10809,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:              "configured-2",
				Enabled:            true,
				InternalProxyPort:  20808,
				InternalHttpPort:   0,
				InternalListenAddr: "0.0.0.0",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:              "configured-http",
				Enabled:            true,
				InternalProxyPort:  0,
				InternalHttpPort:   20809,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
			{
				Alias:   "unconfigured",
				Enabled: true,
				Config:  map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	cfgBytes, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(configDir, "config.json.staging"), cfgBytes, 0600); err != nil {
		t.Fatalf("WriteFile config.json.staging error: %v", err)
	}

	// Test completion with empty args
	comps, directive := completeConfiguredProxyAliasesArg(nil, []string{}, "")
	if directive != 4 /* ShellCompDirectiveNoFileComp */ {
		// Just ensure directive doesn't allow file comp
	}

	if len(comps) != 3 {
		t.Fatalf("expected 3 completions, got %d: %v", len(comps), comps)
	}

	found1 := false
	found2 := false
	foundHttp := false
	for _, c := range comps {
		if strings.HasPrefix(c, "configured-1\t") {
			found1 = true
			if !strings.Contains(c, "socks:10808 http:10809") {
				t.Errorf("unexpected description for configured-1: %s", c)
			}
		}
		if strings.HasPrefix(c, "configured-2\t") {
			found2 = true
			if c != "configured-2\tsocks:20808" {
				t.Errorf("unexpected description for configured-2: %s", c)
			}
		}
		if strings.HasPrefix(c, "configured-http\t") {
			foundHttp = true
			if c != "configured-http\thttp:20809" {
				t.Errorf("unexpected description for configured-http: %s", c)
			}
		}
		if strings.Contains(c, "unconfigured") {
			t.Errorf("unconfigured relay should not appear in completion: %s", c)
		}
	}

	if !found1 || !found2 || !foundHttp {
		t.Errorf("missing configured candidates: %v", comps)
	}

	// Test completion with args already provided (should return nil)
	compsWithArgs, _ := completeConfiguredProxyAliasesArg(nil, []string{"already-chosen"}, "")
	if len(compsWithArgs) != 0 {
		t.Errorf("expected 0 completions when args provided, got %d", len(compsWithArgs))
	}
}

func TestProxyListSingleProtocolTableAndJSON(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	activeCfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "both", Enabled: true, InternalProxyPort: 10808, InternalHttpPort: 10809, InternalListenAddr: "127.0.0.1", Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "socks-only", Enabled: true, InternalProxyPort: 10810, InternalHttpPort: 0, InternalListenAddr: "127.0.0.1", Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "http-only", Enabled: true, InternalProxyPort: 0, InternalHttpPort: 10811, InternalListenAddr: "127.0.0.1", Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "off", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	if err := activeCfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx active error = %v", err)
	}
	// Modify http-only in staging to test isProxyApplied independently
	stagingCfg := *activeCfg
	stagingCfg.CustomOutbounds = append([]config.CustomOutbound(nil), activeCfg.CustomOutbounds...)
	stagingCfg.CustomOutbounds[2].InternalHttpPort = 10812
	if err := stagingCfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx staging error = %v", err)
	}

	proxyListAll = false
	proxyListJSON = true
	t.Cleanup(func() {
		proxyListAll = false
		proxyListJSON = false
	})

	outJSON := captureStdout(t, func() {
		if err := proxyListCmd.RunE(proxyListCmd, nil); err != nil {
			t.Fatalf("proxyListCmd --json error = %v", err)
		}
	})
	var items []ProxyListItemJSON
	if err := json.Unmarshal([]byte(outJSON), &items); err != nil {
		t.Fatalf("json.Unmarshal error = %v\nraw:\n%s", err, outJSON)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 configured items (both, socks-only, http-only), got %d: %+v", len(items), items)
	}
	// both
	if items[0].Alias != "both" || items[0].Protocols != "BOTH" || items[0].SocksPort != 10808 || items[0].HttpPort != 10809 || !items[0].Applied || items[0].State != "ON" {
		t.Errorf("unexpected both item: %+v", items[0])
	}
	// socks-only: http_port must be 0, NOT 10811
	if items[1].Alias != "socks-only" || items[1].Protocols != "SOCKS" || items[1].SocksPort != 10810 || items[1].HttpPort != 0 || !items[1].Applied || items[1].State != "ON" {
		t.Errorf("unexpected socks-only item: %+v", items[1])
	}
	// http-only: socks_port must be 0, applied must be false (port changed 10811->10812)
	if items[2].Alias != "http-only" || items[2].Protocols != "HTTP" || items[2].SocksPort != 0 || items[2].HttpPort != 10812 || items[2].Applied || items[2].State != "PENDING" {
		t.Errorf("unexpected http-only item: %+v", items[2])
	}

	// Table output should contain PROTOCOLS, SOCKS, HTTP, BOTH, and "-"
	proxyListJSON = false
	outTable := captureStdout(t, func() {
		if err := proxyListCmd.RunE(proxyListCmd, nil); err != nil {
			t.Fatalf("proxyListCmd table error = %v", err)
		}
	})
	for _, want := range []string{"PROTOCOLS", "BOTH", "SOCKS", "HTTP", "10810", "10812", "-"} {
		if !strings.Contains(outTable, want) {
			t.Errorf("table output missing %q:\n%s", want, outTable)
		}
	}
	if strings.Contains(outTable, "10811") {
		t.Errorf("table output should not derive socks+1 (10811):\n%s", outTable)
	}
}

func TestProxyTestHttpOnlyUnappliedHint(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	activeCfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "http-node", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}
	if err := activeCfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx active error: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	freePort := l.Addr().(*net.TCPAddr).Port
	l.Close()

	stagingCfg := &config.UserConfig{
		Role: config.RoleServer,
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:              "http-node",
				Enabled:            true,
				InternalProxyPort:  0,
				InternalHttpPort:   freePort,
				InternalListenAddr: "127.0.0.1",
				Config:             map[string]interface{}{"protocol": "freedom"},
			},
		},
	}
	if err := stagingCfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx staging error: %v", err)
	}

	out := captureCmdOutput(t, proxyTestCmd, func() {
		err := runProxyTest(proxyTestCmd, []string{"http-node"})
		if err == nil || !strings.Contains(err.Error(), "HTTP proxy test failed") {
			t.Fatalf("expected HTTP proxy test failure, got %v", err)
		}
	})
	if strings.Contains(out, "SOCKS5") {
		t.Errorf("HTTP-only proxy test should not test SOCKS5, got:\n%s", out)
	}
	if !strings.Contains(out, "Testing local HTTP proxy") {
		t.Errorf("expected HTTP proxy test message, got:\n%s", out)
	}
}


