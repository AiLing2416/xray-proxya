package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
)

func copyUpgradeFixture(t *testing.T, fixtureName string) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("config dir is fixed for root")
	}
	srcDir := filepath.Join("testdata", "upgrade", fixtureName)
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		t.Fatalf("ReadDir(%s) error = %v", srcDir, err)
	}
	dstDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dstDir)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(srcDir, entry.Name()))
		if err != nil {
			t.Fatalf("ReadFile(%s) error = %v", entry.Name(), err)
		}
		dstName := entry.Name()
		if dstName == "staging_config.json" {
			dstName = "config.json.staging"
		}
		if err := os.WriteFile(filepath.Join(dstDir, dstName), data, 0600); err != nil {
			t.Fatalf("WriteFile(%s) error = %v", dstName, err)
		}
	}
	return dstDir
}

func runUpgradeForTest(t *testing.T, staging, dryRun bool) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	configUpgradeStaging = staging
	configUpgradeDryRun = dryRun
	configUpgradeCmd.SetOut(&buf)
	t.Cleanup(func() {
		configUpgradeStaging = false
		configUpgradeDryRun = false
		configUpgradeCmd.SetOut(nil)
	})
	err := configUpgradeCmd.RunE(configUpgradeCmd, nil)
	return buf.String(), err
}

func globBackups(t *testing.T, dir, prefix string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, prefix+".bak-*"))
	if err != nil {
		t.Fatalf("Glob error: %v", err)
	}
	return matches
}

func readFileMust(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s) error = %v", path, err)
	}
	return string(b)
}

func assertNoEmoji(t *testing.T, output string) {
	t.Helper()
	for _, forbidden := range []string{"🗂", "✅", "❌", "⚠", "🚀", "👉", "🔍", "📋"} {
		if strings.Contains(output, forbidden) {
			t.Errorf("CLI output contains forbidden emoji %q:\n%s", forbidden, output)
		}
	}
}

func TestConfigUpgradeFixture_LegacyInlineGateway(t *testing.T) {
	dir := copyUpgradeFixture(t, "legacy_inline_gateway")
	origJSON := readFileMust(t, filepath.Join(dir, "config.json"))

	// 1. Dry-run must report migration & JSON changes and touch zero files.
	dryOut, err := runUpgradeForTest(t, false, true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	assertNoEmoji(t, dryOut)
	if !strings.Contains(dryOut, "migrate inline gateway configuration to gateway.conf") {
		t.Errorf("dry-run missing inline gateway migration notice:\n%s", dryOut)
	}
	if !strings.Contains(dryOut, "No files were modified.") {
		t.Errorf("dry-run missing no-write notice:\n%s", dryOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "gateway.conf")); !os.IsNotExist(err) {
		t.Fatalf("dry-run unexpectedly created gateway.conf")
	}
	if got := readFileMust(t, filepath.Join(dir, "config.json")); got != origJSON {
		t.Fatalf("dry-run modified config.json")
	}
	if baks := globBackups(t, dir, "config.json"); len(baks) != 0 {
		t.Fatalf("dry-run unexpectedly created backups: %v", baks)
	}

	// 2. Real upgrade migrates inline gateway -> gateway.conf and flattens JSON.
	out, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	assertNoEmoji(t, out)

	jsonBaks := globBackups(t, dir, "config.json")
	if len(jsonBaks) != 1 {
		t.Fatalf("expected 1 config.json backup, got %v", jsonBaks)
	}
	if !strings.Contains(out, jsonBaks[0]) {
		t.Errorf("upgrade output did not print backup path %s:\n%s", jsonBaks[0], out)
	}
	if readFileMust(t, jsonBaks[0]) != origJSON {
		t.Errorf("config.json backup does not match original")
	}

	gwConf := readFileMust(t, filepath.Join(dir, "gateway.conf"))
	for _, want := range []string{
		"def zone wan eth0",
		"def zone lan eth1, eth2",
		"set nat false",
		"set relay hk",
		"set bypass_countries CN",
		"set dns_mode intercept",
		"set dns_listen 127.0.0.1:5353",
		"set dns_strategy UseIPv4",
		"set bootstrap_dns 223.5.5.5",
		"mac 52:54:00:aa:bb:01 -> direct",
		"domain example.com -> direct",
		"dest udp:203.0.113.10:51820 -> hk",
	} {
		if !strings.Contains(gwConf, want) {
			t.Errorf("migrated gateway.conf missing %q:\n%s", want, gwConf)
		}
	}

	// Inline gateway section must be removed from config.json.
	var rawMap map[string]interface{}
	if err := json.Unmarshal([]byte(readFileMust(t, filepath.Join(dir, "config.json"))), &rawMap); err != nil {
		t.Fatalf("unmarshal upgraded config.json: %v", err)
	}
	if _, hasGateway := rawMap["gateway"]; hasGateway {
		t.Errorf("upgraded config.json still contains inline gateway object")
	}

	// Verify loaded config has flattened outbound + migrated path credentials.
	loaded, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("LoadConfigEx after upgrade failed: %v", err)
	}
	if len(loaded.CustomOutbounds) != 1 {
		t.Fatalf("expected 1 outbound, got %d", len(loaded.CustomOutbounds))
	}
	hk := loaded.CustomOutbounds[0]
	settings, _ := hk.Config["settings"].(map[string]interface{})
	if _, hasVnext := settings["vnext"]; hasVnext {
		t.Errorf("outbound hk still has legacy vnext after upgrade: %#v", settings)
	}
	if settings["address"] != "hk.example.net" {
		t.Errorf("outbound hk address = %v, want hk.example.net", settings["address"])
	}
	if hk.Path == nil || hk.Path.Token != "legacy-path-token" {
		t.Errorf("legacy path credentials were not migrated onto relay hk: %#v", hk.Path)
	}
	if loaded.Gateway.WANInterface != "eth0" || !loaded.Gateway.NATDisabled || loaded.Gateway.RelayAlias != "hk" {
		t.Errorf("migrated gateway fields unexpected: %+v", loaded.Gateway)
	}

	// 3. Second upgrade must be a no-op (idempotent).
	out2, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("second upgrade failed: %v", err)
	}
	if !strings.Contains(out2, "No upgrade changes needed") {
		t.Errorf("second upgrade was not idempotent:\n%s", out2)
	}
}

func TestConfigUpgradeFixture_LegacyInlineGatewayTun(t *testing.T) {
	dir := copyUpgradeFixture(t, "legacy_inline_gateway_tun")

	dryOut, err := runUpgradeForTest(t, false, true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !strings.Contains(dryOut, "gateway.mode=tun") {
		t.Errorf("dry-run missing tun mode migration notice:\n%s", dryOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "gateway.conf")); !os.IsNotExist(err) {
		t.Fatalf("dry-run unexpectedly created gateway.conf")
	}

	if _, err := runUpgradeForTest(t, false, false); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	gwConf := readFileMust(t, filepath.Join(dir, "gateway.conf"))
	if !strings.Contains(gwConf, "set mode tproxy") || !strings.Contains(gwConf, "set tun true") {
		t.Errorf("expected mode=tproxy and tun=true in migrated gateway.conf:\n%s", gwConf)
	}
	loaded, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("LoadConfigEx failed: %v", err)
	}
	if loaded.Gateway.EffectiveMode() != "tproxy" || !loaded.Gateway.EffectiveTUNEnabled() {
		t.Errorf("unexpected gateway mode/tun after migration: mode=%q tun=%v", loaded.Gateway.Mode, loaded.Gateway.TUNEnabled)
	}
}

func TestConfigUpgradeFixture_V058HandwrittenGateway(t *testing.T) {
	dir := copyUpgradeFixture(t, "v058_handwritten_gateway")
	origJSON := readFileMust(t, filepath.Join(dir, "config.json"))
	origGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))

	// Set older mtime on gateway.conf to prove it is never rewritten.
	past := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(filepath.Join(dir, "gateway.conf"), past, past); err != nil {
		t.Fatalf("Chtimes error: %v", err)
	}

	// 1. Dry-run must report ONLY JSON upgrades, zero phantom gateway changes, and zero disk writes.
	dryOut, err := runUpgradeForTest(t, false, true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	assertNoEmoji(t, dryOut)
	for _, phantom := range []string{"gateway.tproxy_port", "gateway.state", "gateway.mode", "gateway.lan_interface"} {
		if strings.Contains(dryOut, phantom) {
			t.Errorf("dry-run reported phantom gateway change %q:\n%s", phantom, dryOut)
		}
	}
	if readFileMust(t, filepath.Join(dir, "config.json")) != origJSON {
		t.Fatal("dry-run modified config.json")
	}
	if readFileMust(t, filepath.Join(dir, "gateway.conf")) != origGW {
		t.Fatal("dry-run modified gateway.conf")
	}

	// 2. Real upgrade backs up BOTH config.json and gateway.conf, updates ONLY config.json,
	//    and leaves hand-written gateway.conf 100% untouched.
	out, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	assertNoEmoji(t, out)

	jsonBaks := globBackups(t, dir, "config.json")
	gwBaks := globBackups(t, dir, "gateway.conf")
	if len(jsonBaks) != 1 || len(gwBaks) != 1 {
		t.Fatalf("expected dual backups (1 config.json + 1 gateway.conf), got json=%v gw=%v", jsonBaks, gwBaks)
	}
	if !strings.Contains(out, jsonBaks[0]) || !strings.Contains(out, gwBaks[0]) {
		t.Errorf("output must print both backup paths (%s, %s):\n%s", jsonBaks[0], gwBaks[0], out)
	}
	if readFileMust(t, jsonBaks[0]) != origJSON {
		t.Error("config.json backup does not match original")
	}
	if readFileMust(t, gwBaks[0]) != origGW {
		t.Error("gateway.conf backup does not match original")
	}

	// Hand-written gateway.conf MUST be byte-for-byte identical and never rewritten.
	afterGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))
	if afterGW != origGW {
		t.Fatalf("hand-written gateway.conf was altered!\n--- want ---\n%s\n--- got ---\n%s", origGW, afterGW)
	}
	if strings.Contains(afterGW, gatewayconf.AutoConfigBegin) {
		t.Fatal("upgrade injected AUTO-CONFIG block into hand-written gateway.conf")
	}
	info, err := os.Stat(filepath.Join(dir, "gateway.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(past) {
		t.Errorf("gateway.conf mtime changed (%v != %v), indicating unnecessary rewrite", info.ModTime(), past)
	}

	// JSON outbounds must be flattened.
	loaded, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("LoadConfigEx after upgrade failed: %v", err)
	}
	for _, co := range loaded.CustomOutbounds {
		s, _ := co.Config["settings"].(map[string]interface{})
		if _, has := s["vnext"]; has {
			t.Errorf("outbound %s still has vnext", co.Alias)
		}
		if _, has := s["servers"]; has {
			t.Errorf("outbound %s still has servers", co.Alias)
		}
	}
	if !loaded.Gateway.NATDisabled || loaded.Gateway.RelayAlias != "hk" || loaded.Gateway.RelayFallback != "jp" {
		t.Errorf("gateway state corrupted after reload: %+v", loaded.Gateway)
	}

	// 3. Second run must be a no-op with zero new backups.
	out2, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("second upgrade failed: %v", err)
	}
	if !strings.Contains(out2, "No upgrade changes needed") {
		t.Errorf("second upgrade was not idempotent:\n%s", out2)
	}
}

func TestConfigUpgradeFixture_V058HandwrittenGatewayClean(t *testing.T) {
	dir := copyUpgradeFixture(t, "v058_handwritten_gateway_clean")
	origJSON := readFileMust(t, filepath.Join(dir, "config.json"))
	origGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))

	out, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("upgrade on clean gateway failed: %v", err)
	}
	assertNoEmoji(t, out)
	if !strings.Contains(out, "No upgrade changes needed") {
		t.Fatalf("expected no upgrade changes needed on clean gateway, got:\n%s", out)
	}
	if baks := globBackups(t, dir, "config.json"); len(baks) != 0 {
		t.Fatalf("unexpected config.json backup created on clean gateway: %v", baks)
	}
	if baks := globBackups(t, dir, "gateway.conf"); len(baks) != 0 {
		t.Fatalf("unexpected gateway.conf backup created on clean gateway: %v", baks)
	}
	if readFileMust(t, filepath.Join(dir, "config.json")) != origJSON {
		t.Fatal("clean config.json was modified")
	}
	if readFileMust(t, filepath.Join(dir, "gateway.conf")) != origGW {
		t.Fatal("clean gateway.conf was modified")
	}
}

func TestConfigUpgradeFixture_GatewayWithAutoConfig(t *testing.T) {
	dir := copyUpgradeFixture(t, "gateway_with_autoconfig")
	origGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))

	past := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(filepath.Join(dir, "gateway.conf"), past, past); err != nil {
		t.Fatal(err)
	}

	out, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	assertNoEmoji(t, out)

	if len(globBackups(t, dir, "config.json")) != 1 || len(globBackups(t, dir, "gateway.conf")) != 1 {
		t.Fatalf("expected dual backups for AUTO-CONFIG gateway")
	}
	if got := readFileMust(t, filepath.Join(dir, "gateway.conf")); got != origGW {
		t.Fatalf("gateway.conf with AUTO-CONFIG was unexpectedly rewritten!\n--- want ---\n%s\n--- got ---\n%s", origGW, got)
	}
	info, err := os.Stat(filepath.Join(dir, "gateway.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(past) {
		t.Errorf("gateway.conf mtime changed on JSON-only upgrade")
	}
}

func TestConfigUpgradeFixture_LegacyServerShadowsocksAndVnext(t *testing.T) {
	dir := copyUpgradeFixture(t, "legacy_server_shadowsocks_vnext")
	origJSON := readFileMust(t, filepath.Join(dir, "config.json"))

	dryOut, err := runUpgradeForTest(t, false, true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if readFileMust(t, filepath.Join(dir, "config.json")) != origJSON {
		t.Fatal("dry-run modified server config.json")
	}
	if !strings.Contains(dryOut, "shadowsocks-tcp") {
		t.Errorf("dry-run missing shadowsocks-tcp migration:\n%s", dryOut)
	}

	out, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("server upgrade failed: %v", err)
	}
	assertNoEmoji(t, out)
	if len(globBackups(t, dir, "config.json")) != 1 {
		t.Fatalf("expected 1 config.json backup on server")
	}
	if len(globBackups(t, dir, "gateway.conf")) != 0 {
		t.Fatalf("server upgrade must not create gateway.conf backup")
	}

	loaded, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("LoadConfigEx failed: %v", err)
	}
	if loaded.GateURL != "https://sub.legacy.example.com" {
		t.Errorf("GateURL = %q, want https://sub.legacy.example.com", loaded.GateURL)
	}
	if ep := loaded.Endpoints["default"]; ep.Type != config.EndpointTypeStatic || ep.Host != "srv.legacy.example.com" {
		t.Errorf("Endpoints[default] = %+v, want static srv.legacy.example.com", ep)
	}
	var ssFound, visionFound bool
	for _, p := range loaded.Presets {
		switch p.Mode {
		case config.ModeShadowsocks:
			ssFound = true
			if !p.Enabled || p.Port != 8388 || p.Settings.Password != "legacy-ss-server-password" {
				t.Errorf("migrated shadowsocks preset lost user values: %+v", p)
			}
		case config.ModeVLESSVision:
			visionFound = true
			if !p.Enabled || p.Port != 443 || !config.IsAllowedRealityFingerprint(p.Fingerprint) {
				t.Errorf("vision preset unexpected after upgrade: %+v", p)
			}
		case config.LegacyModeShadowsocksTCP:
			t.Errorf("legacy shadowsocks-tcp preset survived upgrade")
		}
	}
	if !ssFound || !visionFound {
		t.Fatalf("expected shadowsocks (%v) and vision (%v) presets after upgrade", ssFound, visionFound)
	}
	for _, co := range loaded.CustomOutbounds {
		s, _ := co.Config["settings"].(map[string]interface{})
		if _, has := s["vnext"]; has {
			t.Errorf("server outbound %s still has vnext", co.Alias)
		}
		if _, has := s["servers"]; has {
			t.Errorf("server outbound %s still has servers", co.Alias)
		}
	}
	if len(loaded.Guests) != 1 || loaded.Guests[0].Alias != "alice" {
		t.Fatalf("guest alias not normalized: %+v", loaded.Guests)
	}
	gs, _ := loaded.Guests[0].OutboundConf["settings"].(map[string]interface{})
	if _, has := gs["vnext"]; has {
		t.Errorf("guest outbound still has vnext: %#v", gs)
	}

	// Idempotent second run.
	out2, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("second server upgrade failed: %v", err)
	}
	if !strings.Contains(out2, "No upgrade changes needed") {
		t.Errorf("second server upgrade was not idempotent:\n%s", out2)
	}
}

func TestConfigUpgradeFixture_LegacyGatewayShadowsocksAndVnext(t *testing.T) {
	dir := copyUpgradeFixture(t, "legacy_gateway_shadowsocks_vnext")
	origGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))

	out, err := runUpgradeForTest(t, false, false)
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	assertNoEmoji(t, out)
	if len(globBackups(t, dir, "config.json")) != 1 || len(globBackups(t, dir, "gateway.conf")) != 1 {
		t.Fatal("expected dual backups for gateway config upgrade")
	}
	if readFileMust(t, filepath.Join(dir, "gateway.conf")) != origGW {
		t.Fatal("gateway.conf was altered during JSON preset/outbound migration")
	}

	loaded, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("LoadConfigEx failed: %v", err)
	}
	if len(loaded.Presets) != 1 || loaded.Presets[0].Mode != config.ModeShadowsocks {
		t.Errorf("gateway presets = %+v, want single migrated shadowsocks preset (no server expansion)", loaded.Presets)
	}
	for _, co := range loaded.CustomOutbounds {
		s, _ := co.Config["settings"].(map[string]interface{})
		if _, has := s["vnext"]; has {
			t.Errorf("gateway outbound %s still has vnext", co.Alias)
		}
		if _, has := s["servers"]; has {
			t.Errorf("gateway outbound %s still has servers", co.Alias)
		}
	}
}

func TestConfigUpgradeFixture_StagingGateway(t *testing.T) {
	dir := copyUpgradeFixture(t, "staging_gateway")
	origActiveJSON := readFileMust(t, filepath.Join(dir, "config.json"))
	origActiveGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))
	origStgJSON := readFileMust(t, filepath.Join(dir, "config.json.staging"))
	origStgGW := readFileMust(t, filepath.Join(dir, "gateway.conf.staging"))

	// 1. Staging dry-run touches zero files.
	dryOut, err := runUpgradeForTest(t, true, true)
	if err != nil {
		t.Fatalf("staging dry-run failed: %v", err)
	}
	assertNoEmoji(t, dryOut)
	if !strings.Contains(dryOut, "STAGING") || !strings.Contains(dryOut, "No files were modified.") {
		t.Errorf("unexpected staging dry-run output:\n%s", dryOut)
	}
	if readFileMust(t, filepath.Join(dir, "config.json.staging")) != origStgJSON ||
		readFileMust(t, filepath.Join(dir, "gateway.conf.staging")) != origStgGW {
		t.Fatal("staging dry-run modified staging files")
	}

	// 2. Real staging upgrade backs up BOTH staging files, upgrades ONLY config.json.staging,
	//    and leaves gateway.conf.staging + active files untouched.
	out, err := runUpgradeForTest(t, true, false)
	if err != nil {
		t.Fatalf("staging upgrade failed: %v", err)
	}
	assertNoEmoji(t, out)

	stgJSONBaks := globBackups(t, dir, "config.json.staging")
	stgGWBaks := globBackups(t, dir, "gateway.conf.staging")
	if len(stgJSONBaks) != 1 || len(stgGWBaks) != 1 {
		t.Fatalf("expected dual staging backups, got json=%v gw=%v", stgJSONBaks, stgGWBaks)
	}
	if !strings.Contains(out, stgJSONBaks[0]) || !strings.Contains(out, stgGWBaks[0]) {
		t.Errorf("staging upgrade output must print both staging backup paths:\n%s", out)
	}
	if len(globBackups(t, dir, "config.json")) != 0 || len(globBackups(t, dir, "gateway.conf")) != 0 {
		t.Errorf("staging upgrade must not create active backups")
	}
	if readFileMust(t, filepath.Join(dir, "config.json")) != origActiveJSON {
		t.Fatal("staging upgrade modified active config.json")
	}
	if readFileMust(t, filepath.Join(dir, "gateway.conf")) != origActiveGW {
		t.Fatal("staging upgrade modified active gateway.conf")
	}
	if readFileMust(t, filepath.Join(dir, "gateway.conf.staging")) != origStgGW {
		t.Fatal("staging upgrade modified gateway.conf.staging")
	}

	loadedStg, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx(true) failed: %v", err)
	}
	var sgFound bool
	for _, co := range loadedStg.CustomOutbounds {
		if co.Alias == "sg" {
			sgFound = true
			s, _ := co.Config["settings"].(map[string]interface{})
			if _, has := s["servers"]; has {
				t.Errorf("staging outbound sg still has legacy servers: %#v", s)
			}
		}
	}
	if !sgFound {
		t.Fatal("staging outbound sg missing after upgrade")
	}

	// 3. Second staging upgrade must be a no-op.
	out2, err := runUpgradeForTest(t, true, false)
	if err != nil {
		t.Fatalf("second staging upgrade failed: %v", err)
	}
	if !strings.Contains(out2, "No upgrade changes needed") {
		t.Errorf("second staging upgrade was not idempotent:\n%s", out2)
	}
}

func TestConfigUpgradeFixture_InvalidDirectiveGateway(t *testing.T) {
	dir := copyUpgradeFixture(t, "invalid_directive_gateway")
	origJSON := readFileMust(t, filepath.Join(dir, "config.json"))
	origGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))

	_, err := runUpgradeForTest(t, false, false)
	if err == nil {
		t.Fatal("expected config upgrade to fail on invalid gateway.conf directive, got nil")
	}
	if !strings.Contains(err.Error(), "bogus-invalid-state") {
		t.Errorf("error = %v, want reference to invalid directive value", err)
	}
	if readFileMust(t, filepath.Join(dir, "config.json")) != origJSON {
		t.Fatal("failed upgrade modified config.json")
	}
	if readFileMust(t, filepath.Join(dir, "gateway.conf")) != origGW {
		t.Fatal("failed upgrade modified gateway.conf")
	}
	if len(globBackups(t, dir, "config.json")) != 0 || len(globBackups(t, dir, "gateway.conf")) != 0 {
		t.Fatal("failed upgrade unexpectedly created backup files")
	}
}

func TestConfigUpgradeFixture_DuplicateSetGateway(t *testing.T) {
	dir := copyUpgradeFixture(t, "duplicate_set_gateway")
	origJSON := readFileMust(t, filepath.Join(dir, "config.json"))
	origGW := readFileMust(t, filepath.Join(dir, "gateway.conf"))

	ast, err := gatewayconf.Parse(origGW)
	if err != nil {
		t.Fatalf("Parse(duplicate_set_gateway) error = %v", err)
	}
	_, compileErr := gatewayconf.Compile(ast)

	_, upgradeErr := runUpgradeForTest(t, false, false)
	if compileErr != nil {
		// Post-merge with gatewayconf-fix: duplicate set directives MUST fail upgrade
		// with both line numbers and leave all files completely untouched.
		if upgradeErr == nil {
			t.Fatal("expected config upgrade to reject duplicate set directive, got nil")
		}
		errMsg := upgradeErr.Error()
		if !strings.Contains(errMsg, "6") || !strings.Contains(errMsg, "8") {
			t.Errorf("duplicate set error should include both line numbers (6 and 8), got: %s", errMsg)
		}
		if readFileMust(t, filepath.Join(dir, "config.json")) != origJSON {
			t.Fatal("rejected duplicate-set upgrade modified config.json")
		}
		if readFileMust(t, filepath.Join(dir, "gateway.conf")) != origGW {
			t.Fatal("rejected duplicate-set upgrade modified gateway.conf")
		}
		if len(globBackups(t, dir, "config.json")) != 0 || len(globBackups(t, dir, "gateway.conf")) != 0 {
			t.Fatal("rejected duplicate-set upgrade unexpectedly created backups")
		}
		return
	}

	// Pre-merge fallback before gatewayconf-fix lands: gateway.conf must still remain
	// byte-for-byte untouched with zero corruption or additional duplicates introduced.
	t.Log("pre-merge: gatewayconf.Compile does not yet reject duplicate set; verifying gateway.conf is preserved untouched")
	if upgradeErr != nil {
		t.Fatalf("unexpected upgrade error: %v", upgradeErr)
	}
	if readFileMust(t, filepath.Join(dir, "gateway.conf")) != origGW {
		t.Fatal("upgrade unexpectedly modified gateway.conf containing duplicate set")
	}
}
