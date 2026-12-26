package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"

	tea "github.com/charmbracelet/bubbletea"
)

func restoreGatewayCollectorFns(t *testing.T) {
	t.Helper()
	origCheck := gwCheckStatusFn
	origWAN := gwDetectDefaultWANFn
	origIfaces := gwListHostInterfacesFn
	origVerify := gwVerifyFn
	origConf := gwReadStagingConfFn
	t.Cleanup(func() {
		gwCheckStatusFn = origCheck
		gwDetectDefaultWANFn = origWAN
		gwListHostInterfacesFn = origIfaces
		gwVerifyFn = origVerify
		gwReadStagingConfFn = origConf
	})
}

func trapAllGatewayCollectors(t *testing.T) {
	t.Helper()
	restoreGatewayCollectorFns(t)
	gwCheckStatusFn = func() (bool, bool, bool, bool) {
		t.Fatal("render/update path must not call checkGatewayStatus synchronously")
		return false, false, false, false
	}
	gwDetectDefaultWANFn = func() (string, error) {
		t.Fatal("render/update path must not call DetectDefaultInterface synchronously")
		return "", nil
	}
	gwListHostInterfacesFn = func() (map[string]bool, []string) {
		t.Fatal("render/update path must not call listHostInterfaces synchronously")
		return nil, nil
	}
	gwVerifyFn = func(*config.UserConfig) []string {
		t.Fatal("render/update path must not call gateway.Verify synchronously")
		return nil
	}
	gwReadStagingConfFn = func() string {
		t.Fatal("render/update path must not read staging gateway.conf synchronously")
		return ""
	}
}

func execTeaCmdMsgs(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if msg == nil {
		return nil
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, sub := range batch {
			out = append(out, execTeaCmdMsgs(sub)...)
		}
		return out
	}
	return []tea.Msg{msg}
}

func TestGatewayRenderPureInMemoryNoSubprocessOrFileReads(t *testing.T) {
	trapAllGatewayCollectors(t)

	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.LANInterface = "eth1"
	staging.Gateway.LANInterfaces = []string{"eth1"}
	staging.Gateway.WANInterface = ""
	staging.Gateway.RelayAlias = "hk-relay"
	staging.CustomOutbounds = []config.CustomOutbound{{Alias: "hk-relay", Enabled: true}}

	snap := GatewaySnapshot{
		Conflicts: []string{
			"line 4: set relay outside AUTO-CONFIG block",
			"line 5: set nat_disabled outside AUTO-CONFIG block",
		},
		RouteLines: []gatewayconf.RouteLine{
			{Kind: gatewayconf.RouteLocal, Text: "local -> hk-relay tcp=direct", Managed: true},
			{Kind: gatewayconf.RouteZone, Zone: "lan", Text: "zone lan -> direct", Managed: false},
		},
		ConfLoaded:     true,
		DefaultWAN:     "eth0",
		HostIfaces:     map[string]bool{"eth0": true, "eth1": true},
		LocalIfaces:    []string{"eth0", "eth1"},
		VerifyProblems: []string{"nftables table inet xray_proxya missing", "ip rule table 100 missing"},
		RuntimeLoaded:  true,
	}

	if keys := snap.conflictKeys(); !keys["relay"] || !keys["nat"] {
		t.Fatalf("expected canonical conflict keys for relay and nat, got %v", keys)
	}

	rendered := RenderGatewayWindow(active, staging, gwRowWANIface, 140, true, true, false, true, "198.51.100.1", "203.0.113.1", 40, 0, snap)
	for _, want := range []string{
		"auto (eth0)",
		"CONFLICT",
		"hk-relay tcp=direct",
		"READ-ONLY",
		"LAN Interfaces",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("RenderGatewayWindow missing %q:\n%s", want, rendered)
		}
	}

	wanReport := BuildGatewayReport(active, staging, gwRowWANIface, true, true, false, true, "", "", snap)
	for _, want := range []string{
		"WAN Interface (auto (eth0))",
		"Conflict:    AUTO-CONFIG conflicts block apply:",
		"line 4: set relay outside AUTO-CONFIG block",
		"Runtime Problems Detected:",
		"nftables table inet xray_proxya missing",
		"ip rule table 100 missing",
	} {
		if !strings.Contains(wanReport, want) {
			t.Fatalf("BuildGatewayReport(wan) missing %q:\n%s", want, wanReport)
		}
	}

	localRouteIdx := routeFieldCursor(t, "local_route")
	localReport := BuildGatewayReport(active, staging, localRouteIdx, true, true, false, true, "", "", snap)
	if !strings.Contains(localReport, "local -> hk-relay tcp=direct") || !strings.Contains(localReport, "[managed]") {
		t.Fatalf("BuildGatewayReport(local_route) missing managed route detail:\n%s", localReport)
	}

	zoneRouteIdx := routeFieldCursor(t, "zone_routes")
	zoneReport := BuildGatewayReport(active, staging, zoneRouteIdx, true, true, false, true, "", "", snap)
	if !strings.Contains(zoneReport, "zone lan -> direct") || !strings.Contains(zoneReport, "[hand-written, read-only]") {
		t.Fatalf("BuildGatewayReport(zone_routes) missing read-only route detail:\n%s", zoneReport)
	}

	// Full Model.View() and j/k navigation across every row must be pure in-memory.
	m := Model{
		active:        active,
		staging:       staging,
		currentTab:    tabGateway,
		width:         120,
		height:        34,
		gwNftables:    true,
		gwTProxy:      true,
		gwForward:     true,
		gwSnapshot:    snap,
		relayViewMode: make(map[string]string),
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
	}
	for i := 0; i < gatewayRowCount(); i++ {
		if view := m.View(); view == "" {
			t.Fatalf("row %d: View() returned empty string", i)
		}
		mm, cmd := m.Update(keyMsg("j"))
		if cmd != nil {
			t.Fatalf("row %d: j navigation should not spawn commands", i)
		}
		m = asModel(mm)
	}
}

func TestWanRowInfoAndLanStatusFromSnapshot(t *testing.T) {
	trapAllGatewayCollectors(t)

	snap := GatewaySnapshot{
		DefaultWAN: "ens3",
		HostIfaces: map[string]bool{"ens3": true, "eth1": true},
	}

	if info, st := wanRowInfo("", snap); info != "auto (ens3)" || st != "READY" {
		t.Fatalf("wanRowInfo(auto, detected) = (%q, %q), want (auto (ens3), READY)", info, st)
	}
	if info, st := wanRowInfo("auto", GatewaySnapshot{}); info != "auto" || st != "NON READY" {
		t.Fatalf("wanRowInfo(auto, empty) = (%q, %q), want (auto, NON READY)", info, st)
	}
	if info, st := wanRowInfo("eth1", snap); info != "eth1" || st != "READY" {
		t.Fatalf("wanRowInfo(eth1, present) = (%q, %q), want (eth1, READY)", info, st)
	}
	if info, st := wanRowInfo("eth9", snap); info != "eth9" || st != "NON READY" {
		t.Fatalf("wanRowInfo(eth9, missing) = (%q, %q), want (eth9, NON READY)", info, st)
	}

	lanField := gatewayFieldByKey("lan_interfaces")
	cfg := newTestGatewayConfig()
	cfg.Gateway.LANInterfaces = []string{"eth1"}
	cfg.Gateway.LANInterface = "eth1"
	if st := gatewayFieldStatus(lanField, cfg, snap); st != "READY" {
		t.Fatalf("lan_interfaces present status = %q, want READY", st)
	}
	cfg.Gateway.LANInterfaces = []string{"eth1", "eth9"}
	if st := gatewayFieldStatus(lanField, cfg, snap); st != "NON READY" {
		t.Fatalf("lan_interfaces missing status = %q, want NON READY", st)
	}
}

func TestGatewayRenderNarrowTerminalAndSpeed(t *testing.T) {
	trapAllGatewayCollectors(t)

	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.LANInterfaces = []string{"eth1"}
	staging.Gateway.LANInterface = "eth1"

	snap := GatewaySnapshot{
		Conflicts:      []string{"line 9: set wan outside AUTO-CONFIG block"},
		DefaultWAN:     "eth0",
		HostIfaces:     map[string]bool{"eth0": true, "eth1": true},
		VerifyProblems: []string{"tproxy listener missing"},
		ConfLoaded:     true,
		RuntimeLoaded:  true,
	}

	// 80x24 narrow terminal bounds check (cWidth = 80 - 11 = 69, mainHeight ~ 16).
	const width = 69
	const maxHeight = 16
	out := RenderGatewayWindow(active, staging, 5, width, true, true, false, true, "198.51.100.1", "203.0.113.1", maxHeight, 3, snap)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) > maxHeight {
		t.Fatalf("RenderGatewayWindow at 80x24 exceeded maxHeight=%d: got %d lines", maxHeight, len(lines))
	}
	for i, line := range lines {
		if w := visualWidth(line); w > width {
			t.Fatalf("line %d exceeded width=%d (got %d): %q", i, width, w, line)
		}
	}

	// Full Model.View() at 80x24 must fit exact terminal dimensions.
	m := Model{
		active:        active,
		staging:       staging,
		currentTab:    tabGateway,
		width:         80,
		height:        24,
		gwNftables:    true,
		gwTProxy:      true,
		gwForward:     true,
		gwSnapshot:    snap,
		relayViewMode: make(map[string]string),
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
	}
	viewLines := strings.Split(m.View(), "\n")
	if len(viewLines) > 24 {
		t.Fatalf("Model.View() at 80x24 exceeded height=24: got %d lines", len(viewLines))
	}
	for i, line := range viewLines {
		if w := visualWidth(line); w > 80 {
			t.Fatalf("Model.View() line %d exceeded width=80 (got %d): %q", i, w, line)
		}
	}

	// Pure in-memory render speed sanity check: 50 full frames must complete rapidly.
	start := time.Now()
	const frames = 50
	for i := 0; i < frames; i++ {
		cursor := i % gatewayRowCount()
		_ = RenderGatewayWindow(active, staging, cursor, 128, true, true, false, true, "", "", 28, 0, snap)
		_ = BuildGatewayReport(active, staging, cursor, true, true, false, true, "", "", snap)
	}
	elapsed := time.Since(start)
	avg := elapsed / frames
	if avg > 10*time.Millisecond {
		t.Fatalf("cached gateway render too slow: avg=%v over %d frames (total=%v)", avg, frames, elapsed)
	}
}

func TestGatewayAsyncRefreshAndStaleResultRejection(t *testing.T) {
	restoreGatewayCollectorFns(t)

	confText := "local -> hk-relay\n# >>> AUTO-CONFIG\nset state proxy\n# <<< AUTO-CONFIG\n"
	wanName := "eth0"
	problems := []string{"problem-v1"}

	gwCheckStatusFn = func() (bool, bool, bool, bool) { return true, true, false, true }
	gwDetectDefaultWANFn = func() (string, error) { return wanName, nil }
	gwListHostInterfacesFn = func() (map[string]bool, []string) {
		return map[string]bool{"eth0": true, "eth1": true}, []string{"eth0", "eth1"}
	}
	gwVerifyFn = func(*config.UserConfig) []string { return append([]string(nil), problems...) }
	gwReadStagingConfFn = func() string { return confText }

	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	m := Model{
		active:        active,
		staging:       staging,
		currentTab:    tabService, // nextTab -> tabGateway for gateway role
		width:         120,
		height:        34,
		relayViewMode: make(map[string]string),
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
	}

	// Init() on gateway role must produce seq 0 refresh messages accepted by Model.
	initCmd := m.Init()
	if initCmd == nil {
		t.Fatal("Init() must return commands for gateway role")
	}
	// Run Tab to enter tabGateway (bumps seq to 1).
	mm, tabCmd := m.Update(keyMsg("tab"))
	m = asModel(mm)
	if m.currentTab != tabGateway {
		t.Fatalf("expected tabGateway after Tab from tabService, got %v", m.currentTab)
	}
	if tabCmd == nil {
		t.Fatal("entering tabGateway must return async refresh cmd")
	}
	if m.gwConfSeq != 1 || m.gwRuntimeSeq != 1 || !m.gwConfInFlight || !m.gwRuntimeInFlight {
		t.Fatalf("unexpected seq/inFlight after tab enter: conf=(%d,%v) runtime=(%d,%v)",
			m.gwConfSeq, m.gwConfInFlight, m.gwRuntimeSeq, m.gwRuntimeInFlight)
	}

	// Deliver stale seq=0 messages while seq=1 is in flight: must be ignored!
	staleRuntime := gatewayRuntimeRefreshMsg{
		seq:            0,
		nft:            false,
		defaultWAN:     "stale-wan",
		verifyProblems: []string{"stale-problem"},
	}
	staleConf := gatewayConfRefreshMsg{
		seq:       0,
		conflicts: []string{"line 1: set relay outside AUTO-CONFIG block"},
	}
	mm, _ = m.Update(staleRuntime)
	m = asModel(mm)
	mm, _ = m.Update(staleConf)
	m = asModel(mm)
	if m.gwSnapshot.DefaultWAN != "" || len(m.gwSnapshot.Conflicts) != 0 || !m.gwRuntimeInFlight || !m.gwConfInFlight {
		t.Fatalf("stale seq=0 messages must not overwrite state or clear in-flight flags: snap=%+v inFlight=(%v,%v)",
			m.gwSnapshot, m.gwConfInFlight, m.gwRuntimeInFlight)
	}

	// Execute seq=1 commands and deliver their results.
	for _, msg := range execTeaCmdMsgs(tabCmd) {
		mm, _ = m.Update(msg)
		m = asModel(mm)
	}
	if m.gwConfInFlight || m.gwRuntimeInFlight {
		t.Fatalf("in-flight flags must clear after matching seq arrives: (%v,%v)", m.gwConfInFlight, m.gwRuntimeInFlight)
	}
	if !m.gwNftables || !m.gwTProxy || m.gwTun || !m.gwForward {
		t.Fatalf("runtime flags not applied: nft=%v tproxy=%v tun=%v fwd=%v", m.gwNftables, m.gwTProxy, m.gwTun, m.gwForward)
	}
	if m.gwSnapshot.DefaultWAN != "eth0" || !m.gwSnapshot.HostIfaces["eth1"] {
		t.Fatalf("host/WAN snapshot not applied: %+v", m.gwSnapshot)
	}
	if len(m.gwSnapshot.VerifyProblems) != 1 || m.gwSnapshot.VerifyProblems[0] != "problem-v1" {
		t.Fatalf("verify problems not applied: %v", m.gwSnapshot.VerifyProblems)
	}
	if len(m.gwSnapshot.RouteLines) != 1 || m.gwSnapshot.RouteLines[0].Text != "local -> hk-relay" {
		t.Fatalf("route lines not applied: %+v", m.gwSnapshot.RouteLines)
	}

	// Deliver another stale result (seq=0) after seq=1 already applied: must NOT overwrite.
	mm, _ = m.Update(staleRuntime)
	m = asModel(mm)
	if m.gwSnapshot.DefaultWAN != "eth0" {
		t.Fatalf("stale result overwrote newer DefaultWAN: got %q", m.gwSnapshot.DefaultWAN)
	}
}

func TestGatewayStatsTickSkipsDuplicateInFlightAndRefreshesWhenIdle(t *testing.T) {
	restoreGatewayCollectorFns(t)
	gwCheckStatusFn = func() (bool, bool, bool, bool) { return false, false, false, false }
	gwDetectDefaultWANFn = func() (string, error) { return "eth0", nil }
	gwListHostInterfacesFn = func() (map[string]bool, []string) { return map[string]bool{"eth0": true}, []string{"eth0"} }
	gwVerifyFn = func(*config.UserConfig) []string { return nil }
	gwReadStagingConfFn = func() string { return "" }

	m := Model{
		active:            newTestGatewayConfig(),
		staging:           newTestGatewayConfig(),
		currentTab:        tabGateway,
		gwConfSeq:         3,
		gwRuntimeSeq:      3,
		gwConfInFlight:    true,
		gwRuntimeInFlight: true,
	}

	// While already in-flight, statsMsg must not bump seqs or pile up refreshes.
	mm, _ := m.Update(statsMsg{})
	m = asModel(mm)
	if m.gwConfSeq != 3 || m.gwRuntimeSeq != 3 {
		t.Fatalf("statsMsg bumped seq while in-flight: conf=%d runtime=%d", m.gwConfSeq, m.gwRuntimeSeq)
	}

	// Once idle, statsMsg on tabGateway triggers a fresh async refresh.
	m.gwConfInFlight = false
	m.gwRuntimeInFlight = false
	mm, cmd := m.Update(statsMsg{})
	m = asModel(mm)
	if m.gwConfSeq != 4 || m.gwRuntimeSeq != 4 || !m.gwConfInFlight || !m.gwRuntimeInFlight {
		t.Fatalf("idle statsMsg on tabGateway did not schedule refresh: conf=(%d,%v) runtime=(%d,%v)",
			m.gwConfSeq, m.gwConfInFlight, m.gwRuntimeSeq, m.gwRuntimeInFlight)
	}
	if cmd == nil {
		t.Fatal("idle statsMsg must return batch cmd")
	}
}

func TestGatewayLocalEditSupersedingInFlightConfDoesNotStrandInFlight(t *testing.T) {
	restoreGatewayCollectorFns(t)
	gwCheckStatusFn = func() (bool, bool, bool, bool) { return false, false, false, false }
	gwDetectDefaultWANFn = func() (string, error) { return "eth0", nil }
	gwListHostInterfacesFn = func() (map[string]bool, []string) { return map[string]bool{"eth0": true}, []string{"eth0"} }
	gwVerifyFn = func(*config.UserConfig) []string { return nil }
	gwReadStagingConfFn = func() string { return "" }

	m, _ := openRouteEditor(t, "local_route")
	// Simulate an async conf refresh already in flight when the user submits a local route edit.
	m.gwConfSeq = 5
	m.gwConfInFlight = true
	m.gwRuntimeSeq = 5
	m.gwRuntimeInFlight = false

	m = submitLine(t, m, "n", "local -> hk-relay")
	if m.gwRuleEdit {
		t.Fatalf("save failed: %q", m.gwRuleValidationError)
	}
	if m.gwConfSeq != 6 {
		t.Fatalf("expected gwConfSeq bumped to 6, got %d", m.gwConfSeq)
	}
	if m.gwConfInFlight {
		t.Fatal("local route edit superseding in-flight conf refresh must clear gwConfInFlight")
	}

	// Late arrival of the superseded seq=5 conf refresh must be dropped without touching state.
	mm, _ := m.Update(gatewayConfRefreshMsg{
		seq:       5,
		conflicts: []string{"line 1: set relay outside AUTO-CONFIG block"},
	})
	m = asModel(mm)
	if len(m.gwSnapshot.Conflicts) != 0 || m.gwConfInFlight {
		t.Fatalf("stale seq=5 conf refresh mutated state or stranded inFlight: conflicts=%v inFlight=%v",
			m.gwSnapshot.Conflicts, m.gwConfInFlight)
	}

	// Subsequent statsMsg tick on tabGateway must NOT be starved and must schedule conf seq=7.
	m.gwRuntimeInFlight = false
	mm, cmd := m.Update(statsMsg{})
	m = asModel(mm)
	if m.gwConfSeq != 7 || !m.gwConfInFlight || cmd == nil {
		t.Fatalf("statsMsg tick was starved after local route edit: gwConfSeq=%d inFlight=%v cmd=%v",
			m.gwConfSeq, m.gwConfInFlight, cmd)
	}
}

func TestGatewayApplyAndActionUseAsyncRefresh(t *testing.T) {
	trapAllGatewayCollectors(t)

	m := Model{
		active:     newTestGatewayConfig(),
		staging:    newTestGatewayConfig(),
		currentTab: tabGateway,
		gwSnapshot: GatewaySnapshot{
			Conflicts:  []string{"line 3: set state outside AUTO-CONFIG block"},
			ConfLoaded: true,
		},
	}

	// [A] with cached conflict must block immediately without reading disk.
	mm, cmd := m.Update(keyMsg("a"))
	m = asModel(mm)
	if cmd == nil || !strings.Contains(m.overrideMsg, "AUTO-CONFIG conflicts") {
		t.Fatalf("expected apply blocked by cached conflict, override=%q cmd=%v", m.overrideMsg, cmd)
	}

	// gatewayActionResultMsg must NOT call checkGatewayStatus synchronously in Update();
	// instead it increments seq and returns an async refresh cmd.
	prevSeq := m.gwRuntimeSeq
	mm, cmd = m.Update(gatewayActionResultMsg{action: "up", err: nil})
	m = asModel(mm)
	if cmd == nil || m.gwRuntimeSeq != prevSeq+1 {
		t.Fatalf("gatewayActionResultMsg must schedule async refresh (prevSeq=%d, got=%d, cmd=%v)", prevSeq, m.gwRuntimeSeq, cmd)
	}

	// applyResultMsg with async-detected conflicts updates cache and shows override.
	mm, _ = m.Update(applyResultMsg{conflicts: []string{"line 7: set nat outside AUTO-CONFIG block"}})
	m = asModel(mm)
	if len(m.gwSnapshot.Conflicts) != 1 || !strings.Contains(m.overrideMsg, "set nat") {
		t.Fatalf("applyResultMsg conflicts not reflected: snap=%v override=%q", m.gwSnapshot.Conflicts, m.overrideMsg)
	}
}

func TestCloneUserConfigForVerifyIsolatesMutations(t *testing.T) {
	orig := newTestGatewayConfig()
	orig.Gateway.LANInterfaces = []string{"eth1"}
	orig.Gateway.ZoneDefaultRelays = map[string]string{"eth1": "hk-relay"}
	orig.Gateway.DNSRecords = map[string][]string{"home.lan": {"192.168.1.1"}}
	orig.CustomOutbounds = []config.CustomOutbound{{Alias: "hk-relay", Enabled: true}}

	cp := cloneUserConfigForVerify(orig)

	// Mutate original slices/maps in place; clone must remain untouched.
	orig.Gateway.LANInterfaces[0] = "eth9"
	orig.Gateway.ZoneDefaultRelays["eth1"] = "direct"
	orig.Gateway.DNSRecords["home.lan"][0] = "10.0.0.1"
	orig.CustomOutbounds[0].Alias = "other"

	if cp.Gateway.LANInterfaces[0] != "eth1" {
		t.Fatalf("LANInterfaces aliased: %v", cp.Gateway.LANInterfaces)
	}
	if cp.Gateway.ZoneDefaultRelays["eth1"] != "hk-relay" {
		t.Fatalf("ZoneDefaultRelays aliased: %v", cp.Gateway.ZoneDefaultRelays)
	}
	if cp.Gateway.DNSRecords["home.lan"][0] != "192.168.1.1" {
		t.Fatalf("DNSRecords aliased: %v", cp.Gateway.DNSRecords)
	}
	if cp.CustomOutbounds[0].Alias != "hk-relay" {
		t.Fatalf("CustomOutbounds aliased: %v", cp.CustomOutbounds)
	}

	// Ensure background Verify goroutine reads clone safely alongside mutations.
	restoreGatewayCollectorFns(t)
	gwCheckStatusFn = func() (bool, bool, bool, bool) { return true, true, false, true }
	gwDetectDefaultWANFn = func() (string, error) { return "eth0", nil }
	gwListHostInterfacesFn = func() (map[string]bool, []string) { return map[string]bool{"eth0": true}, []string{"eth0"} }
	gwVerifyFn = func(cfg *config.UserConfig) []string {
		return []string{fmt.Sprintf("lan=%v", cfg.Gateway.LANInterfaces)}
	}

	cmd := refreshGatewayRuntimeCmd(1, cp)
	done := make(chan tea.Msg, 1)
	go func() {
		done <- cmd()
	}()
	orig.Gateway.LANInterfaces = append(orig.Gateway.LANInterfaces, "eth2")
	msg := (<-done).(gatewayRuntimeRefreshMsg)
	if len(msg.verifyProblems) != 1 || msg.verifyProblems[0] != "lan=[eth1]" {
		t.Fatalf("unexpected verify result from cloned config: %v", msg.verifyProblems)
	}
}
