package tui

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"xray-proxya/internal/config"

	tea "github.com/charmbracelet/bubbletea"
)

func newTestGatewayConfig() *config.UserConfig {
	return &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:           "proxy",
			LocalEnabled:    true,
			LANEnabled:      true,
			LANInterface:    "eth0",
			BypassCountries: []string{"CN"},
		},
	}
}

func TestHasGatewayStagedChanges(t *testing.T) {
	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()

	if HasGatewayStagedChanges(active, staging) {
		t.Fatal("expected no staged changes for identical configs")
	}

	staging.Gateway.State = "forward-only"
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("expected staged changes after modifying Gateway.State")
	}

	staging = newTestGatewayConfig()
	staging.Gateway.TUNEnabled = true
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("expected staged changes after modifying Gateway.TUNEnabled")
	}

	staging = newTestGatewayConfig()
	staging.Gateway.LocalEnabled = !active.Gateway.LocalEnabled
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("expected staged changes after modifying Gateway.LocalEnabled")
	}

	staging = newTestGatewayConfig()
	staging.Gateway.BypassCountries = []string{"CN", "US"}
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("expected staged changes after modifying Gateway.BypassCountries")
	}

	staging = newTestGatewayConfig()
	staging.Gateway.DNSMode = config.DNSModeIntercept
	if HasGatewayStagedChanges(active, staging) {
		t.Fatal("unset and intercept DNSMode should not count as staged changes")
	}

	staging = newTestGatewayConfig()
	staging.Gateway.DNSMode = config.DNSModeLocal
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("expected staged changes after modifying Gateway.DNSMode")
	}
}

func TestBuildGatewayReport(t *testing.T) {
	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.State = "proxy"
	staging.Gateway.TUNEnabled = true
	staging.Gateway.LocalEnabled = true
	staging.Gateway.LANEnabled = true
	staging.Gateway.LANInterface = "eth0"
	staging.Gateway.BypassCountries = []string{"CN"}

	for row := 0; row <= gwRowMax; row++ {
		report := BuildGatewayReport(active, staging, row, true, true, true, true, "198.51.100.1", "203.0.113.1", GatewaySnapshot{})
		if report == "" {
			t.Fatalf("row %d: report should not be empty", row)
		}
	}
}

func TestRenderGateway(t *testing.T) {
	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.TUNEnabled = true

	out := RenderGateway(active, staging, 1, 90, true, true, true, true, "10.0.82.21", "10.0.82.22")
	if out == "" {
		t.Fatal("RenderGateway output should not be empty")
	}
	if !strings.Contains(out, "TPROXY") {
		t.Fatal("RenderGateway should display TPROXY badge in header")
	}
	if !strings.Contains(out, "TUN") {
		t.Fatal("RenderGateway should display TUN badge in header")
	}
	if !strings.Contains(out, "TUN Adapter") {
		t.Fatal("RenderGateway should render TUN Adapter row")
	}
}

func TestValidateCountryCodes(t *testing.T) {
	tests := []struct {
		input   string
		want    []string
		wantErr bool
	}{
		{"CN", []string{"CN"}, false},
		{"cn, us , hk", []string{"CN", "US", "HK"}, false},
		{"", nil, false},
		{"   ", nil, false},
		{"C", nil, true},
		{"CHN", nil, true},
		{"12", nil, true},
		{"C1", nil, true},
	}

	for _, tt := range tests {
		got, err := validateCountryCodes(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("validateCountryCodes(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && !reflect.DeepEqual(got, tt.want) {
			t.Errorf("validateCountryCodes(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestInterfaceChoicesKeepsMissingChecked(t *testing.T) {
	choices, checked := interfaceChoices([]string{"eth0", "eth1"}, []string{"eth1", "gone0"})
	want := []string{"eth0", "eth1", "gone0" + missingSuffix}
	if !reflect.DeepEqual(choices, want) {
		t.Fatalf("choices = %v, want %v", choices, want)
	}
	if checked[0] || !checked[1] || !checked[2] {
		t.Fatalf("unexpected checked map: %v", checked)
	}
	got := joinChecked(choices, checked)
	if !reflect.DeepEqual(got, []string{"eth1", "gone0"}) {
		t.Fatalf("joinChecked = %v (suffix must not leak into config)", got)
	}
}

func TestRenderMultiChoiceList(t *testing.T) {
	lines := RenderMultiChoiceList([]string{"eth1", "eth2", "wlan0"}, map[int]bool{0: true, 1: true}, 2, 0)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"[x] eth1", "[x] eth2", "[ ] wlan0"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
	if got := RenderMultiChoiceList([]string{"a", "b", "c", "d"}, nil, 3, 2); len(got) != 2 {
		t.Fatalf("expected windowed 2 lines, got %d", len(got))
	}
}

func TestStagedChangesCoverWANAndNAT(t *testing.T) {
	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.NATDisabled = true
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("NAT change should be staged")
	}
	staging = newTestGatewayConfig()
	staging.Gateway.WANInterface = "eth9"
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("WAN change should be staged")
	}
	staging = newTestGatewayConfig()
	staging.Gateway.WANInterface = "auto"
	if HasGatewayStagedChanges(active, staging) {
		t.Fatal("empty and 'auto' WAN must be equivalent")
	}
	staging = newTestGatewayConfig()
	staging.Gateway.LANInterface = "eth0,eth1"
	if !HasGatewayStagedChanges(active, staging) {
		t.Fatal("multi LAN interface change should be staged")
	}
}

func TestGatewayRowsRenderNewEntries(t *testing.T) {
	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.NATDisabled = true
	staging.Gateway.LANInterface = "eth0,eth1"
	staging.Gateway.Rules = []config.GatewayRule{{MAC: "52:54:00:83:00:11", Target: "direct"}}
	out := RenderGateway(active, staging, 0, 140, false, false, false, false, "", "")
	for _, want := range []string{"WAN Interface", "NAT Masquerade", "DNS Mode", "INTERCEPT", "Rules", "1 client · 0 domain · 0 dest", "eth0,eth1", "DISABLE", "▸ DNS", "▸ DEFAULT ROUTING"} {
		if !strings.Contains(out, want) {
			t.Fatalf("RenderGateway missing %q:\n%s", want, out)
		}
	}
	natIdx := strings.Index(out, "NAT Masquerade")
	dnsIdx := strings.Index(out, "DNS Mode")
	relayIdx := strings.Index(out, "Default Relay")
	if natIdx < 0 || dnsIdx < 0 || relayIdx < 0 || !(natIdx < dnsIdx && relayIdx < dnsIdx) {
		t.Fatalf("expected DEFAULT ROUTING before DNS group, nat=%d relay=%d dns=%d\n%s", natIdx, relayIdx, dnsIdx, out)
	}
	report := BuildGatewayReport(active, staging, gwRowRuleList, false, false, false, false, "", "", GatewaySnapshot{})
	if !strings.Contains(report, "mac 52:54:00:83:00:11 -> direct") {
		t.Fatalf("rules report missing entry:\n%s", report)
	}
}

func TestConfirmMultiSelectWritesLANInterfaces(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	staging := newTestGatewayConfig()
	staging.Gateway.LANInterfaces = []string{"stale0"}
	m := Model{
		staging:           staging,
		infoSelectMode:    true,
		infoSelectMulti:   true,
		infoSelectTarget:  "gw-iface",
		infoSelectChoices: []string{"eth0", "eth1", "gone0" + missingSuffix},
		infoSelectChecked: map[int]bool{0: true, 2: true},
	}
	res, _ := m.confirmInfoSelect()
	got := res.(Model)
	if got.staging.Gateway.LANInterface != "eth0,gone0" {
		t.Fatalf("LANInterface = %q", got.staging.Gateway.LANInterface)
	}
	if !reflect.DeepEqual(got.staging.Gateway.LANInterfaces, []string{"eth0", "gone0"}) {
		t.Fatalf("stale legacy interfaces must not survive, got %v", got.staging.Gateway.LANInterfaces)
	}
	if got.infoSelectMode || got.infoSelectMulti {
		t.Fatal("expected select mode closed")
	}

	m.infoSelectMode, m.infoSelectMulti = true, true
	m.infoSelectChecked = map[int]bool{}
	res, _ = m.confirmInfoSelect()
	if res.(Model).staging.Gateway.LANInterface != "" {
		t.Fatal("empty selection should clear LANInterface")
	}
}

func TestConfirmWANSelect(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	staging := newTestGatewayConfig()
	m := Model{staging: staging, infoSelectMode: true, infoSelectTarget: "gw-wan",
		infoSelectChoices: []string{"auto", "eth9" + missingSuffix}, infoSelectIdx: 1}
	res, _ := m.confirmInfoSelect()
	if got := res.(Model).staging.Gateway.WANInterface; got != "eth9" {
		t.Fatalf("WANInterface = %q, want eth9", got)
	}
	m.infoSelectMode, m.infoSelectIdx = true, 0
	res, _ = m.confirmInfoSelect()
	if got := res.(Model).staging.Gateway.WANInterface; got != "" {
		t.Fatalf("auto should store empty, got %q", got)
	}
}

func TestGatewayDNSModeSelectionInTUI(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	staging := newTestGatewayConfig()
	staging.Gateway.DNSMode = config.DNSModeLocal
	m := Model{
		active:     newTestGatewayConfig(),
		staging:    staging,
		currentTab: tabGateway,
		cursor:     gwRowDNSMode,
	}

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	got := updated.(Model)
	if !got.infoSelectMode || got.infoSelectTarget != "gw-field:dns_mode" {
		t.Fatalf("expected infoSelectMode for gw-field:dns_mode, got mode=%v target=%q", got.infoSelectMode, got.infoSelectTarget)
	}
	wantChoices := []string{config.DNSModeIntercept, config.DNSModeLocal, config.DNSModeOff}
	if !reflect.DeepEqual(got.infoSelectChoices, wantChoices) {
		t.Fatalf("infoSelectChoices = %v, want %v", got.infoSelectChoices, wantChoices)
	}
	if got.infoSelectIdx != 1 {
		t.Fatalf("infoSelectIdx = %d, want 1 (local)", got.infoSelectIdx)
	}

	got.infoSelectIdx = 2 // off
	confirmed, _ := got.confirmInfoSelect()
	after := confirmed.(Model)
	if after.infoSelectMode {
		t.Fatal("expected infoSelectMode closed after confirm")
	}
	if after.staging.Gateway.DNSMode != config.DNSModeOff {
		t.Fatalf("staging DNSMode = %q, want off", after.staging.Gateway.DNSMode)
	}

	report := BuildGatewayReport(after.active, after.staging, gwRowDNSMode, false, false, false, false, "", "", after.gwSnapshot)
	if !strings.Contains(report, "DNS Mode (OFF)") || !strings.Contains(report, "Pending apply (Active: intercept => Staging: off)") {
		t.Fatalf("unexpected DNS Mode report:\n%s", report)
	}
}

func TestGatewayReadOnlyOutsideAutoConfigAndConflictPrecedence(t *testing.T) {
	trapAllGatewayCollectors(t)

	conf := strings.Join([]string{
		"# Hand-written gateway.conf",
		"set state proxy",
		"set nat_disabled true",
		"set tun_enabled true",
		"set relay_alias hk-relay",
		"set local_enabled true",
		"set lan_enabled false",
		"set wan_interface eth0",
		"set lan_interface eth1",
		"set dns_mode local",
		"",
		"# >>> AUTO-CONFIG (managed by xray-proxya)",
		"set dns_mode intercept",
		"set quic block",
		"# <<< AUTO-CONFIG",
		"",
	}, "\n")

	var snap GatewaySnapshot
	snap.applyConfContent(conf)

	// Keys ONLY outside AUTO-CONFIG (including aliases) must be READ ONLY.
	for _, key := range []string{"state", "nat", "tun", "relay", "local", "lan", "wan", "lan_interfaces"} {
		if !snap.isFieldReadOnly(key) {
			t.Errorf("expected key %q to be READ ONLY, snap=%+v", key, snap)
		}
	}
	// Key ONLY inside AUTO-CONFIG must NOT be READ ONLY or CONFLICT.
	if snap.isFieldReadOnly("quic") {
		t.Errorf("inside-only key quic must not be READ ONLY")
	}
	if snap.conflictKeys()["quic"] {
		t.Errorf("inside-only key quic must not be CONFLICT")
	}
	// Key defined BOTH inside AND outside AUTO-CONFIG must be CONFLICT, NOT READ ONLY.
	if !snap.conflictKeys()["dns_mode"] {
		t.Errorf("duplicated key dns_mode must be CONFLICT, conflicts=%v keys=%v", snap.Conflicts, snap.ConflictKeys)
	}
	if snap.isFieldReadOnly("dns_mode") {
		t.Errorf("duplicated key dns_mode must show CONFLICT, not READ ONLY")
	}
	// Outside-only keys must NOT be reported as conflicts.
	for _, key := range []string{"state", "nat", "tun", "relay", "local", "lan", "wan", "lan_interfaces"} {
		if snap.conflictKeys()[key] {
			t.Errorf("outside-only key %q must not be reported as CONFLICT: %v", key, snap.Conflicts)
		}
	}

	active := newTestGatewayConfig()
	staging := newTestGatewayConfig()
	staging.Gateway.NATDisabled = true
	staging.Gateway.TUNEnabled = true
	staging.Gateway.RelayAlias = "hk-relay"
	staging.CustomOutbounds = []config.CustomOutbound{{Alias: "hk-relay", Enabled: true}}

	// RenderGatewayWindow must show READ ONLY for outside-only keys and CONFLICT for dns_mode.
	out := RenderGatewayWindow(active, staging, gwRowNAT, 140, false, false, false, false, "", "", 40, 0, snap)
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "NAT Masquerade") && !strings.Contains(line, "READ ONLY") {
			t.Errorf("NAT Masquerade row should display READ ONLY:\n%s", line)
		}
		if strings.Contains(line, "DNS Mode") && !strings.Contains(line, "CONFLICT") {
			t.Errorf("DNS Mode row should display CONFLICT:\n%s", line)
		}
		if strings.Contains(line, "QUIC Policy") && strings.Contains(line, "READ ONLY") {
			t.Errorf("QUIC Policy row (inside AUTO-CONFIG) must not display READ ONLY:\n%s", line)
		}
	}

	// BuildGatewayReport for READ ONLY field explains it is defined outside AUTO-CONFIG.
	natReport := BuildGatewayReport(active, staging, gwRowNAT, false, false, false, false, "", "", snap)
	if !strings.Contains(natReport, "outside AUTO-CONFIG") || !strings.Contains(natReport, "gateway.conf") || !strings.Contains(natReport, "line 3") {
		t.Fatalf("NAT Read-Only report missing explanation:\n%s", natReport)
	}

	// 80x24 narrow terminal render with READ ONLY and CONFLICT rows fits strictly.
	m := Model{
		active:        active,
		staging:       staging,
		currentTab:    tabGateway,
		cursor:        gwRowNAT,
		width:         80,
		height:        24,
		gwSnapshot:    snap,
		flash:         NewFlashManager(),
		relayViewMode: make(map[string]string),
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
	}
	assertFrameFits80x24(t, m.View(), 80, 24)
}

func TestGatewayReadOnlyBlocksEditAndUnsetWritesIntoAutoConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			NATDisabled:  true,
			LocalEnabled: true,
			LANEnabled:   true,
		},
	}
	if err := cfg.SaveJSON(false); err != nil {
		t.Fatalf("seed config.json: %v", err)
	}
	handWritten := strings.Join([]string{
		"# user hand-written gateway.conf (no AUTO-CONFIG block yet)",
		"def zone wan eth0",
		"def zone lan eth1",
		"set state proxy",
		"set nat_disabled true",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "gateway.conf"), []byte(handWritten), 0600); err != nil {
		t.Fatalf("seed gateway.conf: %v", err)
	}

	active, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("load active: %v", err)
	}
	staging, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("load staging: %v", err)
	}

	m := newTestTUIModel(t, active, staging, tabGateway)

	// Verify state and nat are detected as READ ONLY with zero conflicts.
	if !m.gwSnapshot.isFieldReadOnly("nat") || !m.gwSnapshot.isFieldReadOnly("state") {
		t.Fatalf("expected state and nat to be READ ONLY, snap=%+v", m.gwSnapshot)
	}
	if len(m.gwSnapshot.Conflicts) != 0 {
		t.Fatalf("outside-only keys must not produce conflicts: %v", m.gwSnapshot.Conflicts)
	}

	// Footer on READ ONLY NAT row must not advertise [Space] Toggle or [Enter] Edit.
	m.cursor = gwRowNAT
	footer := m.renderFooter()
	if strings.Contains(footer, "Toggle") || strings.Contains(footer, "Edit") {
		t.Fatalf("READ ONLY footer must omit Toggle/Edit badges: %q", footer)
	}

	// Pressing Space / Enter / x / backspace on READ ONLY NAT must NOT mutate staging or create staging file.
	for _, k := range []string{" ", "enter", "x", "backspace"} {
		mm, cmd := m.Update(keyMsg(k))
		m = asModel(mm)
		if cmd == nil {
			t.Errorf("key %q on READ ONLY field should return notice cmd", k)
		}
		if !strings.Contains(strings.ToLower(m.transientMsg), "read-only") || !strings.Contains(m.transientMsg, "AUTO-CONFIG") {
			t.Errorf("key %q on READ ONLY field set unexpected notice %q", k, m.transientMsg)
		}
		if m.infoSelectMode || m.inputMode != inputNone {
			t.Fatalf("key %q on READ ONLY field must not open editor/selector", k)
		}
		if !m.staging.Gateway.NATDisabled {
			t.Fatalf("key %q mutated READ ONLY NATDisabled", k)
		}
		if _, err := os.Stat(config.GetGatewayConfPathEx(true)); err == nil {
			t.Fatalf("key %q on READ ONLY field must not create gateway.conf.staging", k)
		}
	}

	// Pressing left/right/enter on READ ONLY enum field (Gateway State) must also be blocked.
	m.cursor = gwRowState
	for _, k := range []string{"left", "right", "h", "l", "enter"} {
		mm, _ := m.Update(keyMsg(k))
		m = asModel(mm)
		if m.infoSelectMode || m.staging.Gateway.State != "proxy" {
			t.Fatalf("key %q on READ ONLY state mutated or opened selector: mode=%v state=%q", k, m.infoSelectMode, m.staging.Gateway.State)
		}
	}

	// Now edit an UNSET key (quic -> block) via right-arrow quick-cycle or selector:
	// must write ONLY `set quic block` inside `# >>> AUTO-CONFIG` without touching outside lines!
	quicCursor := routeFieldCursor(t, "quic")
	m.cursor = quicCursor
	mm, _ := m.Update(keyMsg("enter"))
	m = asModel(mm)
	if !m.infoSelectMode || m.infoSelectTarget != "gw-field:quic" {
		t.Fatalf("expected selector for unset quic field, mode=%v target=%q", m.infoSelectMode, m.infoSelectTarget)
	}
	// Select "block" (last choice in ["", "udp", "tcp", "block"]).
	m.infoSelectIdx = len(m.infoSelectChoices) - 1
	mm, _ = m.confirmInfoSelect()
	m = asModel(mm)

	stgText := stagingConfText(t)
	// Outside lines must remain verbatim and NOT be moved into AUTO-CONFIG.
	for _, wantOutside := range []string{
		"# user hand-written gateway.conf (no AUTO-CONFIG block yet)",
		"def zone wan eth0",
		"def zone lan eth1",
		"set state proxy",
		"set nat_disabled true",
		"# >>> AUTO-CONFIG",
		"set quic block",
		"# <<< AUTO-CONFIG",
	} {
		if !strings.Contains(stgText, wantOutside) {
			t.Fatalf("staging gateway.conf missing %q:\n%s", wantOutside, stgText)
		}
	}
	// Outside keys MUST NOT be duplicated inside AUTO-CONFIG!
	autoIdx := strings.Index(stgText, "# >>> AUTO-CONFIG")
	autoBlock := stgText[autoIdx:]
	if strings.Contains(autoBlock, "set state") || strings.Contains(autoBlock, "set nat") {
		t.Fatalf("AUTO-CONFIG block must not kidnap or duplicate outside keys:\n%s", stgText)
	}
	// Snapshot must immediately reflect zero conflicts and preserve state/nat as READ ONLY.
	if len(m.gwSnapshot.Conflicts) != 0 {
		t.Fatalf("writing unset key into AUTO-CONFIG created conflicts: %v\n%s", m.gwSnapshot.Conflicts, stgText)
	}
	if !m.gwSnapshot.isFieldReadOnly("state") || !m.gwSnapshot.isFieldReadOnly("nat") {
		t.Fatalf("outside keys lost READ ONLY status after writing quic: %+v", m.gwSnapshot)
	}
	if m.gwSnapshot.isFieldReadOnly("quic") {
		t.Fatalf("managed key quic must not be READ ONLY")
	}

	// Edit a second unset key (bypass_countries -> CN) via text input:
	// must land inside the existing AUTO-CONFIG block alongside `set quic block`.
	m.cursor = routeFieldCursor(t, "bypass_countries")
	mm, _ = m.Update(keyMsg("enter"))
	m = asModel(mm)
	if m.inputMode != inputBypassCountries {
		t.Fatalf("expected inputBypassCountries, got %v", m.inputMode)
	}
	m.textInput.SetValue("CN, US")
	mm, _ = m.Update(keyMsg("enter"))
	m = asModel(mm)

	stgText = stagingConfText(t)
	if strings.Count(stgText, "# >>> AUTO-CONFIG") != 1 {
		t.Fatalf("expected single AUTO-CONFIG block:\n%s", stgText)
	}
	autoBlock = stgText[strings.Index(stgText, "# >>> AUTO-CONFIG"):]
	if !strings.Contains(autoBlock, "set quic block") || !strings.Contains(autoBlock, "set bypass_countries CN,US") {
		t.Fatalf("AUTO-CONFIG block missing expected managed keys:\n%s", stgText)
	}
	if strings.Contains(autoBlock, "set state") || strings.Contains(autoBlock, "set nat") {
		t.Fatalf("AUTO-CONFIG block duplicated outside keys:\n%s", stgText)
	}
}
