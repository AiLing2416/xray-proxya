package tui

import (
	"os"
	"strings"
	"testing"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
)

func asModel(mm interface{}) Model {
	switch v := mm.(type) {
	case *Model:
		return *v
	case Model:
		return v
	}
	panic("unexpected model type")
}

func routeFieldCursor(t *testing.T, key string) int {
	t.Helper()
	for i := range gatewayFields {
		if gatewayFields[i].Key == key {
			return gatewayFieldRow(i)
		}
	}
	t.Fatalf("field %q not in registry", key)
	return 0
}

func openRouteEditor(t *testing.T, key string) (Model, *config.UserConfig) {
	t.Helper()
	active := seedGatewayRuleEnv(t)
	staging, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("load staging: %v", err)
	}
	m := newTestTUIModel(t, active, staging, tabGateway)
	m.cursor = routeFieldCursor(t, key)
	mm, _ := m.Update(keyMsg("enter"))
	m = asModel(mm)
	if !m.gwRuleMode || !m.gwRuleFixed {
		t.Fatalf("Enter on %s must open the fixed route editor (mode=%v fixed=%v)", key, m.gwRuleMode, m.gwRuleFixed)
	}
	return m, active
}

func submitLine(t *testing.T, m Model, key, line string) Model {
	t.Helper()
	mm, _ := m.Update(keyMsg(key))
	m = asModel(mm)
	m.textInput.SetValue(line)
	mm, _ = m.Update(keyMsg("enter"))
	return asModel(mm)
}

func TestLocalRouteEditorAddsManagedLine(t *testing.T) {
	m, active := openRouteEditor(t, "local_route")
	m = submitLine(t, m, "n", "local -> hk-relay tcp=direct udp=block")
	if m.gwRuleEdit {
		t.Fatalf("save failed: %q", m.gwRuleValidationError)
	}
	text := stagingConfText(t)
	rl := gatewayconf.ListRouteLines(text)
	if len(rl) != 1 || !rl[0].Managed || rl[0].Text != "local -> hk-relay tcp=direct udp=block" {
		t.Fatalf("local line must be written inside the block: %+v\n%s", rl, text)
	}
	for _, want := range []string{"# hand-written comment must survive rule edits", "device tv -> hk-relay", "def zone lan eth1"} {
		if !strings.Contains(text, want) {
			t.Errorf("lost %q:\n%s", want, text)
		}
	}
	if m.staging.Gateway.LocalRelay != "hk-relay" || m.staging.Gateway.LocalTCPRelay != "direct" {
		t.Errorf("staging not reloaded: %+v", m.staging.Gateway)
	}
	if !HasGatewayStagedChanges(active, m.staging) {
		t.Error("local route edit must count as a staged change")
	}
	// a second local line is refused, editing replaces in place
	mc := m
	if _, cmd := mc.Update(keyMsg("n")); cmd == nil || mc.gwRuleEdit {
		t.Error("n must refuse when a local rule already exists")
	}
	m = submitLine(t, m, "enter", "local -> direct")
	if m.gwRuleValidationError != "" {
		t.Fatalf("edit rejected: %s", m.gwRuleValidationError)
	}
	text = stagingConfText(t)
	if strings.Count(text, "local ->") != 1 || !strings.Contains(text, "local -> direct") {
		t.Fatalf("edit must replace in place:\n%s", text)
	}
}

func TestZoneRouteEditorAddEditDelete(t *testing.T) {
	m, _ := openRouteEditor(t, "zone_routes")
	m = submitLine(t, m, "n", "zone lan -> hk-relay")
	if m.gwRuleEdit {
		t.Fatalf("save failed: %q", m.gwRuleValidationError)
	}
	if got := m.staging.Gateway.ZoneDefaultRelays["eth1"]; got != "hk-relay" {
		t.Fatalf("zone default not compiled: %+v", m.staging.Gateway.ZoneDefaultRelays)
	}
	if rl := gatewayconf.ListRouteLines(stagingConfText(t)); len(rl) != 1 || !rl[0].Managed {
		t.Fatalf("zone line must be managed: %+v", rl)
	}
	if st := routeRowStatus("zone_routes", m.gwSnapshot); st != "READY" {
		t.Errorf("status = %q", st)
	}
	mm, _ := m.Update(keyMsg("x"))
	m = asModel(mm)
	if strings.Contains(stagingConfText(t), "zone lan ->") {
		t.Fatalf("delete must remove the managed line:\n%s", stagingConfText(t))
	}
	if len(m.staging.Gateway.ZoneDefaultRelays) != 0 {
		t.Errorf("staging not reloaded after delete: %+v", m.staging.Gateway.ZoneDefaultRelays)
	}
}

func TestRouteEditorRejectsInvalidWithoutWriting(t *testing.T) {
	m, _ := openRouteEditor(t, "local_route")
	before := readStagingGatewayConf()
	for _, bad := range []string{"local -> no-such-relay", "local -> disabled-relay", "zone lan -> hk-relay", "mac 52:54:00:83:00:11 -> hk-relay", "local ->"} {
		m2 := submitLine(t, m, "n", bad)
		if !m2.gwRuleEdit || m2.gwRuleValidationError == "" {
			t.Errorf("%q must stay open with an error", bad)
		}
		if after := readStagingGatewayConf(); after != before {
			t.Fatalf("%q modified the file:\n%s", bad, after)
		}
	}
	m, _ = openRouteEditor(t, "zone_routes")
	if m2 := submitLine(t, m, "n", "zone nosuchzone -> hk-relay"); !m2.gwRuleEdit || m2.gwRuleValidationError == "" {
		t.Errorf("unknown zone must be rejected")
	}
}

func TestRouteEditorHandWrittenIsReadOnlyButViewable(t *testing.T) {
	active := seedGatewayRuleEnv(t)
	dir := os.Getenv("XRAY_PROXYA_CONFIG_DIR")
	path := dir + "/gateway.conf"
	data, _ := os.ReadFile(path)
	hand := "local -> hk-relay\nzone lan -> direct\n" + string(data)
	if err := os.WriteFile(path, []byte(hand), 0600); err != nil {
		t.Fatal(err)
	}
	staging, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatal(err)
	}
	m := newTestTUIModel(t, active, staging, tabGateway)
	if st := routeRowStatus("local_route", m.gwSnapshot); st != "READ-ONLY" {
		t.Errorf("status = %q, want READ-ONLY", st)
	}
	m.cursor = routeFieldCursor(t, "local_route")
	mm, _ := m.Update(keyMsg("enter"))
	m = asModel(mm)
	if lines := m.gwRuleDisplayLines(); len(lines) != 1 || !strings.Contains(lines[0], "read-only") {
		t.Fatalf("list must show the line flagged read-only: %v", lines)
	}
	before := readStagingGatewayConf()
	for _, k := range []string{"enter", "x", "n"} {
		mm, _ = m.Update(keyMsg(k))
		m = asModel(mm)
		if m.gwRuleEdit {
			t.Fatalf("key %q must not open the editor for a hand-written line", k)
		}
	}
	if !strings.Contains(m.overrideMsg, "local -> hk-relay") {
		t.Errorf("viewing must show the full line, override=%q", m.overrideMsg)
	}
	if readStagingGatewayConf() != before {
		t.Fatal("read-only line must never be modified")
	}
	// zone: hand-written subject is refused even through the API
	if err := persistGatewayRouteUpsert(&m, gwRuleZone, "", "zone lan -> block"); err == nil {
		t.Fatal("zone lan hand-written must be refused")
	}
}

func TestZoneRouteTargetEditIsStaged(t *testing.T) {
	m, active := openRouteEditor(t, "zone_routes")
	m = submitLine(t, m, "n", "zone lan -> hk-relay")
	active2, _ := config.LoadConfigEx(true)
	_ = active2
	f := &gatewayFields[routeFieldCursor(t, "zone_routes")-1]
	before := f.Get(&m.staging.Gateway)
	m = submitLine(t, m, "enter", "zone lan -> hk-relay fallback=direct")
	if m.gwRuleValidationError != "" {
		t.Fatalf("edit rejected: %s", m.gwRuleValidationError)
	}
	if after := f.Get(&m.staging.Gateway); after == before {
		t.Fatalf("target/fallback edits must change the staged-diff value: %q", after)
	}
	if !gatewayFieldStaged(f, &active.Gateway, &m.staging.Gateway) {
		t.Error("zone route row must be flagged staged")
	}
}
