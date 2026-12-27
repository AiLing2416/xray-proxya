package gatewayconf

import (
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func TestSyncAutoConfigPreservesOutsideKeysAndIsIdempotent(t *testing.T) {
	base := "# hand written\ndef zone wan eth0\nset dns_mode intercept\nset relay old-relay\nlocal -> direct\n"
	gw := &config.GatewayConfig{State: "proxy", Mode: "tproxy", DNSMode: "local", RelayAlias: "hk-relay", LocalEnabled: true}

	out1 := SyncAutoConfig(base, gw)
	if !strings.Contains(out1, "# >>> AUTO-CONFIG") || !strings.Contains(out1, "set state proxy") || !strings.Contains(out1, "set local true") {
		t.Fatalf("minimal AUTO-CONFIG block missing newly set keys:\n%s", out1)
	}
	// Existing outside user set lines MUST NEVER be kidnapped, deleted, or duplicated inside AUTO-CONFIG.
	for _, keep := range []string{"# hand written", "def zone wan eth0", "set dns_mode intercept", "set relay old-relay", "local -> direct"} {
		if !strings.Contains(out1, keep) {
			t.Fatalf("user content %q lost:\n%s", keep, out1)
		}
	}
	if strings.Contains(out1, "set dns_mode local") || strings.Contains(out1, "set relay hk-relay") {
		t.Fatalf("SyncAutoConfig must not emit keys inside AUTO-CONFIG that already exist outside:\n%s", out1)
	}
	out2 := SyncAutoConfig(out1, gw)
	if out1 != out2 {
		t.Fatalf("sync not idempotent:\nfirst:\n%s\nsecond:\n%s", out1, out2)
	}
	if c := DetectConflicts(out1); len(c) != 0 {
		t.Fatalf("outside-only keys must not be reported as conflicts: %v\n%s", c, out1)
	}
	ro := ReadOnlySetKeys(out1)
	if !ro["dns_mode"] || !ro["relay"] || ro["state"] || ro["local"] {
		t.Fatalf("unexpected ReadOnlySetKeys: %v", ro)
	}
	if _, err := compileText(out1); err != nil {
		t.Fatalf("output must compile cleanly without duplicates: %v\n%s", err, out1)
	}
}

func TestDetectConflictsOnlyWhenInBothInsideAndOutside(t *testing.T) {
	// 1. Key ONLY outside AUTO-CONFIG is user-owned READ ONLY (NOT a conflict).
	withBlock := SyncAutoConfig("def zone wan eth0\n", &config.GatewayConfig{State: "proxy", Mode: "tproxy"})
	outsideOnly := withBlock + "\nset relay manual-relay\n"
	if c := DetectConflicts(outsideOnly); len(c) != 0 {
		t.Fatalf("outside-only set relay must NOT be a conflict, got %v\n%s", c, outsideOnly)
	}
	if !ReadOnlySetKeys(outsideOnly)["relay"] {
		t.Fatalf("expected relay to be reported as read-only:\n%s", outsideOnly)
	}

	// 2. Key defined BOTH inside AND outside AUTO-CONFIG IS a conflict.
	withRelay := SyncAutoConfig("def zone wan eth0\n", &config.GatewayConfig{State: "proxy", Mode: "tproxy", RelayAlias: "hk-relay"})
	conflicted := withRelay + "\nset relay manual-relay\n"
	conflicts := DetectConflicts(conflicted)
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "set relay") {
		t.Fatalf("expected one relay conflict when defined both inside and outside, got %v\n%s", conflicts, conflicted)
	}
	if ReadOnlySetKeys(conflicted)["relay"] {
		t.Fatalf("conflicted key should not be classified as mere read-only")
	}

	// 3. Before any AUTO-CONFIG block: no conflicts, outside key is read-only.
	if c := DetectConflicts("set relay manual-relay\n"); len(c) != 0 {
		t.Fatalf("pre-block file should report no conflicts, got %v", c)
	}
	if !ReadOnlySetKeys("set relay manual-relay\n")["relay"] {
		t.Fatalf("pre-block outside set key should be reported as read-only")
	}

	// 4. SyncAutoConfig skips outside key so it never emits a duplicate inside AUTO-CONFIG.
	synced := SyncAutoConfig(outsideOnly, &config.GatewayConfig{State: "proxy", Mode: "tproxy", RelayAlias: "hk-relay"})
	if !strings.Contains(synced, "set relay manual-relay") || strings.Contains(synced, "set relay hk-relay") {
		t.Fatalf("SyncAutoConfig must preserve outside line and refuse to duplicate inside block:\n%s", synced)
	}
}

func TestOutsideReadOnlyAndUpsertAutoConfigSet(t *testing.T) {
	base := "def zone wan eth0\ndef zone lan br-lan\nset nat_disabled true\nset wan_interface eth0\n"

	outside := OutsideSetKeys(base)
	if outside["nat"] != 3 || outside["wan"] != 4 {
		t.Fatalf("OutsideSetKeys alias canonicalization mismatch: %v", outside)
	}
	ro := ReadOnlySetKeys(base)
	if !ro["nat"] || !ro["wan"] || ro["quic"] {
		t.Fatalf("ReadOnlySetKeys mismatch: %v", ro)
	}

	// Refuses writing a key that already exists outside (via canonical or alias name).
	if _, err := UpsertAutoConfigSet(base, "nat", "true"); err == nil {
		t.Fatal("expected UpsertAutoConfigSet to refuse outside nat_disabled key")
	}
	if _, err := UpsertAutoConfigSet(base, "nat_disabled", "false"); err == nil {
		t.Fatal("expected UpsertAutoConfigSet to refuse outside nat_disabled alias")
	}

	// Writing an unset key appends a minimal AUTO-CONFIG block containing ONLY that key.
	out1, err := UpsertAutoConfigSet(base, "quic", "block")
	if err != nil {
		t.Fatalf("UpsertAutoConfigSet(quic) failed: %v", err)
	}
	if !strings.Contains(out1, "set nat_disabled true") || !strings.Contains(out1, "set wan_interface eth0") {
		t.Fatalf("outside user lines must stay untouched:\n%s", out1)
	}
	in1 := InsideSetKeys(out1)
	if len(in1) != 1 || in1["quic"] == 0 {
		t.Fatalf("expected minimal block with ONLY quic, got inside=%v\n%s", in1, out1)
	}
	if c := DetectConflicts(out1); len(c) != 0 {
		t.Fatalf("expected zero conflicts after writing unset key, got %v\n%s", c, out1)
	}
	if gw, err := compileText(out1); err != nil || !gw.NATDisabled || gw.QUICPolicy != "block" {
		t.Fatalf("compiled result mismatch: err=%v gw=%+v\n%s", err, gw, out1)
	}

	// Updating inside key replaces in place; deleting clears only inside block.
	out2, err := UpsertAutoConfigSet(out1, "quic", "tcp")
	if err != nil {
		t.Fatalf("UpsertAutoConfigSet update failed: %v", err)
	}
	if !strings.Contains(out2, "set quic tcp") || strings.Contains(out2, "set quic block") {
		t.Fatalf("expected in-place update inside block:\n%s", out2)
	}
	out3, err := UpsertAutoConfigSet(out2, "quic", "")
	if err != nil {
		t.Fatalf("UpsertAutoConfigSet delete failed: %v", err)
	}
	if strings.Contains(out3, "set quic") || !strings.Contains(out3, "set nat_disabled true") {
		t.Fatalf("expected only inside quic removed and outside preserved:\n%s", out3)
	}
}

func TestManagedSetValuesSkipsDefaults(t *testing.T) {
	vals := ManagedSetValues(&config.GatewayConfig{Mode: "tproxy", LocalEnabled: true})
	m := map[string]string{}
	for _, kv := range vals {
		m[kv[0]] = kv[1]
	}
	if m["mode"] != "tproxy" || m["local"] != "true" || m["lan"] != "false" {
		t.Fatalf("unexpected managed values: %v", m)
	}
	for _, absent := range []string{"tun", "fail_open", "nat", "dns_mode", "relay", "tproxy_port"} {
		if _, ok := m[absent]; ok {
			t.Fatalf("default key %q should be omitted, got %v", absent, m)
		}
	}
}
