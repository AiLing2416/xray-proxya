package gatewayconf

import (
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func TestSyncAutoConfigAdoptsAndIsIdempotent(t *testing.T) {
	base := "# hand written\ndef zone wan eth0\nset dns_mode intercept\nset relay old-relay\nlocal -> direct\n"
	gw := &config.GatewayConfig{State: "proxy", Mode: "tproxy", DNSMode: "local", RelayAlias: "hk-relay", LocalEnabled: true}

	out1 := SyncAutoConfig(base, gw)
	if !strings.Contains(out1, "# >>> AUTO-CONFIG") || !strings.Contains(out1, "set dns_mode local") || !strings.Contains(out1, "set relay hk-relay") {
		t.Fatalf("adopted block missing expected lines:\n%s", out1)
	}
	if strings.Contains(out1, "set dns_mode intercept") || strings.Contains(out1, "set relay old-relay") {
		t.Fatalf("pre-adoption managed lines should move into block:\n%s", out1)
	}
	for _, keep := range []string{"# hand written", "def zone wan eth0", "local -> direct"} {
		if !strings.Contains(out1, keep) {
			t.Fatalf("user content %q lost:\n%s", keep, out1)
		}
	}
	out2 := SyncAutoConfig(out1, gw)
	if out1 != out2 {
		t.Fatalf("sync not idempotent:\nfirst:\n%s\nsecond:\n%s", out1, out2)
	}
	if c := DetectConflicts(out1); len(c) != 0 {
		t.Fatalf("unexpected conflicts after adoption: %v", c)
	}
}

func TestDetectConflictsOutsideBlock(t *testing.T) {
	withBlock := SyncAutoConfig("def zone wan eth0\n", &config.GatewayConfig{State: "proxy", Mode: "tproxy"})
	conflicted := withBlock + "\nset relay manual-relay\n"
	conflicts := DetectConflicts(conflicted)
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "set relay") {
		t.Fatalf("expected one relay conflict, got %v\n%s", conflicts, conflicted)
	}
	// Before adoption there is no second writer: no conflicts.
	if c := DetectConflicts("set relay manual-relay\n"); len(c) != 0 {
		t.Fatalf("pre-adoption file should report no conflicts, got %v", c)
	}
	// Sync preserves the outside line verbatim once adopted.
	synced := SyncAutoConfig(conflicted, &config.GatewayConfig{State: "proxy", Mode: "tproxy", RelayAlias: "hk-relay"})
	if !strings.Contains(synced, "set relay manual-relay") || !strings.Contains(synced, "set relay hk-relay") {
		t.Fatalf("outside line must be preserved verbatim:\n%s", synced)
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
