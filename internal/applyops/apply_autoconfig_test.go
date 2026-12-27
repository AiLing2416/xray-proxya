package applyops

import (
	"os"
	"strings"
	"testing"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
)

// Stage 3: AUTO-CONFIG conflicts must block ApplyPending itself (CLI and
// TUI paths), including --force and --dry-run, before anything is committed.

func seedGatewayApplyEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

	active := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State: "proxy", Mode: "tproxy",
			LocalEnabled: true, LANEnabled: true,
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "hk-relay", Enabled: true},
		},
	}
	if err := active.SaveEx(false); err != nil {
		t.Fatalf("save active: %v", err)
	}
	conf := `# stage3 test
def zone wan eth0
def zone lan eth1

# >>> AUTO-CONFIG (managed by xray-proxya: set lines in this block are rewritten by CLI/TUI)
set state proxy
set mode tproxy
set relay hk-relay
# <<< AUTO-CONFIG
`
	if err := os.WriteFile(config.GetGatewayConfPathEx(true), []byte(conf), 0600); err != nil {
		t.Fatalf("write staging conf: %v", err)
	}
}

func TestApplyPendingBlocksAutoConfigConflicts(t *testing.T) {
	seedGatewayApplyEnv(t)

	// Hand outside-block managed line into staging: the classic conflict.
	path := config.GetGatewayConfPathEx(true)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	conflicted := string(data) + "\nset relay manual-relay\n"
	if err := os.WriteFile(path, []byte(conflicted), 0600); err != nil {
		t.Fatal(err)
	}
	if c := gatewayconf.DetectConflicts(conflicted); len(c) != 1 {
		t.Fatalf("seed should have exactly one conflict, got %v", c)
	}

	for name, opts := range map[string]Options{
		"plain":  {},
		"force":  {Force: true},
		"dryrun": {DryRun: true},
	} {
		_, err := ApplyPending(opts)
		if err == nil {
			t.Fatalf("%s: expected conflict block, got nil error", name)
		}
		msg := err.Error()
		for _, want := range []string{"AUTO-CONFIG conflicts", path, "line ", "set relay", "Move the line into the AUTO-CONFIG block or delete it"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("%s: error missing %q:\n%s", name, want, msg)
			}
		}
	}
	// Nothing committed: staging file untouched, active file absent/unchanged.
	after, _ := os.ReadFile(path)
	if string(after) != conflicted {
		t.Fatal("blocked apply must not rewrite staging gateway.conf")
	}
	if _, statErr := os.Stat(config.GetGatewayConfPathEx(false)); statErr == nil {
		t.Log("active gateway.conf exists (pre-existing); staging must remain pending")
	}
	if !config.StagingExists() && !config.GatewayConfStaged() {
		t.Fatal("blocked apply must leave staging pending")
	}
}

func TestApplyPendingCleanBlockApplies(t *testing.T) {
	seedGatewayApplyEnv(t)
	// No outside lines: dry-run preview succeeds (no commit).
	lines, err := ApplyPending(Options{DryRun: true})
	if err != nil {
		t.Fatalf("clean block dry-run should pass: %v", err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "DRY-RUN") {
		t.Fatalf("expected dry-run preview, got: %v", lines)
	}
}

func TestApplyPendingAllowsOutsideOnlyReadOnlySetKeys(t *testing.T) {
	seedGatewayApplyEnv(t)

	// Hand-written `set nat false` OUTSIDE AUTO-CONFIG while `set quic block`
	// is written INSIDE AUTO-CONFIG: outside-only keys are user-owned READ ONLY
	// and MUST NOT block apply.
	conf := `# hand-written gateway.conf
def zone wan eth0
def zone lan eth1
set state proxy
set nat false

# >>> AUTO-CONFIG (managed by xray-proxya: set lines in this block are rewritten by CLI/TUI)
set quic block
# <<< AUTO-CONFIG
`
	if err := os.WriteFile(config.GetGatewayConfPathEx(true), []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	if c := gatewayconf.DetectConflicts(conf); len(c) != 0 {
		t.Fatalf("outside-only keys must not conflict, got %v", c)
	}
	lines, err := ApplyPending(Options{DryRun: true})
	if err != nil {
		t.Fatalf("apply with outside-only READ ONLY keys should succeed, got error: %v", err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "DRY-RUN") {
		t.Fatalf("expected dry-run preview, got: %v", lines)
	}

	// Defining an alias BOTH inside and outside AUTO-CONFIG (nat + nat_disabled) MUST still block apply.
	conflicted := conf + "\nset quic_policy tcp\n"
	if err := os.WriteFile(config.GetGatewayConfPathEx(true), []byte(conflicted), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyPending(Options{DryRun: true}); err == nil || !strings.Contains(err.Error(), "AUTO-CONFIG conflicts") {
		t.Fatalf("expected conflict block for quic + quic_policy across AUTO-CONFIG boundary, got: %v", err)
	}
}
