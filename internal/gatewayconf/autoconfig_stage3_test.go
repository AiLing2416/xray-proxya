package gatewayconf

import (
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

// Stage 3: CLI writers (UpdateSet/DeleteSet) must land managed keys inside
// the AUTO-CONFIG block once the file has adopted it, never outside; files
// without a block keep legacy behaviour.

func TestUpdateSetManagedKeyWritesInsideBlock(t *testing.T) {
	content := "# hand written\n" +
		"def zone wan eth0\n" +
		"local -> direct\n" +
		"\n" +
		"# >>> AUTO-CONFIG (managed by xray-proxya: set lines in this block are rewritten by CLI/TUI)\n" +
		"set state proxy\n" +
		"set relay old-relay\n" +
		"# <<< AUTO-CONFIG\n"

	// In-place update of an existing managed key stays inside the block.
	out := UpdateSet(content, "relay", "hk-relay")
	if !strings.Contains(out, "set relay hk-relay") {
		t.Fatalf("relay not updated:\n%s", out)
	}
	if strings.Contains(out, "set relay old-relay") {
		t.Fatalf("old relay line should be replaced in place:\n%s", out)
	}
	if c := DetectConflicts(out); len(c) != 0 {
		t.Fatalf("update created a conflict: %v\n%s", c, out)
	}

	// New managed key is appended just before the end marker.
	out = UpdateSet(out, "dns_mode", "local")
	begin, end := autoConfigSpan(splitLines(out))
	if begin < 0 {
		t.Fatalf("block lost:\n%s", out)
	}
	lines := splitLines(out)
	inside := strings.Join(lines[begin:end+1], "\n")
	if !strings.Contains(inside, "set dns_mode local") {
		t.Fatalf("new key not inside block:\n%s", out)
	}
	if lines[end-1] != "set dns_mode local" {
		t.Fatalf("new key should sit right before end marker, lines=%q", lines[end-1])
	}
	if c := DetectConflicts(out); len(c) != 0 {
		t.Fatalf("append created a conflict: %v", c)
	}

	// Outside hand-written content is untouched.
	for _, keep := range []string{"# hand written", "def zone wan eth0", "local -> direct"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("user content %q lost:\n%s", keep, out)
		}
	}
}

func TestDeleteSetManagedKeyOnlyInsideBlock(t *testing.T) {
	content := SyncAutoConfig("def zone wan eth0\n", &config.GatewayConfig{State: "proxy", Mode: "tproxy", RelayAlias: "hk-relay"})
	conflicted := content + "\nset relay manual-relay\n" // both inside & outside -> conflict

	if c := DetectConflicts(conflicted); len(c) != 1 {
		t.Fatalf("expected 1 conflict when relay is both inside and outside, got %v", c)
	}

	out := DeleteSet(conflicted, "relay")
	if strings.Contains(out, "set relay hk-relay") {
		t.Fatalf("block-internal relay line should be deleted:\n%s", out)
	}
	if !strings.Contains(out, "set relay manual-relay") {
		t.Fatalf("outside line must be preserved verbatim:\n%s", out)
	}
	// Once removed from inside AUTO-CONFIG, the outside line is user-owned READ ONLY (no conflict).
	if c := DetectConflicts(out); len(c) != 0 {
		t.Fatalf("expected zero conflicts once inside duplicate is deleted, got %v", c)
	}
	if !ReadOnlySetKeys(out)["relay"] {
		t.Fatalf("expected outside relay to be read-only:\n%s", out)
	}
	// UpdateSet must skip/refuse emitting a key inside AUTO-CONFIG if it already exists outside.
	if afterSkip := UpdateSet(out, "relay", "hk-relay"); afterSkip != out {
		t.Fatalf("UpdateSet must not duplicate outside key inside AUTO-CONFIG:\n%s", afterSkip)
	}
	// Unmanaged key outside AUTO-CONFIG is commented out (never deleted).
	out2 := DeleteSet("set wan eth0\nset state proxy\n", "wan")
	if !strings.Contains(out2, "# set wan eth0") {
		t.Fatalf("unmanaged wan line outside AUTO-CONFIG should be commented out:\n%s", out2)
	}
	if ast, err := Parse(out2); err != nil || len(ast.Sets) != 1 || ast.Sets[0].Key != "state" {
		t.Fatalf("expected commented-out wan line to be inactive on parse, err=%v sets=%+v", err, ast)
	}
}

func TestUpdateSetUnadoptedFileKeepsLegacyBehaviour(t *testing.T) {
	// No block: first match updated in place, missing key appended at EOF.
	out := UpdateSet("set relay old-relay\nlocal -> direct\n", "relay", "hk-relay")
	if !strings.Contains(out, "set relay hk-relay") || strings.Contains(out, "old-relay") {
		t.Fatalf("legacy in-place update broken:\n%s", out)
	}
	out = UpdateSet(out, "dns_mode", "local")
	if !strings.HasSuffix(strings.TrimSpace(out), "set dns_mode local") {
		t.Fatalf("legacy append should be at EOF:\n%s", out)
	}
	// And the relay update above must remain the first line (in place).
	if !strings.HasPrefix(out, "set relay hk-relay") {
		t.Fatalf("legacy in-place update moved the line:\n%s", out)
	}
	if HasAutoConfig(out) {
		t.Fatalf("legacy write must not adopt the block implicitly:\n%s", out)
	}
	// Unmanaged key in an adopted file still uses legacy append-at-EOF.
	adopted := SyncAutoConfig("def zone wan eth0\n", &config.GatewayConfig{State: "proxy", Mode: "tproxy"})
	out2 := UpdateSet(adopted, "wan", "eth1")
	if !strings.HasSuffix(strings.TrimSpace(out2), "set wan eth1") {
		t.Fatalf("unmanaged wan should append at EOF:\n%s", out2)
	}
}
