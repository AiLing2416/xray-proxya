package gatewayconf

import (
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

const routeFixture = `def zone lan eth1
def zone guest eth2
local -> direct
# >>> AUTO-CONFIG (managed)
set state proxy
zone lan -> hk
# <<< AUTO-CONFIG
`

func TestListRouteLinesOwnership(t *testing.T) {
	got := ListRouteLines(routeFixture)
	if len(got) != 2 {
		t.Fatalf("want 2 route lines, got %+v", got)
	}
	if got[0].Kind != RouteLocal || got[0].Managed {
		t.Errorf("local outside block must be hand-written: %+v", got[0])
	}
	if got[1].Kind != RouteZone || got[1].Zone != "lan" || !got[1].Managed {
		t.Errorf("zone lan in block must be managed: %+v", got[1])
	}
}

func TestUpsertManagedRouteRefusesHandWritten(t *testing.T) {
	if _, err := UpsertManagedRoute(routeFixture, &config.GatewayConfig{}, RouteLocal, "local -> direct", "local -> block"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("want read-only error, got %v", err)
	}
	if _, err := DeleteManagedRoute(routeFixture, RouteLocal, ""); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("want read-only delete error, got %v", err)
	}
}

func TestUpsertManagedRouteInBlockReplaceAndAdd(t *testing.T) {
	out, err := UpsertManagedRoute(routeFixture, &config.GatewayConfig{}, RouteZone, "zone lan -> hk", "zone lan -> direct")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "zone lan -> hk") || strings.Count(out, "zone lan -> direct") != 1 {
		t.Fatalf("zone lan must be replaced in place:\n%s", out)
	}
	if !strings.Contains(out, "local -> direct\n# >>> AUTO-CONFIG") {
		t.Fatalf("hand-written line must stay outside untouched:\n%s", out)
	}
	out, err = UpsertManagedRoute(out, &config.GatewayConfig{}, RouteZone, "", "zone guest -> block")
	if err != nil {
		t.Fatal(err)
	}
	b, e := autoConfigSpan(splitLines(out))
	inBlock := strings.Join(splitLines(out)[b:e+1], "\n")
	if !strings.Contains(inBlock, "zone guest -> block") || !strings.Contains(inBlock, "zone lan -> direct") {
		t.Fatalf("both zone lines must be inside block:\n%s", out)
	}
	// rename: old zone line replaced by the new subject
	out, err = UpsertManagedRoute(out, &config.GatewayConfig{}, RouteZone, "zone guest -> block", "zone iot -> block")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "zone guest ->") || !strings.Contains(out, "zone iot -> block") {
		t.Fatalf("rename must swap subjects:\n%s", out)
	}
}

func TestUpsertManagedRouteAdoptsMissingBlock(t *testing.T) {
	src := "def zone lan eth1\nset state proxy\n"
	out, err := UpsertManagedRoute(src, &config.GatewayConfig{State: "proxy"}, RouteLocal, "", "local -> direct")
	if err != nil {
		t.Fatal(err)
	}
	if !HasAutoConfig(out) {
		t.Fatalf("block must be created:\n%s", out)
	}
	rl := ListRouteLines(out)
	if len(rl) != 1 || !rl[0].Managed {
		t.Fatalf("new local line must be managed: %+v", rl)
	}
}

func TestUpsertManagedRouteRejectsBadInput(t *testing.T) {
	for _, bad := range []string{"", "set state proxy", "mac 52:54:00:83:00:11 -> direct", "zone lan -> a\nzone x -> b"} {
		if _, err := UpsertManagedRoute(routeFixture, nil, RouteZone, "", bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	if _, err := UpsertManagedRoute(routeFixture, nil, RouteZone, "", "local -> direct"); err == nil {
		t.Error("kind mismatch must fail")
	}
}

func TestSyncAutoConfigPreservesManagedRoutes(t *testing.T) {
	out := SyncAutoConfig(routeFixture, &config.GatewayConfig{State: "proxy"})
	rl := ListRouteLines(out)
	if len(rl) != 2 || !rl[1].Managed || rl[1].Text != "zone lan -> hk" {
		t.Fatalf("managed route must survive sync, hand-written must not be duplicated: %+v\n%s", rl, out)
	}
	if again := SyncAutoConfig(out, &config.GatewayConfig{State: "proxy"}); again != out {
		t.Fatalf("sync must be idempotent:\n%s\n---\n%s", out, again)
	}
}

func TestDeleteManagedRoute(t *testing.T) {
	out, err := DeleteManagedRoute(routeFixture, RouteZone, "lan")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "zone lan ->") || !strings.Contains(out, "local -> direct") {
		t.Fatalf("only the managed zone line must go:\n%s", out)
	}
}

func TestDanglingBlockAndAltArrows(t *testing.T) {
	dangling := "# >>> AUTO-CONFIG (managed)\nset state proxy\nlocal -> direct"
	out, err := UpsertManagedRoute(dangling, nil, RouteLocal, "local -> direct", "local -> direct tcp=direct")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "local ->") != 1 || !strings.Contains(out, "tcp=direct") {
		t.Fatalf("dangling block must not duplicate:\n%s", out)
	}
	if s := SyncAutoConfig(dangling, &config.GatewayConfig{State: "proxy"}); strings.Count(s, "local -> direct") != 1 {
		t.Fatalf("sync must keep the last route line:\n%s", s)
	}
	for _, hand := range []string{"local => direct\n", "zone lan --to direct\n"} {
		src := hand + "# >>> AUTO-CONFIG\n# <<< AUTO-CONFIG\n"
		k, z, ok := RouteSubject(strings.TrimSpace(hand))
		if !ok {
			t.Fatalf("%q must be recognised", hand)
		}
		line := "local -> block"
		want := RouteLocal
		if k == RouteZone {
			line, want = "zone "+z+" -> block", RouteZone
		}
		if _, err := UpsertManagedRoute(src, nil, want, "", line); err == nil {
			t.Errorf("hand-written %q must make the subject read-only", hand)
		}
	}
	if got := RouteRHS("local => direct tcp=x"); got != "direct tcp=x" {
		t.Errorf("RouteRHS = %q", got)
	}
}
