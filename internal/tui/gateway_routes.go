package tui

import (
	"fmt"
	"strings"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
)

// Local/zone route editor (LOCAL ROUTING group). It reuses the in-bar rule
// editor in single-collection ("fixed") mode. Ownership is positional: lines
// inside the AUTO-CONFIG block are editable; hand-written lines outside the
// block are shown (view via Enter) but read-only. See gatewayconf/routes.go.

func routeKindForKey(key string) gwRuleKind {
	if key == "local_route" {
		return gwRuleLocal
	}
	return gwRuleZone
}

func (k gwRuleKind) newPrefill() string {
	switch k {
	case gwRuleLocal:
		return "local -> "
	case gwRuleZone:
		return "zone "
	}
	return ""
}

func (k gwRuleKind) routeKind() gatewayconf.RouteKind {
	if k == gwRuleLocal {
		return gatewayconf.RouteLocal
	}
	return gatewayconf.RouteZone
}

// routeLinesFor returns the route lines of one kind from the staging file.
func routeLinesFor(kind gwRuleKind) []gatewayconf.RouteLine {
	var out []gatewayconf.RouteLine
	for _, r := range gatewayconf.ListRouteLines(readStagingGatewayConf()) {
		if r.Kind == kind.routeKind() {
			out = append(out, r)
		}
	}
	return out
}

// gwRuleLineTexts returns the plain editable lines of the current collection.
func (m *Model) gwRuleLineTexts() []string {
	if m.gwRuleKind == gwRuleLocal || m.gwRuleKind == gwRuleZone {
		var out []string
		for _, r := range routeLinesFor(m.gwRuleKind) {
			out = append(out, r.Text)
		}
		return out
	}
	if m.staging == nil {
		return nil
	}
	return gwRuleLines(&m.staging.Gateway, m.gwRuleKind)
}

// gwRuleDisplayLines is gwRuleLineTexts plus ownership markers for the list.
func (m *Model) gwRuleDisplayLines() []string {
	if m.gwRuleKind != gwRuleLocal && m.gwRuleKind != gwRuleZone {
		return m.gwRuleLineTexts()
	}
	var out []string
	for _, r := range routeLinesFor(m.gwRuleKind) {
		if r.Managed {
			out = append(out, r.Text)
		} else {
			out = append(out, r.Text+"  [read-only: hand-written]")
		}
	}
	return out
}

// gwRuleSelectedReadOnly reports whether the selected route line lives
// outside the AUTO-CONFIG block.
func (m *Model) gwRuleSelectedReadOnly() bool {
	if m.gwRuleKind != gwRuleLocal && m.gwRuleKind != gwRuleZone {
		return false
	}
	lines := routeLinesFor(m.gwRuleKind)
	if m.gwRuleIdx < 0 || m.gwRuleIdx >= len(lines) {
		return false
	}
	return !lines[m.gwRuleIdx].Managed
}

func (m *Model) enterGatewayRoutes(key string) {
	if m.staging == nil {
		return
	}
	m.gwRuleMode = true
	m.gwRuleFixed = true
	m.gwRuleEdit = false
	m.gwRuleValidationError = ""
	m.gwRuleKind = routeKindForKey(key)
	m.gwRuleIdx = 0
	m.gwRulesClamp()
	m.overrideMsg = ""
	m.infoSelectMode = false
}

func persistGatewayRouteUpsert(m *Model, kind gwRuleKind, oldLine, newLine string) error {
	content := readStagingGatewayConf()
	updated, err := gatewayconf.UpsertManagedRoute(content, &m.staging.Gateway, kind.routeKind(), oldLine, newLine)
	if err != nil {
		return err
	}
	if err := gatewayconf.ValidateRouteContent(updated, m.staging); err != nil {
		return err
	}
	if err := gatewayconf.ModifyGatewayConf(func(string) string { return updated }); err != nil {
		return err
	}
	return reloadStagingGateway(m)
}

func persistGatewayRouteDelete(m *Model, kind gwRuleKind, line string) error {
	k, zone, ok := gatewayconf.RouteSubject(line)
	if !ok || k != kind.routeKind() {
		return fmt.Errorf("not a %s rule line", kind.label())
	}
	updated, err := gatewayconf.DeleteManagedRoute(readStagingGatewayConf(), k, zone)
	if err != nil {
		return err
	}
	if err := gatewayconf.ValidateRouteContent(updated, m.staging); err != nil {
		return err
	}
	if err := gatewayconf.ModifyGatewayConf(func(string) string { return updated }); err != nil {
		return err
	}
	return reloadStagingGateway(m)
}

// --- row presentation (value / status / detail) ---

func routeRowSummary(key string) string {
	lines := routeLinesFor(routeKindForKey(key))
	if len(lines) == 0 {
		return ""
	}
	if routeKindForKey(key) == gwRuleLocal {
		return routeRHS(lines[0].Text)
	}
	var names []string
	for _, r := range lines {
		names = append(names, r.Zone)
	}
	return strings.Join(names, ", ")
}

func routeRHS(line string) string { return gatewayconf.RouteRHS(line) }

func routeRowStatus(key string) string {
	lines := routeLinesFor(routeKindForKey(key))
	if len(lines) == 0 {
		return "DEFAULT"
	}
	for _, r := range lines {
		if !r.Managed {
			return "READ-ONLY"
		}
	}
	return "READY"
}

func routeRowDetail(key string) string {
	var b strings.Builder
	lines := routeLinesFor(routeKindForKey(key))
	if len(lines) == 0 {
		b.WriteString("Rules:       (none; traffic follows the default relay)\n")
	}
	for _, r := range lines {
		tag := "managed"
		if !r.Managed {
			tag = "hand-written, read-only"
		}
		b.WriteString(fmt.Sprintf("  %s   [%s]\n", r.Text, tag))
	}
	b.WriteString("Manage:      Press Enter to view/edit (lines inside AUTO-CONFIG are editable; hand-written lines are view-only)\n")
	return b.String()
}

func gatewayRoutesDiffer(a, b *config.GatewayConfig) bool {
	if a.LocalRelay != b.LocalRelay || a.LocalTCPRelay != b.LocalTCPRelay ||
		a.LocalUDPRelay != b.LocalUDPRelay || a.LocalQUICPolicy != b.LocalQUICPolicy ||
		a.LocalFallback != b.LocalFallback {
		return true
	}
	return !mapsEqual(a.ZoneDefaultRelays, b.ZoneDefaultRelays) ||
		!mapsEqual(a.ZoneDefaultTCPRelays, b.ZoneDefaultTCPRelays) ||
		!mapsEqual(a.ZoneDefaultUDPRelays, b.ZoneDefaultUDPRelays) ||
		!mapsEqual(a.ZoneDefaultQUICPolicies, b.ZoneDefaultQUICPolicies) ||
		!mapsEqual(a.ZoneDefaultFallbacks, b.ZoneDefaultFallbacks)
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}
