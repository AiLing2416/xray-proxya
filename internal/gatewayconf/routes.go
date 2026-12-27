package gatewayconf

import (
	"fmt"
	"strings"

	"xray-proxya/internal/config"
)

// Local/zone routing rules inside the AUTO-CONFIG block.
//
// `local -> ...` and `zone <name> -> ...` lines are normally hand-written,
// but the TUI may also own them. The ownership rule is positional:
//
//   - a line INSIDE the AUTO-CONFIG block is managed (TUI may edit/delete it,
//     SyncAutoConfig preserves it verbatim);
//   - a line OUTSIDE the block is hand-written and therefore read-only for
//     programs: edits/deletes of that subject are refused so that a single
//     subject never ends up defined twice.

// RouteKind identifies the subject of a managed route line.
type RouteKind string

const (
	RouteLocal RouteKind = "local"
	RouteZone  RouteKind = "zone"
)

// RouteLine is one `local -> ...` / `zone <name> -> ...` line found in a
// gateway.conf, with its ownership (inside or outside the AUTO-CONFIG block).
type RouteLine struct {
	Kind    RouteKind
	Zone    string // zone name for RouteZone, "" for RouteLocal
	Text    string // trimmed line text
	Managed bool   // true when inside the AUTO-CONFIG block
}

// Subject returns a stable identity string for the line's subject.
func (r RouteLine) Subject() string { return routeSubjectKey(r.Kind, r.Zone) }

func routeSubjectKey(kind RouteKind, zone string) string {
	if kind == RouteLocal {
		return "local"
	}
	return "zone " + strings.ToLower(zone)
}

// RouteSubject classifies a rule line as a local/zone route and returns its
// subject. Other lines (set/def/mac/ip/... or comments) report ok=false.
func RouteSubject(line string) (kind RouteKind, zone string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return "", "", false
	}
	idx, _ := routeArrow(t)
	if idx < 0 {
		return "", "", false
	}
	left := strings.Fields(t[:idx])
	switch {
	case len(left) == 1 && strings.EqualFold(left[0], "local"):
		return RouteLocal, "", true
	case len(left) == 2 && strings.EqualFold(left[0], "zone"):
		return RouteZone, left[1], true
	}
	return "", "", false
}

// routeArrow mirrors parseRule's arrow detection ("->", "=>", " --to ") and
// returns the arrow's start index and length (-1 when absent).
func routeArrow(line string) (int, int) {
	if i := strings.Index(line, "->"); i >= 0 {
		return i, 2
	}
	if i := strings.Index(line, "=>"); i >= 0 {
		return i, 2
	}
	if i := strings.Index(line, " --to "); i >= 0 {
		return i + 1, 5
	}
	return -1, 0
}

// RouteRHS returns the text after the arrow of a route line.
func RouteRHS(line string) string {
	if i, n := routeArrow(line); i >= 0 {
		return strings.TrimSpace(line[i+n:])
	}
	return strings.TrimSpace(line)
}

// closeDanglingBlock appends the end marker when a begin marker has none, so
// every block edit sees a well-formed [begin,end] span.
func closeDanglingBlock(content string) string {
	lines := splitLines(content)
	begin := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if begin < 0 && strings.HasPrefix(t, AutoConfigBegin) {
			begin = i
			continue
		}
		if begin >= 0 && strings.HasPrefix(t, AutoConfigEnd) {
			return content
		}
	}
	if begin < 0 {
		return content
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return joinLines(append(lines, AutoConfigEnd))
}

// ListRouteLines returns every local/zone route line in file order.
func ListRouteLines(content string) []RouteLine {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	var out []RouteLine
	for i, line := range lines {
		kind, zone, ok := RouteSubject(line)
		if !ok {
			continue
		}
		out = append(out, RouteLine{
			Kind:    kind,
			Zone:    zone,
			Text:    strings.TrimSpace(line),
			Managed: begin >= 0 && i > begin && i <= end,
		})
	}
	return out
}

// HandWrittenRouteSubjects reports which route subjects have a line outside
// the AUTO-CONFIG block (those must not be re-emitted or edited by programs).
func HandWrittenRouteSubjects(content string) map[string]bool {
	out := map[string]bool{}
	for _, r := range ListRouteLines(content) {
		if !r.Managed {
			out[r.Subject()] = true
		}
	}
	return out
}

func readOnlyRouteErr(kind RouteKind, zone string) error {
	name := "local"
	if kind == RouteZone {
		name = "zone " + zone
	}
	return fmt.Errorf("%q rule is hand-written outside the AUTO-CONFIG block and read-only here; edit gateway.conf (or move it into the block) instead", name)
}

// UpsertManagedRoute writes newLine into the AUTO-CONFIG block, replacing the
// managed line of the same subject (and oldLine's subject when it differs,
// e.g. a renamed zone). A subject that has a hand-written line outside the
// block is refused. The block is created (adopted) when missing.
func UpsertManagedRoute(content string, gw *config.GatewayConfig, want RouteKind, oldLine, newLine string) (string, error) {
	newLine = strings.TrimSpace(newLine)
	if newLine == "" {
		return content, fmt.Errorf("rule line cannot be empty")
	}
	if strings.ContainsAny(newLine, "\r\n") {
		return content, fmt.Errorf("rule must be a single line")
	}
	kind, zone, ok := RouteSubject(newLine)
	if !ok {
		return content, fmt.Errorf("expected `local -> <target> ...` or `zone <name> -> <target> ...`")
	}
	if kind != want {
		return content, fmt.Errorf("this editor only accepts %s rules", want)
	}
	if _, err := Parse(newLine); err != nil {
		return content, err
	}

	subjects := []string{routeSubjectKey(kind, zone)}
	if oldLine = strings.TrimSpace(oldLine); oldLine != "" {
		if ok2, z2, okOld := RouteSubject(oldLine); okOld {
			subjects = append(subjects, routeSubjectKey(ok2, z2))
		}
	}
	for _, r := range ListRouteLines(content) {
		if r.Managed {
			continue
		}
		for _, s := range subjects {
			if r.Subject() == s {
				return content, readOnlyRouteErr(r.Kind, r.Zone)
			}
		}
	}

	content = closeDanglingBlock(content)
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	if begin < 0 {
		for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, AutoConfigHeader, newLine, AutoConfigEnd)
		return joinLines(lines), nil
	}
	isTarget := func(line string) bool {
		k, z, ok := RouteSubject(line)
		if !ok {
			return false
		}
		for _, s := range subjects {
			if routeSubjectKey(k, z) == s {
				return true
			}
		}
		return false
	}
	var out []string
	out = append(out, lines[:begin+1]...)
	placed := false
	for i := begin + 1; i < end; i++ {
		if isTarget(lines[i]) {
			if !placed {
				out = append(out, newLine)
				placed = true
			}
			continue
		}
		out = append(out, lines[i])
	}
	if !placed {
		out = append(out, newLine)
	}
	out = append(out, lines[end:]...)
	return joinLines(out), nil
}

// DeleteManagedRoute removes the managed (in-block) line for a subject.
func DeleteManagedRoute(content string, kind RouteKind, zone string) (string, error) {
	subject := routeSubjectKey(kind, zone)
	found := false
	for _, r := range ListRouteLines(content) {
		if r.Subject() != subject {
			continue
		}
		if !r.Managed {
			return content, readOnlyRouteErr(r.Kind, r.Zone)
		}
		found = true
	}
	if !found {
		return content, fmt.Errorf("no such rule")
	}
	content = closeDanglingBlock(content)
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	var out []string
	for i, line := range lines {
		if i > begin && i <= end {
			if k, z, ok := RouteSubject(line); ok && routeSubjectKey(k, z) == subject {
				continue
			}
		}
		out = append(out, line)
	}
	return joinLines(out), nil
}

// ValidateRouteContent parses and compiles the full candidate gateway.conf and
// validates every relay/fallback target against staging, exactly like apply.
func ValidateRouteContent(content string, staging *config.UserConfig) error {
	ast, err := Parse(content)
	if err != nil {
		return err
	}
	compiled, err := Compile(ast, WithUserConfig(staging))
	if err != nil {
		return err
	}
	if staging == nil || compiled == nil {
		return nil
	}
	cand := *staging
	cand.Gateway = *compiled
	return config.ValidateGatewayRuleTargets(&cand)
}
