package gatewayconf

import (
	"fmt"
	"sort"
	"strings"

	"xray-proxya/internal/config"
)

// AUTO-CONFIG managed-block contract:
//
//   - The block between the begin/end markers contains ONLY `set <key> <value>`
//     lines plus managed `local -> ...` / `zone <name> -> ...` route lines
//     (routes.go) owned by CLI/TUI. Programs may rewrite any line inside it.
//   - Everywhere else (comments, def directives, rules, dns/hosts/forward lines,
//     and any hand-written `set` or route lines outside the block) is user
//     content: it is preserved verbatim and treated as READ ONLY in the TUI.
//   - A `set` key present ONLY outside the AUTO-CONFIG block (and NOT inside
//     the block) is user-owned READ ONLY and does NOT conflict with apply.
//   - A CONFLICT occurs only when the same canonical `set` key is defined BOTH
//     inside AND outside the AUTO-CONFIG block. DetectConflicts reports it and
//     apply is blocked until the user resolves it.
//   - Writing missing/unset keys into AUTO-CONFIG appends a minimal block when
//     none exists yet, never kidnaps/deletes outside user `set` lines, and
//     skips/refuses emitting inside AUTO-CONFIG any key already defined outside.
//   - `wan` and `lan_interfaces` are rendered as `def zone wan` / `def zone lan`
//     outside AUTO-CONFIG and updated via UpsertZoneInterfaces. If a user
//     explicitly writes `set wan` or `set lan_interfaces` outside AUTO-CONFIG,
//     OutsideSetKeys / ReadOnlySetKeys report them so TUI treats them as READ ONLY.

const (
	AutoConfigBegin  = "# >>> AUTO-CONFIG"
	AutoConfigEnd    = "# <<< AUTO-CONFIG"
	AutoConfigHeader = AutoConfigBegin + " (managed by xray-proxya: set lines in this block are rewritten by CLI/TUI)"
)

// ManagedSetKeys is the canonical, ordered list of `set` keys owned by the
// AUTO-CONFIG block. Order is fixed so diffs stay stable across saves.
// `wan`/`lan_interfaces` are excluded on purpose (see above).
var ManagedSetKeys = []string{
	"state",
	"mode",
	"tproxy_port",
	"reload_drain",
	"local",
	"lan",
	"tun",
	"fail_open",
	"nat",
	"relay",
	"tcp_relay",
	"udp_relay",
	"quic",
	"relay_fallback",
	"failover",
	"failover_probe_url",
	"bypass_countries",
	"bypass_dns",
	"dns_mode",
	"dns_listen",
	"dns_strategy",
	"dns_servers",
	"bootstrap_dns",
}

// IsManagedSetKey reports whether key belongs to the AUTO-CONFIG block.
// Aliases are canonicalized via matchSetKey semantics.
func IsManagedSetKey(key string) bool {
	for _, k := range ManagedSetKeys {
		if matchSetKey(key, k) {
			return true
		}
	}
	return false
}

// canonicalManagedKey returns the canonical (generator) spelling of a key.
func canonicalManagedKey(key string) string {
	for _, k := range ManagedSetKeys {
		if matchSetKey(key, k) {
			return k
		}
	}
	return strings.ToLower(strings.TrimSpace(key))
}

// ManagedSetValues renders the AUTO-CONFIG `set` lines for gw in fixed
// registry order, following Generate's emission rules (skip unset/defaults,
// booleans that are false are omitted except local/lan which always emit).
// A key whose value matches the default is omitted entirely.
func ManagedSetValues(gw *config.GatewayConfig) [][2]string {
	if gw == nil {
		return nil
	}
	m := map[string]string{}
	if gw.State != "" {
		m["state"] = gw.State
	}
	mode := strings.ToLower(strings.TrimSpace(gw.Mode))
	if mode == "" {
		mode = "tproxy"
	}
	m["mode"] = mode
	if pint := gw.EffectiveTProxyPort(); gw.TProxyPort > 0 && gw.TProxyPort != config.DefaultTProxyPort {
		_ = pint
		m["tproxy_port"] = fmt.Sprintf("%d", gw.TProxyPort)
	}
	if gw.ReloadDrain > 0 {
		m["reload_drain"] = fmt.Sprintf("%d", gw.ReloadDrain)
	}
	m["local"] = boolStr(gw.LocalEnabled)
	m["lan"] = boolStr(gw.LANEnabled)
	if gw.TUNEnabled {
		m["tun"] = "true"
	}
	if gw.FailOpen {
		m["fail_open"] = "true"
	}
	if gw.NATDisabled {
		m["nat"] = "false"
	}
	if gw.RelayAlias != "" {
		m["relay"] = gw.RelayAlias
	}
	if gw.RelayFallback != "" {
		m["relay_fallback"] = gw.RelayFallback
	}
	if gw.TCPRelay != "" {
		m["tcp_relay"] = gw.TCPRelay
	}
	if gw.UDPRelay != "" {
		m["udp_relay"] = gw.UDPRelay
	}
	if gw.QUICPolicy != "" {
		m["quic"] = gw.QUICPolicy
	}
	if gw.EffectiveFailoverMode() != config.FailoverModePassive {
		m["failover"] = gw.EffectiveFailoverMode()
	}
	if v := strings.TrimSpace(gw.FailoverProbeURL); v != "" {
		m["failover_probe_url"] = v
	}
	if len(gw.BypassCountries) > 0 {
		m["bypass_countries"] = strings.Join(gw.BypassCountries, ",")
	}
	if len(gw.BypassDNS) > 0 {
		m["bypass_dns"] = strings.Join(gw.BypassDNS, ",")
	}
	if gw.DNSMode != "" {
		m["dns_mode"] = gw.DNSMode
	}
	if gw.DNSListen != "" {
		m["dns_listen"] = gw.DNSListen
	}
	if gw.DNSStrategy != "" {
		m["dns_strategy"] = gw.DNSStrategy
	}
	if len(gw.DNSServers) > 0 {
		m["dns_servers"] = strings.Join(gw.DNSServers, ", ")
	}
	if gw.BootstrapDNS != "" {
		m["bootstrap_dns"] = gw.BootstrapDNS
	}

	var out [][2]string
	for _, k := range ManagedSetKeys {
		if v, ok := m[k]; ok {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// autoConfigSpan locates the managed block: [begin, end] inclusive line
// indices, or (-1,-1) when no markers exist. A dangling begin without end
// is treated as extending to EOF.
func autoConfigSpan(lines []string) (int, int) {
	begin, end := -1, -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, AutoConfigBegin) && begin < 0 {
			begin = i
			continue
		}
		if strings.HasPrefix(t, AutoConfigEnd) && begin >= 0 && end < 0 {
			end = i
		}
	}
	if begin < 0 {
		return -1, -1
	}
	if end < 0 {
		end = len(lines) - 1
	}
	return begin, end
}

// HasAutoConfig reports whether content contains an AUTO-CONFIG block.
func HasAutoConfig(content string) bool {
	b, _ := autoConfigSpan(splitLines(content))
	return b >= 0
}

// parseSetLine returns the canonical key/value of a non-comment `set` line.
func parseSetLine(line string) (key, value string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "set") {
		return "", "", false
	}
	key = strings.ToLower(fields[1])
	rest := strings.TrimSpace(trimmed[len(fields[0]):])
	rest = strings.TrimSpace(strings.TrimPrefix(rest, fields[1]))
	// Drop an inline comment, mirroring parser behaviour for values.
	if idx := strings.Index(rest, " #"); idx >= 0 {
		rest = strings.TrimSpace(rest[:idx])
	}
	return key, rest, true
}

// OutsideSetKeys returns a map from canonical `set` key (normalized across all
// aliases, including `nat_disabled`->"nat", `wan_interface`->"wan",
// `lan_interface`->"lan_interfaces", etc.) to the 1-based line number of its
// first occurrence strictly OUTSIDE the AUTO-CONFIG block. When no AUTO-CONFIG
// block exists, all active `set` lines in content are considered outside.
func OutsideSetKeys(content string) map[string]int {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	out := make(map[string]int)
	for i, line := range lines {
		if isInsideAutoConfig(lines, i, begin, end) {
			continue
		}
		key, _, ok := parseSetLine(line)
		if !ok {
			continue
		}
		canon := canonicalSetKey(key)
		if _, exists := out[canon]; !exists {
			out[canon] = i + 1
		}
	}
	return out
}

// InsideSetKeys returns a map from canonical `set` key (normalized across all
// aliases) to the 1-based line number of its first occurrence strictly INSIDE
// the AUTO-CONFIG block. Returns an empty map when no AUTO-CONFIG block exists.
func InsideSetKeys(content string) map[string]int {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	in := make(map[string]int)
	if begin < 0 {
		return in
	}
	for i, line := range lines {
		if !isInsideAutoConfig(lines, i, begin, end) {
			continue
		}
		key, _, ok := parseSetLine(line)
		if !ok {
			continue
		}
		canon := canonicalSetKey(key)
		if _, exists := in[canon]; !exists {
			in[canon] = i + 1
		}
	}
	return in
}

// ReadOnlySetKeys returns the set of canonical `set` keys that are configured
// strictly OUTSIDE the AUTO-CONFIG block and NOT duplicated inside it. These
// keys are user-owned, displayed as READ ONLY in the TUI, and do not conflict
// with apply.
func ReadOnlySetKeys(content string) map[string]bool {
	outside := OutsideSetKeys(content)
	if len(outside) == 0 {
		return nil
	}
	inside := InsideSetKeys(content)
	ro := make(map[string]bool, len(outside))
	for k := range outside {
		if _, dup := inside[k]; !dup {
			ro[k] = true
		}
	}
	if len(ro) == 0 {
		return nil
	}
	return ro
}

// DetectConflicts returns one message per `set` key that appears BOTH inside
// AND outside the AUTO-CONFIG block (accounting for all key aliases such as
// `nat_disabled` -> `nat`). A `set` key present ONLY outside AUTO-CONFIG is
// user-owned READ ONLY and is NOT reported as a conflict.
func DetectConflicts(content string) []string {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	if begin < 0 {
		return nil
	}
	inside := InsideSetKeys(content)
	if len(inside) == 0 {
		return nil
	}
	var out []string
	seen := map[string]int{}
	for i, line := range lines {
		if isInsideAutoConfig(lines, i, begin, end) {
			continue
		}
		key, _, ok := parseSetLine(line)
		if !ok {
			continue
		}
		canon := canonicalSetKey(key)
		inLine, both := inside[canon]
		if !both {
			continue
		}
		if _, dup := seen[canon]; !dup {
			if key != canon {
				out = append(out, fmt.Sprintf("line %d: set %s (via %s) outside AUTO-CONFIG block conflicts with line %d", i+1, canon, key, inLine))
			} else {
				out = append(out, fmt.Sprintf("line %d: set %s outside AUTO-CONFIG block conflicts with line %d", i+1, canon, inLine))
			}
			seen[canon] = i + 1
		}
	}
	return out
}

// UpsertAutoConfigSet writes, updates, or deletes a single managed `set` key
// strictly inside the AUTO-CONFIG block.
//   - If the key already exists outside AUTO-CONFIG, it refuses with an error
//     and leaves content untouched (user-owned READ ONLY).
//   - If no AUTO-CONFIG block exists yet and value is non-empty, it appends a
//     minimal AUTO-CONFIG block containing ONLY this key without touching or
//     kidnapping any existing outside user `set` lines.
//   - If value is empty, the key is removed strictly inside AUTO-CONFIG.
func UpsertAutoConfigSet(content, key, value string) (string, error) {
	if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(value, "\r\n") {
		return content, fmt.Errorf("invalid newline in set directive")
	}
	targetKey := strings.ToLower(strings.TrimSpace(key))
	if !IsManagedSetKey(targetKey) {
		return content, fmt.Errorf("key %q is not an AUTO-CONFIG managed set key", key)
	}
	canon := canonicalManagedKey(targetKey)
	if outsideLine, isOutside := OutsideSetKeys(content)[canon]; isOutside {
		return content, fmt.Errorf("set %s is configured outside AUTO-CONFIG (line %d) and is read-only", canon, outsideLine)
	}

	targetVal := strings.TrimSpace(value)
	if targetVal == "" {
		if !HasAutoConfig(content) {
			return content, nil
		}
		return DeleteSet(content, canon), nil
	}

	writeVal := adaptSetValue(targetKey, canon, targetVal)
	rendered := fmt.Sprintf("set %s %s", canon, writeVal)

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
		lines = append(lines, AutoConfigHeader, rendered, AutoConfigEnd)
		return joinLines(lines), nil
	}

	var out []string
	found := false
	for i, line := range lines {
		if isInsideAutoConfig(lines, i, begin, end) {
			if k, _, ok := parseSetLine(line); ok && matchSetKey(k, canon) {
				if !found {
					out = append(out, rendered)
					found = true
				}
				continue
			}
			// Insert new set keys before managed route lines inside the block.
			if !found {
				if _, _, isRoute := RouteSubject(line); isRoute {
					out = append(out, rendered)
					found = true
				}
			}
		}
		if !found && i == end && strings.HasPrefix(strings.TrimSpace(lines[end]), AutoConfigEnd) {
			out = append(out, rendered)
			found = true
		}
		out = append(out, line)
	}
	if !found {
		out = append(out, rendered)
	}
	return joinLines(out), nil
}

// SyncAutoConfig synchronizes the AUTO-CONFIG block in content for gw.
// Outside user `set` lines are NEVER moved, deleted, or modified, and any key
// that already exists outside AUTO-CONFIG is skipped so SyncAutoConfig can
// never create duplicate `set` directives. When no AUTO-CONFIG block exists
// yet, only newly changed/non-default keys not present outside are written in
// a minimal appended block (if none need writing, content is returned as-is).
// Syncing is idempotent.
func SyncAutoConfig(content string, gw *config.GatewayConfig) string {
	content = closeDanglingBlock(content)
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	outside := OutsideSetKeys(content)
	inside := InsideSetKeys(content)

	var origMap map[string]string
	if ast, err := Parse(content); err == nil && ast != nil {
		if origGW, err := Compile(ast); err == nil && origGW != nil {
			origMap = make(map[string]string)
			for _, kv := range ManagedSetValues(origGW) {
				origMap[kv[0]] = kv[1]
			}
		}
	}

	var values [][2]string
	for _, kv := range ManagedSetValues(gw) {
		k, v := kv[0], kv[1]
		if _, isOutside := outside[k]; isOutside {
			continue
		}
		if _, alreadyInside := inside[k]; alreadyInside {
			values = append(values, kv)
			continue
		}
		if origMap != nil {
			if origMap[k] == v {
				continue
			}
			values = append(values, kv)
			continue
		}
		if (k == "mode" && v == "tproxy") || (k == "local" && v == "false") || (k == "lan" && v == "false") {
			continue
		}
		values = append(values, kv)
	}

	var managedRoutes []string
	// Managed local/zone route lines already inside the block are owned by
	// the TUI and carried over verbatim (see routes.go).
	if begin >= 0 {
		for i := begin + 1; i < end; i++ {
			if _, _, ok := RouteSubject(lines[i]); ok {
				managedRoutes = append(managedRoutes, strings.TrimSpace(lines[i]))
			}
		}
	}

	if begin < 0 {
		if len(values) == 0 {
			return content
		}
		out := append([]string(nil), lines...)
		for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			out = out[:len(out)-1]
		}
		if len(out) > 0 {
			out = append(out, "")
		}
		out = append(out, AutoConfigHeader)
		for _, kv := range values {
			out = append(out, fmt.Sprintf("set %s %s", kv[0], kv[1]))
		}
		out = append(out, AutoConfigEnd)
		return joinLines(out)
	}

	var block []string
	block = append(block, AutoConfigHeader)
	for _, kv := range values {
		block = append(block, fmt.Sprintf("set %s %s", kv[0], kv[1]))
	}
	block = append(block, managedRoutes...)
	block = append(block, AutoConfigEnd)

	var out []string
	out = append(out, lines[:begin]...)
	out = append(out, block...)
	out = append(out, lines[end+1:]...)
	return joinLines(out)
}

// UpsertZoneInterfaces updates `def zone <name> <ifaces...>` lines for the
// wan/lan/guest zones when gw's zone interfaces actually changed, preserving
// extra zone options (e.g. subnet=), indentation, inline comments, and any
// custom zones. Hand-written `def zone` lines outside AUTO-CONFIG are never
// deleted: when a zone's interfaces are cleared, the line is commented out
// outside AUTO-CONFIG (and deleted only when strictly inside AUTO-CONFIG).
// It never touches `set wan` / `set lan_interfaces` lines (read-compat shims).
func UpsertZoneInterfaces(content string, gw *config.GatewayConfig) string {
	if gw == nil {
		return content
	}

	lanIfaces := gw.EffectiveLANInterfaces()
	isoIfaces := gw.EffectiveIsolatedInterfaces()

	// Fast no-op: if the existing def zone lines in content already express the
	// exact WAN, LAN, and isolated interface sets of gw, leave all def zone
	// lines completely untouched (preserving custom zones, subnet=, comments).
	var existingAST *ConfigAST
	if ast, err := Parse(content); err == nil && ast != nil {
		existingAST = ast
		if zoneDefsMatchConfig(ast.Zones, gw.WANInterface, lanIfaces, isoIfaces) {
			return content
		}
	}

	lines := splitLines(content)

	isoSet := map[string]bool{}
	for _, s := range isoIfaces {
		isoSet[s] = true
	}

	// Interfaces already covered by custom non-wan/non-lan/non-guest zones
	// should not be duplicated into def zone lan / def zone guest.
	customNormal := map[string]bool{}
	customIso := map[string]bool{}
	if existingAST != nil {
		for _, z := range existingAST.Zones {
			zLow := strings.ToLower(z.Name)
			if zLow == "wan" || zLow == "lan" || zLow == "guest" {
				continue
			}
			for _, iface := range z.Interfaces {
				if z.Isolate {
					customIso[iface] = true
				} else {
					customNormal[iface] = true
				}
			}
		}
	}

	var normalLAN, isoLAN []string
	for _, iface := range lanIfaces {
		if isoSet[iface] {
			if !customIso[iface] {
				isoLAN = append(isoLAN, iface)
			}
		} else {
			if !customNormal[iface] {
				normalLAN = append(normalLAN, iface)
			}
		}
	}

	upsertZone := func(name string, ifaces []string, wantIsolate *bool) {
		for i, line := range lines {
			if matchDefZoneLine(line, name) {
				lines[i] = rewriteZoneLine(line, ifaces, wantIsolate)
				return
			}
		}
		rendered := "def zone " + name + " " + strings.Join(ifaces, ", ")
		if wantIsolate != nil && *wantIsolate {
			rendered += " isolate=true"
		}
		lines = appendNonEmptyLine(lines, rendered)
	}

	if gw.WANInterface != "" {
		upsertZone("wan", []string{gw.WANInterface}, nil)
	} else {
		lines = invalidateZoneLine(lines, "wan")
	}

	boolFalse := false
	boolTrue := true
	switch {
	case len(normalLAN) > 0:
		upsertZone("lan", normalLAN, &boolFalse)
		if len(isoLAN) > 0 {
			upsertZone("guest", isoLAN, &boolTrue)
		} else if len(isoIfaces) == 0 {
			lines = invalidateZoneLine(lines, "guest")
		}
	case len(isoLAN) > 0:
		// If a guest zone already exists and lan doesn't, keep using guest;
		// otherwise update lan in place (preserving subnet= etc.) without
		// deleting and re-appending.
		hasLAN := hasActiveDefZoneLine(lines, "lan")
		hasGuest := hasActiveDefZoneLine(lines, "guest")
		if hasGuest && !hasLAN {
			upsertZone("guest", isoLAN, &boolTrue)
		} else {
			upsertZone("lan", isoLAN, &boolTrue)
			if hasGuest {
				lines = invalidateZoneLine(lines, "guest")
			}
		}
	default:
		if len(lanIfaces) == 0 {
			lines = invalidateZoneLine(lines, "lan")
			lines = invalidateZoneLine(lines, "guest")
		}
	}

	return joinLines(lines)
}

func zoneDefsMatchConfig(zones []ZoneDef, wan string, lanIfaces, isoIfaces []string) bool {
	var curWAN string
	var curLAN []string
	seenLAN := map[string]bool{}
	var curIso []string
	seenIso := map[string]bool{}

	for _, z := range zones {
		if strings.EqualFold(z.Name, "wan") {
			if len(z.Interfaces) > 0 {
				curWAN = z.Interfaces[0]
			}
			continue
		}
		for _, iface := range z.Interfaces {
			if !seenLAN[iface] {
				seenLAN[iface] = true
				curLAN = append(curLAN, iface)
			}
			if z.Isolate && !seenIso[iface] {
				seenIso[iface] = true
				curIso = append(curIso, iface)
			}
		}
	}
	if curWAN != wan {
		return false
	}
	return equalStringSets(curLAN, lanIfaces) && equalStringSets(curIso, isoIfaces)
}

func equalStringSets(a, b []string) bool {
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	if len(sa) != len(sb) {
		return false
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func matchDefZoneLine(line, name string) bool {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return false
	}
	if idx := strings.Index(t, "#"); idx >= 0 {
		t = strings.TrimSpace(t[:idx])
	}
	f := strings.Fields(t)
	return len(f) >= 3 && strings.EqualFold(f[0], "def") && strings.EqualFold(f[1], "zone") && strings.EqualFold(f[2], name)
}

func hasActiveDefZoneLine(lines []string, name string) bool {
	for _, line := range lines {
		if matchDefZoneLine(line, name) {
			return true
		}
	}
	return false
}

// rewriteZoneLine updates the interface list (and optionally isolate=) of an
// existing `def zone <name> ...` line while preserving indentation, extra zone
// options such as `subnet=`, and any trailing inline `# comment`.
func rewriteZoneLine(line string, ifaces []string, wantIsolate *bool) string {
	leadingWS := getLeadingWhitespace(line)
	rest := line[len(leadingWS):]

	codeStr := strings.TrimSpace(rest)
	commentPart := ""
	if idx := strings.Index(rest, "#"); idx >= 0 {
		trimmedCode := strings.TrimRight(rest[:idx], " \t")
		codeStr = trimmedCode
		commentPart = rest[len(trimmedCode):]
	}

	fields := strings.Fields(codeStr)
	if len(fields) < 3 {
		return line
	}
	zoneName := fields[2]
	normArgs := normalizeKeyValueTokens(fields[3:])

	var extraOpts []string
	hasIsolate := false
	for _, arg := range normArgs {
		low := strings.ToLower(arg)
		if low == "isolate" || strings.HasPrefix(low, "isolate=") {
			if wantIsolate == nil {
				extraOpts = append(extraOpts, arg)
			} else if *wantIsolate {
				if !hasIsolate {
					extraOpts = append(extraOpts, "isolate=true")
					hasIsolate = true
				}
			}
			continue
		}
		if strings.Contains(arg, "=") {
			extraOpts = append(extraOpts, arg)
		}
	}
	if wantIsolate != nil && *wantIsolate && !hasIsolate {
		extraOpts = append(extraOpts, "isolate=true")
	}

	var b strings.Builder
	b.WriteString(leadingWS)
	b.WriteString("def zone ")
	b.WriteString(zoneName)
	b.WriteString(" ")
	b.WriteString(strings.Join(ifaces, ", "))
	for _, opt := range extraOpts {
		b.WriteString(" ")
		b.WriteString(opt)
	}
	b.WriteString(commentPart)
	return b.String()
}

// invalidateZoneLine comments out matching `def zone <name>` lines outside the
// AUTO-CONFIG block and deletes them only when strictly inside AUTO-CONFIG.
func invalidateZoneLine(lines []string, name string) []string {
	begin, end := autoConfigSpan(lines)
	var out []string
	for i, line := range lines {
		if matchDefZoneLine(line, name) {
			if isInsideAutoConfig(lines, i, begin, end) {
				continue
			}
			out = append(out, commentOutLine(line))
			continue
		}
		out = append(out, line)
	}
	return out
}
