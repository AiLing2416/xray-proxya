package gatewayconf

import (
	"fmt"
	"strings"

	"xray-proxya/internal/config"
)

// AUTO-CONFIG managed-block contract (stage 1):
//
//   - The block between the begin/end markers contains ONLY `set <key> <value>`
//     lines plus managed `local -> ...` / `zone <name> -> ...` route lines
//     (routes.go) owned by CLI/TUI. Programs may rewrite any line inside it.
//     Route lines written outside the block are hand-written and read-only.
//   - Everywhere else (comments, def directives, rules, dns/hosts/forward lines
//     and any hand-written `set` outside the block) is user content and is
//     preserved verbatim.
//   - A `set` for a managed key outside the block is a CONFLICT: the block
//     winner would depend on file order. DetectConflicts reports it and
//     apply must be blocked until the user resolves it (move it into the
//     block or delete the line).
//   - `wan` and `lan_interfaces` are intentionally NOT managed here: the
//     generator renders them as `def zone wan` / `def zone lan`, and the
//     compiler processes zones before sets. Their `set` aliases only exist
//     as read-compat shims. Editing them rewrites the zone lines instead
//     (see UpsertZoneInterfaces).

const (
	AutoConfigBegin = "# >>> AUTO-CONFIG"
	AutoConfigEnd   = "# <<< AUTO-CONFIG"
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

// DetectConflicts returns one message per managed `set` key that appears
// OUTSIDE the AUTO-CONFIG block. Only meaningful once the block exists:
// before adoption there is no second writer, so pre-block files report no
// conflicts and SyncAutoConfig adopts them by moving managed lines in.
func DetectConflicts(content string) []string {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	if begin < 0 {
		return nil
	}
	var out []string
	seen := map[string]int{}
	for i, line := range lines {
		key, _, ok := parseSetLine(line)
		if !ok || !IsManagedSetKey(key) {
			continue
		}
		if begin >= 0 && i >= begin && i <= end {
			continue
		}
		canon := canonicalManagedKey(key)
		if _, dup := seen[canon]; !dup {
			out = append(out, fmt.Sprintf("line %d: set %s outside AUTO-CONFIG block", i+1, canon))
			seen[canon] = i + 1
		}
	}
	return out
}

// SyncAutoConfig rewrites the AUTO-CONFIG block in content to exactly the
// managed values for gw. Adoption: when no block exists yet, managed `set`
// lines outside are removed (their values now live in the block) and the
// block is appended at EOF. Once adopted, outside lines are preserved
// verbatim (and reported by DetectConflicts). Syncing is idempotent.
func SyncAutoConfig(content string, gw *config.GatewayConfig) string {
	content = closeDanglingBlock(content)
	lines := splitLines(content)
	values := ManagedSetValues(gw)

	var block []string
	block = append(block, AutoConfigBegin+" (managed by xray-proxya: set lines in this block are rewritten by CLI/TUI)")
	for _, kv := range values {
		block = append(block, fmt.Sprintf("set %s %s", kv[0], kv[1]))
	}
	begin, end := autoConfigSpan(lines)
	// Managed local/zone route lines already inside the block are owned by
	// the TUI and carried over verbatim (see routes.go).
	if begin >= 0 {
		for i := begin + 1; i < end; i++ {
			if _, _, ok := RouteSubject(lines[i]); ok {
				block = append(block, strings.TrimSpace(lines[i]))
			}
		}
	}
	block = append(block, AutoConfigEnd)
	if begin < 0 {
		var out []string
		for _, line := range lines {
			if key, _, ok := parseSetLine(line); ok && IsManagedSetKey(key) {
				continue
			}
			out = append(out, line)
		}
		for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			out = out[:len(out)-1]
		}
		out = append(out, "")
		out = append(out, block...)
		return joinLines(out)
	}
	var out []string
	out = append(out, lines[:begin]...)
	out = append(out, block...)
	out = append(out, lines[end+1:]...)
	return joinLines(out)
}

// UpsertZoneInterfaces rewrites (or creates) `def zone <name> <ifaces...>`
// lines for the wan/lan zones, preserving other zone options (subnet=) and
// isolating the guest zone when isolate holds. It never touches `set wan` /
// `set lan_interfaces` lines (those remain read-compat shims).
func UpsertZoneInterfaces(content string, gw *config.GatewayConfig) string {
	if gw == nil {
		return content
	}
	lines := splitLines(content)

	lanIfaces := gw.EffectiveLANInterfaces()
	isoSet := map[string]bool{}
	for _, s := range gw.EffectiveIsolatedInterfaces() {
		isoSet[s] = true
	}
	var normalLAN, isoLAN []string
	for _, iface := range lanIfaces {
		if isoSet[iface] {
			isoLAN = append(isoLAN, iface)
		} else {
			normalLAN = append(normalLAN, iface)
		}
	}

	setZone := func(name string, rendered string) {
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "#") || t == "" {
				continue
			}
			f := strings.Fields(t)
			if len(f) >= 3 && strings.EqualFold(f[0], "def") && strings.EqualFold(f[1], "zone") && strings.EqualFold(f[2], name) {
				lines[i] = rendered
				return
			}
		}
		lines = appendNonEmptyLine(lines, rendered)
	}

	if gw.WANInterface != "" {
		setZone("wan", "def zone wan "+gw.WANInterface)
	} else {
		lines = deleteZoneLine(lines, "wan")
	}
	if len(normalLAN) > 0 {
		setZone("lan", "def zone lan "+strings.Join(normalLAN, ", "))
	} else {
		lines = deleteZoneLine(lines, "lan")
	}
	if len(isoLAN) > 0 {
		zoneName := "guest"
		if len(normalLAN) == 0 {
			zoneName = "lan"
		}
		setZone(zoneName, "def zone "+zoneName+" "+strings.Join(isoLAN, ", ")+" isolate=true")
	}
	return joinLines(lines)
}

func deleteZoneLine(lines []string, name string) []string {
	var out []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		f := strings.Fields(t)
		if len(f) >= 3 && strings.EqualFold(f[0], "def") && strings.EqualFold(f[1], "zone") && strings.EqualFold(f[2], name) {
			continue
		}
		out = append(out, line)
	}
	return out
}
