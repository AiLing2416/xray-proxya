package tui

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
)

// Gateway field registry (stage 1). One descriptor per editable scalar key:
// rendering, editing, search and staged-diff all derive from it, replacing
// the old hand-written row switches. Order IS the display order; cursor
// positions are indices into gatewayFields plus the pinned runtime row and
// the read-only rules summary (see gatewayRowIndex mapping in gateway_view).

type gwFieldKind int

const (
	gwKindBool gwFieldKind = iota
	gwKindEnum
	gwKindText
	gwKindInt
	gwKindRelay
	gwKindMultiIface
	gwKindWanIface
	gwKindList  // comma-separated text list stored as []string
	gwKindRoute // local/zone route lines, edited through the route editor (Enter)
)

type gwField struct {
	Key     string // canonical set key (or preview key)
	Label   string
	Group   string
	Kind    gwFieldKind
	Choices []string // enum choices (relay/iface choices resolved dynamically)
	// Get/Set are string-based; "" means unset/default.
	Get  func(g *config.GatewayConfig) string
	Set  func(g *config.GatewayConfig, v string) error
	Info string // one-line explanation for the info pane
}

const (
	gwGroupState  = "STATE & DATAPLANE"
	gwGroupScope  = "SCOPE"
	gwGroupRoute  = "DEFAULT ROUTING"
	gwGroupLocal  = "LOCAL ROUTING"
	gwGroupDNS    = "DNS"
	gwGroupBypass = "BYPASS"
)

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func parseBoolLoose(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on", "enable", "enabled":
		return true
	}
	return false
}

func relayChoices(cfg *config.UserConfig) []string {
	choices := []string{"direct", "block"}
	if cfg != nil {
		for _, co := range cfg.CustomOutbounds {
			choices = append(choices, co.Alias)
		}
	}
	return choices
}

func targetOrDirect(v string) string {
	if v == "" {
		return "direct"
	}
	return v
}

func setTarget(v string) string {
	if v == "direct" {
		return ""
	}
	return v
}

// gatewayFields is the ordered scalar registry. Legacy row constants
// (gwRowState etc.) are kept as aliases in gateway_select.go for tests;
// cursor mapping is handled by gatewayRowToField.
var gatewayFields = []gwField{
	{Key: "state", Label: "Gateway State", Group: gwGroupState, Kind: gwKindEnum,
		Choices: []string{"disabled", "forward-only", "proxy"},
		Get:     func(g *config.GatewayConfig) string { return g.State },
		Set:     func(g *config.GatewayConfig, v string) error { g.State = v; return nil },
		Info:    "disabled=off, forward-only=kernel forwarding, proxy=transparent TProxy"},
	{Key: "mode", Label: "Dataplane Mode", Group: gwGroupState, Kind: gwKindEnum,
		Choices: []string{"tproxy", "tun"},
		Get:     func(g *config.GatewayConfig) string { return g.EffectiveMode() },
		Set: func(g *config.GatewayConfig, v string) error {
			g.Mode = v
			if v == "tun" {
				g.TUNEnabled = true
			}
			return nil
		},
		Info: "tproxy (default) or tun (standalone proxya-tun adapter, no nft interception)"},
	{Key: "tproxy_port", Label: "TProxy Port", Group: gwGroupState, Kind: gwKindInt,
		Get: func(g *config.GatewayConfig) string {
			if g.TProxyPort == 0 {
				return ""
			}
			return strconv.Itoa(g.TProxyPort)
		},
		Set: func(g *config.GatewayConfig, v string) error {
			if v == "" {
				g.TProxyPort = 0
				return nil
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("tproxy_port must be 1-65535 or empty")
			}
			g.TProxyPort = n
			return nil
		},
		Info: "empty = default 53905"},
	{Key: "reload_drain", Label: "Reload Drain (s)", Group: gwGroupState, Kind: gwKindInt,
		Get: func(g *config.GatewayConfig) string {
			if g.ReloadDrain == 0 {
				return ""
			}
			return strconv.Itoa(g.ReloadDrain)
		},
		Set: func(g *config.GatewayConfig, v string) error {
			if v == "" {
				g.ReloadDrain = 0
				return nil
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > config.MaxReloadDrainSeconds {
				return fmt.Errorf("reload_drain must be 0-%d or empty", config.MaxReloadDrainSeconds)
			}
			g.ReloadDrain = n
			return nil
		},
		Info: "graceful handover drain window; 0/empty disables it"},
	{Key: "fail_open", Label: "Fail Open", Group: gwGroupState, Kind: gwKindBool,
		Get:  func(g *config.GatewayConfig) string { return boolStr(g.FailOpen) },
		Set:  func(g *config.GatewayConfig, v string) error { g.FailOpen = parseBoolLoose(v); return nil },
		Info: "allow traffic fallback if gateway startup/sync fails (default off = fail-closed)"},

	{Key: "local", Label: "Local Proxy", Group: gwGroupScope, Kind: gwKindBool,
		Get:  func(g *config.GatewayConfig) string { return boolStr(g.LocalEnabled) },
		Set:  func(g *config.GatewayConfig, v string) error { g.LocalEnabled = parseBoolLoose(v); return nil },
		Info: "host-local egress through the transparent gateway"},
	{Key: "lan", Label: "LAN Gateway", Group: gwGroupScope, Kind: gwKindBool,
		Get:  func(g *config.GatewayConfig) string { return boolStr(g.LANEnabled) },
		Set:  func(g *config.GatewayConfig, v string) error { g.LANEnabled = parseBoolLoose(v); return nil },
		Info: "forward LAN client traffic through the gateway"},
	{Key: "lan_interfaces", Label: "LAN Interfaces", Group: gwGroupScope, Kind: gwKindMultiIface,
		Get: func(g *config.GatewayConfig) string { return strings.Join(g.EffectiveLANInterfaces(), ",") },
		Set: func(g *config.GatewayConfig, v string) error {
			names := splitCSVField(v)
			for _, n := range names {
				if err := config.ValidateInterfaceName(n); err != nil {
					return err
				}
			}
			g.LANInterfaces = names
			if len(names) > 0 {
				g.LANInterface = names[0]
			} else {
				g.LANInterface = ""
			}
			return nil
		},
		Info: "rendered as def zone lan (isolated interfaces keep isolate=true)"},
	{Key: "wan", Label: "WAN Interface", Group: gwGroupScope, Kind: gwKindWanIface,
		Get: func(g *config.GatewayConfig) string { return normalizeWAN(g.WANInterface) },
		Set: func(g *config.GatewayConfig, v string) error {
			v = trimMissing(strings.TrimSpace(v))
			if v == wanAuto || v == "" {
				g.WANInterface = ""
				return nil
			}
			if err := config.ValidateInterfaceName(v); err != nil {
				return err
			}
			g.WANInterface = v
			return nil
		},
		Info: "auto follows the default route; rendered as def zone wan"},
	{Key: "nat", Label: "NAT Masquerade", Group: gwGroupScope, Kind: gwKindBool,
		Get:  func(g *config.GatewayConfig) string { return boolStr(!g.NATDisabled) },
		Set:  func(g *config.GatewayConfig, v string) error { g.NATDisabled = !parseBoolLoose(v); return nil },
		Info: "masquerade LAN traffic leaving via WAN (stored inverted as nat_disabled)"},
	{Key: "isolated_interfaces", Label: "Isolated Interfaces", Group: gwGroupScope, Kind: gwKindMultiIface,
		Get: func(g *config.GatewayConfig) string { return strings.Join(g.EffectiveIsolatedInterfaces(), ",") },
		Set: func(g *config.GatewayConfig, v string) error {
			names := splitCSVField(v)
			for _, n := range names {
				if err := config.ValidateInterfaceName(n); err != nil {
					return err
				}
			}
			g.IsolatedInterfaces = names
			return nil
		},
		Info: "guest/IoT zones rendered with isolate=true"},

	{Key: "relay", Label: "Default Relay", Group: gwGroupRoute, Kind: gwKindRelay,
		Get:  func(g *config.GatewayConfig) string { return targetOrDirect(g.RelayAlias) },
		Set:  func(g *config.GatewayConfig, v string) error { g.RelayAlias = setTarget(v); return nil },
		Info: "global default primary target"},
	{Key: "tcp_relay", Label: "TCP Relay", Group: gwGroupRoute, Kind: gwKindRelay,
		Get:  func(g *config.GatewayConfig) string { return g.TCPRelay },
		Set:  func(g *config.GatewayConfig, v string) error { g.TCPRelay = setTarget(v); return nil },
		Info: "requires relay (or both tcp+udp) to be set explicitly"},
	{Key: "udp_relay", Label: "UDP Relay", Group: gwGroupRoute, Kind: gwKindRelay,
		Get:  func(g *config.GatewayConfig) string { return g.UDPRelay },
		Set:  func(g *config.GatewayConfig, v string) error { g.UDPRelay = setTarget(v); return nil },
		Info: "requires relay (or both tcp+udp) to be set explicitly"},
	{Key: "quic", Label: "QUIC Policy", Group: gwGroupRoute, Kind: gwKindEnum,
		Choices: []string{"", config.QUICPolicyUDP, config.QUICPolicyTCP, config.QUICPolicyBlock},
		Get:     func(g *config.GatewayConfig) string { return g.QUICPolicy },
		Set: func(g *config.GatewayConfig, v string) error {
			if v == "" {
				g.QUICPolicy = ""
				return nil
			}
			n, err := config.NormalizeQUICPolicy(v)
			if err != nil {
				return err
			}
			g.QUICPolicy = n
			return nil
		},
		Info: "empty = udp (no split); global only accepts udp/tcp/block"},
	{Key: "relay_fallback", Label: "Relay Fallback", Group: gwGroupRoute, Kind: gwKindText,
		Get: func(g *config.GatewayConfig) string { return g.RelayFallback },
		Set: func(g *config.GatewayConfig, v string) error {
			v = strings.TrimSpace(v)
			if v == "" || strings.EqualFold(v, "off") {
				g.RelayFallback = ""
				return nil
			}
			n, err := config.NormalizeGatewayFallback(v)
			if err != nil {
				return err
			}
			g.RelayFallback = n
			return nil
		},
		Info: "e.g. order:r2,direct or random:r2,r3,block; empty/off clears"},
	{Key: "failover", Label: "Failover Mode", Group: gwGroupRoute, Kind: gwKindEnum,
		Choices: []string{config.FailoverModePassive, config.FailoverModeOff},
		Get:     func(g *config.GatewayConfig) string { return g.EffectiveFailoverMode() },
		Set: func(g *config.GatewayConfig, v string) error {
			n, err := config.NormalizeFailoverMode(v)
			if err != nil {
				return err
			}
			g.FailoverMode = n
			return nil
		},
		Info: "passive = probe-confirmed failover (default), off disables"},
	{Key: "failover_probe_url", Label: "Failover Probe URL", Group: gwGroupRoute, Kind: gwKindText,
		Get: func(g *config.GatewayConfig) string { return g.FailoverProbeURL },
		Set: func(g *config.GatewayConfig, v string) error {
			v = strings.TrimSpace(v)
			if v == "" || strings.EqualFold(v, "off") {
				g.FailoverProbeURL = ""
				return nil
			}
			n, err := config.NormalizeFailoverProbeURL(v)
			if err != nil {
				return err
			}
			g.FailoverProbeURL = n
			return nil
		},
		Info: "http/https probe URL; empty = built-in default, off clears"},

	{Key: "local_route", Label: "Local Route", Group: gwGroupLocal, Kind: gwKindRoute,
		Get:  func(g *config.GatewayConfig) string { return effectiveLocalPreview(g) },
		Info: "`local -> ...` outbound policy for host traffic; Enter opens the editor (hand-written lines outside AUTO-CONFIG are read-only)"},
	{Key: "zone_routes", Label: "Zone Routes", Group: gwGroupLocal, Kind: gwKindRoute,
		Get:  func(g *config.GatewayConfig) string { return zoneDefaultPreview(g) },
		Info: "`zone <name> -> ...` per-zone default policy; Enter opens the editor (hand-written lines outside AUTO-CONFIG are read-only)"},

	{Key: "dns_mode", Label: "DNS Mode", Group: gwGroupDNS, Kind: gwKindEnum,
		Choices: []string{config.DNSModeIntercept, config.DNSModeLocal, config.DNSModeOff},
		Get:     func(g *config.GatewayConfig) string { return g.EffectiveDNSMode() },
		Set: func(g *config.GatewayConfig, v string) error {
			g.DNSMode = v
			return config.ValidateGatewayConfigDNS(g)
		},
		Info: "intercept=hijack all :53, local=leave gateway-IP :53 to local resolver, off=no hijack"},
	{Key: "dns_listen", Label: "DNS Listen", Group: gwGroupDNS, Kind: gwKindText,
		Get: func(g *config.GatewayConfig) string { return g.DNSListen },
		Set: func(g *config.GatewayConfig, v string) error {
			v = strings.TrimSpace(v)
			if v == "" || strings.EqualFold(v, "off") {
				g.DNSListen = ""
				return nil
			}
			_, _, norm, err := config.ParseDNSListen(v)
			if err != nil {
				return err
			}
			g.DNSListen = norm
			return config.ValidateGatewayConfigDNS(g)
		},
		Info: "bare port, :port, or ip:port; conflicts with dns_mode local/off"},
	{Key: "dns_strategy", Label: "DNS Strategy", Group: gwGroupDNS, Kind: gwKindEnum,
		Choices: []string{"", "UseIP", "UseIPv4", "UseIPv6"},
		Get:     func(g *config.GatewayConfig) string { return g.DNSStrategy },
		Set: func(g *config.GatewayConfig, v string) error {
			if v == "" {
				g.DNSStrategy = ""
				return nil
			}
			n, ok := config.NormalizeDNSQueryStrategy(v)
			if !ok {
				return fmt.Errorf("dns_strategy must be UseIP, UseIPv4, or UseIPv6")
			}
			g.DNSStrategy = n
			return nil
		},
		Info: "query strategy for the internal resolver"},
	{Key: "dns_servers", Label: "DNS Servers", Group: gwGroupDNS, Kind: gwKindList,
		Get: func(g *config.GatewayConfig) string { return strings.Join(g.DNSServers, ", ") },
		Set: func(g *config.GatewayConfig, v string) error {
			var out []string
			for _, p := range splitCSVField(v) {
				n, err := config.ValidateDNSServerEntry(p)
				if err != nil {
					return fmt.Errorf("dns_server %q: %v", p, err)
				}
				out = append(out, n)
			}
			g.DNSServers = out
			return nil
		},
		Info: "comma-separated IPs/DoH/DoT upstreams, tried in order"},
	{Key: "bootstrap_dns", Label: "Bootstrap DNS", Group: gwGroupDNS, Kind: gwKindText,
		Get: func(g *config.GatewayConfig) string { return g.BootstrapDNS },
		Set: func(g *config.GatewayConfig, v string) error {
			v = strings.TrimSpace(v)
			if v == "" || strings.EqualFold(v, "off") {
				g.BootstrapDNS = ""
				return nil
			}
			if strings.Contains(v, ",") || len(strings.Fields(v)) > 1 {
				return fmt.Errorf("bootstrap_dns accepts a single server entry")
			}
			n, err := config.ValidateDNSServerEntry(v)
			if err != nil {
				return err
			}
			g.BootstrapDNS = n
			return nil
		},
		Info: "single direct/encrypted DNS for resolving proxy hostnames"},
	{Key: "bypass_dns", Label: "Bypass DNS", Group: gwGroupDNS, Kind: gwKindList,
		Get: func(g *config.GatewayConfig) string { return strings.Join(g.BypassDNS, ", ") },
		Set: func(g *config.GatewayConfig, v string) error {
			g.BypassDNS = splitCSVField(v)
			return nil
		},
		Info: "upstream DNS IPs queried directly, bypassing the proxy"},

	{Key: "bypass_countries", Label: "Bypass Geo Countries", Group: gwGroupBypass, Kind: gwKindList,
		Get: func(g *config.GatewayConfig) string { return strings.Join(g.BypassCountries, ", ") },
		Set: func(g *config.GatewayConfig, v string) error {
			codes, err := validateCountryCodes(v)
			if err != nil {
				return err
			}
			g.BypassCountries = codes
			return nil
		},
		Info: "2-letter ISO codes (e.g. CN, US); destinations there bypass the proxy"},
	{Key: "tun", Label: "TUN Adapter", Group: gwGroupBypass, Kind: gwKindBool,
		Get: func(g *config.GatewayConfig) string { return boolStr(g.EffectiveTUNEnabled()) },
		Set: func(g *config.GatewayConfig, v string) error {
			// Toggling the adapter directly clears the legacy mode shortcut.
			g.TUNEnabled = parseBoolLoose(v)
			g.Mode = ""
			return nil
		},
		Info: "pure proxya-tun adapter without nftables interception; external routing may use it"},
}

func splitCSVField(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		for _, tok := range strings.Fields(p) {
			if tok != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

func effectiveLocalPreview(g *config.GatewayConfig) string {
	if !g.HasExplicitLocalProfile() {
		return ""
	}
	p := g.EffectiveLocalProfile()
	parts := []string{}
	if p.Primary != "" {
		parts = append(parts, "primary="+p.Primary)
	}
	if p.TCP != "" {
		parts = append(parts, "tcp="+p.TCP)
	}
	if p.UDP != "" {
		parts = append(parts, "udp="+p.UDP)
	}
	if p.QUIC != "" {
		parts = append(parts, "quic="+p.QUIC)
	}
	if g.LocalFallback != "" {
		parts = append(parts, "fallback="+g.LocalFallback)
	}
	return strings.Join(parts, " ")
}

func zoneDefaultPreview(g *config.GatewayConfig) string {
	if len(g.ZoneDefaultRelays) == 0 && len(g.ZoneDefaultTCPRelays) == 0 &&
		len(g.ZoneDefaultUDPRelays) == 0 && len(g.ZoneDefaultQUICPolicies) == 0 &&
		len(g.ZoneDefaultFallbacks) == 0 {
		return ""
	}
	// Full per-interface summary (target + overrides) so any edit of a zone
	// rule changes the value and is therefore seen by staged-change markers.
	set := map[string]bool{}
	for _, m := range []map[string]string{g.ZoneDefaultRelays, g.ZoneDefaultTCPRelays, g.ZoneDefaultUDPRelays, g.ZoneDefaultQUICPolicies, g.ZoneDefaultFallbacks} {
		for z := range m {
			set[z] = true
		}
	}
	var zones []string
	for z := range set {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	var parts []string
	for _, z := range zones {
		p := z + "=" + g.ZoneDefaultRelays[z]
		if v := g.ZoneDefaultTCPRelays[z]; v != "" {
			p += " tcp=" + v
		}
		if v := g.ZoneDefaultUDPRelays[z]; v != "" {
			p += " udp=" + v
		}
		if v := g.ZoneDefaultQUICPolicies[z]; v != "" {
			p += " quic=" + v
		}
		if v := g.ZoneDefaultFallbacks[z]; v != "" {
			p += " fallback=" + v
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "; ")
}

// Row layout: row 0 = pinned runtime (TProxy Rules), rows 1..N = registry
// fields, last row = read-only Rules summary. gwFieldRow maps a field index
// to its cursor row; gatewayFieldAt reverses it.
func gatewayGroupHeaderCount() int {
	seen := map[string]bool{}
	n := 0
	for i := range gatewayFields {
		g := gatewayFields[i].Group
		if !seen[g] {
			seen[g] = true
			n++
		}
	}
	return n
}

func gatewayFieldRow(fieldIdx int) int { return fieldIdx + 1 }
func gatewayRulesRow() int             { return len(gatewayFields) + 1 }
func gatewayRowCount() int             { return len(gatewayFields) + 2 }

func gatewayFieldAt(cursor int) *gwField {
	idx := cursor - 1
	if idx < 0 || idx >= len(gatewayFields) {
		return nil
	}
	return &gatewayFields[idx]
}

func gatewayFieldByKey(key string) *gwField {
	for i := range gatewayFields {
		if gatewayFields[i].Key == key {
			return &gatewayFields[i]
		}
	}
	return nil
}

// gatewayFieldStaged reports whether active/staging differ for this field,
// using effective (normalized) getters so "" vs auto/intercept do not
// spuriously count as pending.
func gatewayFieldStaged(f *gwField, active, staging *config.GatewayConfig) bool {
	if active == nil || staging == nil || f == nil || f.Get == nil {
		return true
	}
	return f.Get(active) != f.Get(staging)
}

// HasGatewayStagedChangesNow reports any pending staged gateway scalar change
// (registry-driven); rule collections are compared in HasGatewayStagedChanges.
func HasGatewayStagedChangesNow(active, staging *config.UserConfig) bool {
	if staging == nil {
		return false
	}
	if active == nil {
		return true
	}
	for i := range gatewayFields {
		f := &gatewayFields[i]
		if f.Kind == gwKindRoute {
			continue
		}
		if gatewayFieldStaged(f, &active.Gateway, &staging.Gateway) {
			return true
		}
	}
	return false
}

// validateGatewayFieldCandidate validates a prospective value against a copy
// so a bad edit never half-applies.
func validateGatewayFieldCandidate(cfg *config.UserConfig, f *gwField, v string) (config.GatewayConfig, error) {
	cand := cfg.Gateway
	if err := f.Set(&cand, v); err != nil {
		return cand, err
	}
	if err := config.ValidateGatewayDNS(&config.UserConfig{Role: cfg.Role, Gateway: cand, CustomOutbounds: cfg.CustomOutbounds}); err != nil {
		return cand, err
	}
	return cand, nil
}

// autoConfigValueForField returns the canonical `set <key> <value>` RHS to
// store inside the AUTO-CONFIG block for f, or "" when the key should be
// omitted/deleted from AUTO-CONFIG.
func autoConfigValueForField(f *gwField, gw *config.GatewayConfig) string {
	if f == nil || gw == nil {
		return ""
	}
	switch f.Key {
	case "state":
		return strings.TrimSpace(gw.State)
	case "mode":
		return gw.EffectiveMode()
	case "tproxy_port":
		if gw.TProxyPort > 0 {
			return strconv.Itoa(gw.TProxyPort)
		}
		return ""
	case "reload_drain":
		if gw.ReloadDrain > 0 {
			return strconv.Itoa(gw.ReloadDrain)
		}
		return ""
	case "local":
		return boolStr(gw.LocalEnabled)
	case "lan":
		return boolStr(gw.LANEnabled)
	case "nat":
		return boolStr(!gw.NATDisabled)
	case "fail_open":
		return boolStr(gw.FailOpen)
	case "tun":
		return boolStr(gw.EffectiveTUNEnabled())
	case "relay":
		return strings.TrimSpace(gw.RelayAlias)
	case "tcp_relay":
		return strings.TrimSpace(gw.TCPRelay)
	case "udp_relay":
		return strings.TrimSpace(gw.UDPRelay)
	case "quic":
		return strings.TrimSpace(gw.QUICPolicy)
	case "relay_fallback":
		return strings.TrimSpace(gw.RelayFallback)
	case "failover":
		return gw.EffectiveFailoverMode()
	case "failover_probe_url":
		return strings.TrimSpace(gw.FailoverProbeURL)
	case "dns_mode":
		return gw.EffectiveDNSMode()
	case "dns_listen":
		return strings.TrimSpace(gw.DNSListen)
	case "dns_strategy":
		return strings.TrimSpace(gw.DNSStrategy)
	case "dns_servers":
		return strings.Join(gw.DNSServers, ", ")
	case "bootstrap_dns":
		return strings.TrimSpace(gw.BootstrapDNS)
	case "bypass_dns":
		return strings.Join(gw.BypassDNS, ",")
	case "bypass_countries":
		return strings.Join(gw.BypassCountries, ",")
	default:
		if f.Get != nil {
			return strings.TrimSpace(f.Get(gw))
		}
		return ""
	}
}

// upsertAutoConfigKey updates or inserts a single `set <key> <value>` directive
// strictly inside the AUTO-CONFIG managed block (or deletes it strictly inside
// the block when value == ""). If no AUTO-CONFIG block exists and value != "",
// a minimal block containing ONLY this key is appended at EOF. Lines outside
// AUTO-CONFIG are never modified, removed, or moved.
func upsertAutoConfigKey(content, key, value string) string {
	canon := canonicalGatewayFieldKey(key)
	val := strings.TrimSpace(value)
	var lines []string
	if content != "" {
		lines = strings.Split(strings.TrimRight(content, "\n"), "\n")
	}
	begin, end := locateAutoConfigSpan(lines)

	if begin < 0 {
		if val == "" {
			return content
		}
		for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines,
			gatewayconf.AutoConfigBegin+" (managed by xray-proxya: set lines in this block are rewritten by CLI/TUI)",
			fmt.Sprintf("set %s %s", canon, val),
			gatewayconf.AutoConfigEnd,
		)
		return strings.Join(lines, "\n") + "\n"
	}

	hasEndMarker := end >= begin && end < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[end]), gatewayconf.AutoConfigEnd)
	rendered := fmt.Sprintf("set %s %s", canon, val)

	var out []string
	placed := false
	for i, line := range lines {
		if isLineInsideAutoConfig(lines, i, begin, end) {
			if rawKey, ok := parseSetDirectiveKey(line); ok && canonicalGatewayFieldKey(rawKey) == canon {
				if val != "" && !placed {
					out = append(out, rendered)
					placed = true
				}
				continue
			}
		}
		if hasEndMarker && i == end {
			if val != "" && !placed {
				out = append(out, rendered)
				placed = true
			}
			out = append(out, line)
			continue
		}
		out = append(out, line)
	}
	if !hasEndMarker {
		if val != "" && !placed {
			out = append(out, rendered)
		}
		out = append(out, gatewayconf.AutoConfigEnd)
	}
	return strings.Join(out, "\n") + "\n"
}

func upsertAutoConfigField(content string, f *gwField, cand *config.GatewayConfig) string {
	val := autoConfigValueForField(f, cand)
	content = upsertAutoConfigKey(content, f.Key, val)
	// Toggling tun=false clears legacy mode=tun when mode is managed inside AUTO-CONFIG.
	if f.Key == "tun" && !cand.EffectiveTUNEnabled() {
		lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
		begin, end := locateAutoConfigSpan(lines)
		for i, line := range lines {
			if !isLineInsideAutoConfig(lines, i, begin, end) {
				continue
			}
			if rawKey, ok := parseSetDirectiveKey(line); ok && canonicalGatewayFieldKey(rawKey) == "mode" {
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) >= 3 && strings.EqualFold(fields[2], "tun") {
					content = upsertAutoConfigKey(content, "mode", "tproxy")
				}
				break
			}
		}
	}
	return content
}

// persistGatewayField validates then commits one field edit into staging
// (config.json.staging + gateway.conf.staging) and returns the updated
// gateway.conf content. Outside-AUTO-CONFIG keys are refused without writing;
// unset/managed scalar keys are written into AUTO-CONFIG without touching or
// moving any lines outside the block.
func persistGatewayField(staging *config.UserConfig, f *gwField, v string) (string, error) {
	cand, err := validateGatewayFieldCandidate(staging, f, v)
	if err != nil {
		return "", err
	}
	existing := readStagingGatewayConf()
	readOnlyKeys, _, _, _ := parseGatewayConfOwnership(existing)
	if readOnlyKeys[canonicalGatewayFieldKey(f.Key)] {
		return "", fmt.Errorf("%s is read-only (defined outside AUTO-CONFIG in gateway.conf)", f.Label)
	}

	staging.Gateway = cand
	if err := staging.SaveJSON(true); err != nil {
		return "", err
	}

	var updatedContent string
	writeErr := gatewayconf.ModifyGatewayConf(func(content string) string {
		if strings.TrimSpace(content) == "" {
			content = gatewayconf.SyncAutoConfig("", &cand)
			content = gatewayconf.UpsertZoneInterfaces(content, &cand)
		} else {
			switch f.Key {
			case "wan", "lan_interfaces", "isolated_interfaces":
				content = gatewayconf.UpsertZoneInterfaces(content, &cand)
			default:
				content = upsertAutoConfigField(content, f, &cand)
			}
		}
		updatedContent = content
		return content
	})
	if writeErr != nil {
		return "", writeErr
	}
	return updatedContent, nil
}

// refreshGatewaySearch recomputes field candidates for the current query.
// Matching is case-insensitive substring over label, key, group and info,
// so users need not type the exact setting name.
func (m *Model) refreshGatewaySearch() {
	q := strings.ToLower(strings.TrimSpace(m.gwSearchQuery))
	m.gwSearchCandidates = nil
	m.gwSearchIdx = 0
	for i := range gatewayFields {
		f := &gatewayFields[i]
		if q == "" {
			m.gwSearchCandidates = append(m.gwSearchCandidates, i)
			continue
		}
		hay := strings.ToLower(f.Label + " " + f.Key + " " + f.Group + " " + f.Info)
		if strings.Contains(hay, q) {
			m.gwSearchCandidates = append(m.gwSearchCandidates, i)
		}
	}
}

func readStagingGatewayConf() string {
	// Reuse the loader's path resolution: staging file if present, else active.
	path := config.GetGatewayConfPathEx(true)
	data, err := os.ReadFile(path)
	if err != nil {
		path = config.GetGatewayConfPathEx(false)
		data, err = os.ReadFile(path)
		if err != nil {
			return ""
		}
	}
	return string(data)
}

// gatewayHasDomainRelay reports whether any enabled outbound (custom
// outbounds and guest outbounds, mirroring xray.collectProxyHostnames)
// uses a hostname (not an IP literal) as its server, in which case a
// missing bootstrap_dns risks a resolve-the-proxy chicken-and-egg loop.
func gatewayHasDomainRelay(staging *config.UserConfig) bool {
	if staging == nil {
		return false
	}
	for _, co := range staging.CustomOutbounds {
		if !co.Enabled {
			continue
		}
		if outboundServerHost(co.Config) != "" {
			return true
		}
	}
	for _, guest := range staging.Guests {
		if !guest.Enabled || guest.OutboundConf == nil {
			continue
		}
		if outboundServerHost(guest.OutboundConf) != "" {
			return true
		}
	}
	return false
}

func outboundServerHost(out map[string]interface{}) string {
	if out == nil {
		return ""
	}
	settings, _ := out["settings"].(map[string]interface{})
	if settings == nil {
		return ""
	}
	var raw string
	if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
		if first, ok := vnext[0].(map[string]interface{}); ok {
			raw, _ = first["address"].(string)
		}
	}
	if raw == "" {
		if servers, ok := settings["servers"].([]interface{}); ok && len(servers) > 0 {
			if first, ok := servers[0].(map[string]interface{}); ok {
				raw, _ = first["address"].(string)
			}
		}
	}
	if raw == "" {
		if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
			if first, ok := peers[0].(map[string]interface{}); ok {
				if ep, ok := first["endpoint"].(string); ok {
					if h, _, err := net.SplitHostPort(strings.TrimSpace(ep)); err == nil {
						raw = h
					} else {
						raw = ep
					}
				}
			}
		}
	}
	if raw == "" {
		raw, _ = settings["address"].(string)
	}
	host := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]"))
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func gatewayFieldStatus(f *gwField, staging *config.UserConfig, snap GatewaySnapshot) string {
	g := &staging.Gateway
	switch f.Key {
	case "state":
		if g.State == "" || g.State == "disabled" {
			return "NON READY"
		}
		return "READY"
	case "tun":
		if !g.EffectiveTUNEnabled() {
			return "DISABLED"
		}
		return "READY"
	case "lan_interfaces":
		ifaces := g.EffectiveLANInterfaces()
		if len(ifaces) == 0 {
			if g.LANEnabled {
				return "NON READY"
			}
			return "READY"
		}
		for _, name := range ifaces {
			if !snap.hasInterface(name) {
				return "NON READY"
			}
		}
		return "READY"
	case "wan":
		_, status := wanRowInfo(g.WANInterface, snap)
		return status
	case "nat":
		if g.NATDisabled {
			return "DISABLED"
		}
		return "READY"
	case "dns_mode":
		if err := config.ValidateGatewayDNS(staging); err != nil {
			return "NON READY"
		}
		return "READY"
	case "dns_servers":
		if len(g.DNSServers) == 0 {
			return "DEFAULT"
		}
		return "READY"
	case "bootstrap_dns":
		if strings.TrimSpace(g.BootstrapDNS) == "" {
			if gatewayHasDomainRelay(staging) {
				return "WARNING"
			}
			return "DEFAULT"
		}
		return "READY"
	case "relay":
		if g.RelayAlias == "" {
			return "DIRECT"
		}
		for _, co := range staging.CustomOutbounds {
			if co.Alias == g.RelayAlias {
				if co.Enabled {
					return "READY"
				}
				return "NON READY"
			}
		}
		return "NON READY"
	case "local", "lan", "fail_open":
		if f.Get(g) == "true" {
			return "UP"
		}
		return "DOWN"
	default:
		if f.Kind == gwKindRoute {
			return routeRowStatus(f.Key, snap)
		}
		return "READY"
	}
}

func gatewayFieldInfoText(f *gwField, g *config.GatewayConfig, snap GatewaySnapshot) string {
	if f.Key == "wan" {
		info, _ := wanRowInfo(g.WANInterface, snap)
		return info
	}
	v := ""
	if f.Get != nil {
		v = f.Get(g)
	}
	switch f.Kind {
	case gwKindBool:
		if v == "true" {
			return "ENABLE"
		}
		return "DISABLE"
	case gwKindRoute:
		if sum := routeRowSummary(f.Key, snap); sum != "" {
			return sum
		}
		if v == "" {
			return "-"
		}
		return v
	default:
		if v == "" {
			if f.Key == "state" {
				return "DISABLED"
			}
			return "-"
		}
		if f.Key == "dns_mode" || f.Key == "quic" || f.Key == "failover" {
			return strings.ToUpper(v)
		}
		return v
	}
}
