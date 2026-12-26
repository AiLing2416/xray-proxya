package gatewayconf

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"xray-proxya/internal/config"
)

// CompileOptions configure the behavior of the AST compiler.
type CompileOptions struct {
	UserConfig  *config.UserConfig
	ValidRelays []string
	DefaultMode string
}

// CompileOption is a function setting an option on CompileOptions.
type CompileOption func(*CompileOptions)

// WithUserConfig supplies an existing UserConfig for validating custom relay outbounds and mode.
func WithUserConfig(cfg *config.UserConfig) CompileOption {
	return func(o *CompileOptions) {
		o.UserConfig = cfg
		if cfg != nil {
			for _, co := range cfg.CustomOutbounds {
				if co.Enabled {
					o.ValidRelays = append(o.ValidRelays, co.Alias)
				}
			}
			if cfg.Gateway.Mode != "" {
				o.DefaultMode = cfg.Gateway.Mode
			}
		}
	}
}

// WithValidRelays supplies an explicit list of valid relay aliases.
func WithValidRelays(relays []string) CompileOption {
	return func(o *CompileOptions) {
		o.ValidRelays = append(o.ValidRelays, relays...)
	}
}

// WithDefaultMode sets the default gateway mode ("tproxy" or "tun").
func WithDefaultMode(mode string) CompileOption {
	return func(o *CompileOptions) {
		o.DefaultMode = mode
	}
}

// Compile compiles a ConfigAST into a config.GatewayConfig.
func Compile(ast *ConfigAST, opts ...CompileOption) (*config.GatewayConfig, error) {
	if ast == nil {
		return &config.GatewayConfig{Mode: "tproxy"}, nil
	}

	options := &CompileOptions{
		DefaultMode: "tproxy",
	}
	for _, opt := range opts {
		opt(options)
	}

	validRelaysMap := make(map[string]bool, len(options.ValidRelays))
	for _, r := range options.ValidRelays {
		validRelaysMap[r] = true
	}

	validateTarget := func(target string, line int) error {
		if target == "" {
			return &CompileError{Line: line, Msg: "rule target cannot be empty"}
		}
		if target == "direct" || target == "block" {
			return nil
		}
		if (options.UserConfig != nil && len(options.UserConfig.CustomOutbounds) > 0) || len(validRelaysMap) > 0 {
			if !validRelaysMap[target] {
				return &CompileError{Line: line, Msg: fmt.Sprintf("target relay %q does not exist or is disabled", target)}
			}
		}
		return nil
	}

	validateQUICOption := func(val string, line int) error {
		if val == "" {
			return &CompileError{Line: line, Msg: "quic= option cannot be empty"}
		}
		norm, err := config.ValidateRuleQUICPolicy(val)
		if err != nil {
			return &CompileError{Line: line, Msg: err.Error()}
		}
		switch norm {
		case config.QUICPolicyUDP, config.QUICPolicyTCP, config.QUICPolicyBlock, config.QUICPolicyDirect:
			return nil
		}
		if (options.UserConfig != nil && len(options.UserConfig.CustomOutbounds) > 0) || len(validRelaysMap) > 0 {
			if !validRelaysMap[norm] {
				return &CompileError{Line: line, Msg: fmt.Sprintf("quic= target %q is not a valid policy (udp, tcp, block, direct) or active relay alias", norm)}
			}
		}
		return nil
	}

	gwConfig := &config.GatewayConfig{
		Mode: options.DefaultMode,
	}

	// 1. Process Zones
	zoneMap := make(map[string]*ZoneDef, len(ast.Zones))
	for i := range ast.Zones {
		z := &ast.Zones[i]
		zoneMap[strings.ToLower(z.Name)] = z
	}

	if wanZone, ok := zoneMap["wan"]; ok && len(wanZone.Interfaces) > 0 {
		gwConfig.WANInterface = wanZone.Interfaces[0]
	}

	var lanInterfaces []string
	seenLAN := make(map[string]bool)
	var isolatedIfaces []string
	seenIsolated := make(map[string]bool)

	addIsolated := func(iface string, line int) error {
		iface = strings.TrimSpace(iface)
		if iface == "" {
			return nil
		}
		if err := config.ValidateInterfaceName(iface); err != nil {
			return &CompileError{Line: line, Msg: fmt.Sprintf("invalid isolated interface name %q: %v", iface, err)}
		}
		if iface == gwConfig.WANInterface {
			return &CompileError{Line: line, Msg: fmt.Sprintf("WAN interface %q cannot be configured as an isolated interface", iface)}
		}
		if !seenIsolated[iface] {
			seenIsolated[iface] = true
			isolatedIfaces = append(isolatedIfaces, iface)
		}
		return nil
	}

	for i := range ast.Zones {
		z := &ast.Zones[i]
		if strings.EqualFold(z.Name, "wan") {
			if z.Isolate {
				return nil, &CompileError{Line: z.Line, Msg: "WAN zone cannot be configured as an isolated zone"}
			}
			continue
		}
		for _, iface := range z.Interfaces {
			if !seenLAN[iface] {
				seenLAN[iface] = true
				lanInterfaces = append(lanInterfaces, iface)
			}
		}
		if z.Isolate {
			for _, iface := range z.Interfaces {
				if err := addIsolated(iface, z.Line); err != nil {
					return nil, err
				}
			}
		}
	}
	gwConfig.LANInterfaces = lanInterfaces
	if len(lanInterfaces) > 0 {
		gwConfig.LANInterface = lanInterfaces[0]
	}

	if gwConfig.WANInterface != "" {
		for _, lan := range gwConfig.LANInterfaces {
			if lan == gwConfig.WANInterface {
				wanLine := 0
				if wz := zoneMap["wan"]; wz != nil {
					wanLine = wz.Line
				}
				return nil, &CompileError{Line: wanLine, Msg: fmt.Sprintf("WAN interface %q cannot also be configured as a LAN interface", lan)}
			}
		}
	}

	// 2. Process Devices
	devMap := make(map[string]*DeviceDef, len(ast.Devices))
	for i := range ast.Devices {
		dev := &ast.Devices[i]
		devMap[strings.ToLower(dev.Name)] = dev
		if dev.Zone != "" {
			z := zoneMap[strings.ToLower(dev.Zone)]
			if z == nil {
				return nil, &CompileError{Line: dev.Line, Msg: fmt.Sprintf("device %q references undefined zone %q", dev.Name, dev.Zone)}
			}
			if strings.EqualFold(dev.Zone, "wan") {
				return nil, &CompileError{Line: dev.Line, Msg: fmt.Sprintf("device %q cannot belong to WAN zone", dev.Name)}
			}
		}
	}

	// 3. Process Groups
	groupMap := make(map[string]*GroupDef, len(ast.Groups))
	for i := range ast.Groups {
		grp := &ast.Groups[i]
		groupMap[strings.ToLower(grp.Name)] = grp
	}

	var expandGroup func(grpName string, visited map[string]bool, line int) ([]*DeviceDef, error)
	expandGroup = func(grpName string, visited map[string]bool, line int) ([]*DeviceDef, error) {
		grpKey := strings.ToLower(grpName)
		if visited[grpKey] {
			return nil, &CompileError{Line: line, Msg: fmt.Sprintf("circular group reference detected involving %q", grpName)}
		}
		visited[grpKey] = true

		grp := groupMap[grpKey]
		if grp == nil {
			return nil, &CompileError{Line: line, Msg: fmt.Sprintf("undefined group %q", grpName)}
		}

		var devs []*DeviceDef
		for _, item := range grp.Items {
			itemKey := strings.ToLower(item)
			if d, ok := devMap[itemKey]; ok {
				devs = append(devs, d)
			} else if g, ok := groupMap[itemKey]; ok {
				subVisited := make(map[string]bool, len(visited)+1)
				for k, v := range visited {
					subVisited[k] = v
				}
				subDevs, err := expandGroup(g.Name, subVisited, line)
				if err != nil {
					return nil, err
				}
				devs = append(devs, subDevs...)
			} else {
				return nil, &CompileError{Line: line, Msg: fmt.Sprintf("group %q references undefined item %q", grp.Name, item)}
			}
		}
		return devs, nil
	}

	// Pre-validate all groups for circular references or missing devices
	for i := range ast.Groups {
		grp := &ast.Groups[i]
		if _, err := expandGroup(grp.Name, make(map[string]bool), grp.Line); err != nil {
			return nil, err
		}
	}

	// 4. Process Global Settings (set ...)
	type seenSetEntry struct {
		key  string
		line int
	}
	seenSets := make(map[string]seenSetEntry, len(ast.Sets))
	var localExplicit *bool
	var lanExplicit *bool
	setRelayExplicit := false
	setTCPRelayLine := 0
	setUDPRelayLine := 0
	for _, s := range ast.Sets {
		k := strings.ToLower(strings.TrimSpace(s.Key))
		v := strings.TrimSpace(s.Value)
		canonKey := canonicalSetKey(k)
		if prev, dup := seenSets[canonKey]; dup {
			msg := fmt.Sprintf("duplicate set directive %q (previously defined at line %d)", k, prev.line)
			if k != prev.key {
				msg = fmt.Sprintf("duplicate set directive %q (conflicts with %q previously defined at line %d)", k, prev.key, prev.line)
			}
			return nil, &CompileError{Line: s.Line, Msg: msg}
		}
		seenSets[canonKey] = seenSetEntry{key: k, line: s.Line}
		switch k {
		case "state":
			vLower := strings.ToLower(v)
			if vLower != "disabled" && vLower != "forward-only" && vLower != "proxy" {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid gateway state %q (allowed: disabled, forward-only, proxy)", v)}
			}
			gwConfig.State = vLower
		case "mode":
			vLower := strings.ToLower(v)
			if vLower != "tproxy" && vLower != "tun" {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid gateway mode %q (allowed: tproxy, tun)", v)}
			}
			gwConfig.Mode = vLower
			if vLower == "tun" {
				gwConfig.TUNEnabled = true
			}
		case "tun", "tun_enabled":
			b, err := parseBoolValue(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid tun value %q: %v", v, err)}
			}
			gwConfig.TUNEnabled = b
		case "nat":
			b, err := parseBoolValue(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid nat value %q: %v", v, err)}
			}
			gwConfig.NATDisabled = !b
		case "nat_disabled":
			b, err := parseBoolValue(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid nat_disabled value %q: %v", v, err)}
			}
			gwConfig.NATDisabled = b
		case "wan", "wan_interface":
			if strings.EqualFold(v, "auto") || v == "" {
				gwConfig.WANInterface = ""
			} else {
				if err := config.ValidateInterfaceName(v); err != nil {
					return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid wan interface %q: %v", v, err)}
				}
				gwConfig.WANInterface = v
			}
		case "tproxy_port", "tproxy":
			port, err := strconv.Atoi(v)
			if err != nil || port < 1 || port > 65535 {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid tproxy_port %q: must be between 1 and 65535", v)}
			}
			gwConfig.TProxyPort = port
		case "reload_drain":
			secs, err := strconv.Atoi(v)
			if err != nil || secs < 0 || secs > config.MaxReloadDrainSeconds {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid reload_drain %q: must be an integer between 0 and %d seconds", v, config.MaxReloadDrainSeconds)}
			}
			gwConfig.ReloadDrain = secs
		case "bypass_countries":
			parts := strings.Split(v, ",")
			var countries []string
			for _, p := range parts {
				for _, c := range strings.Fields(p) {
					c = strings.ToUpper(strings.TrimSpace(c))
					if c != "" {
						countries = append(countries, c)
					}
				}
			}
			gwConfig.BypassCountries = countries
		case "bypass_dns":
			parts := strings.Split(v, ",")
			var bypass []string
			for _, p := range parts {
				for _, item := range strings.Fields(p) {
					item = strings.TrimSpace(item)
					if item != "" {
						bypass = append(bypass, item)
					}
				}
			}
			gwConfig.BypassDNS = bypass
		case "dns_mode":
			norm, err := config.NormalizeDNSMode(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: err.Error()}
			}
			gwConfig.DNSMode = norm
		case "dns_listen":
			if strings.EqualFold(v, "off") || strings.EqualFold(v, "none") || strings.EqualFold(v, "disabled") || v == "" {
				gwConfig.DNSListen = ""
			} else {
				_, _, norm, err := config.ParseDNSListen(v)
				if err != nil {
					return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid dns_listen %q: %v", v, err)}
				}
				gwConfig.DNSListen = norm
			}
		case "dns_strategy":
			norm, ok := config.NormalizeDNSQueryStrategy(v)
			if !ok {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid dns_strategy %q (must be UseIP, UseIPv4, or UseIPv6)", v)}
			}
			gwConfig.DNSStrategy = norm
		case "dns_servers":
			parts := strings.Split(v, ",")
			var servers []string
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p == "" {
					continue
				}
				norm, err := config.ValidateDNSServerEntry(p)
				if err != nil {
					return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid dns_server %q: %v", p, err)}
				}
				servers = append(servers, norm)
			}
			gwConfig.DNSServers = servers
		case "bootstrap_dns", "dns_bootstrap":
			if strings.EqualFold(v, "off") || strings.EqualFold(v, "none") || strings.EqualFold(v, "disabled") || v == "" {
				gwConfig.BootstrapDNS = ""
			} else {
				if strings.Contains(v, ",") || len(strings.Fields(v)) > 1 {
					return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("bootstrap_dns accepts a single DNS server entry, got %q", v)}
				}
				norm, err := config.ValidateDNSServerEntry(v)
				if err != nil {
					return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid bootstrap_dns %q: %v", v, err)}
				}
				gwConfig.BootstrapDNS = norm
			}
		case "relay", "relay_alias":
			vNorm := config.NormalizeGatewayTarget(v)
			if vNorm != "" {
				if err := validateTarget(vNorm, s.Line); err != nil {
					return nil, err
				}
				setRelayExplicit = true
			}
			gwConfig.RelayAlias = vNorm
		case "relay_fallback":
			vTrim := strings.TrimSpace(v)
			if len(vTrim) >= 2 && ((vTrim[0] == '"' && vTrim[len(vTrim)-1] == '"') || (vTrim[0] == '\'' && vTrim[len(vTrim)-1] == '\'')) {
				vTrim = strings.TrimSpace(vTrim[1 : len(vTrim)-1])
			}
			if vTrim == "" || strings.EqualFold(vTrim, "off") || strings.EqualFold(vTrim, "none") || strings.EqualFold(vTrim, "disabled") {
				gwConfig.RelayFallback = ""
			} else {
				fb, err := config.ParseGatewayFallback(vTrim)
				if err != nil {
					return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid relay_fallback %q: %v", v, err)}
				}
				for _, c := range fb.Candidates {
					if err := validateTarget(c, s.Line); err != nil {
						return nil, err
					}
				}
				gwConfig.RelayFallback = fb.String()
			}
		case "tcp_relay", "tcp_relay_alias":
			vNorm := config.NormalizeGatewayTarget(v)
			if err := validateTarget(vNorm, s.Line); err != nil {
				return nil, err
			}
			gwConfig.TCPRelay = vNorm
			setTCPRelayLine = s.Line
		case "udp_relay", "udp_relay_alias":
			vNorm := config.NormalizeGatewayTarget(v)
			if err := validateTarget(vNorm, s.Line); err != nil {
				return nil, err
			}
			gwConfig.UDPRelay = vNorm
			setUDPRelayLine = s.Line
		case "quic", "quic_policy":
			norm, err := config.NormalizeQUICPolicy(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: err.Error()}
			}
			gwConfig.QUICPolicy = norm
		case "failover", "failover_mode":
			norm, err := config.NormalizeFailoverMode(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: err.Error()}
			}
			gwConfig.FailoverMode = norm
		case "failover_probe_url":
			norm, err := config.NormalizeFailoverProbeURL(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid failover_probe_url %q: %v", v, err)}
			}
			gwConfig.FailoverProbeURL = norm
		case "local", "local_enabled":
			b, err := parseBoolValue(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid local value %q: %v", v, err)}
			}
			gwConfig.LocalEnabled = b
			localExplicit = &b
		case "lan", "lan_enabled":
			b, err := parseBoolValue(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid lan value %q: %v", v, err)}
			}
			gwConfig.LANEnabled = b
			lanExplicit = &b
		case "fail_open", "failopen":
			b, err := parseBoolValue(v)
			if err != nil {
				return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid fail_open value %q: %v", v, err)}
			}
			gwConfig.FailOpen = b
		case "lan_interfaces", "lan_interface":
			parts := strings.Split(v, ",")
			var ifaces []string
			for _, p := range parts {
				iface := strings.TrimSpace(p)
				if iface == "" {
					continue
				}
				if err := config.ValidateInterfaceName(iface); err != nil {
					return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("invalid lan interface %q: %v", iface, err)}
				}
				ifaces = append(ifaces, iface)
			}
			gwConfig.LANInterfaces = ifaces
			if len(ifaces) > 0 {
				gwConfig.LANInterface = ifaces[0]
			}
		default:
			return nil, &CompileError{Line: s.Line, Msg: fmt.Sprintf("unknown configuration parameter %q in set directive", s.Key)}
		}
	}

	if (gwConfig.TCPRelay != "") != (gwConfig.UDPRelay != "") && !setRelayExplicit {
		errLine := setTCPRelayLine
		which := "tcp_relay"
		other := "udp_relay"
		if gwConfig.UDPRelay != "" {
			errLine = setUDPRelayLine
			which = "udp_relay"
			other = "tcp_relay"
		}
		return nil, &CompileError{
			Line: errLine,
			Msg:  fmt.Sprintf("set %s requires 'set relay <target>' (or an explicit 'set %s <target>')", which, other),
		}
	}

	if gwConfig.WANInterface != "" {
		for _, lan := range gwConfig.LANInterfaces {
			if lan == gwConfig.WANInterface {
				return nil, &CompileError{Msg: fmt.Sprintf("WAN interface %q cannot also be configured as a LAN interface", lan)}
			}
		}
	}

	// 5. Process Rules (Two-pass compilation so zone/set declaration order never matters)
	var rules []config.GatewayRule
	addRule := func(r config.GatewayRule, line int, enableLAN bool) error {
		norm, err := config.ValidateGatewayRule(r)
		if err != nil {
			return &CompileError{Line: line, Msg: err.Error()}
		}
		rules = append(rules, norm)
		if enableLAN {
			gwConfig.LANEnabled = true
		}
		return nil
	}

	extractRuleOverrides := func(r RuleAST) (string, string, string, string, error) {
		var tcpTarget, udpTarget, quicPolicy, fallback string
		seenTCP, seenUDP, seenQUIC, seenFallback := false, false, false, false
		for _, opt := range r.Options {
			k := strings.ToLower(strings.TrimSpace(opt.Key))
			switch k {
			case "tcp":
				if seenTCP {
					return "", "", "", "", &CompileError{Line: r.Line, Msg: "duplicate tcp= option on rule"}
				}
				seenTCP = true
				val := config.NormalizeGatewayTarget(opt.Value)
				if val == "" {
					return "", "", "", "", &CompileError{Line: r.Line, Msg: "tcp= option cannot be empty"}
				}
				if err := validateTarget(val, r.Line); err != nil {
					return "", "", "", "", err
				}
				tcpTarget = val
			case "udp":
				if seenUDP {
					return "", "", "", "", &CompileError{Line: r.Line, Msg: "duplicate udp= option on rule"}
				}
				seenUDP = true
				val := config.NormalizeGatewayTarget(opt.Value)
				if val == "" {
					return "", "", "", "", &CompileError{Line: r.Line, Msg: "udp= option cannot be empty"}
				}
				if err := validateTarget(val, r.Line); err != nil {
					return "", "", "", "", err
				}
				udpTarget = val
			case "quic":
				if seenQUIC {
					return "", "", "", "", &CompileError{Line: r.Line, Msg: "duplicate quic= option on rule"}
				}
				seenQUIC = true
				val := config.NormalizeRuleQUICPolicy(opt.Value)
				if err := validateQUICOption(val, r.Line); err != nil {
					return "", "", "", "", err
				}
				quicPolicy = val
			case "fallback":
				if seenFallback {
					return "", "", "", "", &CompileError{Line: r.Line, Msg: "duplicate fallback= option on rule"}
				}
				seenFallback = true
				fb, err := config.ParseGatewayFallback(opt.Value)
				if err != nil {
					return "", "", "", "", &CompileError{Line: r.Line, Msg: fmt.Sprintf("invalid fallback= option %q: %v", opt.Value, err)}
				}
				for _, c := range fb.Candidates {
					if err := validateTarget(c, r.Line); err != nil {
						return "", "", "", "", err
					}
				}
				fallback = fb.String()
			}
		}
		return tcpTarget, udpTarget, quicPolicy, fallback, nil
	}

	type parsedRuleOverrides struct {
		tcp      string
		udp      string
		quic     string
		fallback string
	}
	ruleOverrides := make([]parsedRuleOverrides, len(ast.Rules))

	// Pass 1: Validate targets/isolate/tcp/udp/quic/fallback options, resolve local rule, zone defaults, and RelayAlias.
	hasProxyZone := false
	lanZoneDirect := false
	for idx, r := range ast.Rules {
		rTarget := config.NormalizeGatewayTarget(r.Target)
		if err := validateTarget(rTarget, r.Line); err != nil {
			return nil, err
		}
		rTCP, rUDP, rQUIC, rFallback, err := extractRuleOverrides(r)
		if err != nil {
			return nil, err
		}
		ruleOverrides[idx] = parsedRuleOverrides{tcp: rTCP, udp: rUDP, quic: rQUIC, fallback: rFallback}

		isIsolate := false
		if isoVal, ok := r.Option("isolate"); ok {
			isoVal = strings.ToLower(strings.TrimSpace(isoVal))
			if isoVal == "true" || isoVal == "" || isoVal == "1" || isoVal == "yes" {
				isIsolate = true
			} else if isoVal != "false" && isoVal != "0" && isoVal != "no" {
				return nil, &CompileError{Line: r.Line, Msg: fmt.Sprintf("invalid isolate value %q: expected true or false", isoVal)}
			}
		}

		if isIsolate {
			switch r.Kind {
			case SubjectZone:
				zoneName := strings.ToLower(r.SubjectValue)
				z := zoneMap[zoneName]
				if z == nil {
					return nil, &CompileError{Line: r.Line, Msg: fmt.Sprintf("rule references undefined zone %q", r.SubjectValue)}
				}
				if zoneName == "wan" {
					return nil, &CompileError{Line: r.Line, Msg: "cannot apply isolate to WAN zone"}
				}
				for _, iface := range z.Interfaces {
					if err := addIsolated(iface, r.Line); err != nil {
						return nil, err
					}
				}
			case SubjectInterface:
				if err := addIsolated(r.SubjectValue, r.Line); err != nil {
					return nil, err
				}
			default:
				return nil, &CompileError{Line: r.Line, Msg: fmt.Sprintf("isolate option is only supported on zone or interface rules, got %s", r.Kind)}
			}
		}

		switch r.Kind {
		case SubjectLocal:
			lp := config.ResolveGatewayRouteProfileWithQUIC(rTarget, rTCP, rUDP, rQUIC)
			if lp.TCP == "block" {
				return nil, &CompileError{Line: r.Line, Msg: "local rule cannot resolve TCP target to 'block' (it would drop host/DNS traffic); use 'local -> direct' to disable proxy for host traffic or override tcp=<target>"}
			}
			if lp.IsPureDirect() {
				gwConfig.LocalEnabled = false
				gwConfig.LocalRelay = ""
				gwConfig.LocalTCPRelay = ""
				gwConfig.LocalUDPRelay = ""
				gwConfig.LocalQUICPolicy = ""
				gwConfig.LocalFallback = ""
			} else {
				gwConfig.LocalEnabled = true
				gwConfig.LocalRelay = rTarget
				gwConfig.LocalTCPRelay = rTCP
				gwConfig.LocalUDPRelay = rUDP
				gwConfig.LocalQUICPolicy = rQUIC
				gwConfig.LocalFallback = rFallback
			}
		case SubjectZone:
			zoneName := strings.ToLower(r.SubjectValue)
			z := zoneMap[zoneName]
			if z == nil {
				return nil, &CompileError{Line: r.Line, Msg: fmt.Sprintf("rule references undefined zone %q", r.SubjectValue)}
			}
			if zoneName == "wan" {
				return nil, &CompileError{Line: r.Line, Msg: "cannot apply gateway routing rule to WAN zone"}
			}
			zp := config.ResolveGatewayRouteProfileWithQUIC(rTarget, rTCP, rUDP, rQUIC)
			if zp.UsesRelay() || zp.IsSplit() || (!zp.IsPureDirect() && !zp.IsPureBlock()) {
				if zp.UsesRelay() || zp.NeedsQUICSniffing(gwConfig.EffectiveQUICPolicy()) {
					hasProxyZone = true
				}
				gwConfig.LANEnabled = true
				if gwConfig.ZoneDefaultRelays == nil {
					gwConfig.ZoneDefaultRelays = make(map[string]string)
				}
				for _, iface := range z.Interfaces {
					gwConfig.ZoneDefaultRelays[iface] = rTarget
					if rTCP != "" {
						if gwConfig.ZoneDefaultTCPRelays == nil {
							gwConfig.ZoneDefaultTCPRelays = make(map[string]string)
						}
						gwConfig.ZoneDefaultTCPRelays[iface] = rTCP
					} else {
						delete(gwConfig.ZoneDefaultTCPRelays, iface)
					}
					if rUDP != "" {
						if gwConfig.ZoneDefaultUDPRelays == nil {
							gwConfig.ZoneDefaultUDPRelays = make(map[string]string)
						}
						gwConfig.ZoneDefaultUDPRelays[iface] = rUDP
					} else {
						delete(gwConfig.ZoneDefaultUDPRelays, iface)
					}
					if rQUIC != "" {
						if gwConfig.ZoneDefaultQUICPolicies == nil {
							gwConfig.ZoneDefaultQUICPolicies = make(map[string]string)
						}
						gwConfig.ZoneDefaultQUICPolicies[iface] = rQUIC
					} else {
						delete(gwConfig.ZoneDefaultQUICPolicies, iface)
					}
					if rFallback != "" {
						if gwConfig.ZoneDefaultFallbacks == nil {
							gwConfig.ZoneDefaultFallbacks = make(map[string]string)
						}
						gwConfig.ZoneDefaultFallbacks[iface] = rFallback
					} else {
						delete(gwConfig.ZoneDefaultFallbacks, iface)
					}
				}
				if zoneName == "lan" && !setRelayExplicit && gwConfig.RelayAlias == "" && gwConfig.TCPRelay == "" && gwConfig.UDPRelay == "" && rTCP == "" && rUDP == "" && rQUIC == "" && rFallback == "" && config.IsRelayAliasTarget(rTarget) {
					gwConfig.RelayAlias = rTarget
				}
			} else if zoneName == "lan" && zp.IsPureDirect() {
				lanZoneDirect = true
				for _, iface := range z.Interfaces {
					delete(gwConfig.ZoneDefaultRelays, iface)
					delete(gwConfig.ZoneDefaultTCPRelays, iface)
					delete(gwConfig.ZoneDefaultUDPRelays, iface)
					delete(gwConfig.ZoneDefaultQUICPolicies, iface)
					delete(gwConfig.ZoneDefaultFallbacks, iface)
				}
			} else {
				for _, iface := range z.Interfaces {
					delete(gwConfig.ZoneDefaultRelays, iface)
					delete(gwConfig.ZoneDefaultTCPRelays, iface)
					delete(gwConfig.ZoneDefaultUDPRelays, iface)
					delete(gwConfig.ZoneDefaultQUICPolicies, iface)
					delete(gwConfig.ZoneDefaultFallbacks, iface)
				}
			}
		}
	}
	if len(gwConfig.ZoneDefaultRelays) == 0 {
		gwConfig.ZoneDefaultRelays = nil
	}
	if len(gwConfig.ZoneDefaultTCPRelays) == 0 {
		gwConfig.ZoneDefaultTCPRelays = nil
	}
	if len(gwConfig.ZoneDefaultUDPRelays) == 0 {
		gwConfig.ZoneDefaultUDPRelays = nil
	}
	if len(gwConfig.ZoneDefaultQUICPolicies) == 0 {
		gwConfig.ZoneDefaultQUICPolicies = nil
	}
	if len(gwConfig.ZoneDefaultFallbacks) == 0 {
		gwConfig.ZoneDefaultFallbacks = nil
	}
	if lanZoneDirect && !hasProxyZone && lanExplicit == nil {
		gwConfig.LANEnabled = false
	}

	devNames := make([]string, 0, len(devMap))
	for name := range devMap {
		devNames = append(devNames, name)
	}
	sort.Strings(devNames)

	zoneNames := make([]string, 0, len(zoneMap))
	for name := range zoneMap {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)

	// Pass 2: Expand zone overrides, device/group aliases, and client rules.
	defaultProfile := gwConfig.EffectiveDefaultProfile()
	for idx, r := range ast.Rules {
		rTarget := config.NormalizeGatewayTarget(r.Target)
		rTCP := ruleOverrides[idx].tcp
		rUDP := ruleOverrides[idx].udp
		rQUIC := ruleOverrides[idx].quic
		rFallback := ruleOverrides[idx].fallback
		switch r.Kind {
		case SubjectRule:
			if err := addRule(config.GatewayRule{
				MAC:        r.MAC,
				IP:         r.IP,
				Interface:  r.Interface,
				Target:     rTarget,
				TCPTarget:  rTCP,
				UDPTarget:  rUDP,
				QUICPolicy: rQUIC,
				Fallback:   rFallback,
			}, r.Line, true); err != nil {
				return nil, err
			}

		case SubjectLocal:
			// Already handled in Pass 1.

		case SubjectZone:
			zoneName := strings.ToLower(r.SubjectValue)
			z := zoneMap[zoneName]
			zp := config.ResolveGatewayRouteProfileWithQUIC(rTarget, rTCP, rUDP, rQUIC)
			isLanPureDirect := zoneName == "lan" && zp.IsPureDirect()
			if zp.IsPureDirect() || zp.IsPureBlock() || defaultProfile.IsEmpty() || zp != defaultProfile || rFallback != "" {
				for _, iface := range z.Interfaces {
					if err := addRule(config.GatewayRule{
						Interface:  iface,
						Target:     rTarget,
						TCPTarget:  rTCP,
						UDPTarget:  rUDP,
						QUICPolicy: rQUIC,
						Fallback:   rFallback,
					}, r.Line, !isLanPureDirect); err != nil {
						return nil, err
					}
				}
			}

		case SubjectDevice:
			d := devMap[strings.ToLower(r.SubjectValue)]
			if d == nil {
				return nil, &CompileError{Line: r.Line, Msg: fmt.Sprintf("undefined device %q", r.SubjectValue)}
			}
			ruleIface, _ := r.Option("interface")
			if ruleIface == "" {
				ruleIface, _ = r.Option("iface")
			}
			if ruleIface != "" {
				if err := addRule(config.GatewayRule{MAC: d.MAC, Interface: ruleIface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
					return nil, err
				}
			} else if d.Zone != "" && zoneMap[strings.ToLower(d.Zone)] != nil && len(zoneMap[strings.ToLower(d.Zone)].Interfaces) > 0 {
				for _, iface := range zoneMap[strings.ToLower(d.Zone)].Interfaces {
					if err := addRule(config.GatewayRule{MAC: d.MAC, Interface: iface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
						return nil, err
					}
				}
			} else {
				if err := addRule(config.GatewayRule{MAC: d.MAC, Interface: "", Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
					return nil, err
				}
			}

		case SubjectGroup:
			devs, err := expandGroup(r.SubjectValue, make(map[string]bool), r.Line)
			if err != nil {
				return nil, err
			}
			ruleIface, _ := r.Option("interface")
			if ruleIface == "" {
				ruleIface, _ = r.Option("iface")
			}
			seenMACs := make(map[string]bool)
			for _, d := range devs {
				if seenMACs[d.MAC] {
					continue
				}
				seenMACs[d.MAC] = true
				if ruleIface != "" {
					if err := addRule(config.GatewayRule{MAC: d.MAC, Interface: ruleIface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
						return nil, err
					}
				} else if d.Zone != "" && zoneMap[strings.ToLower(d.Zone)] != nil && len(zoneMap[strings.ToLower(d.Zone)].Interfaces) > 0 {
					for _, iface := range zoneMap[strings.ToLower(d.Zone)].Interfaces {
						if err := addRule(config.GatewayRule{MAC: d.MAC, Interface: iface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
							return nil, err
						}
					}
				} else {
					if err := addRule(config.GatewayRule{MAC: d.MAC, Interface: "", Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
						return nil, err
					}
				}
			}

		case SubjectMAC:
			ruleIface, _ := r.Option("interface")
			if ruleIface == "" {
				ruleIface, _ = r.Option("iface")
			}
			if err := addRule(config.GatewayRule{MAC: r.SubjectValue, Interface: ruleIface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
				return nil, err
			}

		case SubjectInterface:
			macVal, _ := r.Option("mac")
			if err := addRule(config.GatewayRule{Interface: r.SubjectValue, MAC: macVal, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
				return nil, err
			}

		case SubjectIP:
			ipStr := r.SubjectValue
			// 1. Exact match with a device IP (preserve IP constraint alongside MAC)
			var matchedDev *DeviceDef
			for _, name := range devNames {
				d := devMap[name]
				if d.IP == ipStr {
					matchedDev = d
					break
				}
			}
			if matchedDev != nil {
				ruleIface, _ := r.Option("interface")
				if ruleIface == "" {
					ruleIface, _ = r.Option("iface")
				}
				if ruleIface != "" {
					if err := addRule(config.GatewayRule{MAC: matchedDev.MAC, IP: ipStr, Interface: ruleIface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
						return nil, err
					}
				} else if matchedDev.Zone != "" && zoneMap[strings.ToLower(matchedDev.Zone)] != nil && len(zoneMap[strings.ToLower(matchedDev.Zone)].Interfaces) > 0 {
					for _, iface := range zoneMap[strings.ToLower(matchedDev.Zone)].Interfaces {
						if err := addRule(config.GatewayRule{MAC: matchedDev.MAC, IP: ipStr, Interface: iface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
							return nil, err
						}
					}
				} else {
					if err := addRule(config.GatewayRule{MAC: matchedDev.MAC, IP: ipStr, Interface: "", Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
						return nil, err
					}
				}
				continue
			}

			// 2. Zone subnet match: bind interface constraint while retaining L3 IP/subnet
			ruleIface, _ := r.Option("interface")
			if ruleIface == "" {
				ruleIface, _ = r.Option("iface")
			}
			if ruleIface == "" {
				var matchedZone *ZoneDef
				for _, zName := range zoneNames {
					z := zoneMap[zName]
					for _, s := range z.Subnets {
						if ipOrCIDRInZoneSubnet(ipStr, s) {
							matchedZone = z
							break
						}
					}
					if matchedZone != nil {
						break
					}
				}
				if matchedZone != nil && len(matchedZone.Interfaces) > 0 {
					for _, iface := range matchedZone.Interfaces {
						if err := addRule(config.GatewayRule{IP: ipStr, Interface: iface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
							return nil, err
						}
					}
					continue
				}
			}

			// 3. Native L3 IP or CIDR rule (not bound to any device MAC)
			if err := addRule(config.GatewayRule{IP: ipStr, Interface: ruleIface, Target: rTarget, TCPTarget: rTCP, UDPTarget: rUDP, QUICPolicy: rQUIC, Fallback: rFallback}, r.Line, true); err != nil {
				return nil, err
			}
			continue

		default:
			return nil, &CompileError{Line: r.Line, Msg: fmt.Sprintf("unsupported rule kind %q", r.Kind)}
		}
	}

	gwConfig.Rules = rules
	sort.Strings(isolatedIfaces)
	gwConfig.IsolatedInterfaces = isolatedIfaces

	// 6. Process Static DNS Records / Internal Hosts
	if len(ast.DNSRecords) > 0 {
		if gwConfig.DNSRecords == nil {
			gwConfig.DNSRecords = make(map[string][]string)
		}
		for _, d := range ast.DNSRecords {
			existing := gwConfig.DNSRecords[d.Domain]
			if len(existing) == 0 {
				gwConfig.DNSRecords[d.Domain] = append([]string(nil), d.IPs...)
				continue
			}
			seen := make(map[string]bool, len(existing))
			for _, ip := range existing {
				seen[ip] = true
			}
			for _, ip := range d.IPs {
				if !seen[ip] {
					seen[ip] = true
					existing = append(existing, ip)
				}
			}
			gwConfig.DNSRecords[d.Domain] = existing
		}
	}

	// 7. Process Port Forwarding Rules
	var portForwards []config.PortForwardRule
	for _, f := range ast.Forwards {
		var targetIP string
		// 1. Check if target is a defined device
		if d, ok := devMap[strings.ToLower(f.Target)]; ok {
			if strings.TrimSpace(d.IP) == "" {
				return nil, &CompileError{Line: f.Line, Msg: fmt.Sprintf("device %q referenced in port forward has no ip configured (add ip=<address> to def device)", d.Name)}
			}
			parsedIP := net.ParseIP(strings.TrimSpace(d.IP))
			if parsedIP == nil {
				return nil, &CompileError{Line: f.Line, Msg: fmt.Sprintf("device %q has invalid ip %q", d.Name, d.IP)}
			}
			targetIP = parsedIP.String()
		} else {
			// 2. Target must be a valid single IP
			parsedIP := net.ParseIP(strings.TrimSpace(f.Target))
			if parsedIP == nil {
				return nil, &CompileError{Line: f.Line, Msg: fmt.Sprintf("port forward target %q is neither a defined device nor a valid IP address", f.Target)}
			}
			targetIP = parsedIP.String()
		}

		if f.WANPort < 1 || f.WANPort > 65535 {
			return nil, &CompileError{Line: f.Line, Msg: fmt.Sprintf("invalid WAN port %d: must be between 1 and 65535", f.WANPort)}
		}
		if f.TargetPort < 1 || f.TargetPort > 65535 {
			return nil, &CompileError{Line: f.Line, Msg: fmt.Sprintf("invalid target port %d: must be between 1 and 65535", f.TargetPort)}
		}

		proto, err := config.NormalizePortForwardProto(f.Proto)
		if err != nil {
			return nil, &CompileError{Line: f.Line, Msg: err.Error()}
		}

		// Check for duplicate WAN port + proto conflict
		for _, prev := range portForwards {
			if prev.WANPort == f.WANPort && config.PortForwardProtoOverlap(prev.Proto, proto) {
				return nil, &CompileError{
					Line: f.Line,
					Msg:  fmt.Sprintf("duplicate port forward on WAN port %d with conflicting proto (%s vs %s)", f.WANPort, proto, prev.Proto),
				}
			}
		}

		portForwards = append(portForwards, config.PortForwardRule{
			WANPort:    f.WANPort,
			TargetIP:   targetIP,
			TargetPort: f.TargetPort,
			Proto:      proto,
		})
	}
	gwConfig.PortForwards = portForwards

	// 8. Process Destination-Domain Routing Rules
	if len(ast.DomainRules) > 0 {
		domainRules := make([]config.GatewayDomainRule, 0, len(ast.DomainRules))
		seenDomains := make(map[string]int, len(ast.DomainRules))
		for _, dr := range ast.DomainRules {
			var drFallback string
			seenFallback := false
			for _, opt := range dr.Options {
				k := strings.ToLower(strings.TrimSpace(opt.Key))
				switch k {
				case "quic":
					return nil, &CompileError{Line: dr.Line, Msg: "quic= option is not supported on domain rules"}
				case "tcp", "udp":
					return nil, &CompileError{Line: dr.Line, Msg: "tcp=/udp= protocol overrides are not supported on domain rules"}
				case "fallback":
					if seenFallback {
						return nil, &CompileError{Line: dr.Line, Msg: "duplicate fallback= option on domain rule"}
					}
					seenFallback = true
					fb, err := config.ParseGatewayFallback(opt.Value)
					if err != nil {
						return nil, &CompileError{Line: dr.Line, Msg: fmt.Sprintf("invalid fallback= option %q: %v", opt.Value, err)}
					}
					for _, c := range fb.Candidates {
						if err := validateTarget(c, dr.Line); err != nil {
							return nil, err
						}
					}
					drFallback = fb.String()
				default:
					return nil, &CompileError{Line: dr.Line, Msg: fmt.Sprintf("unsupported option %q on domain rule", opt.Key)}
				}
			}
			norm, err := config.ValidateGatewayDomainRule(config.GatewayDomainRule{
				Domain:   dr.Domain,
				Target:   dr.Target,
				Fallback: drFallback,
			})
			if err != nil {
				return nil, &CompileError{Line: dr.Line, Msg: err.Error()}
			}
			if err := validateTarget(norm.Target, dr.Line); err != nil {
				return nil, err
			}
			if prevLine, dup := seenDomains[norm.Domain]; dup {
				return nil, &CompileError{
					Line: dr.Line,
					Msg:  fmt.Sprintf("duplicate domain rule for %q (previously defined at line %d)", norm.Domain, prevLine),
				}
			}
			seenDomains[norm.Domain] = dr.Line
			domainRules = append(domainRules, norm)
		}
		gwConfig.DomainRules = domainRules
	}

	// 9. Process Destination-Address Routing Rules
	if len(ast.DestRules) > 0 {
		destRules := make([]config.GatewayDestRule, 0, len(ast.DestRules))
		seenDest := make(map[string]int, len(ast.DestRules))
		for _, dr := range ast.DestRules {
			var drFallback string
			seenFallback := false
			for _, opt := range dr.Options {
				k := strings.ToLower(strings.TrimSpace(opt.Key))
				switch k {
				case "tcp", "udp", "quic":
					return nil, &CompileError{Line: dr.Line, Msg: "tcp=/udp=/quic= options are not supported on dest rules; put the protocol in the spec (e.g. 'dest udp:203.0.113.5:51820 -> relay')"}
				case "fallback":
					if seenFallback {
						return nil, &CompileError{Line: dr.Line, Msg: "duplicate fallback= option on dest rule"}
					}
					seenFallback = true
					fb, err := config.ParseGatewayFallback(opt.Value)
					if err != nil {
						return nil, &CompileError{Line: dr.Line, Msg: fmt.Sprintf("invalid fallback= option %q: %v", opt.Value, err)}
					}
					for _, c := range fb.Candidates {
						if err := validateTarget(c, dr.Line); err != nil {
							return nil, err
						}
					}
					drFallback = fb.String()
				default:
					return nil, &CompileError{Line: dr.Line, Msg: fmt.Sprintf("unsupported option %q on dest rule", opt.Key)}
				}
			}
			norm, err := config.NewGatewayDestRule(dr.Spec, dr.Target)
			if err != nil {
				return nil, &CompileError{Line: dr.Line, Msg: err.Error()}
			}
			if drFallback != "" {
				norm.Fallback = drFallback
			}
			if err := validateTarget(norm.Target, dr.Line); err != nil {
				return nil, err
			}
			key := norm.Spec()
			if prevLine, dup := seenDest[key]; dup {
				return nil, &CompileError{Line: dr.Line, Msg: fmt.Sprintf("duplicate dest rule for %q (previously defined at line %d)", key, prevLine)}
			}
			seenDest[key] = dr.Line
			destRules = append(destRules, norm)
		}
		gwConfig.DestRules = destRules
	}

	if localExplicit != nil {
		gwConfig.LocalEnabled = *localExplicit
	}
	if lanExplicit != nil {
		gwConfig.LANEnabled = *lanExplicit
	}

	if gwConfig.LocalEnabled && gwConfig.EffectiveLocalProfile().TCP == "block" {
		return nil, &CompileError{Msg: "local traffic cannot resolve TCP target to 'block' (it would drop host/DNS traffic); use 'local -> direct' or configure a valid TCP target"}
	}

	if err := config.ValidateGatewayConfigDNS(gwConfig); err != nil {
		return nil, &CompileError{Msg: err.Error()}
	}

	// Final verification if UserConfig was provided
	if options.UserConfig != nil {
		testUserCfg := *options.UserConfig
		testUserCfg.Gateway = *gwConfig
		if err := config.ValidateGatewayInterfaces(&testUserCfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayRulesForMode(&testUserCfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayPorts(&testUserCfg); err != nil {
			return nil, err
		}
	}

	return gwConfig, nil
}

func parseBoolValue(v string) (bool, error) {
	vLower := strings.ToLower(strings.TrimSpace(v))
	switch vLower {
	case "true", "1", "yes", "on", "enabled", "enable":
		return true, nil
	case "false", "0", "no", "off", "disabled", "disable":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", v)
	}
}

func ipOrCIDRInZoneSubnet(ipStr, subnetStr string) bool {
	if ipStr == subnetStr {
		return true
	}
	subPrefix, err := netip.ParsePrefix(subnetStr)
	if err != nil {
		return false
	}
	subPrefix = subPrefix.Masked()
	if addr, err := netip.ParseAddr(ipStr); err == nil {
		return subPrefix.Contains(addr)
	}
	if p, err := netip.ParsePrefix(ipStr); err == nil {
		p = p.Masked()
		return subPrefix.Bits() <= p.Bits() && subPrefix.Contains(p.Addr())
	}
	return false
}
