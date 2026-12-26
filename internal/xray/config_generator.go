package xray

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/pathd"
	"xray-proxya/internal/sharelink"
	"xray-proxya/pkg/utils"
)

func buildDNSOutboundSettings() map[string]interface{} {
	return map[string]interface{}{
		"rules": []interface{}{
			map[string]interface{}{"action": "hijack", "qType": "1,28"},
			map[string]interface{}{"action": "direct"},
		},
	}
}

const DefaultDNSQueryStrategy = "UseIP"

// privateIPCIDRs lists standard private, loopback, link-local, CGNAT, and ULA CIDRs
// used in place of "geoip:private" so Xray-core can start without geoip.dat.
var privateIPCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"fc00::/7",
	"fe80::/10",
	"::1/128",
}

func privateIPCIDRsCopy() []string {
	out := make([]string, len(privateIPCIDRs))
	copy(out, privateIPCIDRs)
	return out
}

const defaultDoHBootstrapServer = "https://1.1.1.1/dns-query"

var validDNSQueryStrategies = map[string]string{
	"useip":   "UseIP",
	"useipv4": "UseIPv4",
	"useipv6": "UseIPv6",
}

func NormalizeDNSQueryStrategy(value string) (string, bool) {
	normalized, ok := validDNSQueryStrategies[strings.ToLower(strings.TrimSpace(value))]
	return normalized, ok
}

func normalizeDNSServers(servers []string) []string {
	if len(servers) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(servers))
	normalized := make([]string, 0, len(servers))
	for _, server := range servers {
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		normalized = append(normalized, server)
	}
	return normalized
}

func defaultDNSServers(_ bool) []interface{} {
	return []interface{}{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"}
}

func findOutboundByAlias(userCfg *config.UserConfig, alias string) *config.CustomOutbound {
	if userCfg == nil {
		return nil
	}
	for i := range userCfg.CustomOutbounds {
		if userCfg.CustomOutbounds[i].Alias == alias {
			return &userCfg.CustomOutbounds[i]
		}
	}
	return nil
}

func isProxyOutboundAlias(alias string) bool {
	return alias != "" && alias != "direct" && alias != "block"
}

func isEnabledCustomOutbound(userCfg *config.UserConfig, alias string) bool {
	if !isProxyOutboundAlias(alias) {
		return false
	}
	co := findOutboundByAlias(userCfg, alias)
	return co != nil && co.Enabled
}

func fallbackGatewayDNSAlias(userCfg *config.UserConfig) string {
	if userCfg == nil {
		return ""
	}
	defaultProfile := userCfg.Gateway.EffectiveDefaultProfile()
	if isEnabledCustomOutbound(userCfg, defaultProfile.TCP) {
		return defaultProfile.TCP
	}
	if userCfg.Gateway.LocalEnabled || userCfg.Gateway.HasExplicitLocalProfile() {
		localProfile := userCfg.Gateway.EffectiveLocalProfile()
		if isEnabledCustomOutbound(userCfg, localProfile.TCP) {
			return localProfile.TCP
		}
	}
	for _, b := range config.GatewayTProxyBindings(userCfg) {
		if isEnabledCustomOutbound(userCfg, b.Profile.TCP) {
			return b.Profile.TCP
		}
	}
	for _, rule := range userCfg.Gateway.DomainRules {
		alias := strings.TrimSpace(rule.Target)
		if isEnabledCustomOutbound(userCfg, alias) {
			return alias
		}
	}
	return ""
}

func selectDNSOutboundAlias(relayAlias string, testTarget string) string {
	switch {
	case testTarget != "":
		return testTarget
	case relayAlias != "":
		return relayAlias
	default:
		return ""
	}
}

func stripLocalDNSScheme(server string) string {
	if !strings.Contains(server, "://") {
		return server
	}
	u, err := url.Parse(server)
	if err != nil {
		return server
	}
	scheme := strings.ToLower(u.Scheme)
	if strings.HasSuffix(scheme, "+local") {
		u.Scheme = strings.TrimSuffix(scheme, "+local")
		return u.String()
	}
	return server
}

func normalizeProxyDNSServers(servers []string) []string {
	if len(servers) == 0 {
		return nil
	}
	normalized := make([]string, 0, len(servers))
	for _, server := range servers {
		normalized = append(normalized, stripLocalDNSScheme(server))
	}
	return normalizeDNSServers(normalized)
}

func extractDNSHost(server string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return ""
	}
	host := server
	if strings.Contains(server, "://") {
		u, err := url.Parse(server)
		if err != nil {
			return ""
		}
		host = u.Hostname()
	} else if parsedHost, parsedPort, err := net.SplitHostPort(server); err == nil && parsedHost != "" && parsedPort != "" {
		host = parsedHost
	}
	return strings.Trim(host, "[]")
}

func hasDoHBootstrapOrStaticHost(servers []string, hosts map[string]interface{}) bool {
	for _, server := range servers {
		host := extractDNSHost(server)
		if host == "" {
			continue
		}
		if net.ParseIP(host) != nil {
			return true
		}
		if _, ok := hosts[strings.ToLower(host)]; ok {
			return true
		}
	}
	return false
}

func buildDNSHosts(userCfg *config.UserConfig, isGateway bool) map[string]interface{} {
	hosts := map[string]interface{}{
		"dns.google":                  "8.8.8.8",
		"cloudflare-dns.com":          "1.1.1.1",
		"engage.cloudflareclient.com": []interface{}{"162.159.192.1", "2606:4700:d0::a29f:c001"},
	}

	if isGateway && userCfg != nil && len(userCfg.Gateway.DNSRecords) > 0 {
		for domain, ips := range userCfg.Gateway.DNSRecords {
			d := strings.ToLower(strings.TrimSpace(domain))
			if d == "" {
				continue
			}
			if len(ips) == 1 {
				hosts[d] = ips[0]
			} else if len(ips) > 1 {
				hosts[d] = ips
			}
		}
	}

	return hosts
}

func resolveDNSConfig(userCfg *config.UserConfig, relayAlias string, testTarget string, isGateway bool) (string, string, []string) {
	selectedAlias := selectDNSOutboundAlias(relayAlias, testTarget)
	if isGateway && testTarget == "" && userCfg != nil {
		if !isProxyOutboundAlias(selectedAlias) || !isEnabledCustomOutbound(userCfg, selectedAlias) {
			if fallback := fallbackGatewayDNSAlias(userCfg); fallback != "" {
				selectedAlias = fallback
			}
		}
	}
	strategy := ""
	var servers []string

	// 1. If selectedAlias has per-relay co.DNSStrategy / co.DNSServers set, use those.
	if selectedAlias != "" {
		if co := findOutboundByAlias(userCfg, selectedAlias); co != nil {
			if normalized, ok := NormalizeDNSQueryStrategy(co.DNSStrategy); ok {
				strategy = normalized
			}
			if customServers := normalizeDNSServers(co.DNSServers); len(customServers) > 0 {
				servers = customServers
			}
		}
	}

	// 2. Else if isGateway: if userCfg.Gateway.DNSStrategy != "" (valid strategy), use it;
	//    if len(userCfg.Gateway.DNSServers) > 0, use normalizeDNSServers(userCfg.Gateway.DNSServers).
	if isGateway && userCfg != nil {
		if strategy == "" && userCfg.Gateway.DNSStrategy != "" {
			if normalized, ok := NormalizeDNSQueryStrategy(userCfg.Gateway.DNSStrategy); ok {
				strategy = normalized
			}
		}
		if len(servers) == 0 && len(userCfg.Gateway.DNSServers) > 0 {
			if customServers := normalizeDNSServers(userCfg.Gateway.DNSServers); len(customServers) > 0 {
				servers = customServers
			}
		}
	}

	// 3. Else use DefaultDNSQueryStrategy ("UseIP") and defaultDNSServers.
	if strategy == "" {
		strategy = DefaultDNSQueryStrategy
	}
	if len(servers) == 0 {
		for _, server := range defaultDNSServers(isGateway) {
			if text, ok := server.(string); ok {
				servers = append(servers, text)
			}
		}
	}

	// 4. When DNS routes through a proxy outbound, normalize +local schemes so queries
	//    traverse dns-internal routing instead of bypassing via OS sockets, and ensure
	//    custom domain DoH servers have an IP-based DoH bootstrap fallback if not in hosts.
	if isProxyOutboundAlias(selectedAlias) {
		servers = normalizeProxyDNSServers(servers)
		hosts := buildDNSHosts(userCfg, isGateway)
		if !hasDoHBootstrapOrStaticHost(servers, hosts) {
			servers = append(servers, defaultDoHBootstrapServer)
		}
	}

	return selectedAlias, strategy, servers
}

func extractOutboundServerHost(out map[string]interface{}) string {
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

func collectProxyHostnames(userCfg *config.UserConfig) []string {
	if userCfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var hosts []string
	add := func(h string) {
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}
	for _, co := range userCfg.CustomOutbounds {
		if !co.Enabled {
			continue
		}
		add(extractOutboundServerHost(co.Config))
	}
	for _, guest := range userCfg.Guests {
		if !guest.Enabled || guest.OutboundConf == nil {
			continue
		}
		add(extractOutboundServerHost(guest.OutboundConf))
	}
	sort.Strings(hosts)
	return hosts
}

func effectiveBootstrapDNS(userCfg *config.UserConfig, isGateway bool) string {
	if !isGateway || userCfg == nil {
		return ""
	}
	return strings.TrimSpace(userCfg.Gateway.BootstrapDNS)
}

func normalizeBootstrapDNSServer(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "localhost") {
		return strings.ToLower(trimmed)
	}
	return stripLocalDNSScheme(trimmed)
}

func buildBootstrapDNSServerObj(bootstrap string, proxyHosts []string) map[string]interface{} {
	norm := normalizeBootstrapDNSServer(bootstrap)
	domains := make([]string, 0, len(proxyHosts))
	for _, h := range proxyHosts {
		domains = append(domains, "full:"+h)
	}

	obj := map[string]interface{}{
		"domains":      domains,
		"skipFallback": true,
	}

	if !strings.Contains(norm, "://") && !strings.EqualFold(norm, "localhost") {
		if host, portStr, err := net.SplitHostPort(norm); err == nil {
			if p, pErr := strconv.Atoi(portStr); pErr == nil && p >= 1 && p <= 65535 {
				obj["address"] = strings.Trim(host, "[]")
				obj["port"] = p
				return obj
			}
		}
	}
	obj["address"] = norm
	return obj
}

func buildBootstrapDNSRoutingRulesWithHosts(bootstrap string, hosts map[string]interface{}) []interface{} {
	norm := normalizeBootstrapDNSServer(bootstrap)
	if norm == "" || strings.EqualFold(norm, "localhost") {
		return nil
	}
	domains, ips := dnsRoutingTargets([]string{norm})

	appendUniqueIP := func(ip string) {
		for _, existing := range ips {
			if existing == ip {
				return
			}
		}
		ips = append(ips, ip)
	}
	for _, d := range domains {
		val, ok := hosts[strings.ToLower(d)]
		if !ok {
			continue
		}
		switch v := val.(type) {
		case string:
			if net.ParseIP(v) != nil {
				appendUniqueIP(v)
			}
		case []string:
			for _, item := range v {
				if net.ParseIP(item) != nil {
					appendUniqueIP(item)
				}
			}
		case []interface{}:
			for _, item := range v {
				if s, ok := item.(string); ok && net.ParseIP(s) != nil {
					appendUniqueIP(s)
				}
			}
		}
	}

	rules := make([]interface{}, 0, 2)
	if len(domains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"dns-internal"},
			"domain":      domains,
			"outboundTag": "direct",
		})
	}
	if len(ips) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"dns-internal"},
			"ip":          ips,
			"outboundTag": "direct",
		})
	}
	return rules
}

func buildDNSConfig(userCfg *config.UserConfig, relayAlias string, testTarget string, isGateway bool) map[string]interface{} {
	_, strategy, serverStrings := resolveDNSConfig(userCfg, relayAlias, testTarget, isGateway)
	hosts := buildDNSHosts(userCfg, isGateway)
	servers := make([]interface{}, 0, len(serverStrings)+2)

	if bootstrap := effectiveBootstrapDNS(userCfg, isGateway); bootstrap != "" {
		proxyHosts := collectProxyHostnames(userCfg)
		if len(proxyHosts) > 0 {
			servers = append(servers, buildBootstrapDNSServerObj(bootstrap, proxyHosts))
			normBoot := normalizeBootstrapDNSServer(bootstrap)
			bootHost := strings.ToLower(extractDNSHost(normBoot))
			if bootHost != "" && bootHost != "localhost" && net.ParseIP(bootHost) == nil {
				if _, hasStatic := hosts[bootHost]; !hasStatic {
					servers = append(servers, map[string]interface{}{
						"address":      "localhost",
						"domains":      []string{"full:" + bootHost},
						"skipFallback": true,
					})
				}
			}
		}
	}

	for _, server := range serverStrings {
		servers = append(servers, server)
	}

	return map[string]interface{}{
		"hosts":         hosts,
		"servers":       servers,
		"tag":           "dns-internal",
		"queryStrategy": strategy,
	}
}

func dnsRoutingTargets(servers []string) ([]string, []string) {
	domains := make([]string, 0, len(servers))
	ips := make([]string, 0, len(servers))
	seenDomains := make(map[string]struct{}, len(servers))
	seenIPs := make(map[string]struct{}, len(servers))

	for _, server := range servers {
		host := extractDNSHost(server)
		if host == "" || strings.EqualFold(host, "localhost") {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			normalizedIP := ip.String()
			if _, ok := seenIPs[normalizedIP]; ok {
				continue
			}
			seenIPs[normalizedIP] = struct{}{}
			ips = append(ips, normalizedIP)
			continue
		}
		if _, ok := seenDomains[host]; ok {
			continue
		}
		seenDomains[host] = struct{}{}
		domains = append(domains, host)
	}

	return domains, ips
}

func buildDNSOutboundRoutingRules(selectedAlias string, servers []string) []interface{} {
	return buildDNSOutboundRoutingRulesWithHosts(selectedAlias, servers, buildDNSHosts(nil, false))
}

func buildDNSOutboundRoutingRulesWithHosts(selectedAlias string, servers []string, hosts map[string]interface{}) []interface{} {
	return buildDNSOutboundRoutingRulesWithHostsAndBalancer(selectedAlias, "", servers, hosts)
}

func buildDNSOutboundRoutingRulesWithHostsAndBalancer(selectedAlias, balancerTag string, servers []string, hosts map[string]interface{}) []interface{} {
	if !isProxyOutboundAlias(selectedAlias) {
		return nil
	}
	domains, ips := dnsRoutingTargets(servers)

	appendUniqueIP := func(ip string) {
		for _, existing := range ips {
			if existing == ip {
				return
			}
		}
		ips = append(ips, ip)
	}
	for _, d := range domains {
		val, ok := hosts[strings.ToLower(d)]
		if !ok {
			continue
		}
		switch v := val.(type) {
		case string:
			if net.ParseIP(v) != nil {
				appendUniqueIP(v)
			}
		case []string:
			for _, item := range v {
				if net.ParseIP(item) != nil {
					appendUniqueIP(item)
				}
			}
		case []interface{}:
			for _, item := range v {
				if s, ok := item.(string); ok && net.ParseIP(s) != nil {
					appendUniqueIP(s)
				}
			}
		}
	}

	rules := make([]interface{}, 0, 2)
	targetKey := "outboundTag"
	targetVal := "outbound-" + selectedAlias
	if balancerTag != "" {
		targetKey = "balancerTag"
		targetVal = balancerTag
	}
	if len(domains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":       "field",
			"inboundTag": []string{"dns-internal"},
			"domain":     domains,
			targetKey:    targetVal,
		})
	}
	if len(ips) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":       "field",
			"inboundTag": []string{"dns-internal"},
			"ip":         ips,
			targetKey:    targetVal,
		})
	}
	return rules
}

func buildDNSInbound(listen string, port int) map[string]interface{} {
	if listen == "" {
		listen = "127.0.0.1"
	}
	return map[string]interface{}{
		"tag":      "dns-in",
		"port":     port,
		"listen":   listen,
		"protocol": "dokodemo-door",
		"settings": map[string]interface{}{
			"address": "8.8.8.8",
			"port":    53,
			"network": "tcp,udp",
		},
	}
}

func buildSniffingConfig(userCfg *config.UserConfig) map[string]interface{} {
	return map[string]interface{}{
		"enabled":      true,
		"destOverride": []string{"http", "tls", "quic"},
		"metadataOnly": true,
		"routeOnly":    true,
	}
}

// buildGatewaySniffingConfig enables payload sniffing (TLS SNI / HTTP Host / QUIC SNI)
// with routeOnly: true so transparent gateway inbounds (tproxy-in*, tun-in) can evaluate
// destination-domain routing rules without mutating destination IPs or DNS authenticity.
func buildGatewaySniffingConfig() map[string]interface{} {
	return map[string]interface{}{
		"enabled":      true,
		"destOverride": []string{"http", "tls", "quic"},
		"metadataOnly": false,
		"routeOnly":    true,
	}
}

// buildServerPathdDirectRule returns a targeted loopback direct rule for a
// Server's configured PathLink listener so authenticated non-guest clients can
// reach pathd without relaxing the general loopback SSRF guard.
func buildServerPathdDirectRule(userCfg *config.UserConfig) (map[string]interface{}, bool) {
	if userCfg == nil || userCfg.Role != config.RoleServer || strings.TrimSpace(userCfg.Path.Token) == "" {
		return nil, false
	}
	listen := strings.TrimSpace(userCfg.Path.Listen)
	if listen == "" {
		listen = pathd.DefaultListenAddress
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, false
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, false
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, false
	}
	return map[string]interface{}{
		"type":        "field",
		"network":     "tcp",
		"ip":          []string{ip.String()},
		"port":        strconv.Itoa(portNum),
		"outboundTag": "direct",
	}, true
}

func GenerateXrayJSON(userCfg *config.UserConfig, overridePorts map[string]int, testTarget string) ([]byte, error) {
	isGateway := userCfg.Role == config.RoleGateway
	var validatedDomainRules []config.GatewayDomainRule
	if isGateway && len(userCfg.Gateway.DomainRules) > 0 {
		validatedDomainRules = make([]config.GatewayDomainRule, 0, len(userCfg.Gateway.DomainRules))
		for _, dr := range userCfg.Gateway.DomainRules {
			norm, err := config.ValidateGatewayDomainRule(dr)
			if err != nil {
				return nil, fmt.Errorf("invalid gateway domain rule %q: %w", dr.Domain, err)
			}
			if norm.Target != "direct" && norm.Target != "block" && !isEnabledCustomOutbound(userCfg, norm.Target) {
				return nil, fmt.Errorf("gateway domain rule %q targets relay %q which does not exist or is disabled", norm.Domain, norm.Target)
			}
			validatedDomainRules = append(validatedDomainRules, norm)
		}
	}
	hasDomainRules := len(validatedDomainRules) > 0
	var validatedDestRules []config.GatewayDestRule
	if isGateway && len(userCfg.Gateway.DestRules) > 0 {
		validatedDestRules = make([]config.GatewayDestRule, 0, len(userCfg.Gateway.DestRules))
		for _, dr := range userCfg.Gateway.DestRules {
			norm, err := config.ValidateGatewayDestRule(dr)
			if err != nil {
				return nil, fmt.Errorf("invalid gateway dest rule %q: %w", dr.Spec(), err)
			}
			if norm.Target != "direct" && norm.Target != "block" && !isEnabledCustomOutbound(userCfg, norm.Target) {
				return nil, fmt.Errorf("gateway dest rule %q targets relay %q which does not exist or is disabled", norm.Spec(), norm.Target)
			}
			validatedDestRules = append(validatedDestRules, norm)
		}
	}
	tproxyBasePort := userCfg.Gateway.EffectiveTProxyPort()
	if overridePorts != nil && overridePorts["tproxy-base"] > 0 {
		tproxyBasePort = overridePorts["tproxy-base"]
	}
	tproxyBindingChains := config.ResolveGatewayTProxyBindingsWithBase(userCfg, tproxyBasePort)
	tproxyBindings := make([]config.GatewayTProxyBinding, len(tproxyBindingChains))
	for i, bc := range tproxyBindingChains {
		tproxyBindings[i] = bc.Binding
	}
	quicPolicy := userCfg.Gateway.EffectiveQUICPolicy()
	relayAlias := ""
	if isGateway {
		defaultProfile := userCfg.Gateway.EffectiveDefaultProfile()
		if isEnabledCustomOutbound(userCfg, defaultProfile.TCP) {
			relayAlias = defaultProfile.TCP
		} else {
			for _, b := range tproxyBindings {
				if isEnabledCustomOutbound(userCfg, b.Profile.TCP) {
					relayAlias = b.Profile.TCP
					break
				}
			}
			if relayAlias == "" && isProxyOutboundAlias(defaultProfile.TCP) && findOutboundByAlias(userCfg, defaultProfile.TCP) == nil {
				relayAlias = defaultProfile.TCP
			}
		}
	}
	if !isGateway && userCfg.Gateway.RelayAlias != "" {
		relayAlias = userCfg.Gateway.RelayAlias
	}

	xc := make(map[string]interface{})
	xc["log"] = map[string]interface{}{"loglevel": "warning"}

	// 1. DNS
	xc["dns"] = buildDNSConfig(userCfg, relayAlias, testTarget, isGateway)
	xc["policy"] = map[string]interface{}{
		"levels": map[string]interface{}{"0": map[string]interface{}{"statsUserUplink": true, "statsUserDownlink": true}},
		"system": map[string]interface{}{
			"statsInboundUplink":    true,
			"statsInboundDownlink":  true,
			"statsOutboundUplink":   true,
			"statsOutboundDownlink": true,
		},
	}

	// 2. Port Selection
	getPort := func(label string, defaultVal int) int {
		if val, ok := overridePorts[label]; ok {
			return val
		}
		return defaultVal
	}
	apiPort := getPort("api", userCfg.APIInbound)
	testPort := getPort("test-socks", userCfg.TestInbound)
	pathdPort := getPort("pathd-socks", 0)
	dnsInPort := getPort("dns-in", 0)
	_, disableGatewayTun := overridePorts["gateway-tun-disabled"]
	gatewayState := userCfg.Gateway.State
	if gatewayState == "" {
		gatewayState = "proxy"
	}
	gatewayTunEnabled := isGateway && !disableGatewayTun && gatewayState == "proxy" && (userCfg.Gateway.LocalEnabled || userCfg.Gateway.LANEnabled)
	gatewayTProxyEnabled := gatewayTunEnabled && userCfg.Gateway.EffectiveMode() == "tproxy"
	relayInboundTags := map[string][]string{}
	for _, co := range userCfg.CustomOutbounds {
		if !co.HasLocalProxy() {
			continue
		}
		tagBase := sanitizeTagComponent(co.Alias)
		var tags []string
		if co.HasSocksProxy() {
			tags = append(tags, "relay-socks-"+tagBase)
		}
		if co.HasHttpProxy() {
			tags = append(tags, "relay-http-"+tagBase)
		}
		if len(tags) > 0 {
			relayInboundTags[co.Alias] = tags
		}
	}

	// 3. Inbounds
	inbounds := []interface{}{}
	if apiPort > 0 {
		xc["api"] = map[string]interface{}{"tag": "api", "services": []string{"HandlerService", "LoggerService", "StatsService", "RoutingService"}}
		inbounds = append(inbounds, map[string]interface{}{"tag": "api", "port": apiPort, "listen": "127.0.0.1", "protocol": "dokodemo-door", "settings": map[string]interface{}{"address": "127.0.0.1"}})
	}
	var hasDNSIn bool
	if dnsInPort > 0 {
		inbounds = append(inbounds, buildDNSInbound("127.0.0.1", dnsInPort))
		hasDNSIn = true
	} else if isGateway && !disableGatewayTun && userCfg.Gateway.EffectiveDNSMode() == config.DNSModeIntercept && userCfg.Gateway.DNSListen != "" {
		host, port, _, err := config.ParseDNSListen(userCfg.Gateway.DNSListen)
		if err == nil && port > 0 {
			inbounds = append(inbounds, buildDNSInbound(host, port))
			hasDNSIn = true
		}
	}
	inbounds = append(inbounds, map[string]interface{}{"tag": "test-socks", "port": testPort, "listen": "127.0.0.1", "protocol": "socks", "settings": map[string]interface{}{"auth": "noauth", "udp": true}, "sniffing": buildSniffingConfig(userCfg)})
	if pathdPort > 0 {
		inbounds = append(inbounds, map[string]interface{}{"tag": "pathd-socks", "port": pathdPort, "listen": "127.0.0.1", "protocol": "socks", "settings": map[string]interface{}{"auth": "noauth"}})
	}
	for _, co := range userCfg.CustomOutbounds {
		if !co.HasLocalProxy() {
			continue
		}
		tagBase := sanitizeTagComponent(co.Alias)
		listenAddr := co.EffectiveListenAddr()
		if co.HasSocksProxy() {
			port := getPort("outbound-"+co.Alias, co.InternalProxyPort)
			inbounds = append(inbounds, map[string]interface{}{
				"tag":      "relay-socks-" + tagBase,
				"port":     port,
				"listen":   listenAddr,
				"protocol": "socks",
				"settings": map[string]interface{}{"auth": "noauth", "udp": true},
				"sniffing": buildSniffingConfig(userCfg),
			})
		}
		if co.HasHttpProxy() {
			httpPort := getPort("outbound-http-"+co.Alias, co.InternalHttpPort)
			inbounds = append(inbounds, map[string]interface{}{
				"tag":      "relay-http-" + tagBase,
				"port":     httpPort,
				"listen":   listenAddr,
				"protocol": "http",
				"sniffing": buildSniffingConfig(userCfg),
			})
		}
	}

	for _, m := range userCfg.Presets {
		if !m.Enabled {
			continue
		}
		if _, err := config.NormalizePresetListen(m.Listen); err != nil {
			return nil, fmt.Errorf("invalid listen configuration for preset %s: %w", m.Mode, err)
		}
		listenAddrs := m.EffectiveListenAddrs()
		mPort := getPort(string(m.Mode), m.Port)
		in := map[string]interface{}{"tag": string(m.Mode), "port": mPort, "listen": listenAddrs[0], "sniffing": buildSniffingConfig(userCfg)}

		dest := m.Dest

		clients := []interface{}{map[string]interface{}{"id": userCfg.UUID, "email": "service-user"}}
		for _, co := range userCfg.CustomOutbounds {
			if !co.Enabled || co.UserUUID == "" {
				continue
			}
			clients = append(clients, map[string]interface{}{"id": co.UserUUID, "email": relayUserEmail(co.Alias)})
		}
		for _, guest := range userCfg.Guests {
			if !guest.Enabled || guest.UUID == "" {
				continue
			}
			clients = append(clients, map[string]interface{}{"id": guest.UUID, "email": guestUserEmail(guest.Alias)})
		}
		switch m.Mode {
		case config.ModeVLESSVision:
			if m.Skin != "" && (m.Settings.MLDSA65Seed != "" || m.Settings.MLDSA65Verify != "") {
				return nil, fmt.Errorf("preset %s cannot enable both Web camouflage skin (%s) and REALITY ML-DSA-65: Skin's ACME ECDSA certificate chain (~1.5 KB) is too small for Xray REALITY ML-DSA-65 (~%d+ bytes required)", m.Mode, m.Skin, config.MinMLDSA65CertChainBytes)
			}
			normSNI, normDest, err := config.ValidateRealitySNIAndDest(m.SNI, m.Dest)
			if err != nil {
				return nil, fmt.Errorf("invalid REALITY configuration for preset %s: %w", m.Mode, err)
			}
			dest = normDest
			in["protocol"] = "vless"
			visionClients := make([]interface{}, 0, len(clients))
			for _, rawClient := range clients {
				client := deepCopyMap(rawClient.(map[string]interface{}))
				client["flow"] = "xtls-rprx-vision"
				visionClients = append(visionClients, client)
			}
			in["settings"] = map[string]interface{}{"clients": visionClients, "decryption": "none"}
			serverNames := []string{normSNI}
			realitySettings := map[string]interface{}{
				"dest":         dest,
				"serverNames":  serverNames,
				"privateKey":   m.Settings.PrivateKey,
				"shortIds":     []string{m.Settings.ShortID},
				"minClientVer": config.ResolveMinClientVersion(&m),
			}
			if m.Settings.MLDSA65Seed != "" {
				realitySettings["mldsa65Seed"] = m.Settings.MLDSA65Seed
			}
			in["streamSettings"] = map[string]interface{}{"network": "tcp", "security": "reality", "realitySettings": realitySettings}
		case config.ModeVLESSReality:
			if m.Skin != "" && (m.Settings.MLDSA65Seed != "" || m.Settings.MLDSA65Verify != "") {
				return nil, fmt.Errorf("preset %s cannot enable both Web camouflage skin (%s) and REALITY ML-DSA-65: Skin's ACME ECDSA certificate chain (~1.5 KB) is too small for Xray REALITY ML-DSA-65 (~%d+ bytes required)", m.Mode, m.Skin, config.MinMLDSA65CertChainBytes)
			}
			normSNI, normDest, err := config.ValidateRealitySNIAndDest(m.SNI, m.Dest)
			if err != nil {
				return nil, fmt.Errorf("invalid REALITY configuration for preset %s: %w", m.Mode, err)
			}
			dest = normDest
			in["protocol"] = "vless"
			in["settings"] = map[string]interface{}{"clients": clients, "decryption": "none"}
			serverNames := []string{normSNI}
			realitySettings := map[string]interface{}{
				"dest":         dest,
				"serverNames":  serverNames,
				"privateKey":   m.Settings.PrivateKey,
				"shortIds":     []string{m.Settings.ShortID},
				"minClientVer": config.ResolveMinClientVersion(&m),
			}
			if m.Settings.MLDSA65Seed != "" {
				realitySettings["mldsa65Seed"] = m.Settings.MLDSA65Seed
			}
			in["streamSettings"] = map[string]interface{}{"network": "xhttp", "security": "reality", "xhttpSettings": map[string]interface{}{"path": m.Path}, "realitySettings": realitySettings}
		case config.ModeVLESSXHTTP:
			in["protocol"] = "vless"
			decryption := "none"
			if m.Settings.PrivateKey != "" {
				decryption = m.Settings.PrivateKey
			}
			settings := map[string]interface{}{"clients": clients, "decryption": decryption}
			if decryption == "none" {
				if m.Skin != "" {
					settings["fallbacks"] = []interface{}{map[string]interface{}{"dest": "127.0.0.1:8088"}}
				} else if dest != "" {
					settings["fallbacks"] = []interface{}{map[string]interface{}{"dest": dest}}
				}
			}
			in["settings"] = settings
			in["streamSettings"] = map[string]interface{}{"network": "xhttp", "xhttpSettings": map[string]interface{}{"path": m.Path}}
		case config.ModeVMessWS:
			in["protocol"] = "vmess"
			settings := map[string]interface{}{"clients": clients}
			in["settings"] = settings
			in["streamSettings"] = map[string]interface{}{"network": "ws", "wsSettings": map[string]interface{}{"path": m.Path}}
		case config.ModeShadowsocks:
			in["protocol"] = "shadowsocks"
			in["settings"] = map[string]interface{}{
				"method":   m.Settings.Cipher,
				"password": m.Settings.Password,
				"email":    "service-user",
				"network":  "tcp,udp",
			}
		case config.ModeHysteria2:
			in["protocol"] = "hysteria"
			hyClients := make([]interface{}, 0, len(clients))
			for _, rawClient := range clients {
				cm := rawClient.(map[string]interface{})
				hyClients = append(hyClients, map[string]interface{}{
					"auth":  cm["id"],
					"email": cm["email"],
				})
			}
			in["settings"] = map[string]interface{}{
				"version": 2,
				"clients": hyClients,
			}

			sni := strings.TrimSpace(m.SNI)
			if sni == "" {
				sni = "www.bing.com"
			}

			certPEM := strings.TrimSpace(m.Settings.CertPEM)
			keyPEM := strings.TrimSpace(m.Settings.PrivateKey)
			if userCfg != nil {
				cert := userCfg.FindCert(sni)
				if cert == nil && m.Skin != "" && m.SkinDomain != "" {
					cert = userCfg.FindCert(m.SkinDomain)
				}
				if cert != nil && cert.CertPath != "" && cert.KeyPath != "" {
					if cBytes, err := os.ReadFile(cert.CertPath); err == nil && len(cBytes) > 0 {
						certPEM = string(cBytes)
					}
					if kBytes, err := os.ReadFile(cert.KeyPath); err == nil && len(kBytes) > 0 {
						keyPEM = string(kBytes)
					}
				}
			}
			if certPEM == "" || keyPEM == "" {
				var genErr error
				certPEM, keyPEM, _, genErr = config.GenerateSelfSignedCert(sni)
				if genErr != nil {
					return nil, fmt.Errorf("failed to generate self-signed cert for hysteria2: %w", genErr)
				}
			}

			certLines := strings.Split(strings.ReplaceAll(certPEM, "\r\n", "\n"), "\n")
			keyLines := strings.Split(strings.ReplaceAll(keyPEM, "\r\n", "\n"), "\n")

			var masq map[string]interface{}
			if m.Skin != "" {
				skinPort := userCfg.GetSkinPort()
				if skinPort <= 0 {
					skinPort = 9443
				}
				masq = map[string]interface{}{
					"type":        "proxy",
					"url":         fmt.Sprintf("https://127.0.0.1:%d", skinPort),
					"rewriteHost": true,
					"insecure":    true,
				}
			} else {
				masqHost := sni
				if m.Dest != "" && !strings.HasPrefix(m.Dest, "127.0.0.1:") && !strings.HasPrefix(m.Dest, "localhost:") {
					if h, p, err := net.SplitHostPort(m.Dest); err == nil && h != "" {
						if p != "" && p != "443" {
							masqHost = net.JoinHostPort(h, p)
						} else {
							masqHost = h
						}
					}
				}
				masq = map[string]interface{}{
					"type":        "proxy",
					"url":         "https://" + masqHost,
					"rewriteHost": true,
				}
			}

			streamSettings := map[string]interface{}{
				"network":  "hysteria",
				"security": "tls",
				"tlsSettings": map[string]interface{}{
					"alpn": []string{"h3"},
					"certificates": []interface{}{
						map[string]interface{}{
							"certificate": certLines,
							"key":         keyLines,
						},
					},
				},
				"hysteriaSettings": map[string]interface{}{
					"version":    2,
					"masquerade": masq,
				},
			}
			if m.Settings.Password != "" {
				streamSettings["finalmask"] = map[string]interface{}{
					"udp": []interface{}{
						map[string]interface{}{
							"type": "salamander",
							"settings": map[string]interface{}{
								"password": m.Settings.Password,
							},
						},
					},
				}
			}
			in["streamSettings"] = streamSettings
		}
		if len(listenAddrs) == 1 {
			inbounds = append(inbounds, in)
		} else {
			for _, addr := range listenAddrs {
				entry := deepCopyMap(in)
				entry["tag"] = fmt.Sprintf("%s@%s", m.Mode, addr)
				entry["listen"] = addr
				inbounds = append(inbounds, entry)
			}
		}
	}

	type gatewayRoute struct {
		key                string
		inboundTag         string
		profile            config.GatewayRouteProfile
		tcpChain           config.FallbackChain
		udpChain           config.FallbackChain
		quicChain          config.FallbackChain
		destOnlyNoFallback bool
	}

	gatewayTUNActive := isGateway && userCfg.Gateway.EffectiveTUNEnabled() && !disableGatewayTun
	hasActiveQUICOverride := false
	if gatewayTProxyEnabled {
		for _, b := range tproxyBindings {
			if b.Profile.NeedsQUICSniffing(quicPolicy) {
				hasActiveQUICOverride = true
				break
			}
		}
	}
	if !hasActiveQUICOverride && gatewayTUNActive && userCfg.Gateway.EffectiveDefaultProfile().NeedsQUICSniffing(quicPolicy) {
		hasActiveQUICOverride = true
	}
	enableGatewaySniffing := hasDomainRules || hasActiveQUICOverride

	tproxyBindingTag := func(b config.GatewayTProxyBinding, used map[string]bool) string {
		if b.IsBase {
			used["tproxy-in"] = true
			return "tproxy-in"
		}
		base := "tproxy-in-" + sanitizeTagComponent(b.Key)
		tag := base
		if used[tag] {
			tag = fmt.Sprintf("%s-%d", base, b.Port)
		}
		used[tag] = true
		return tag
	}

	appendGatewayTProxyInbounds := func(target []interface{}, recordTags bool) ([]interface{}, []string, []gatewayRoute) {
		var tags []string
		var routes []gatewayRoute
		usedTags := make(map[string]bool, len(tproxyBindings)+1)
		basePort := tproxyBasePort
		tproxyPort := getPort("tproxy-in", basePort)
		baseInb := map[string]interface{}{
			"tag":      "tproxy-in",
			"port":     tproxyPort,
			"listen":   "::",
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{
				"network":        "tcp,udp",
				"followRedirect": true,
			},
			"streamSettings": map[string]interface{}{
				"sockopt": map[string]interface{}{
					"tproxy": "tproxy",
					"mark":   255,
				},
			},
		}
		if enableGatewaySniffing {
			baseInb["sniffing"] = buildGatewaySniffingConfig()
		}
		target = append(target, baseInb)
		usedTags["tproxy-in"] = true
		if recordTags {
			tags = append(tags, "tproxy-in")
		}

		for i, b := range tproxyBindings {
			bc := tproxyBindingChains[i]
			if b.IsBase {
				if recordTags {
					routes = append(routes, gatewayRoute{
						key:                b.Key,
						inboundTag:         "tproxy-in",
						profile:            b.Profile,
						tcpChain:           bc.TCPChain,
						udpChain:           bc.UDPChain,
						quicChain:          bc.QUICChain,
						destOnlyNoFallback: bc.DestOnlyNoFallback,
					})
				}
				continue
			}
			inboundTag := tproxyBindingTag(b, usedTags)
			extraInb := map[string]interface{}{
				"tag":      inboundTag,
				"port":     getPort(inboundTag, b.Port),
				"listen":   "::",
				"protocol": "dokodemo-door",
				"settings": map[string]interface{}{
					"network":        "tcp,udp",
					"followRedirect": true,
				},
				"streamSettings": map[string]interface{}{
					"sockopt": map[string]interface{}{
						"tproxy": "tproxy",
						"mark":   255,
					},
				},
			}
			if enableGatewaySniffing {
				extraInb["sniffing"] = buildGatewaySniffingConfig()
			}
			target = append(target, extraInb)
			if recordTags {
				tags = append(tags, inboundTag)
				routes = append(routes, gatewayRoute{
					key:                b.Key,
					inboundTag:         inboundTag,
					profile:            b.Profile,
					tcpChain:           bc.TCPChain,
					udpChain:           bc.UDPChain,
					quicChain:          bc.QUICChain,
					destOnlyNoFallback: bc.DestOnlyNoFallback,
				})
			}
		}
		return target, tags, routes
	}

	var gatewayInboundTags []string
	var gatewayRoutes []gatewayRoute
	// Standalone Pure TUN Adapter Inbound (proxya-tun)
	// Operates without injecting any nftables rules, allowing external routing scripts/containers
	// to route directly to proxya-tun as a supplementary compatibility adapter.
	if gatewayTUNActive {
		tunInb := map[string]interface{}{
			"tag":      "tun-in",
			"protocol": "tun",
			"settings": map[string]interface{}{
				"name":    "proxya-tun",
				"mtu":     1500,
				"gateway": []string{"172.16.255.1/30", "fd00:eea:ff::1/126"},
			},
		}
		if enableGatewaySniffing {
			tunInb["sniffing"] = buildGatewaySniffingConfig()
		}
		inbounds = append(inbounds, tunInb)
		gatewayInboundTags = append(gatewayInboundTags, "tun-in")
	}

	// Primary Gateway Inbound (TProxy)
	if gatewayTProxyEnabled {
		var tproxyTags []string
		inbounds, tproxyTags, gatewayRoutes = appendGatewayTProxyInbounds(inbounds, true)
		gatewayInboundTags = append(gatewayInboundTags, tproxyTags...)
	}
	if gatewayTUNActive {
		tunProfile := userCfg.Gateway.EffectiveDefaultProfile()
		if tunProfile.UsesRelay() || tunProfile.NeedsTProxy(quicPolicy) || tunProfile.IsSplit() || tunProfile.IsPureBlock() {
			gatewayRoutes = append(gatewayRoutes, gatewayRoute{
				key:        tunProfile.ProfileKey(),
				inboundTag: "tun-in",
				profile:    tunProfile,
				tcpChain:   userCfg.Gateway.ResolveDefaultFallbackChain("tcp"),
				udpChain:   userCfg.Gateway.ResolveDefaultFallbackChain("udp"),
				quicChain:  userCfg.Gateway.ResolveDefaultFallbackChain("quic"),
			})
		}
	}
	if err := validateInboundsPortConflicts(inbounds); err != nil {
		return nil, err
	}
	// Static apply validation passes gateway-tun-disabled without overriding test-socks/api ports.
	// Validate virtual gateway dns-in and tproxy-in* ports against all other configured inbounds
	// without exposing them in the generated JSON when gateway-tun-disabled is active.
	if isGateway && disableGatewayTun && overridePorts["test-socks"] == 0 {
		checkInbounds := append([]interface{}{}, inbounds...)
		if !hasDNSIn && userCfg.Gateway.EffectiveDNSMode() == config.DNSModeIntercept && userCfg.Gateway.DNSListen != "" {
			host, port, _, err := config.ParseDNSListen(userCfg.Gateway.DNSListen)
			if err == nil && port > 0 {
				checkInbounds = append(checkInbounds, buildDNSInbound(host, port))
			}
		}
		if gatewayState == "proxy" && (userCfg.Gateway.LocalEnabled || userCfg.Gateway.LANEnabled) && userCfg.Gateway.EffectiveMode() == "tproxy" {
			checkInbounds, _, _ = appendGatewayTProxyInbounds(checkInbounds, false)
		}
		if err := validateInboundsPortConflicts(checkInbounds); err != nil {
			return nil, err
		}
	}
	xc["inbounds"] = inbounds

	// 4. Outbounds
	selectedDNSAlias, selectedDNSStrategy, selectedDNSServers := resolveDNSConfig(userCfg, relayAlias, testTarget, isGateway)
	dnsHosts := buildDNSHosts(userCfg, isGateway)
	bootstrapDNS := effectiveBootstrapDNS(userCfg, isGateway)
	dnsOutSockopt := map[string]interface{}{"mark": 255}
	if selectedDNSAlias != "" && selectedDNSAlias != "direct" && selectedDNSAlias != "block" {
		if co := findOutboundByAlias(userCfg, selectedDNSAlias); co != nil && co.Enabled {
			dnsOutSockopt["dialerProxy"] = "outbound-" + selectedDNSAlias
		}
	}
	outboundsList := []interface{}{
		map[string]interface{}{
			"protocol": "freedom",
			"tag":      "direct",
			"settings": map[string]interface{}{
				"firewall": []interface{}{
					map[string]interface{}{
						"action": "allow",
						"ip":     []string{"0.0.0.0/0", "::/0"},
					},
				},
			},
			"streamSettings": map[string]interface{}{"sockopt": map[string]interface{}{"mark": 255, "domainStrategy": "UseIP"}},
		},
		map[string]interface{}{
			"protocol":       "dns",
			"tag":            "dns-out",
			"settings":       buildDNSOutboundSettings(),
			"streamSettings": map[string]interface{}{"sockopt": dnsOutSockopt},
		},
		map[string]interface{}{
			"protocol": "freedom",
			"tag":      "blocked",
			"settings": map[string]interface{}{
				"firewall": []interface{}{
					map[string]interface{}{
						"action": "block",
					},
				},
			},
		},
	}
	extraDNSOutTags := make(map[string]string)
	if isGateway {
		seenExtraDNS := make(map[string]bool)
		var extraDNSTargets []string
		for _, gr := range gatewayRoutes {
			tcpAlias := gr.profile.TCP
			if !isEnabledCustomOutbound(userCfg, tcpAlias) || tcpAlias == selectedDNSAlias || seenExtraDNS[tcpAlias] {
				continue
			}
			seenExtraDNS[tcpAlias] = true
			extraDNSTargets = append(extraDNSTargets, tcpAlias)
		}
		sort.Strings(extraDNSTargets)
		for _, alias := range extraDNSTargets {
			tag := "dns-out-" + sanitizeTagComponent(alias)
			extraDNSOutTags[alias] = tag
			outboundsList = append(outboundsList, map[string]interface{}{
				"protocol": "dns",
				"tag":      tag,
				"settings": buildDNSOutboundSettings(),
				"streamSettings": map[string]interface{}{
					"sockopt": map[string]interface{}{
						"mark":        255,
						"dialerProxy": "outbound-" + alias,
					},
				},
			})
		}
	}
	xc["outbounds"] = outboundsList
	prepareOutbound := func(rawConf map[string]interface{}, tag string) map[string]interface{} {
		out := deepCopyMap(rawConf)
		out["tag"] = tag
		sharelink.FlattenLegacyOutbound(out)
		ensureUDP443Support(out)
		normalizeVLESSOutboundEncryption(out)
		ss, _ := out["streamSettings"].(map[string]interface{})
		if ss == nil {
			ss = make(map[string]interface{})
			out["streamSettings"] = ss
		}
		so, _ := ss["sockopt"].(map[string]interface{})
		if so == nil {
			so = make(map[string]interface{})
			ss["sockopt"] = so
		}
		so["mark"] = 255
		if _, hasDS := so["domainStrategy"]; !hasDS {
			if outHost := extractOutboundServerHost(out); outHost != "" {
				_, inHosts := dnsHosts[outHost]
				if bootstrapDNS != "" || inHosts {
					so["domainStrategy"] = selectedDNSStrategy
				}
			}
		}
		return out
	}
	for _, co := range userCfg.CustomOutbounds {
		if !co.Enabled {
			continue
		}
		xc["outbounds"] = append(xc["outbounds"].([]interface{}), prepareOutbound(co.Config, "outbound-"+co.Alias))
	}
	for _, guest := range userCfg.Guests {
		if !guest.Enabled || guest.OutboundConf == nil {
			continue
		}
		xc["outbounds"] = append(xc["outbounds"].([]interface{}), prepareOutbound(guest.OutboundConf, guestOutboundTag(guest.Alias)))
	}

	// 5. Routing
	rules := []interface{}{
		map[string]interface{}{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
	}
	if testTarget != "" {
		rules = append(rules, map[string]interface{}{"type": "field", "inboundTag": []string{"test-socks"}, "outboundTag": "outbound-" + testTarget})
	}
	if pathdPort > 0 && relayAlias != "" {
		rules = append(rules, map[string]interface{}{"type": "field", "inboundTag": []string{"pathd-socks"}, "outboundTag": "outbound-" + relayAlias})
	}
	if hasDNSIn {
		rules = append(rules, map[string]interface{}{"type": "field", "inboundTag": []string{"dns-in"}, "outboundTag": "dns-out"})
	}
	// test-socks is only used as a local validation endpoint. Keep its
	// explicit test target route above this guard, but never let the later
	// catch-all rules turn it into an open proxy.
	rules = append(rules, map[string]interface{}{"type": "field", "inboundTag": []string{"test-socks"}, "outboundTag": "blocked"})

	// Route bootstrap DNS queries from dns-internal directly before port 53 interception
	// and proxy DNS routing rules so proxy hostname resolution never loops into a relay.
	if bootstrapDNS != "" {
		rules = append(rules, buildBootstrapDNSRoutingRulesWithHosts(bootstrapDNS, dnsHosts)...)
	}

	gatewayActive := isGateway && gatewayState == "proxy" && (userCfg.Gateway.LocalEnabled || userCfg.Gateway.LANEnabled)
	failoverEnabled := gatewayActive && userCfg.Gateway.EffectiveFailoverMode() != config.FailoverModeOff
	balancerReg := newGatewayBalancerRegistry(userCfg)

	// Route port 53 traffic unless gateway dns_mode is "off" (treat :53 as ordinary traffic):
	// When passive failover is enabled, route each active TCP relay path's :53 traffic
	// to the SAME balancerTag as its TCP path so DNS fails over and recovers atomically.
	// When failover is off, anchor DNS to:
	//   - "direct" -> direct
	//   - "block" or inactive relay -> blocked (fail-closed)
	//   - secondary active relay != selectedDNSAlias -> dedicated dns-out-<alias>
	//   - primary active relay == selectedDNSAlias -> default dns-out
	if !(isGateway && testTarget == "" && userCfg.Gateway.EffectiveDNSMode() == config.DNSModeOff) {
		for _, gr := range gatewayRoutes {
			tcpTarget := gr.profile.TCP
			switch {
			case tcpTarget == "direct":
				rules = append(rules, map[string]interface{}{
					"type":        "field",
					"inboundTag":  []string{gr.inboundTag},
					"port":        "53",
					"outboundTag": "direct",
				})
			case tcpTarget == "block" || (isProxyOutboundAlias(tcpTarget) && !isEnabledCustomOutbound(userCfg, tcpTarget) && findOutboundByAlias(userCfg, tcpTarget) != nil):
				rules = append(rules, map[string]interface{}{
					"type":        "field",
					"inboundTag":  []string{gr.inboundTag},
					"port":        "53",
					"outboundTag": "blocked",
				})
			case failoverEnabled && !gr.destOnlyNoFallback && isEnabledCustomOutbound(userCfg, tcpTarget):
				if balTag, ok := balancerReg.ensureFromChain(tcpTarget, gr.tcpChain, "tcp"); ok {
					rules = append(rules, map[string]interface{}{
						"type":        "field",
						"inboundTag":  []string{gr.inboundTag},
						"port":        "53",
						"balancerTag": balTag,
					})
				}
			case isProxyOutboundAlias(tcpTarget) && tcpTarget != selectedDNSAlias:
				if dnsOutTag, ok := extraDNSOutTags[tcpTarget]; ok {
					rules = append(rules, map[string]interface{}{
						"type":        "field",
						"inboundTag":  []string{gr.inboundTag},
						"port":        "53",
						"outboundTag": dnsOutTag,
					})
				} else if !isEnabledCustomOutbound(userCfg, tcpTarget) {
					rules = append(rules, map[string]interface{}{
						"type":        "field",
						"inboundTag":  []string{gr.inboundTag},
						"port":        "53",
						"outboundTag": "blocked",
					})
				}
			}
		}

		// Route port 53 traffic to dns-out first, so IP rules for DoH servers don't override port 53 interception
		rules = append(rules, map[string]interface{}{"type": "field", "port": "53", "outboundTag": "dns-out"})
	}
	var dnsInternalBalancerTag string
	if failoverEnabled && isEnabledCustomOutbound(userCfg, selectedDNSAlias) {
		dnsChain := userCfg.Gateway.ResolveDefaultFallbackChain("tcp")
		if userCfg.Gateway.EffectiveDefaultProfile().TCP != selectedDNSAlias {
			for _, gr := range gatewayRoutes {
				if !gr.destOnlyNoFallback && gr.profile.TCP == selectedDNSAlias {
					dnsChain = gr.tcpChain
					break
				}
			}
		}
		if balTag, ok := balancerReg.ensureFromChain(selectedDNSAlias, dnsChain, "tcp"); ok {
			dnsInternalBalancerTag = balTag
		}
	}
	rules = append(rules, buildDNSOutboundRoutingRulesWithHostsAndBalancer(selectedDNSAlias, dnsInternalBalancerTag, selectedDNSServers, buildDNSHosts(userCfg, isGateway))...)

	// Guests are isolated from private and loopback targets before PathLink and
	// chained-relay rules so untrusted guests cannot reach pathd or next-hop private networks.
	var guestUsers []string
	for _, guest := range userCfg.Guests {
		if guest.Enabled {
			guestUsers = append(guestUsers, guestUserEmail(guest.Alias))
		}
	}
	if len(guestUsers) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"user":        guestUsers,
			"ip":          privateIPCIDRsCopy(),
			"outboundTag": "blocked",
		})
	}

	// Only an outbound explicitly opted into private targets may route its
	// relay user before the loopback and private-IP guards. This supports
	// chained relays to a next-hop loopback service (such as remote pathd)
	// without exposing local loopback or next-hop private networks to every relay link.
	for _, co := range userCfg.CustomOutbounds {
		if !co.Enabled || !co.AllowPrivateTargets {
			continue
		}
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"user":        []string{relayUserEmail(co.Alias)},
			"outboundTag": "outbound-" + co.Alias,
		})
	}

	if pathdRule, ok := buildServerPathdDirectRule(userCfg); ok {
		rules = append(rules, pathdRule)
	}

	// Block inbound loopback access (127.0.0.0/8, ::1/128) to prevent SSRF to local services such as APIInbound
	rules = append(rules, map[string]interface{}{"type": "field", "ip": []string{"127.0.0.0/8", "::1/128"}, "outboundTag": "blocked"})

	allowPrivateByAlias := make(map[string]bool)
	for _, co := range userCfg.CustomOutbounds {
		if co.Enabled && co.AllowPrivateTargets {
			allowPrivateByAlias[co.Alias] = true
		}
	}

	var bypassGeoIPs []string
	if gatewayTunEnabled && len(userCfg.Gateway.BypassCountries) > 0 {
		for _, country := range userCfg.Gateway.BypassCountries {
			code := strings.ToLower(strings.TrimSpace(country))
			if code != "" {
				bypassGeoIPs = append(bypassGeoIPs, "geoip:"+code)
			}
		}
	}

	appendBypassCountries := func(tag string) {
		if len(bypassGeoIPs) > 0 {
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"inboundTag":  []string{tag},
				"ip":          bypassGeoIPs,
				"outboundTag": "direct",
			})
		}
	}

	useDomainPhases := hasDomainRules && len(gatewayInboundTags) > 0
	copyInboundTags := func() []string {
		out := make([]string, len(gatewayInboundTags))
		copy(out, gatewayInboundTags)
		return out
	}
	domainOutboundTag := func(target string) string {
		switch target {
		case "direct":
			return "direct"
		case "block":
			return "blocked"
		default:
			return "outbound-" + target
		}
	}

	type routeAction struct {
		outboundTag string
		balancerTag string
	}
	applyAction := func(rule map[string]interface{}, act routeAction) map[string]interface{} {
		if act.balancerTag != "" {
			rule["balancerTag"] = act.balancerTag
		} else {
			rule["outboundTag"] = act.outboundTag
		}
		return rule
	}

	resolveProtocolAction := func(target string, chain config.FallbackChain, useBalancer bool, proto string) (act routeAction, allowPrivate bool, isBlocked bool) {
		switch {
		case target == "direct":
			return routeAction{outboundTag: "direct"}, false, false
		case target == "block" || target == "":
			return routeAction{outboundTag: "blocked"}, false, true
		case !isEnabledCustomOutbound(userCfg, target):
			// Fail-closed: inactive or missing relay alias must route to blocked.
			return routeAction{outboundTag: "blocked"}, false, true
		default:
			allowPriv := allowPrivateByAlias[target]
			if useBalancer && failoverEnabled {
				if balTag, ok := balancerReg.ensureFromChain(target, chain, proto); ok {
					return routeAction{balancerTag: balTag}, allowPriv, false
				}
			}
			return routeAction{outboundTag: "outbound-" + target}, allowPriv, false
		}
	}

	resolveQUICAction := func(gr gatewayRoute) (active bool, act routeAction, allowPrivate bool, isBlocked bool) {
		if !gr.profile.NeedsQUICSniffing(quicPolicy) {
			return false, routeAction{}, false, false
		}
		action := gr.profile.EffectiveQUICAction(quicPolicy)
		switch action {
		case "", config.QUICPolicyUDP:
			return false, routeAction{}, false, false
		case config.QUICPolicyBlock:
			return true, routeAction{outboundTag: "blocked"}, false, true
		case config.QUICPolicyDirect:
			return true, routeAction{outboundTag: "direct"}, false, false
		case config.QUICPolicyTCP:
			tcpAct, tcpAllowPriv, tcpBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, true, "quic")
			return true, tcpAct, tcpAllowPriv, tcpBlocked
		default:
			// Explicit quic=<relay_alias>: route via single-selector balancer (no fallbackTag, no observatory)
			// when failover is enabled, direct outbound when failover is off, or fail-closed to "blocked"
			// if relay is inactive/disabled.
			if !isEnabledCustomOutbound(userCfg, action) {
				return true, routeAction{outboundTag: "blocked"}, false, true
			}
			if failoverEnabled {
				if balTag, ok := balancerReg.ensureFromChain(action, gr.quicChain, "quic"); ok {
					return true, routeAction{balancerTag: balTag}, allowPrivateByAlias[action], false
				}
			}
			return true, routeAction{outboundTag: "outbound-" + action}, allowPrivateByAlias[action], false
		}
	}

	appendQUICPrivateRule := func(gr gatewayRoute, quicAct routeAction, quicAllowPriv, quicBlocked, udpHasPrivRule bool) {
		if quicAllowPriv || quicBlocked {
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": []string{gr.inboundTag},
				"protocol":   []string{"quic"},
				"ip":         privateIPCIDRsCopy(),
			}, quicAct))
		} else if udpHasPrivRule {
			// Prevent private-IP QUIC (UDP) from falling into the UDP/catch-all private-IP rule
			// when the QUIC target is direct or a relay without AllowPrivateTargets.
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"inboundTag":  []string{gr.inboundTag},
				"protocol":    []string{"quic"},
				"ip":          privateIPCIDRsCopy(),
				"outboundTag": "direct",
			})
		}
	}

	appendSplitOrQUICPrivateRules := func(gr gatewayRoute) {
		quicActive, quicAct, quicAllowPriv, quicBlocked := resolveQUICAction(gr)
		if gr.profile.IsSplit() {
			tcpAct, tcpAllowPriv, tcpBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, true, "tcp")
			udpAct, udpAllowPriv, udpBlocked := resolveProtocolAction(gr.profile.UDP, gr.udpChain, true, "udp")
			if quicActive {
				appendQUICPrivateRule(gr, quicAct, quicAllowPriv, quicBlocked, udpAllowPriv || udpBlocked)
			}
			if tcpAllowPriv || tcpBlocked {
				rules = append(rules, applyAction(map[string]interface{}{
					"type":       "field",
					"inboundTag": []string{gr.inboundTag},
					"network":    "tcp",
					"ip":         privateIPCIDRsCopy(),
				}, tcpAct))
			}
			if udpAllowPriv || udpBlocked {
				rules = append(rules, applyAction(map[string]interface{}{
					"type":       "field",
					"inboundTag": []string{gr.inboundTag},
					"network":    "udp",
					"ip":         privateIPCIDRsCopy(),
				}, udpAct))
			}
			return
		}
		baseAct, baseAllowPriv, baseBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, !gr.destOnlyNoFallback, "")
		if quicActive {
			appendQUICPrivateRule(gr, quicAct, quicAllowPriv, quicBlocked, baseAllowPriv || baseBlocked)
		}
		if baseAllowPriv || baseBlocked {
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": []string{gr.inboundTag},
				"ip":         privateIPCIDRsCopy(),
			}, baseAct))
		}
	}

	appendSplitOrQUICPublicRules := func(gr gatewayRoute) {
		quicActive, quicAct, _, quicBlocked := resolveQUICAction(gr)
		if gr.profile.IsSplit() {
			tcpAct, _, tcpBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, true, "tcp")
			udpAct, _, udpBlocked := resolveProtocolAction(gr.profile.UDP, gr.udpChain, true, "udp")
			if (!tcpBlocked || !udpBlocked) && (config.IsRelayAliasTarget(gr.profile.TCP) || config.IsRelayAliasTarget(gr.profile.UDP) || (quicActive && !quicBlocked && gr.profile.UsesRelay())) {
				appendBypassCountries(gr.inboundTag)
			}
			if quicActive {
				rules = append(rules, applyAction(map[string]interface{}{
					"type":       "field",
					"inboundTag": []string{gr.inboundTag},
					"protocol":   []string{"quic"},
				}, quicAct))
			}
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": []string{gr.inboundTag},
				"network":    "tcp",
			}, tcpAct))
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": []string{gr.inboundTag},
				"network":    "udp",
			}, udpAct))
			return
		}
		baseAct, _, baseBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, !gr.destOnlyNoFallback, "")
		if !baseBlocked && (config.IsRelayAliasTarget(gr.profile.TCP) || (quicActive && !quicBlocked && gr.profile.UsesRelay())) {
			appendBypassCountries(gr.inboundTag)
		}
		if quicActive {
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": []string{gr.inboundTag},
				"protocol":   []string{"quic"},
			}, quicAct))
		}
		rules = append(rules, applyAction(map[string]interface{}{
			"type":       "field",
			"inboundTag": []string{gr.inboundTag},
		}, baseAct))
	}

	// Destination-address rules take precedence over domain rules, bypass-country
	// routing, and per-inbound catch-alls on every gateway inbound. In TProxy mode
	// the nft layer already marks this traffic to the target relay's inbound, and
	// these rules pin it there ahead of any sniffed-domain rematch. In pure TUN
	// mode there is no nft marking, so these Xray rules are what makes dest
	// routing work at all. Validated dest addresses are public-only (private,
	// loopback, link-local and multicast ranges are rejected up front and the
	// loopback SSRF guard above still runs first), so emitting them ahead of the
	// private-IP guard cannot leak private destinations to a relay.
	if len(gatewayInboundTags) > 0 {
		for _, dr := range validatedDestRules {
			hasExplicitFallback := strings.TrimSpace(dr.Fallback) != ""
			act, _, _ := resolveProtocolAction(dr.Target, dr.ResolveFallbackChain(), hasExplicitFallback, dr.Proto)
			isRelayTarget := dr.Target != "direct" && dr.Target != "block"
			network := dr.Proto
			if network == "" && (dr.PortStart > 0 || isRelayTarget) {
				network = "tcp,udp"
			}
			var portExprs []string
			switch {
			case dr.PortStart > 0 && dr.PortEnd > dr.PortStart:
				portExprs = []string{strconv.Itoa(dr.PortStart) + "-" + strconv.Itoa(dr.PortEnd)}
			case dr.PortStart > 0:
				portExprs = []string{strconv.Itoa(dr.PortStart)}
			case isRelayTarget:
				// No explicit port: match every TCP/UDP port except 53, which
				// stays with gateway DNS handling (mirrors the TProxy DNS
				// hijack taking precedence over dest rules).
				portExprs = []string{"1-52", "54-65535"}
			default:
				// direct/block without proto or port matches any protocol,
				// mirroring the nft layer.
				portExprs = []string{""}
			}
			for _, portExpr := range portExprs {
				rule := map[string]interface{}{
					"type":       "field",
					"inboundTag": copyInboundTags(),
					"ip":         []string{dr.Addr},
				}
				if network != "" {
					rule["network"] = network
				}
				if portExpr != "" {
					rule["port"] = portExpr
				}
				rules = append(rules, applyAction(rule, act))
			}
		}
	}

	if useDomainPhases {
		// Phase A (Private-IP traffic for gateway inbounds, strictly after loopback SSRF guard):
		// Evaluate destination-domain rules in exact user order for private destination IPs so:
		//   - direct / block targets apply even when the default relay has AllowPrivateTargets=true
		//   - relays with AllowPrivateTargets=true receive matching private-IP traffic
		//   - relays with AllowPrivateTargets=false route private-IP traffic direct (never leaking
		//     private IPs to a non-opted relay or falling through to a later AllowPrivateTargets rule)
		for _, dr := range validatedDomainRules {
			var act routeAction
			if dr.Target == "direct" || dr.Target == "block" {
				act = routeAction{outboundTag: domainOutboundTag(dr.Target)}
			} else if !allowPrivateByAlias[dr.Target] {
				act = routeAction{outboundTag: "direct"}
			} else {
				hasExplicitFallback := strings.TrimSpace(dr.Fallback) != ""
				act, _, _ = resolveProtocolAction(dr.Target, dr.ResolveFallbackChain(), hasExplicitFallback, "")
			}
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": copyInboundTags(),
				"domain":     []string{config.ToXrayDomainPattern(dr.Domain)},
				"ip":         privateIPCIDRsCopy(),
			}, act))
		}
		// Remaining private-IP traffic on gateway inbounds whose targets opt into AllowPrivateTargets
		// (or fail-closed blocked targets / active QUIC overrides).
		for _, gr := range gatewayRoutes {
			if gr.profile.IsSplit() || gr.profile.NeedsQUICSniffing(quicPolicy) {
				appendSplitOrQUICPrivateRules(gr)
				continue
			}
			act, allowPriv, isBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, !gr.destOnlyNoFallback, "")
			if allowPriv || isBlocked {
				rules = append(rules, applyAction(map[string]interface{}{
					"type":       "field",
					"inboundTag": []string{gr.inboundTag},
					"ip":         privateIPCIDRsCopy(),
				}, act))
			}
		}
	} else {
		// 1. Relays with AllowPrivateTargets == true (and fail-closed blocked targets) placed ABOVE private-IP guard.
		//    Split routes and routes with active QUIC overrides evaluate private-IP targets per-protocol
		//    so a non-opted protocol never leaks.
		for _, gr := range gatewayRoutes {
			if gr.profile.IsSplit() || gr.profile.NeedsQUICSniffing(quicPolicy) {
				appendSplitOrQUICPrivateRules(gr)
				continue
			}
			act, allowPriv, isBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, !gr.destOnlyNoFallback, "")
			if allowPriv || isBlocked {
				if allowPriv {
					appendBypassCountries(gr.inboundTag)
				}
				rules = append(rules, applyAction(map[string]interface{}{
					"type":       "field",
					"inboundTag": []string{gr.inboundTag},
				}, act))
			}
		}
	}
	for _, co := range userCfg.CustomOutbounds {
		if !co.Enabled || !co.AllowPrivateTargets {
			continue
		}
		if tags, ok := relayInboundTags[co.Alias]; ok {
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"inboundTag":  tags,
				"outboundTag": "outbound-" + co.Alias,
			})
		}
	}

	// Route authenticated guest outbound traffic (private targets already blocked above).
	for _, guest := range userCfg.Guests {
		if !guest.Enabled {
			continue
		}
		targetOutbound := "direct"
		if guest.OutboundConf != nil {
			targetOutbound = guestOutboundTag(guest.Alias)
		}
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"user":        []string{guestUserEmail(guest.Alias)},
			"outboundTag": targetOutbound,
		})
	}

	// private-IP guard (explicit CIDRs instead of geoip:private so Xray runs without geoip.dat)
	rules = append(rules,
		map[string]interface{}{"type": "field", "ip": privateIPCIDRsCopy(), "outboundTag": "direct"},
	)

	if useDomainPhases {
		// Phase C (Public-IP traffic after private-IP guard):
		// Evaluate all destination-domain rules in exact user-configured order before
		// bypass_countries, QUIC rules, and per-inbound relay catch-alls.
		for _, dr := range validatedDomainRules {
			hasExplicitFallback := strings.TrimSpace(dr.Fallback) != ""
			act, _, _ := resolveProtocolAction(dr.Target, dr.ResolveFallbackChain(), hasExplicitFallback, "")
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": copyInboundTags(),
				"domain":     []string{config.ToXrayDomainPattern(dr.Domain)},
			}, act))
		}
		// All gateway inbound catch-alls for public IPs (private IPs were already handled in Phase A/B).
		for _, gr := range gatewayRoutes {
			if gr.profile.IsSplit() || gr.profile.NeedsQUICSniffing(quicPolicy) {
				appendSplitOrQUICPublicRules(gr)
				continue
			}
			act, _, isBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, !gr.destOnlyNoFallback, "")
			if !isBlocked {
				appendBypassCountries(gr.inboundTag)
			}
			rules = append(rules, applyAction(map[string]interface{}{
				"type":       "field",
				"inboundTag": []string{gr.inboundTag},
			}, act))
		}
	} else {
		// 2. Relays without AllowPrivateTargets (and public phase of split/QUIC routes) placed AFTER private-IP guard
		for _, gr := range gatewayRoutes {
			if gr.profile.IsSplit() || gr.profile.NeedsQUICSniffing(quicPolicy) {
				appendSplitOrQUICPublicRules(gr)
				continue
			}
			act, allowPriv, isBlocked := resolveProtocolAction(gr.profile.TCP, gr.tcpChain, !gr.destOnlyNoFallback, "")
			if !allowPriv && !isBlocked {
				appendBypassCountries(gr.inboundTag)
				rules = append(rules, applyAction(map[string]interface{}{
					"type":       "field",
					"inboundTag": []string{gr.inboundTag},
				}, act))
			}
		}
	}
	for _, co := range userCfg.CustomOutbounds {
		if !co.Enabled || co.AllowPrivateTargets {
			continue
		}
		if tags, ok := relayInboundTags[co.Alias]; ok {
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"inboundTag":  tags,
				"outboundTag": "outbound-" + co.Alias,
			})
		}
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"user":        []string{relayUserEmail(co.Alias)},
			"outboundTag": "outbound-" + co.Alias,
		})
	}

	rules = append(rules, map[string]interface{}{"type": "field", "user": []string{"service-user"}, "outboundTag": "direct"})
	rules = append(rules, map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"})

	balancers := balancerReg.XrayBalancers()
	routingCfg := map[string]interface{}{"domainStrategy": "IPIfNonMatch", "rules": rules}
	if len(balancers) > 0 {
		routingCfg["balancers"] = balancers
		if isGateway && userCfg.Gateway.EffectiveFailoverMode() == config.FailoverModePassive {
			xc["log"] = map[string]interface{}{
				"loglevel": "info",
				"access":   "none",
			}
		}
	}
	xc["routing"] = routingCfg
	xc["stats"] = map[string]interface{}{}
	return json.MarshalIndent(xc, "", "  ")
}

func deepCopyMap(m map[string]interface{}) map[string]interface{} {
	cp := make(map[string]interface{})
	for k, v := range m {
		switch vm := v.(type) {
		case map[string]interface{}:
			cp[k] = deepCopyMap(vm)
		case []interface{}:
			cp[k] = deepCopySlice(vm)
		default:
			cp[k] = v
		}
	}
	return cp
}
func deepCopySlice(s []interface{}) []interface{} {
	cp := make([]interface{}, len(s))
	for i, v := range s {
		switch vm := v.(type) {
		case map[string]interface{}:
			cp[i] = deepCopyMap(vm)
		case []interface{}:
			cp[i] = deepCopySlice(vm)
		default:
			cp[i] = v
		}
	}
	return cp
}

func sanitizeTagComponent(value string) string {
	if value == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == '.':
			b.WriteRune('-')
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "default"
	}
	return out
}

func relayUserEmail(alias string) string {
	return "relay-" + sanitizeTagComponent(alias)
}

func ensureUDP443Support(outbound map[string]interface{}) {
	settings, ok := outbound["settings"].(map[string]interface{})
	if !ok {
		return
	}
	if flow, ok := settings["flow"].(string); ok && flow == "xtls-rprx-vision" {
		settings["flow"] = "xtls-rprx-vision-udp443"
	}
	vnext, ok := settings["vnext"].([]interface{})
	if !ok {
		return
	}
	for _, rawV := range vnext {
		v, ok := rawV.(map[string]interface{})
		if !ok {
			continue
		}
		users, ok := v["users"].([]interface{})
		if !ok {
			continue
		}
		for _, rawU := range users {
			u, ok := rawU.(map[string]interface{})
			if !ok {
				continue
			}
			if flow, ok := u["flow"].(string); ok {
				if flow == "xtls-rprx-vision" {
					u["flow"] = "xtls-rprx-vision-udp443"
				}
			}
		}
	}
}

func normalizeVLESSOutboundEncryption(outbound map[string]interface{}) {
	proto, _ := outbound["protocol"].(string)
	if proto != "vless" {
		return
	}
	settings, ok := outbound["settings"].(map[string]interface{})
	if !ok {
		return
	}
	dec, _ := settings["decryption"].(string)
	dec = strings.TrimSpace(dec)
	if dec != "" && dec != "none" {
		if enc, _ := settings["encryption"].(string); strings.TrimSpace(enc) == "" || strings.TrimSpace(enc) == "none" {
			settings["encryption"] = dec
		}
		if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
			if node, ok := vnext[0].(map[string]interface{}); ok {
				if users, ok := node["users"].([]interface{}); ok && len(users) > 0 {
					if user, ok := users[0].(map[string]interface{}); ok {
						enc, _ := user["encryption"].(string)
						enc = strings.TrimSpace(enc)
						if enc == "" || enc == "none" {
							user["encryption"] = dec
						}
					}
				}
			}
		}
	}
	delete(settings, "decryption")
}

func guestUserEmail(alias string) string {
	return "guest-" + sanitizeTagComponent(alias)
}

func guestOutboundTag(alias string) string {
	return "guest-outbound-" + sanitizeTagComponent(alias)
}

type inboundListener struct {
	tag      string
	protocol string
	listen   string
	port     int
	hasTCP   bool
	hasUDP   bool
}

func validateInboundsPortConflicts(inbounds []interface{}) error {
	listeners := make([]inboundListener, 0, len(inbounds))
	for _, item := range inbounds {
		inb, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		proto, _ := inb["protocol"].(string)
		if proto == "tun" {
			continue
		}
		portRaw := 0
		if p, ok := inb["port"].(int); ok {
			portRaw = p
		} else if p, ok := inb["port"].(float64); ok {
			portRaw = int(p)
		}
		if portRaw <= 0 {
			continue
		}
		tag, _ := inb["tag"].(string)
		listen, _ := inb["listen"].(string)
		if listen == "" {
			listen = "0.0.0.0"
		}

		hasTCP := true
		hasUDP := false
		if proto == "hysteria" {
			hasTCP = false
			hasUDP = true
		} else if proto == "shadowsocks" {
			hasTCP = true
			hasUDP = false
			if settings, ok := inb["settings"].(map[string]interface{}); ok {
				if netStr, ok := settings["network"].(string); ok && strings.TrimSpace(netStr) != "" {
					hasTCP = false
					hasUDP = false
					for _, part := range strings.Split(strings.ToLower(netStr), ",") {
						switch strings.TrimSpace(part) {
						case "tcp":
							hasTCP = true
						case "udp":
							hasUDP = true
						}
					}
				}
			}
		} else if proto == "socks" {
			if settings, ok := inb["settings"].(map[string]interface{}); ok {
				if udp, ok := settings["udp"].(bool); ok && udp {
					hasUDP = true
				}
			}
		} else if proto == "dokodemo-door" {
			hasUDP = true
		}

		current := inboundListener{
			tag:      tag,
			protocol: proto,
			listen:   listen,
			port:     portRaw,
			hasTCP:   hasTCP,
			hasUDP:   hasUDP,
		}

		for _, prev := range listeners {
			if prev.port == current.port && utils.ListenAddressesOverlap(prev.listen, current.listen) {
				conflictTCP := prev.hasTCP && current.hasTCP
				conflictUDP := prev.hasUDP && current.hasUDP
				if conflictTCP || conflictUDP {
					return fmt.Errorf("inbound port conflict: %q (%s:%d/%s) and %q (%s:%d/%s) cannot bind the same port on overlapping addresses",
						prev.tag, prev.listen, prev.port, prev.protocol,
						current.tag, current.listen, current.port, current.protocol)
				}
			}
		}
		listeners = append(listeners, current)
	}
	return nil
}
