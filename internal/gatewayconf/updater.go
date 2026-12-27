package gatewayconf

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"xray-proxya/internal/config"
)

// InPlaceUpdater modifies declarative gateway.conf content line by line,
// prioritizing in-place replacement of existing directives, appending new items
// at the end, and strictly preserving all comments, blank lines, and 'def' directives.

func canonicalSetKey(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "nat", "nat_disabled":
		return "nat"
	case "tun", "tun_enabled":
		return "tun"
	case "wan", "wan_interface":
		return "wan"
	case "tproxy_port", "tproxy":
		return "tproxy_port"
	case "relay", "relay_alias":
		return "relay"
	case "tcp_relay", "tcp_relay_alias":
		return "tcp_relay"
	case "udp_relay", "udp_relay_alias":
		return "udp_relay"
	case "quic", "quic_policy":
		return "quic"
	case "failover", "failover_mode":
		return "failover"
	case "local", "local_enabled":
		return "local"
	case "lan", "lan_enabled":
		return "lan"
	case "lan_interfaces", "lan_interface":
		return "lan_interfaces"
	case "fail_open", "failopen":
		return "fail_open"
	case "bootstrap_dns", "dns_bootstrap":
		return "bootstrap_dns"
	default:
		return k
	}
}

func matchSetKey(field, targetKey string) bool {
	return canonicalSetKey(field) == canonicalSetKey(targetKey)
}

// adaptSetValue adjusts val when writing a set directive under destKey when the
// caller supplied val for srcKey (inverting boolean values between "nat" and
// "nat_disabled").
func adaptSetValue(srcKey, destKey, val string) string {
	s := strings.ToLower(strings.TrimSpace(srcKey))
	d := strings.ToLower(strings.TrimSpace(destKey))
	if (s == "nat" && d == "nat_disabled") || (s == "nat_disabled" && d == "nat") {
		if b, err := parseBoolValue(val); err == nil {
			return boolStr(!b)
		}
	}
	return val
}

// commentOutLine converts an active directive line into a comment, preserving
// leading whitespace and original directive text.
func commentOutLine(line string) string {
	leadingWS := getLeadingWhitespace(line)
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return line
	}
	return leadingWS + "# " + trimmed
}

// isInsideAutoConfig reports whether line index i lies strictly inside the
// AUTO-CONFIG managed block (excluding the begin/end marker lines themselves).
func isInsideAutoConfig(lines []string, i, begin, end int) bool {
	if begin < 0 || i <= begin || i > end {
		return false
	}
	if i == end && strings.HasPrefix(strings.TrimSpace(lines[end]), AutoConfigEnd) {
		return false
	}
	return true
}

// UpdateSet updates or appends a 'set <key> <value>' directive.
//
// Stage 3: for AUTO-CONFIG managed keys in a file that has adopted the
// managed block, the write lands INSIDE the block only (in place when the
// key is present there, appended just before the end marker otherwise);
// hand-written lines outside the block are never touched, so CLI writers
// can no longer create outside-block conflicts. Files without a block keep
// the legacy first-match/append behaviour, and unmanaged keys (e.g. wan,
// lan_interfaces) behave exactly as before. Any extra duplicate matching lines
// are deleted if strictly inside AUTO-CONFIG or commented out if outside.
func UpdateSet(content string, key string, value string) string {
	if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(value, "\r\n") {
		return content
	}
	targetKey := strings.ToLower(strings.TrimSpace(key))
	targetVal := strings.TrimSpace(value)
	if targetVal == "" {
		return DeleteSet(content, targetKey)
	}
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	if begin >= 0 && IsManagedSetKey(targetKey) {
		canon := canonicalManagedKey(targetKey)
		// Never emit a key inside AUTO-CONFIG if it already exists outside
		// AUTO-CONFIG (outside keys are user-owned READ ONLY; emitting inside
		// would create duplicate `set` directives).
		if _, isOutside := OutsideSetKeys(content)[canon]; isOutside {
			return content
		}
		writeVal := adaptSetValue(targetKey, canon, targetVal)
		rendered := fmt.Sprintf("set %s %s", canon, writeVal)
		var out []string
		found := false
		for i, line := range lines {
			if isInsideAutoConfig(lines, i, begin, end) {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !isDefLine(trimmed) {
					fields := strings.Fields(trimmed)
					if len(fields) >= 2 && strings.EqualFold(fields[0], "set") && matchSetKey(fields[1], canon) {
						if !found {
							out = append(out, rendered)
							found = true
						}
						continue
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
		return joinLines(out)
	}
	newLine := fmt.Sprintf("set %s %s", targetKey, targetVal)
	found := false
	var out []string
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
			out = append(out, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "set") && matchSetKey(fields[1], targetKey) {
			if !found {
				leadingWS := getLeadingWhitespace(line)
				existingKey := strings.ToLower(fields[1])
				writeVal := adaptSetValue(targetKey, existingKey, targetVal)
				out = append(out, leadingWS+fmt.Sprintf("set %s %s", existingKey, writeVal))
				found = true
			} else if isInsideAutoConfig(lines, i, begin, end) {
				continue
			} else {
				out = append(out, commentOutLine(line))
			}
			continue
		}
		out = append(out, line)
	}

	if !found {
		out = appendNonEmptyLine(out, newLine)
	}

	return joinLines(out)
}

// UpdateSetIfExists updates an existing 'set <key> <value>' directive in-place.
// If the directive does not already exist, it returns content untouched without
// appending. Any extra duplicate matching lines are deleted if strictly inside
// AUTO-CONFIG or commented out if outside.
func UpdateSetIfExists(content string, key string, value string) string {
	if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(value, "\r\n") {
		return content
	}
	targetKey := strings.ToLower(strings.TrimSpace(key))
	targetVal := strings.TrimSpace(value)
	if targetVal == "" {
		return DeleteSet(content, targetKey)
	}

	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	inBlockOnly := begin >= 0 && IsManagedSetKey(targetKey)
	found := false
	var out []string
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
			out = append(out, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "set") && matchSetKey(fields[1], targetKey) {
			if inBlockOnly && !isInsideAutoConfig(lines, i, begin, end) {
				out = append(out, line)
				continue
			}
			if !found {
				leadingWS := getLeadingWhitespace(line)
				existingKey := strings.ToLower(fields[1])
				writeVal := adaptSetValue(targetKey, existingKey, targetVal)
				out = append(out, leadingWS+fmt.Sprintf("set %s %s", existingKey, writeVal))
				found = true
			} else if isInsideAutoConfig(lines, i, begin, end) {
				continue
			} else {
				out = append(out, commentOutLine(line))
			}
			continue
		}
		out = append(out, line)
	}
	if !found {
		return content
	}
	return joinLines(out)
}

// DeleteSet invalidates any active 'set <key> ...' directive.
//   - Strictly inside the AUTO-CONFIG managed block: the line is deleted.
//   - Outside AUTO-CONFIG for a managed key in an adopted file: preserved
//     verbatim so DetectConflicts continues to report the conflict.
//   - Outside AUTO-CONFIG in unadopted files or for unmanaged keys: commented
//     out (preserving the original directive text as a comment, never deleted).
func DeleteSet(content string, key string) string {
	targetKey := strings.ToLower(strings.TrimSpace(key))
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	inBlockOnly := begin >= 0 && IsManagedSetKey(targetKey)
	var result []string
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
			result = append(result, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "set") && matchSetKey(fields[1], targetKey) {
			if isInsideAutoConfig(lines, i, begin, end) {
				continue
			}
			if inBlockOnly {
				result = append(result, line)
				continue
			}
			result = append(result, commentOutLine(line))
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

// stripDomainFromDNSLine checks whether a dns/hosts/host line defines targetDomain.
// Returns (rewrittenLine, matched, dropLine):
//   - matched=false: line does not define targetDomain
//   - matched=true, dropLine=true: the entire line was dedicated to targetDomain and should be removed/replaced
//   - matched=true, dropLine=false: multi-domain 'hosts <ip> <d1> <d2>' line; rewrittenLine keeps the other domains
func stripDomainFromDNSLine(line string, targetDomain string) (string, bool, bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
		return line, false, false
	}
	codePart := trimmed
	if idx := strings.Index(codePart, "#"); idx >= 0 {
		codePart = strings.TrimSpace(codePart[:idx])
	}
	lowerCode := strings.ToLower(codePart)

	isDNS := strings.HasPrefix(lowerCode, "dns ") || strings.HasPrefix(lowerCode, "dns\t")
	isHosts := strings.HasPrefix(lowerCode, "hosts ") || strings.HasPrefix(lowerCode, "hosts\t") ||
		strings.HasPrefix(lowerCode, "host ") || strings.HasPrefix(lowerCode, "host\t")
	if !isDNS && !isHosts {
		return line, false, false
	}

	arrowIdx := strings.Index(codePart, "->")
	if arrowIdx < 0 {
		arrowIdx = strings.Index(codePart, "=>")
	}
	if arrowIdx >= 0 {
		left := strings.TrimSpace(codePart[:arrowIdx])
		leftFields := strings.Fields(left)
		if len(leftFields) == 2 && strings.EqualFold(leftFields[1], targetDomain) {
			return "", true, true
		}
		return line, false, false
	}

	if !isHosts {
		return line, false, false
	}

	fields := strings.Fields(codePart)
	if len(fields) < 3 {
		return line, false, false
	}

	// Standard /etc/hosts order: hosts <ip> <domain1> [<domain2>...]
	if net.ParseIP(fields[1]) != nil {
		var remaining []string
		matched := false
		rest := strings.Join(fields[2:], " ")
		for _, part := range strings.Split(rest, ",") {
			for _, tok := range strings.Fields(part) {
				if tok == "" {
					continue
				}
				if strings.EqualFold(tok, targetDomain) {
					matched = true
					continue
				}
				remaining = append(remaining, tok)
			}
		}
		if !matched {
			return line, false, false
		}
		if len(remaining) == 0 {
			return "", true, true
		}
		leadingWS := getLeadingWhitespace(line)
		return leadingWS + fmt.Sprintf("%s %s %s", fields[0], fields[1], strings.Join(remaining, " ")), true, false
	}

	// Domain-first order: hosts <domain> <ip1> [<ip2>...]
	if strings.EqualFold(fields[1], targetDomain) {
		return "", true, true
	}
	return line, false, false
}

// UpdateDNSRecord updates or appends a 'dns <domain> -> <ips>' directive,
// also replacing or stripping any matching 'hosts'/'host' directives for the same domain.
func UpdateDNSRecord(content string, domain string, ips []string) string {
	if strings.ContainsAny(domain, "\r\n") {
		return content
	}
	for _, ip := range ips {
		if strings.ContainsAny(ip, "\r\n") {
			return content
		}
	}
	targetDomain := strings.ToLower(strings.TrimSpace(domain))
	targetIPs := strings.Join(ips, ", ")
	newLine := fmt.Sprintf("dns %s -> %s", targetDomain, targetIPs)

	lines := splitLines(content)
	var result []string
	placed := false
	for _, line := range lines {
		rewritten, matched, dropLine := stripDomainFromDNSLine(line, targetDomain)
		if !matched {
			result = append(result, line)
			continue
		}
		if dropLine {
			if !placed {
				leadingWS := getLeadingWhitespace(line)
				result = append(result, leadingWS+newLine)
				placed = true
			}
			continue
		}
		// Multi-domain hosts line: keep remaining domains on the line
		result = append(result, rewritten)
	}

	if !placed {
		result = appendNonEmptyLine(result, newLine)
	}

	return joinLines(result)
}

// DeleteDNSRecord removes the active static record (dns/hosts/host) for the given domain.
func DeleteDNSRecord(content string, domain string) string {
	targetDomain := strings.ToLower(strings.TrimSpace(domain))
	lines := splitLines(content)
	var result []string
	for _, line := range lines {
		rewritten, matched, dropLine := stripDomainFromDNSLine(line, targetDomain)
		if !matched {
			result = append(result, line)
			continue
		}
		if dropLine {
			continue
		}
		result = append(result, rewritten)
	}
	return joinLines(result)
}

// ClearDNSRecords clears all active static DNS record lines. Lines strictly
// inside AUTO-CONFIG are deleted; lines outside AUTO-CONFIG are commented out.
func ClearDNSRecords(content string) string {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	var result []string
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
			result = append(result, line)
			continue
		}
		isRecord := false
		lowerTrimmed := strings.ToLower(trimmed)
		if strings.HasPrefix(lowerTrimmed, "dns ") || strings.HasPrefix(lowerTrimmed, "dns\t") {
			arrowIdx := strings.Index(trimmed, "->")
			if arrowIdx < 0 {
				arrowIdx = strings.Index(trimmed, "=>")
			}
			if arrowIdx >= 0 {
				isRecord = true
			}
		} else if strings.HasPrefix(lowerTrimmed, "hosts ") || strings.HasPrefix(lowerTrimmed, "hosts\t") ||
			strings.HasPrefix(lowerTrimmed, "host ") || strings.HasPrefix(lowerTrimmed, "host\t") {
			isRecord = true
		}
		if isRecord {
			if isInsideAutoConfig(lines, i, begin, end) {
				continue
			}
			result = append(result, commentOutLine(line))
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

func isDomainRuleLine(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
		return "", false
	}
	codePart := trimmed
	if idx := strings.Index(codePart, "#"); idx >= 0 {
		codePart = strings.TrimSpace(codePart[:idx])
	}
	lowerCode := strings.ToLower(codePart)
	if !strings.HasPrefix(lowerCode, "domain ") && !strings.HasPrefix(lowerCode, "domain\t") {
		return "", false
	}
	arrowIdx := strings.Index(codePart, "->")
	if arrowIdx < 0 {
		arrowIdx = strings.Index(codePart, "=>")
	}
	if arrowIdx < 0 {
		if idx := strings.Index(codePart, " --to "); idx >= 0 {
			arrowIdx = idx + 1
		}
	}
	if arrowIdx < 0 {
		return "", false
	}
	left := strings.TrimSpace(codePart[:arrowIdx])
	leftFields := strings.Fields(left)
	if len(leftFields) != 2 {
		return "", false
	}
	return leftFields[1], true
}

func canonicalDomainKey(raw string) string {
	if norm, err := config.NormalizeGatewayDomainPattern(raw); err == nil {
		return norm
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

// UpdateDomainRule adds or updates a 'domain <pattern> -> <target>' directive in place.
// Existing lines matching the same canonical domain pattern are updated in place (and any
// extra duplicate lines for the same canonical domain are stripped); otherwise the rule is appended.
func UpdateDomainRule(content string, rule config.GatewayDomainRule) string {
	if strings.ContainsAny(rule.Domain, "\r\n") || strings.ContainsAny(rule.Target, "\r\n") || strings.ContainsAny(rule.Fallback, "\r\n") {
		return content
	}
	normRule, err := config.ValidateGatewayDomainRule(rule)
	if err != nil {
		return content
	}
	targetKey := normRule.Domain
	newLine := fmt.Sprintf("domain %s -> %s", normRule.Domain, normRule.Target)
	if normRule.Fallback != "" {
		newLine += " fallback=" + normRule.Fallback
	}

	lines := splitLines(content)
	var result []string
	placed := false
	for _, line := range lines {
		rawDomain, ok := isDomainRuleLine(line)
		if !ok || canonicalDomainKey(rawDomain) != targetKey {
			result = append(result, line)
			continue
		}
		if !placed {
			leadingWS := getLeadingWhitespace(line)
			result = append(result, leadingWS+newLine)
			placed = true
		}
	}
	if !placed {
		result = appendNonEmptyLine(result, newLine)
	}
	return joinLines(result)
}

// DeleteDomainRule removes all active 'domain <pattern> -> <target>' directives matching domain
// by canonical normalized pattern.
func DeleteDomainRule(content string, domain string) string {
	targetKey := canonicalDomainKey(domain)
	if targetKey == "" {
		return content
	}
	lines := splitLines(content)
	var result []string
	for _, line := range lines {
		rawDomain, ok := isDomainRuleLine(line)
		if ok && canonicalDomainKey(rawDomain) == targetKey {
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

// ClearDomainRules clears all active destination-domain routing lines,
// preserving comments, defs, global settings, DNS records, client rules, and
// port forwards. Lines strictly inside AUTO-CONFIG are deleted; lines outside
// AUTO-CONFIG are commented out.
func ClearDomainRules(content string) string {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	var result []string
	for i, line := range lines {
		if _, ok := isDomainRuleLine(line); ok {
			if isInsideAutoConfig(lines, i, begin, end) {
				continue
			}
			result = append(result, commentOutLine(line))
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

func isDestRuleLine(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
		return "", false
	}
	codePart := trimmed
	if idx := strings.Index(codePart, "#"); idx >= 0 {
		codePart = strings.TrimSpace(codePart[:idx])
	}
	lowerCode := strings.ToLower(codePart)
	if !strings.HasPrefix(lowerCode, "dest ") && !strings.HasPrefix(lowerCode, "dest\t") {
		return "", false
	}
	arrowIdx := strings.Index(codePart, "->")
	if arrowIdx < 0 {
		arrowIdx = strings.Index(codePart, "=>")
	}
	if arrowIdx < 0 {
		return "", false
	}
	leftFields := strings.Fields(strings.TrimSpace(codePart[:arrowIdx]))
	if len(leftFields) != 2 {
		return "", false
	}
	return leftFields[1], true
}

func canonicalDestKey(raw string) string {
	if rule, err := config.ParseGatewayDestSpec(raw); err == nil {
		return rule.Spec()
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

// UpdateDestRule adds or updates a 'dest <spec> -> <target>' directive in place.
func UpdateDestRule(content string, rule config.GatewayDestRule) string {
	if strings.ContainsAny(rule.Target, "\r\n") || strings.ContainsAny(rule.Fallback, "\r\n") {
		return content
	}
	normRule, err := config.ValidateGatewayDestRule(rule)
	if err != nil {
		return content
	}
	targetKey := normRule.Spec()
	newLine := fmt.Sprintf("dest %s -> %s", targetKey, normRule.Target)
	if normRule.Fallback != "" {
		newLine += " fallback=" + normRule.Fallback
	}

	var result []string
	placed := false
	for _, line := range splitLines(content) {
		rawSpec, ok := isDestRuleLine(line)
		if !ok || canonicalDestKey(rawSpec) != targetKey {
			result = append(result, line)
			continue
		}
		if !placed {
			result = append(result, getLeadingWhitespace(line)+newLine)
			placed = true
		}
	}
	if !placed {
		result = appendNonEmptyLine(result, newLine)
	}
	return joinLines(result)
}

// DeleteDestRule removes all active dest directives matching spec by canonical form.
func DeleteDestRule(content string, spec string) string {
	targetKey := canonicalDestKey(spec)
	if targetKey == "" {
		return content
	}
	var result []string
	for _, line := range splitLines(content) {
		rawSpec, ok := isDestRuleLine(line)
		if ok && canonicalDestKey(rawSpec) == targetKey {
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

// ClearDestRules clears all active dest directives, preserving everything else.
// Lines strictly inside AUTO-CONFIG are deleted; lines outside AUTO-CONFIG are
// commented out.
func ClearDestRules(content string) string {
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	var result []string
	for i, line := range lines {
		if _, ok := isDestRuleLine(line); ok {
			if isInsideAutoConfig(lines, i, begin, end) {
				continue
			}
			result = append(result, commentOutLine(line))
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

// UpdateRule adds or updates a routing rule in place based on matching criteria (MAC, IP, Interface).
func UpdateRule(content string, rule config.GatewayRule) string {
	if strings.ContainsAny(rule.MAC, "\r\n") || strings.ContainsAny(rule.IP, "\r\n") ||
		strings.ContainsAny(rule.Interface, "\r\n") || strings.ContainsAny(rule.Target, "\r\n") ||
		strings.ContainsAny(rule.TCPTarget, "\r\n") || strings.ContainsAny(rule.UDPTarget, "\r\n") ||
		strings.ContainsAny(rule.QUICPolicy, "\r\n") || strings.ContainsAny(rule.Fallback, "\r\n") {
		return content
	}
	normRule, _ := config.ValidateGatewayRule(rule)
	formatted := formatGatewayRule(normRule)

	ctx := buildRuleParseContext(content)
	lines := splitLines(content)
	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
			continue
		}
		criteriaList, _ := parseRuleMatchCriteria(trimmed, ctx)
		for _, criteria := range criteriaList {
			if matchRuleEqual(criteria, normRule) {
				leadingWS := getLeadingWhitespace(line)
				lines[i] = leadingWS + formatted
				found = true
				break
			}
		}
		if found {
			break
		}
	}

	if !found {
		lines = appendNonEmptyLine(lines, formatted)
	}

	return joinLines(lines)
}

// DeleteRule removes the matching routing rule line.
func DeleteRule(content string, rule config.GatewayRule) string {
	normRule := rule
	if normRule.MAC != "" {
		if norm, err := config.NormalizeMAC(normRule.MAC); err == nil {
			normRule.MAC = norm
		}
	}
	if normRule.IP != "" {
		if norm, err := config.NormalizeIPOrCIDR(normRule.IP); err == nil {
			normRule.IP = norm
		}
	}
	normRule.Interface = strings.TrimSpace(normRule.Interface)

	ctx := buildRuleParseContext(content)
	lines := splitLines(content)
	var result []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
			result = append(result, line)
			continue
		}
		criteriaList, _ := parseRuleMatchCriteria(trimmed, ctx)
		matched := false
		for _, criteria := range criteriaList {
			if matchRuleEqual(criteria, normRule) {
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

// ClearRules clears all client rule lines (mac, ip, interface, rule, device,
// group, zone), preserving local rules and defs. Lines strictly inside
// AUTO-CONFIG are deleted; lines outside AUTO-CONFIG are commented out.
func ClearRules(content string) string {
	ctx := buildRuleParseContext(content)
	lines := splitLines(content)
	begin, end := autoConfigSpan(lines)
	var result []string
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" || isDefLine(trimmed) {
			result = append(result, line)
			continue
		}
		_, isClient := parseRuleMatchCriteria(trimmed, ctx)
		if isClient {
			if isInsideAutoConfig(lines, i, begin, end) {
				continue
			}
			result = append(result, commentOutLine(line))
			continue
		}
		result = append(result, line)
	}
	return joinLines(result)
}

// InPlaceUpdateFile reads path, applies updater function, and writes back safely and atomically.
func InPlaceUpdateFile(path string, fn func(string) string) error {
	var content string
	existed := false
	if data, err := os.ReadFile(path); err == nil {
		content = string(data)
		existed = true
	}
	updated := fn(content)
	if existed && updated == content {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmpFile := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmpFile, []byte(updated), 0600); err != nil {
		return err
	}
	return os.Rename(tmpFile, path)
}

// ModifyGatewayConf performs an in-place update on the staging gateway.conf file (gateway.conf.staging).
// If gateway.conf.staging does not exist, it loads active gateway.conf as initial base content.
func ModifyGatewayConf(fn func(string) string) error {
	stgPath := config.GetGatewayConfPathEx(true)
	var content string
	if data, err := os.ReadFile(stgPath); err == nil {
		content = string(data)
	} else if data, err := os.ReadFile(config.GetGatewayConfPathEx(false)); err == nil {
		content = string(data)
	}
	updated := fn(content)
	if err := os.MkdirAll(filepath.Dir(stgPath), 0700); err != nil {
		return err
	}
	tmpFile := fmt.Sprintf("%s.tmp.%d", stgPath, time.Now().UnixNano())
	if err := os.WriteFile(tmpFile, []byte(updated), 0600); err != nil {
		return err
	}
	return os.Rename(tmpFile, stgPath)
}

// formatGatewayRule formats a config.GatewayRule into the appropriate gateway.conf line syntax.
func formatGatewayRule(r config.GatewayRule) string {
	target := r.Target
	if target == "" {
		target = "direct"
	}
	protoSuffix := formatRuleSuffix(r.TCPTarget, r.UDPTarget, r.QUICPolicy, r.Fallback)

	criteriaCount := 0
	if r.MAC != "" {
		criteriaCount++
	}
	if r.IP != "" {
		criteriaCount++
	}
	if r.Interface != "" {
		criteriaCount++
	}

	if criteriaCount > 1 {
		var parts []string
		if r.MAC != "" {
			parts = append(parts, "mac="+r.MAC)
		}
		if r.IP != "" {
			parts = append(parts, "ip="+r.IP)
		}
		if r.Interface != "" {
			parts = append(parts, "interface="+r.Interface)
		}
		return fmt.Sprintf("rule %s -> %s%s", strings.Join(parts, " "), target, protoSuffix)
	}

	if r.MAC != "" {
		return fmt.Sprintf("mac %s -> %s%s", r.MAC, target, protoSuffix)
	}
	if r.IP != "" {
		return fmt.Sprintf("ip %s -> %s%s", r.IP, target, protoSuffix)
	}
	if r.Interface != "" {
		return fmt.Sprintf("interface %s -> %s%s", r.Interface, target, protoSuffix)
	}
	return fmt.Sprintf("rule -> %s%s", target, protoSuffix)
}

type ruleParseContext struct {
	devices map[string]*DeviceDef
	zones   map[string]*ZoneDef
	groups  map[string]*GroupDef
}

func buildRuleParseContext(content string) *ruleParseContext {
	ast, _ := Parse(content)
	ctx := &ruleParseContext{
		devices: make(map[string]*DeviceDef),
		zones:   make(map[string]*ZoneDef),
		groups:  make(map[string]*GroupDef),
	}
	if ast != nil {
		for i := range ast.Devices {
			ctx.devices[strings.ToLower(ast.Devices[i].Name)] = &ast.Devices[i]
		}
		for i := range ast.Zones {
			ctx.zones[strings.ToLower(ast.Zones[i].Name)] = &ast.Zones[i]
		}
		for i := range ast.Groups {
			ctx.groups[strings.ToLower(ast.Groups[i].Name)] = &ast.Groups[i]
		}
	}
	return ctx
}

// parseRuleMatchCriteria extracts match criteria (MAC, IP, Interface) and reports if it is a client rule.
func parseRuleMatchCriteria(line string, ctx *ruleParseContext) ([]config.GatewayRule, bool) {
	arrowIdx := strings.Index(line, "->")
	if arrowIdx < 0 {
		arrowIdx = strings.Index(line, "=>")
	}
	if arrowIdx < 0 {
		return nil, false
	}

	left := strings.TrimSpace(line[:arrowIdx])
	right := strings.TrimSpace(line[arrowIdx+2:])
	tokens := strings.Fields(left)
	if len(tokens) == 0 {
		return nil, false
	}

	kind := strings.ToLower(tokens[0])
	switch kind {
	case "rule":
		normTokens := normalizeKeyValueTokens(tokens[1:])
		var m, ip, iface string
		i := 0
		for i < len(normTokens) {
			tok := strings.TrimPrefix(strings.TrimPrefix(normTokens[i], "--"), "-")
			if strings.Contains(tok, "=") {
				parts := strings.SplitN(tok, "=", 2)
				k := strings.ToLower(parts[0])
				v := parts[1]
				switch k {
				case "mac":
					if n, err := config.NormalizeMAC(v); err == nil {
						m = n
					}
				case "ip":
					if n, err := config.NormalizeIPOrCIDR(v); err == nil {
						ip = n
					}
				case "interface", "iface", "i":
					iface = v
				}
				i++
			} else {
				k := strings.ToLower(tok)
				if i+1 < len(normTokens) {
					v := normTokens[i+1]
					switch k {
					case "mac":
						if n, err := config.NormalizeMAC(v); err == nil {
							m = n
						}
					case "ip":
						if n, err := config.NormalizeIPOrCIDR(v); err == nil {
							ip = n
						}
					case "interface", "iface", "i":
						iface = v
					}
					i += 2
				} else {
					i++
				}
			}
		}
		return []config.GatewayRule{{MAC: m, IP: ip, Interface: iface}}, true

	case "mac":
		if len(tokens) >= 2 {
			m, _ := config.NormalizeMAC(tokens[1])
			iface := extractInterfaceOption(right)
			return []config.GatewayRule{{MAC: m, Interface: iface}}, true
		}
	case "ip":
		if len(tokens) >= 2 {
			ip, _ := config.NormalizeIPOrCIDR(tokens[1])
			iface := extractInterfaceOption(right)
			return []config.GatewayRule{{IP: ip, Interface: iface}}, true
		}
	case "interface", "iface":
		if len(tokens) >= 2 {
			m := extractMACOption(right)
			return []config.GatewayRule{{Interface: tokens[1], MAC: m}}, true
		}
	case "device", "dev":
		if len(tokens) >= 2 {
			devName := strings.ToLower(tokens[1])
			optIface := extractInterfaceOption(right)
			if ctx != nil && ctx.devices[devName] != nil {
				d := ctx.devices[devName]
				var ifaces []string
				if optIface != "" {
					ifaces = append(ifaces, optIface)
				} else if d.Zone != "" && ctx.zones[strings.ToLower(d.Zone)] != nil {
					ifaces = append(ifaces, ctx.zones[strings.ToLower(d.Zone)].Interfaces...)
				}
				if len(ifaces) == 0 {
					return []config.GatewayRule{{MAC: d.MAC}}, true
				}
				var rules []config.GatewayRule
				for _, iface := range ifaces {
					rules = append(rules, config.GatewayRule{MAC: d.MAC, Interface: iface})
				}
				return rules, true
			}
			return []config.GatewayRule{{Interface: optIface}}, true
		}
	case "group":
		if len(tokens) >= 2 {
			grpName := strings.ToLower(tokens[1])
			optIface := extractInterfaceOption(right)
			if ctx != nil && ctx.groups[grpName] != nil {
				var resolveGroupDevs func(name string, visited map[string]bool) []*DeviceDef
				resolveGroupDevs = func(name string, visited map[string]bool) []*DeviceDef {
					k := strings.ToLower(name)
					if visited[k] {
						return nil
					}
					visited[k] = true
					g := ctx.groups[k]
					if g == nil {
						return nil
					}
					var res []*DeviceDef
					for _, item := range g.Items {
						itemLow := strings.ToLower(item)
						if d := ctx.devices[itemLow]; d != nil {
							res = append(res, d)
						} else if ctx.groups[itemLow] != nil {
							subVisited := make(map[string]bool, len(visited)+1)
							for vk, vv := range visited {
								subVisited[vk] = vv
							}
							res = append(res, resolveGroupDevs(itemLow, subVisited)...)
						}
					}
					return res
				}

				devs := resolveGroupDevs(grpName, make(map[string]bool))
				if len(devs) > 1 {
					return nil, true
				}
				var rules []config.GatewayRule
				seenMACs := make(map[string]bool)
				for _, d := range devs {
					if seenMACs[d.MAC] {
						continue
					}
					seenMACs[d.MAC] = true
					var ifaces []string
					if optIface != "" {
						ifaces = append(ifaces, optIface)
					} else if d.Zone != "" && ctx.zones[strings.ToLower(d.Zone)] != nil {
						ifaces = append(ifaces, ctx.zones[strings.ToLower(d.Zone)].Interfaces...)
					}
					if len(ifaces) == 0 {
						rules = append(rules, config.GatewayRule{MAC: d.MAC})
					} else {
						for _, iface := range ifaces {
							rules = append(rules, config.GatewayRule{MAC: d.MAC, Interface: iface})
						}
					}
				}
				return rules, true
			}
			return nil, true
		}
	case "zone":
		if len(tokens) >= 2 {
			zoneName := strings.ToLower(tokens[1])
			if ctx != nil && ctx.zones[zoneName] != nil {
				z := ctx.zones[zoneName]
				var rules []config.GatewayRule
				for _, iface := range z.Interfaces {
					rules = append(rules, config.GatewayRule{Interface: iface})
				}
				return rules, true
			}
			return nil, true
		}
	}
	return nil, false
}

func extractInterfaceOption(optsStr string) string {
	for _, tok := range strings.Fields(optsStr) {
		tokLow := strings.ToLower(tok)
		if strings.HasPrefix(tokLow, "interface=") {
			return strings.TrimPrefix(tok, tok[:len("interface=")])
		}
		if strings.HasPrefix(tokLow, "iface=") {
			return strings.TrimPrefix(tok, tok[:len("iface=")])
		}
	}
	return ""
}

func extractMACOption(optsStr string) string {
	for _, tok := range strings.Fields(optsStr) {
		tokLow := strings.ToLower(tok)
		if strings.HasPrefix(tokLow, "mac=") {
			v := strings.TrimPrefix(tok, tok[:len("mac=")])
			if norm, err := config.NormalizeMAC(v); err == nil {
				return norm
			}
			return v
		}
	}
	return ""
}

func matchRuleEqual(criteria, selector config.GatewayRule) bool {
	return strings.EqualFold(criteria.MAC, selector.MAC) &&
		strings.EqualFold(criteria.IP, selector.IP) &&
		strings.EqualFold(criteria.Interface, selector.Interface)
}

func isDefLine(line string) bool {
	low := strings.ToLower(line)
	return strings.HasPrefix(low, "def ") || strings.HasPrefix(low, "def\t")
}

func getLeadingWhitespace(line string) string {
	for i, r := range line {
		if r != ' ' && r != '\t' {
			return line[:i]
		}
	}
	return ""
}

func splitLines(content string) []string {
	if content == "" {
		return nil
	}
	return strings.Split(content, "\n")
}

func joinLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	res := strings.Join(lines, "\n")
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res
}

func appendNonEmptyLine(lines []string, newLine string) []string {
	// Strip trailing empty lines before appending
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	lines = append(lines, newLine)
	return lines
}
