package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
	"xray-proxya/internal/gatewayfailover"
	"xray-proxya/internal/ui"
	"xray-proxya/internal/xray"
)

const gatewayStatusCollapseLimit = 15

type gatewayStatusRenderOpts struct {
	Cfg            *config.UserConfig
	UseStaging     bool
	HasStagingDiff bool
	NFTActive      bool
	IPForward      bool
	TunPresent     bool
	TunUp          bool
	Problems       []string
	Failover       *gatewayfailover.Snapshot
	ShowAll        bool
	Color          bool
	Now            time.Time
}

type gatewayASTMeta struct {
	macToDevice map[string]string
	ifaceToZone map[string]string
}

func loadGatewayASTMeta(useStaging bool) gatewayASTMeta {
	meta := gatewayASTMeta{
		macToDevice: make(map[string]string),
		ifaceToZone: make(map[string]string),
	}
	confPath := config.GetGatewayConfPathEx(useStaging)
	if useStaging {
		if _, err := os.Stat(confPath); os.IsNotExist(err) {
			confPath = config.GetGatewayConfPathEx(false)
		}
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		return meta
	}
	ast, err := gatewayconf.Parse(string(data))
	if err != nil || ast == nil {
		return meta
	}
	for _, d := range ast.Devices {
		mac := strings.ToLower(strings.TrimSpace(d.MAC))
		if mac != "" && d.Name != "" {
			meta.macToDevice[mac] = d.Name
		}
	}
	for _, z := range ast.Zones {
		if strings.EqualFold(z.Name, "wan") || z.Name == "" {
			continue
		}
		for _, iface := range z.Interfaces {
			iface = strings.TrimSpace(iface)
			if iface != "" {
				meta.ifaceToZone[iface] = z.Name
			}
		}
	}
	return meta
}

type statusRuleRow struct {
	cols     [4]string
	abnormal bool
}

func renderGatewayStatusHuman(w io.Writer, opts gatewayStatusRenderOpts) {
	cfg := opts.Cfg
	if cfg == nil {
		return
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	color := opts.Color
	astMeta := loadGatewayASTMeta(opts.UseStaging)

	// 1. Gateway Overview
	fmt.Fprintf(w, "\n%s %s\n", ui.Cyan("▸", color), ui.Bold("Gateway Overview", color))

	writeKV := func(key, val string) {
		paddedKey := fmt.Sprintf("%-8s", key)
		fmt.Fprintf(w, "  %s : %s\n", ui.Gray(paddedKey, color), val)
	}

	writeKV("Runtime", formatGatewayOverviewRuntime(cfg, opts))
	writeKV("Topology", formatGatewayOverviewTopology(cfg, color))
	writeKV("DNS", formatGatewayOverviewDNS(cfg, color))
	writeKV("Failover", formatGatewayOverviewFailover(cfg, opts.Failover, color))
	if opts.HasStagingDiff {
		writeKV("Staging", ui.Yellow(ui.SymTriangle+" pending changes", color))
	}
	if len(opts.Problems) == 0 {
		writeKV("Health", ui.Green(ui.SymCheck+" OK", color))
	} else {
		writeKV("Health", ui.Yellow(ui.SymTriangle+" Issues Found", color))
		for i, p := range opts.Problems {
			conn := "├─"
			if i == len(opts.Problems)-1 {
				conn = "└─"
			}
			fmt.Fprintf(w, "    %s %s\n", ui.Gray(conn, color), p)
		}
	}

	// Build balancer lookup map and tag resolver
	balancersByTag := make(map[string]gatewayfailover.BalancerStatus)
	if opts.Failover != nil {
		for _, b := range opts.Failover.Balancers {
			if b.BalancerTag != "" {
				balancersByTag[b.BalancerTag] = b
			}
		}
	}
	tagLookup := xray.GatewayBalancerTagLookup(cfg)
	gwState := getEffectiveGatewayState(cfg)
	quicPolicy := cfg.Gateway.EffectiveQUICPolicy()
	failoverMode := cfg.Gateway.EffectiveFailoverMode()
	failoverRunning := opts.Failover != nil && opts.Failover.Running

	// 2. Routing Rules
	fmt.Fprintf(w, "\n%s %s\n", ui.Cyan("▸", color), ui.Bold("Routing Rules", color))
	var routingRows []statusRuleRow

	appendProfileRow := func(scope string, prof config.GatewayRouteProfile, tcpChain, udpChain, quicChain config.FallbackChain) {
		configured := formatProfileConfigured(prof, color)
		eff, state, abnormal := evaluateProfileStatus(
			prof, tcpChain, udpChain, quicChain,
			gwState, quicPolicy, failoverMode, failoverRunning,
			tagLookup, balancersByTag, opts.Now, color,
		)
		routingRows = append(routingRows, statusRuleRow{
			cols:     [4]string{scope, configured, eff, state},
			abnormal: abnormal,
		})
	}

	// default
	appendProfileRow(
		"default",
		cfg.Gateway.EffectiveDefaultProfile(),
		cfg.Gateway.ResolveDefaultFallbackChain("tcp"),
		cfg.Gateway.ResolveDefaultFallbackChain("udp"),
		cfg.Gateway.ResolveDefaultFallbackChain("quic"),
	)

	// local
	if cfg.Gateway.LocalEnabled || cfg.Gateway.HasExplicitLocalProfile() {
		appendProfileRow(
			"local",
			cfg.Gateway.EffectiveLocalProfile(),
			cfg.Gateway.ResolveLocalFallbackChain("tcp"),
			cfg.Gateway.ResolveLocalFallbackChain("udp"),
			cfg.Gateway.ResolveLocalFallbackChain("quic"),
		)
	}

	// zone defaults
	emittedZoneIfaces := make(map[string]bool)
	for _, iface := range sortedZoneDefaultIfaces(cfg.Gateway) {
		emittedZoneIfaces[iface] = true
		zoneLabel := iface
		if name, ok := astMeta.ifaceToZone[iface]; ok && name != "" {
			zoneLabel = name
		}
		appendProfileRow(
			"zone "+zoneLabel,
			cfg.Gateway.EffectiveZoneDefaultProfile(iface),
			cfg.Gateway.ResolveZoneDefaultFallbackChain(iface, "tcp"),
			cfg.Gateway.ResolveZoneDefaultFallbackChain(iface, "udp"),
			cfg.Gateway.ResolveZoneDefaultFallbackChain(iface, "quic"),
		)
	}

	// client / interface rules
	for _, r := range cfg.Gateway.Rules {
		var scope string
		switch {
		case r.MAC == "" && r.IP == "" && r.Interface != "":
			if emittedZoneIfaces[r.Interface] {
				continue
			}
			if name, ok := astMeta.ifaceToZone[r.Interface]; ok && name != "" {
				scope = "zone " + name
			} else {
				scope = "interface " + r.Interface
			}
		case r.MAC != "":
			if devName, ok := astMeta.macToDevice[strings.ToLower(strings.TrimSpace(r.MAC))]; ok && devName != "" {
				scope = "device " + devName
			} else {
				scope = "mac " + r.MAC
			}
		case r.IP != "":
			scope = "ip " + r.IP
		default:
			scope = "rule"
		}
		appendProfileRow(
			scope,
			r.EffectiveProfile(),
			cfg.Gateway.ResolveRuleFallbackChain(r, "tcp"),
			cfg.Gateway.ResolveRuleFallbackChain(r, "udp"),
			cfg.Gateway.ResolveRuleFallbackChain(r, "quic"),
		)
	}

	renderCollapsedRuleTable(w, [4]string{"Scope", "Configured", "Effective", "State"}, routingRows, opts.ShowAll, color)

	// 3. Domain & Dest Rules (only when present)
	nDomain := len(cfg.Gateway.DomainRules)
	nDest := len(cfg.Gateway.DestRules)
	if nDomain > 0 || nDest > 0 {
		var countParts []string
		if nDomain > 0 {
			countParts = append(countParts, fmt.Sprintf("%d domain", nDomain))
		}
		if nDest > 0 {
			countParts = append(countParts, fmt.Sprintf("%d dest", nDest))
		}
		fmt.Fprintf(w, "\n%s %s (%s)\n", ui.Cyan("▸", color), ui.Bold("Domain & Dest Rules", color), strings.Join(countParts, ", "))

		var matchRows []statusRuleRow
		for _, dr := range cfg.Gateway.DomainRules {
			target := config.NormalizeGatewayTarget(dr.Target)
			configured := target
			if configured == "" {
				configured = ui.Gray("-", color)
			}
			var fbChain *config.FallbackChain
			if strings.TrimSpace(dr.Fallback) != "" {
				c := dr.ResolveFallbackChain()
				fbChain = &c
			}
			eff, state, abnormal := evaluateSimpleTargetStatus(
				target, fbChain, gwState, failoverMode, failoverRunning,
				tagLookup, balancersByTag, opts.Now, color,
			)
			matchRows = append(matchRows, statusRuleRow{
				cols:     [4]string{"domain " + dr.Domain, configured, eff, state},
				abnormal: abnormal,
			})
		}
		for _, dr := range cfg.Gateway.DestRules {
			target := config.NormalizeGatewayTarget(dr.Target)
			configured := target
			if configured == "" {
				configured = ui.Gray("-", color)
			}
			var fbChain *config.FallbackChain
			if strings.TrimSpace(dr.Fallback) != "" {
				c := dr.ResolveFallbackChain()
				fbChain = &c
			}
			eff, state, abnormal := evaluateSimpleTargetStatus(
				target, fbChain, gwState, failoverMode, failoverRunning,
				tagLookup, balancersByTag, opts.Now, color,
			)
			matchRows = append(matchRows, statusRuleRow{
				cols:     [4]string{"dest " + dr.Spec(), configured, eff, state},
				abnormal: abnormal,
			})
		}

		renderCollapsedRuleTable(w, [4]string{"Match", "Configured", "Effective", "State"}, matchRows, opts.ShowAll, color)
	}
	fmt.Fprintln(w)
}

func renderCollapsedRuleTable(w io.Writer, headers [4]string, rows []statusRuleRow, showAll bool, color bool) {
	if len(rows) == 0 {
		fmt.Fprintf(w, "  %s\n", ui.Gray("-", color))
		return
	}

	displayRows := rows
	omitted := 0
	if !showAll && len(rows) > gatewayStatusCollapseLimit {
		var abnormalRows, healthyRows []statusRuleRow
		for _, r := range rows {
			if r.abnormal {
				abnormalRows = append(abnormalRows, r)
			} else {
				healthyRows = append(healthyRows, r)
			}
		}
		displayRows = make([]statusRuleRow, 0, gatewayStatusCollapseLimit)
		displayRows = append(displayRows, abnormalRows...)
		remaining := gatewayStatusCollapseLimit - len(abnormalRows)
		if remaining > 0 {
			if remaining > len(healthyRows) {
				remaining = len(healthyRows)
			}
			displayRows = append(displayRows, healthyRows[:remaining]...)
			omitted = len(healthyRows) - remaining
		} else {
			omitted = len(healthyRows)
		}
	}

	tbl := ui.NewTable(headers[0], headers[1], headers[2], headers[3])
	for _, r := range displayRows {
		tbl.AddRow(r.cols[0], r.cols[1], r.cols[2], r.cols[3])
	}
	fmt.Fprintln(w, tbl.Render())
	if omitted > 0 {
		fmt.Fprintf(w, "  %s\n", ui.Gray(fmt.Sprintf("… and %d more healthy rules (use --all to show all)", omitted), color))
	}
}

func formatGatewayOverviewRuntime(cfg *config.UserConfig, opts gatewayStatusRenderOpts) string {
	color := opts.Color
	gwState := getEffectiveGatewayState(cfg)
	var stateStr string
	switch gwState {
	case "proxy":
		if cfg.Gateway.EffectiveTUNEnabled() {
			stateStr = ui.Green(ui.SymBullet+" proxy (tun)", color)
		} else {
			stateStr = ui.Green(ui.SymBullet+" proxy (tproxy)", color)
		}
	case "forward-only":
		stateStr = ui.Cyan(ui.SymBullet+" forward-only", color)
	case "disabled":
		stateStr = ui.Gray(ui.SymHollow+" disabled", color)
	default:
		stateStr = gwState
	}

	nftStr := ui.Gray(ui.SymHollow+" inactive", color)
	if opts.NFTActive {
		nftStr = ui.Green(ui.SymBullet+" active", color)
	}

	fwdStr := ui.Gray("OFF", color)
	if opts.IPForward {
		fwdStr = ui.Green("ON", color)
	}

	parts := []string{
		stateStr,
		"nftables: " + nftStr,
		"IPv4 forward: " + fwdStr,
	}

	if cfg.Gateway.EffectiveTUNEnabled() || opts.TunPresent {
		tunStr := ui.Gray(ui.SymHollow+" DOWN", color)
		if opts.TunPresent && opts.TunUp {
			tunStr = ui.Green(ui.SymBullet+" UP", color)
		}
		parts = append(parts, "TUN: "+tunStr)
	}

	return strings.Join(parts, " │ ")
}

func formatGatewayOverviewTopology(cfg *config.UserConfig, color bool) string {
	wan := cfg.Gateway.WANInterface
	if wan == "" {
		wan = "auto"
	}
	natStr := ui.Green("ON", color)
	if cfg.Gateway.NATDisabled {
		natStr = ui.Gray("OFF", color)
	}
	wanPart := fmt.Sprintf("WAN %s (NAT %s)", wan, natStr)

	localStr := ui.Gray("OFF", color)
	if cfg.Gateway.LocalEnabled {
		localStr = ui.Green("ON", color)
	}
	localPart := "Local: " + localStr

	var lanVal string
	lanIfaces := cfg.Gateway.EffectiveLANInterfaces()
	if cfg.Gateway.LANEnabled {
		if len(lanIfaces) > 0 {
			lanVal = strings.Join(lanIfaces, ", ")
		} else {
			lanVal = ui.Gray("-", color)
		}
	} else {
		lanVal = ui.Gray("OFF", color)
	}
	if iso := cfg.Gateway.EffectiveIsolatedInterfaces(); len(iso) > 0 {
		lanVal += fmt.Sprintf(" (isolate: %s)", strings.Join(iso, ", "))
	}
	lanPart := "LAN: " + lanVal

	return strings.Join([]string{wanPart, localPart, lanPart}, " │ ")
}

func formatGatewayOverviewDNS(cfg *config.UserConfig, color bool) string {
	mode := cfg.Gateway.EffectiveDNSMode()
	if mode == "" {
		mode = ui.Gray("-", color)
	}
	dnsPart := mode
	if cfg.Gateway.DNSListen != "" {
		dnsPart += fmt.Sprintf(" (%s)", cfg.Gateway.DNSListen)
	}
	parts := []string{dnsPart}
	if len(cfg.Gateway.DNSServers) > 0 {
		parts = append(parts, "upstream: "+strings.Join(cfg.Gateway.DNSServers, ", "))
	}
	if len(cfg.Gateway.DNSRecords) > 0 {
		parts = append(parts, fmt.Sprintf("records: %d", len(cfg.Gateway.DNSRecords)))
	}
	return strings.Join(parts, " │ ")
}

func formatGatewayOverviewFailover(cfg *config.UserConfig, snap *gatewayfailover.Snapshot, color bool) string {
	mode := cfg.Gateway.EffectiveFailoverMode()
	if snap != nil && snap.Mode != "" {
		mode = snap.Mode
	}
	if mode == config.FailoverModeOff {
		return ui.Gray("off", color)
	}
	if snap == nil {
		return fmt.Sprintf("%s │ %s", mode, ui.Gray("-", color))
	}
	if !snap.Running {
		return fmt.Sprintf("%s │ %s", mode, ui.Gray(ui.SymHollow+" service not running", color))
	}
	var confirming, fallback, cooldown int
	for _, b := range snap.Balancers {
		switch b.State {
		case gatewayfailover.StateConfirming:
			confirming++
		case gatewayfailover.StateFallback:
			fallback++
		case gatewayfailover.StateCooldown:
			cooldown++
		}
	}
	if confirming == 0 && fallback == 0 && cooldown == 0 {
		return fmt.Sprintf("%s │ %s", mode, ui.Green(ui.SymBullet+" all healthy", color))
	}
	var parts []string
	if confirming > 0 {
		parts = append(parts, fmt.Sprintf("%d confirming", confirming))
	}
	if fallback > 0 {
		parts = append(parts, fmt.Sprintf("%d fallback", fallback))
	}
	if cooldown > 0 {
		parts = append(parts, fmt.Sprintf("%d cooldown", cooldown))
	}
	return fmt.Sprintf("%s │ %s", mode, ui.Yellow(ui.SymTriangle+" "+strings.Join(parts, ", "), color))
}

func sortedZoneDefaultIfaces(gw config.GatewayConfig) []string {
	set := make(map[string]bool)
	for k := range gw.ZoneDefaultRelays {
		set[k] = true
	}
	for k := range gw.ZoneDefaultTCPRelays {
		set[k] = true
	}
	for k := range gw.ZoneDefaultUDPRelays {
		set[k] = true
	}
	for k := range gw.ZoneDefaultQUICPolicies {
		set[k] = true
	}
	for k := range gw.ZoneDefaultFallbacks {
		set[k] = true
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func formatProfileConfigured(p config.GatewayRouteProfile, color bool) string {
	base := p.Primary
	if base == "" {
		base = p.TCP
	}
	if base == "" {
		return ui.Gray("-", color)
	}
	var mods []string
	if p.TCP != "" && p.TCP != base {
		mods = append(mods, "tcp: "+p.TCP)
	}
	if p.UDP != "" && p.UDP != base {
		mods = append(mods, "udp: "+p.UDP)
	}
	if p.QUIC != "" && p.QUIC != config.QUICPolicyUDP && p.QUIC != p.UDP {
		mods = append(mods, "quic: "+p.QUIC)
	} else if p.QUIC == config.QUICPolicyUDP && p.UDP != "" && p.UDP != base {
		// already covered by udp
	} else if p.QUIC != "" && p.QUIC != p.UDP && p.QUIC != base {
		mods = append(mods, "quic: "+p.QUIC)
	}
	if len(mods) == 0 {
		return base
	}
	return fmt.Sprintf("%s (%s)", base, strings.Join(mods, ", "))
}

func isStaticTarget(t string) bool {
	return t == "" || t == "direct" || t == "block"
}

type protoBalancerMatch struct {
	proto  string
	status gatewayfailover.BalancerStatus
}

func balancerStateSeverity(s gatewayfailover.State) int {
	switch s {
	case gatewayfailover.StateCooldown:
		return 4
	case gatewayfailover.StateFallback:
		return 3
	case gatewayfailover.StateConfirming:
		return 2
	case gatewayfailover.StateActive:
		return 1
	default:
		return 0
	}
}

func evaluateProfileStatus(
	p config.GatewayRouteProfile,
	tcpChain, udpChain, quicChain config.FallbackChain,
	gwState string,
	globalQUIC string,
	failoverMode string,
	failoverRunning bool,
	tagLookup func(string, config.FallbackChain) string,
	balancersByTag map[string]gatewayfailover.BalancerStatus,
	now time.Time,
	color bool,
) (effective string, state string, abnormal bool) {
	if p.IsEmpty() {
		return ui.Gray("-", color), ui.Gray(ui.SymHollow+" inactive", color), false
	}
	if p.IsPureDirect() {
		if gwState != "proxy" {
			return ui.Gray("-", color), ui.Gray(ui.SymHollow+" inactive", color), false
		}
		return "direct", ui.Cyan(ui.SymBullet+" direct", color), false
	}
	if p.IsPureBlock() {
		if gwState != "proxy" {
			return ui.Gray("-", color), ui.Gray(ui.SymHollow+" inactive", color), false
		}
		return "block", ui.Red(ui.SymCross+" block", color), false
	}

	configured := formatProfileConfigured(p, color)
	if gwState != "proxy" {
		return ui.Gray("-", color), ui.Gray(ui.SymHollow+" inactive", color), false
	}
	if !p.UsesRelay() {
		return configured, ui.Green(ui.SymBullet+" active", color), false
	}
	if failoverMode == config.FailoverModeOff {
		return configured, ui.Green(ui.SymBullet+" active", color), false
	}
	if !failoverRunning {
		return configured, ui.Gray(ui.SymHollow+" inactive", color), false
	}

	var matched []protoBalancerMatch
	totalRelayProtos := 0

	checkProto := func(proto, target string, chain config.FallbackChain) {
		if isStaticTarget(target) {
			return
		}
		totalRelayProtos++
		tag := tagLookup(target, chain)
		if tag == "" {
			return
		}
		if bs, ok := balancersByTag[tag]; ok {
			matched = append(matched, protoBalancerMatch{proto: proto, status: bs})
		}
	}

	if p.IsSplit() {
		checkProto("tcp", p.TCP, tcpChain)
		checkProto("udp", p.UDP, udpChain)
	} else {
		checkProto("", p.TCP, tcpChain)
	}
	if p.NeedsQUICSniffing(globalQUIC) {
		action := p.EffectiveQUICAction(globalQUIC)
		switch action {
		case "", config.QUICPolicyUDP, config.QUICPolicyBlock, config.QUICPolicyDirect:
		case config.QUICPolicyTCP:
			checkProto("quic", p.TCP, tcpChain)
		default:
			checkProto("quic", action, quicChain)
		}
	}

	if totalRelayProtos == 0 {
		return configured, ui.Green(ui.SymBullet+" active", color), false
	}
	if len(matched) == 0 {
		return configured, ui.Gray(ui.SymHollow+" inactive", color), false
	}

	// Find worst severity among matched balancers
	worst := matched[0]
	var degraded []protoBalancerMatch
	for _, m := range matched {
		if balancerStateSeverity(m.status.State) > balancerStateSeverity(worst.status.State) {
			worst = m
		}
		if m.status.State == gatewayfailover.StateCooldown ||
			m.status.State == gatewayfailover.StateFallback ||
			m.status.State == gatewayfailover.StateConfirming {
			degraded = append(degraded, m)
		}
	}

	if len(degraded) == 0 {
		if worst.status.State == gatewayfailover.StateInactive {
			return configured, ui.Gray(ui.SymHollow+" inactive", color), false
		}
		return configured, ui.Green(ui.SymBullet+" active", color), false
	}

	state = formatBalancerState(worst.status, now, color)
	if len(degraded) == 1 {
		m := degraded[0]
		effTarget := formatDegradedTarget(m.status, color)
		if m.proto != "" && totalRelayProtos > 1 {
			effTarget += " (" + m.proto + ")"
		}
		return effTarget, state, true
	}

	// Multiple degraded protocols
	var effParts []string
	for _, m := range degraded {
		t := resolveDegradedTarget(m.status)
		if m.proto != "" {
			effParts = append(effParts, fmt.Sprintf("%s (%s)", t, m.proto))
		} else {
			effParts = append(effParts, t)
		}
	}
	effStr := "→ " + strings.Join(effParts, ", ")
	if worst.status.State == gatewayfailover.StateCooldown && (worst.status.CurrentOutbound == "blocked" || resolveDegradedTarget(worst.status) == "block") {
		effStr = ui.Red(effStr, color)
	} else {
		effStr = ui.Yellow(effStr, color)
	}
	return effStr, state, true
}

func evaluateSimpleTargetStatus(
	target string,
	fbChain *config.FallbackChain,
	gwState string,
	failoverMode string,
	failoverRunning bool,
	tagLookup func(string, config.FallbackChain) string,
	balancersByTag map[string]gatewayfailover.BalancerStatus,
	now time.Time,
	color bool,
) (effective string, state string, abnormal bool) {
	if gwState != "proxy" {
		return ui.Gray("-", color), ui.Gray(ui.SymHollow+" inactive", color), false
	}
	switch target {
	case "":
		return ui.Gray("-", color), ui.Gray(ui.SymHollow+" inactive", color), false
	case "direct":
		return "direct", ui.Cyan(ui.SymBullet+" direct", color), false
	case "block":
		return "block", ui.Red(ui.SymCross+" block", color), false
	}

	if fbChain == nil || failoverMode == config.FailoverModeOff {
		return target, ui.Green(ui.SymBullet+" active", color), false
	}
	if !failoverRunning {
		return target, ui.Gray(ui.SymHollow+" inactive", color), false
	}
	tag := tagLookup(target, *fbChain)
	bs, ok := balancersByTag[tag]
	if !ok {
		return target, ui.Gray(ui.SymHollow+" inactive", color), false
	}
	switch bs.State {
	case gatewayfailover.StateConfirming, gatewayfailover.StateFallback, gatewayfailover.StateCooldown:
		return formatDegradedTarget(bs, color), formatBalancerState(bs, now, color), true
	case gatewayfailover.StateInactive:
		return target, ui.Gray(ui.SymHollow+" inactive", color), false
	default:
		return target, ui.Green(ui.SymBullet+" active", color), false
	}
}

func resolveDegradedTarget(b gatewayfailover.BalancerStatus) string {
	target := b.CurrentTarget
	if target == "" {
		if b.State == gatewayfailover.StateConfirming {
			target = b.PrimaryAlias
			if target == "" {
				target = b.OverrideAlias
			}
		} else {
			target = b.FallbackTarget
		}
	}
	if b.State == gatewayfailover.StateCooldown && (b.CurrentOutbound == "blocked" || target == "block") {
		return "block"
	}
	if b.State == gatewayfailover.StateCooldown && (b.CurrentOutbound == "direct" || target == "direct") {
		return "direct"
	}
	return target
}

func formatDegradedTarget(b gatewayfailover.BalancerStatus, color bool) string {
	target := resolveDegradedTarget(b)
	if b.State == gatewayfailover.StateCooldown && (b.CurrentOutbound == "blocked" || target == "block") {
		return ui.Red("→ block", color)
	}
	if b.State == gatewayfailover.StateCooldown && (b.CurrentOutbound == "direct" || target == "direct") {
		return ui.Yellow("→ direct", color)
	}
	return ui.Yellow("→ "+target, color)
}

func formatBalancerState(b gatewayfailover.BalancerStatus, now time.Time, color bool) string {
	switch b.State {
	case gatewayfailover.StateConfirming:
		return ui.Yellow(ui.SymTriangle+" confirming", color)
	case gatewayfailover.StateFallback:
		if !b.Since.IsZero() {
			elapsed := formatCompactDuration(now.Sub(b.Since))
			return ui.Yellow(fmt.Sprintf("%s fallback (%s)", ui.SymTriangle, elapsed), color)
		}
		return ui.Yellow(ui.SymTriangle+" fallback", color)
	case gatewayfailover.StateCooldown:
		rem := ""
		if !b.CooldownUntil.IsZero() && b.CooldownUntil.After(now) {
			rem = formatCompactDuration(b.CooldownUntil.Sub(now))
		}
		if b.CurrentOutbound == "blocked" || b.CurrentTarget == "block" {
			if rem != "" {
				return ui.Red(fmt.Sprintf("%s cooldown (%s)", ui.SymCross, rem), color)
			}
			return ui.Red(ui.SymCross+" cooldown", color)
		}
		if rem != "" {
			return ui.Yellow(fmt.Sprintf("%s cooldown (%s)", ui.SymTriangle, rem), color)
		}
		return ui.Yellow(ui.SymTriangle+" cooldown", color)
	case gatewayfailover.StateInactive:
		return ui.Gray(ui.SymHollow+" inactive", color)
	default:
		return ui.Green(ui.SymBullet+" active", color)
	}
}

func formatCompactDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		m := int(d / time.Minute)
		s := int((d % time.Minute) / time.Second)
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}
