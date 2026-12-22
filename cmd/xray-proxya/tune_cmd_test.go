package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/relayspeed"
	"xray-proxya/internal/tune"
)

func TestDiscoverXrayTCPPortsFromConfig(t *testing.T) {
	cfg := &config.UserConfig{
		APIInbound:   10085,
		TestInbound:  10808,
		SubPort:      8443,
		GuestSubPort: 8444,
		SkinPort:     8080,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443},
			{Mode: config.ModeVLESSReality, Enabled: true, Port: 7701},
			{Mode: config.ModeVLESSXHTTP, Enabled: true, Port: 443},     // duplicate
			{Mode: config.ModeShadowsocks, Enabled: false, Port: 9999}, // disabled
			{Mode: config.ModeHysteria2, Enabled: true, Port: 8445},    // UDP-only
			{Mode: config.ModeVMessWS, Enabled: true, Port: 10085},     // collides with APIInbound helper
		},
	}

	got := discoverXrayTCPPortsFromConfig(cfg)
	want := []uint16{443, 7701}
	if !slices.Equal(got, want) {
		t.Fatalf("discoverXrayTCPPortsFromConfig() = %v, want %v", got, want)
	}
}

func TestDiscoverXrayPortsFromConfig(t *testing.T) {
	cfg := &config.UserConfig{
		APIInbound:   10085,
		TestInbound:  10808,
		SubPort:      8443,
		GuestSubPort: 8444,
		SkinPort:     8080,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443},
			{Mode: config.ModeHysteria2, Enabled: true, Port: 443},      // shared port with TCP
			{Mode: config.ModeHysteria2, Enabled: true, Port: 8445},     // extra UDP port
			{Mode: config.ModeHysteria2, Enabled: false, Port: 9443},    // disabled UDP
			{Mode: config.ModeVLESSReality, Enabled: true, Port: 7701},
			{Mode: config.ModeHysteria2, Enabled: true, Port: 8080},     // collides with SkinPort helper
			{Mode: config.ModeShadowsocks, Enabled: true, Port: 8082},   // dual TCP+UDP
		},
	}

	gotTCP, gotUDP := discoverXrayPortsFromConfig(cfg)
	wantTCP := []uint16{443, 7701, 8082}
	wantUDP := []uint16{443, 8082, 8445}
	if !slices.Equal(gotTCP, wantTCP) {
		t.Fatalf("discoverXrayPortsFromConfig() TCP = %v, want %v", gotTCP, wantTCP)
	}
	if !slices.Equal(gotUDP, wantUDP) {
		t.Fatalf("discoverXrayPortsFromConfig() UDP = %v, want %v", gotUDP, wantUDP)
	}

	hy2Only := &config.UserConfig{
		Presets: []config.ModeInfo{
			{Mode: config.ModeHysteria2, Enabled: true, Port: 443},
		},
	}
	tcpOnly, udpOnly := discoverXrayPortsFromConfig(hy2Only)
	if len(tcpOnly) != 0 || !slices.Equal(udpOnly, []uint16{443}) {
		t.Fatalf("Hysteria2-only discovery = TCP %v UDP %v, want [] [443]", tcpOnly, udpOnly)
	}

	nilTCP, nilUDP := discoverXrayPortsFromConfig(nil)
	if nilTCP != nil || nilUDP != nil {
		t.Fatalf("nil config discovery = TCP %v UDP %v, want nil nil", nilTCP, nilUDP)
	}
}

func TestFormatMonitorPortsAndTickLine(t *testing.T) {
	if got := formatMonitorPorts([]uint16{443}, []uint16{443}); got != "TCP [443], UDP [443] (NIC fallback enabled)" {
		t.Fatalf("formatMonitorPorts dual = %q", got)
	}
	if got := formatMonitorPorts([]uint16{443, 7701}, nil); got != "TCP [443, 7701] (NIC fallback enabled)" {
		t.Fatalf("formatMonitorPorts tcp-only = %q", got)
	}
	if got := formatMonitorPorts(nil, []uint16{443}); got != "UDP [443] (NIC fallback enabled)" {
		t.Fatalf("formatMonitorPorts udp-only = %q", got)
	}
	if got := formatMonitorPorts(nil, nil); got != "all non-loopback sockets (NIC fallback enabled)" {
		t.Fatalf("formatMonitorPorts empty = %q", got)
	}

	tcpTick := formatStage3TickLine(tune.MonitorTick{
		State:            tune.MonitorStateActive,
		Transport:        "tcp",
		ActiveSockets:    2,
		DownBps:          150_000_000,
		UpBps:            20_000_000,
		AvgRTTMs:         120.5,
		RetransRatePct:   0.25,
		SndbufLimitedPct: 12.0,
	}, "TCP [443], UDP [443] (NIC fallback enabled)")
	if !strings.Contains(tcpTick, "[TCP | 2 sock]") || !strings.Contains(tcpTick, "RTT 120.5ms") {
		t.Fatalf("unexpected TCP tick line: %q", tcpTick)
	}

	udpTick := formatStage3TickLine(tune.MonitorTick{
		State:      tune.MonitorStateActive,
		Transport:  "udp/nic",
		DownBps:    220_000_000,
		UpBps:      18_000_000,
		UDPPackets: 14500,
	}, "TCP [443], UDP [443] (NIC fallback enabled)")
	if !strings.Contains(udpTick, "[UDP/NIC]") || !strings.Contains(udpTick, "UDP 14500 pkt/s") {
		t.Fatalf("unexpected UDP/NIC tick line: %q", udpTick)
	}

	coolTick := formatStage3TickLine(tune.MonitorTick{
		State:       tune.MonitorStateCooldown,
		Transport:   "udp/nic",
		CooldownRem: 2 * time.Second,
		DownBps:     100_000,
		UpBps:       50_000,
	}, "UDP [443] (NIC fallback enabled)")
	if !strings.Contains(coolTick, "[UDP/NIC]") || !strings.Contains(coolTick, "stopping in 2s") {
		t.Fatalf("unexpected cooldown tick line: %q", coolTick)
	}
}

func TestParsePortList(t *testing.T) {
	got, err := parsePortList([]string{"7701, 443", "443", "8443"})
	if err != nil {
		t.Fatalf("parsePortList valid error: %v", err)
	}
	want := []uint16{443, 7701, 8443}
	if !slices.Equal(got, want) {
		t.Fatalf("parsePortList() = %v, want %v", got, want)
	}

	if _, err := parsePortList([]string{"70000"}); err == nil {
		t.Fatalf("expected error for port > 65535")
	}
	if _, err := parsePortList([]string{"abc"}); err == nil {
		t.Fatalf("expected error for non-numeric port")
	}
}

func TestParseRegionList(t *testing.T) {
	autoRegs, err := parseRegionList(nil, "JP")
	if err != nil {
		t.Fatalf("parseRegionList auto error: %v", err)
	}
	if len(autoRegs) != 2 {
		t.Fatalf("expected 2 auto regions for JP, got %v", autoRegs)
	}

	explicit, err := parseRegionList([]string{"us-west,eu", "eu"}, "US")
	if err != nil {
		t.Fatalf("parseRegionList explicit error: %v", err)
	}
	want := []string{"us-west", "eu"}
	if !slices.Equal(explicit, want) {
		t.Fatalf("parseRegionList explicit = %v, want %v", explicit, want)
	}

	if _, err := parseRegionList([]string{"mars"}, "US"); err == nil {
		t.Fatalf("expected error for unknown region")
	}
}

func TestMonitorSummaryToStage3Metrics(t *testing.T) {
	if monitorSummaryToStage3Metrics(nil) != nil {
		t.Fatalf("expected nil for nil summary")
	}
	sum := &tune.MonitorSummary{
		Transport:        "udp/nic",
		AvgDownBps:       220_000_000,
		PeakDownBps:      310_000_000,
		AvgUpBps:         40_000_000,
		PeakUpBps:        55_000_000,
		DeliveryRateBps:  240_000_000,
		AvgRTTMs:         145.5,
		MinRTTMs:         138.0,
		P95RTTMs:         168.0,
		JitterMs:         7.2,
		RetransRatePct:   0.35,
		SndbufLimitedPct: 24.5,
		RwndLimitedPct:   1.2,
	}
	m := monitorSummaryToStage3Metrics(sum)
	if m.Transport != "udp/nic" || m.AvgDownBps != sum.AvgDownBps || m.SndbufLimitedPct != sum.SndbufLimitedPct || m.P95RTTMs != sum.P95RTTMs {
		t.Fatalf("monitorSummaryToStage3Metrics mismatch: %+v", m)
	}
}

func TestCountEntryStatuses(t *testing.T) {
	entries := []tune.RuntimeEntry{
		{Key: "net.core.rmem_max", Status: "failed", Error: "read-only file system"},
		{Key: "net.ipv4.tcp_wmem", Status: "applied"},
		{Key: "net.ipv4.tcp_sack", Status: "ok"},
	}
	applied, ok, failed := countEntryStatuses(entries)
	if applied != 1 || ok != 1 || failed != 1 {
		t.Fatalf("countEntryStatuses = (%d,%d,%d), want (1,1,1)", applied, ok, failed)
	}
}

func TestUnicodeTableRenderers(t *testing.T) {
	s1 := &tune.Stage1Summary{
		Provider:      "Ookla (Tokyo)",
		CountryCode:   "JP",
		SingleDownBps: 850_000_000,
		MultiDownBps:  940_000_000,
		IdleRTTMs:     2.1,
		LoadRTTMs:     4.5,
	}
	s2 := []tune.Stage2RegionSummary{
		{
			Region:        "us-west",
			Endpoint:      "Vultr Los Angeles",
			SingleDownBps: 140_000_000,
			MultiDownBps:  420_000_000,
			IdleRTTMs:     112.0,
			LoadRTTMs:     130.0,
		},
	}
	tbl12 := renderStage12Table(s1, s2, false)
	if !strings.Contains(tbl12, "╭") || !strings.Contains(tbl12, "Stage 1 (Local)") || !strings.Contains(tbl12, "Vultr Los Angeles") {
		t.Fatalf("unexpected Stage 1/2 table:\n%s", tbl12)
	}

	s3Sum := &tune.MonitorSummary{
		Ports:            []uint16{443},
		UDPPorts:         []uint16{443},
		Transport:        "tcp",
		ActiveDuration:   12 * time.Second,
		PeakSockets:      4,
		AvgDownBps:       180_000_000,
		PeakDownBps:      240_000_000,
		DeliveryRateBps:  195_000_000,
		MinRTTMs:         138.0,
		AvgRTTMs:         148.0,
		P95RTTMs:         165.0,
		JitterMs:         6.5,
		RetransRatePct:   0.40,
		SndbufLimitedPct: 28.0,
		StopReason:       "cooldown",
	}
	tbl3 := renderStage3Table("Stage 3", s3Sum, false)
	if !strings.Contains(tbl3, "╭") || !strings.Contains(tbl3, "TCP [443], UDP [443]") || !strings.Contains(tbl3, "Active Transport") || !strings.Contains(tbl3, "180.0 Mbps") || !strings.Contains(tbl3, "28.0%") {
		t.Fatalf("unexpected Stage 3 table:\n%s", tbl3)
	}

	s3UDPSum := &tune.MonitorSummary{
		Ports:          []uint16{443},
		UDPPorts:       []uint16{443},
		Transport:      "udp/nic",
		UDPPackets:     42000,
		ActiveDuration: 10 * time.Second,
		AvgDownBps:     210_000_000,
		PeakDownBps:    260_000_000,
		AvgUpBps:       35_000_000,
		PeakUpBps:      45_000_000,
		StopReason:     "cooldown",
	}
	tbl3UDP := renderStage3Table("Stage 3 UDP", s3UDPSum, false)
	if !strings.Contains(tbl3UDP, "UDP/NIC") || !strings.Contains(tbl3UDP, "UDP Datagrams") || !strings.Contains(tbl3UDP, "42000") || !strings.Contains(tbl3UDP, "210.0 Mbps") {
		t.Fatalf("unexpected Stage 3 UDP table:\n%s", tbl3UDP)
	}

	caps := tune.HostCapabilities{
		KernelVersion:   "6.12.118",
		TotalRAMBytes:   967 * 1024 * 1024,
		CPUCores:        1,
		CurrentCC:       "cubic",
		HasBBR:          true,
		HasFQ:           true,
		MaxSafeBufBytes: 16 * 1024 * 1024,
	}
	diag := tune.ClassifyRoute(caps, s1, s2, monitorSummaryToStage3Metrics(s3Sum))
	cands := tune.GenerateCandidates(caps, diag, map[string]string{"net.ipv4.tcp_congestion_control": "cubic"})

	diagTbl := renderDiagnosisTable(diag, caps, false)
	if !strings.Contains(diagTbl, "╭") || !strings.Contains(diagTbl, string(diag.Tier)) {
		t.Fatalf("unexpected diagnosis table:\n%s", diagTbl)
	}
	candTbl := renderCandidatesTable(cands, map[string]string{"net.ipv4.tcp_congestion_control": "cubic"}, false)
	if !strings.Contains(candTbl, "╭") || len(cands) == 0 || !strings.Contains(candTbl, cands[0].ID) {
		t.Fatalf("unexpected candidates table:\n%s", candTbl)
	}

	after := &tune.Stage3Metrics{
		AvgDownBps:       340_000_000,
		PeakDownBps:      410_000_000,
		AvgRTTMs:         144.0,
		MinRTTMs:         138.0,
		P95RTTMs:         158.0,
		RetransRatePct:   0.30,
		SndbufLimitedPct: 1.5,
	}
	score := tune.ScoreMetrics(monitorSummaryToStage3Metrics(s3Sum), after, diag)
	cmpTbl := renderComparisonTable(monitorSummaryToStage3Metrics(s3Sum), after, score, cands[0].Label, false)
	if !strings.Contains(cmpTbl, "╭") || !strings.Contains(cmpTbl, "PASS") || !strings.Contains(cmpTbl, "340.0 Mbps") {
		t.Fatalf("unexpected comparison table:\n%s", cmpTbl)
	}
}

func TestTuneSubcommandsRegistered(t *testing.T) {
	var hasAuto, hasDelete bool
	for _, c := range tuneCmd.Commands() {
		switch c.Name() {
		case "auto":
			hasAuto = true
		case "delete":
			hasDelete = true
		}
	}
	if !hasAuto {
		t.Fatalf("tune auto subcommand not registered")
	}
	if !hasDelete {
		t.Fatalf("tune delete subcommand not registered")
	}
}

func TestTuneAutoRelayFlagsAndShorthands(t *testing.T) {
	f := tuneAutoCmd.Flags()

	relayFlag := f.Lookup("relay")
	if relayFlag == nil {
		t.Fatalf("expected --relay flag to be registered on tune auto")
	}
	if relayFlag.Shorthand != "r" {
		t.Fatalf("expected --relay shorthand to be 'r', got %q", relayFlag.Shorthand)
	}

	regionFlag := f.Lookup("region")
	if regionFlag == nil {
		t.Fatalf("expected --region flag to be registered on tune auto")
	}
	if regionFlag.Shorthand != "" {
		t.Fatalf("expected --region to be long-only (no shorthand), got %q", regionFlag.Shorthand)
	}

	providerFlag := f.Lookup("provider")
	if providerFlag == nil {
		t.Fatalf("expected --provider flag to be registered on tune auto")
	}
	if providerFlag.DefValue != "cloudflare" {
		t.Fatalf("expected --provider default 'cloudflare', got %q", providerFlag.DefValue)
	}

	benchAllFlag := f.Lookup("bench-all")
	if benchAllFlag == nil {
		t.Fatalf("expected --bench-all flag to be registered on tune auto")
	}
	if benchAllFlag.DefValue != "false" {
		t.Fatalf("expected --bench-all default 'false', got %q", benchAllFlag.DefValue)
	}
}

func TestIsPureRelayMode(t *testing.T) {
	serverCfg := &config.UserConfig{Role: config.RoleServer}
	gwCfg := &config.UserConfig{Role: config.RoleGateway}

	if isPureRelayMode(serverCfg, nil) {
		t.Fatalf("expected Server Mode when RoleServer and -r omitted")
	}
	if !isPureRelayMode(serverCfg, []string{"dmit"}) {
		t.Fatalf("expected Pure Relay Mode when -r provided on RoleServer")
	}
	if !isPureRelayMode(gwCfg, nil) {
		t.Fatalf("expected Pure Relay Mode when RoleGateway even if -r omitted")
	}
	if isPureRelayMode(nil, nil) {
		t.Fatalf("expected Server Mode when config nil and -r omitted")
	}
	if !isPureRelayMode(nil, []string{"all"}) {
		t.Fatalf("expected Pure Relay Mode when -r all provided")
	}
}

func TestResolveRelayTargets(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			RelayAlias: "dmit",
			LocalRelay: "tky",
			ZoneDefaultRelays: map[string]string{
				"eth2": "sgp",
				"eth1": "dmit", // duplicate of RelayAlias
			},
			Rules: []config.GatewayRule{
				{Interface: "eth1", Target: "direct"},
				{MAC: "aa:bb:cc:dd:ee:ff", Target: "block"},
				{IP: "10.0.0.5", Target: "hy2"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "dmit", Enabled: true},
			{Alias: "tky", Enabled: true},
			{Alias: "sgp", Enabled: true},
			{Alias: "hy2", Enabled: true},
			{Alias: "disabled-node", Enabled: false},
		},
	}

	// Single relay
	got, err := resolveRelayTargets(cfg, []string{"dmit"})
	if err != nil || len(got) != 1 || got[0].Alias != "dmit" {
		t.Fatalf("single -r dmit = %+v, err=%v", got, err)
	}

	// Multi-relay with comma + dedup
	got, err = resolveRelayTargets(cfg, []string{"dmit,tky", "tky"})
	if err != nil || len(got) != 2 || got[0].Alias != "dmit" || got[1].Alias != "tky" {
		t.Fatalf("multi -r dmit,tky = %+v, err=%v", got, err)
	}

	// -r all selects all enabled outbounds
	got, err = resolveRelayTargets(cfg, []string{"all"})
	if err != nil || len(got) != 4 {
		t.Fatalf("-r all = %d relays (%+v), err=%v", len(got), got, err)
	}

	// Unknown alias error
	if _, err := resolveRelayTargets(cfg, []string{"nonexistent"}); err == nil || !strings.Contains(err.Error(), "dmit") {
		t.Fatalf("expected error listing available relays, got %v", err)
	}

	// Gateway auto-select (omitting -r)
	got, err = resolveRelayTargets(cfg, nil)
	if err != nil {
		t.Fatalf("gateway auto-select error: %v", err)
	}
	gotAliases := make([]string, len(got))
	for i, co := range got {
		gotAliases[i] = co.Alias
	}
	wantAliases := []string{"dmit", "tky", "sgp", "hy2"}
	if !slices.Equal(gotAliases, wantAliases) {
		t.Fatalf("gateway auto-select = %v, want %v", gotAliases, wantAliases)
	}

	// Gateway fallback when no gateway bindings set
	gwFallback := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "r1", Enabled: true},
		},
	}
	got, err = resolveRelayTargets(gwFallback, nil)
	if err != nil || len(got) != 1 || got[0].Alias != "r1" {
		t.Fatalf("gateway fallback = %+v, err=%v", got, err)
	}

	// Gateway with no relays at all -> error
	gwEmpty := &config.UserConfig{Role: config.RoleGateway}
	if _, err := resolveRelayTargets(gwEmpty, nil); err == nil {
		t.Fatalf("expected error when gateway has no relays")
	}
}

func TestExtractRelayEndpoint(t *testing.T) {
	origLookup := lookupIPAddrFn
	defer func() { lookupIPAddrFn = origLookup }()
	lookupIPAddrFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == "relay.example.com" {
			return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}, {IP: net.ParseIP("2001:db8::10")}}, nil
		}
		return nil, nil
	}

	ctx := context.Background()

	// VLESS + REALITY IPv4 literal
	vlessCO := config.CustomOutbound{
		Alias: "dmit",
		Config: map[string]interface{}{
			"protocol": "vless",
			"settings": map[string]interface{}{
				"vnext": []interface{}{
					map[string]interface{}{"address": "87.58.209.196", "port": float64(443)},
				},
			},
			"streamSettings": map[string]interface{}{"network": "raw", "security": "reality"},
		},
	}
	ep := extractRelayEndpoint(ctx, vlessCO)
	if ep.Host != "87.58.209.196" || ep.Port != 443 || ep.TransportHint != "tcp" || len(ep.RemoteIPs) != 1 || !ep.RemoteIPs[0].Equal(net.ParseIP("87.58.209.196")) {
		t.Fatalf("unexpected VLESS endpoint: %+v", ep)
	}

	// Hysteria2 IPv6 literal
	hy2CO := config.CustomOutbound{
		Alias: "hy2",
		Config: map[string]interface{}{
			"protocol": "hysteria",
			"settings": map[string]interface{}{
				"address": "[2001:db8::5]",
				"port":    8443,
			},
			"streamSettings": map[string]interface{}{"network": "hysteria"},
		},
	}
	ep = extractRelayEndpoint(ctx, hy2CO)
	if ep.Host != "2001:db8::5" || ep.Port != 8443 || ep.TransportHint != "hysteria2" || len(ep.RemoteIPs) != 1 {
		t.Fatalf("unexpected Hysteria2 endpoint: %+v", ep)
	}

	// Trojan domain via fallback raw extraction
	trojanCO := config.CustomOutbound{
		Alias: "trj",
		Config: map[string]interface{}{
			"protocol": "trojan",
			"settings": map[string]interface{}{
				"servers": []interface{}{
					map[string]interface{}{"address": "relay.example.com", "port": 443},
				},
			},
			"streamSettings": map[string]interface{}{"network": "tcp"},
		},
	}
	ep = extractRelayEndpoint(ctx, trojanCO)
	if ep.Host != "relay.example.com" || ep.Port != 443 || ep.TransportHint != "tcp" || len(ep.RemoteIPs) != 2 {
		t.Fatalf("unexpected Trojan endpoint: %+v", ep)
	}

	// WireGuard UDP
	wgCO := config.CustomOutbound{
		Alias: "warp",
		Config: map[string]interface{}{
			"protocol": "wireguard",
			"settings": map[string]interface{}{
				"peers": []interface{}{
					map[string]interface{}{"endpoint": "162.159.192.1:2408"},
				},
			},
		},
	}
	ep = extractRelayEndpoint(ctx, wgCO)
	if ep.Host != "162.159.192.1" || ep.Port != 2408 || ep.TransportHint != "udp" || len(ep.RemoteIPs) != 1 {
		t.Fatalf("unexpected WireGuard endpoint: %+v", ep)
	}
}

func TestFilterSafeGatewayCandidatesPreservesForwarding(t *testing.T) {
	input := []tune.TuneCandidate{
		{
			ID: "test",
			Settings: []tune.Setting{
				{Key: "net.ipv4.tcp_congestion_control", Value: "bbr"},
				{Key: "net.ipv4.ip_forward", Value: "0"},
				{Key: "net.ipv6.conf.all.forwarding", Value: "0"},
				{Key: "net.core.rmem_max", Value: "16777216"},
			},
		},
	}
	filtered := filterSafeGatewayCandidates(input)
	for _, s := range filtered[0].Settings {
		if s.Key == "net.ipv4.ip_forward" || s.Key == "net.ipv6.conf.all.forwarding" {
			t.Fatalf("protected forwarding key leaked through filter: %s", s.Key)
		}
	}
	if len(filtered[0].Settings) != 2 {
		t.Fatalf("expected 2 remaining settings, got %d", len(filtered[0].Settings))
	}
}

func TestRunTuneAutoRelayMode_DryRunJSONAndBenchAll(t *testing.T) {
	origSpeed := runRelaySpeedFn
	origMon := runWindowMonitorFn
	origApply := applyTuneProfileFn
	origRoot := requireRootFn
	origRelays := tuneAutoRelays
	origProvider := tuneAutoProvider
	origBenchAll := tuneAutoBenchAll
	origDryRun := tuneAutoDryRun
	origYes := tuneAutoYes
	origJSON := tuneAutoJSON
	origSave := tuneAutoSaveName
	defer func() {
		runRelaySpeedFn = origSpeed
		runWindowMonitorFn = origMon
		applyTuneProfileFn = origApply
		requireRootFn = origRoot
		tuneAutoRelays = origRelays
		tuneAutoProvider = origProvider
		tuneAutoBenchAll = origBenchAll
		tuneAutoDryRun = origDryRun
		tuneAutoYes = origYes
		tuneAutoJSON = origJSON
		tuneAutoSaveName = origSave
	}()

	cfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			RelayAlias: "dmit",
		},
		CustomOutbounds: []config.CustomOutbound{
			{
				Alias:   "dmit",
				Enabled: true,
				Config: map[string]interface{}{
					"protocol": "vless",
					"settings": map[string]interface{}{
						"vnext": []interface{}{
							map[string]interface{}{"address": "203.0.113.5", "port": 443},
						},
					},
					"streamSettings": map[string]interface{}{"network": "raw"},
				},
			},
		},
	}

	caps := tune.HostCapabilities{
		KernelVersion:       "6.12.0",
		TotalRAMBytes:       2 * 1024 * 1024 * 1024,
		CPUCores:            2,
		CurrentCC:           "cubic",
		CurrentQdisc:        "fq_codel",
		SupportsQdiscSysctl: true,
		HasBBR:              true,
		HasFQ:               true,
		IPv4Forwarding:      true,
		IPv6Forwarding:      true,
		MaxSafeBufBytes:     32 * 1024 * 1024,
	}

	var appliedProfiles []string
	activeProfile := "baseline"
	requireRootFn = func(action string) error { return nil }
	applyTuneProfileFn = func(p tune.Profile) (*tune.RuntimeState, error) {
		for _, s := range p.Settings {
			if s.Key == "net.ipv4.ip_forward" || s.Key == "net.ipv6.conf.all.forwarding" {
				t.Errorf("candidate %s attempted to modify forwarding sysctl %s", p.Name, s.Key)
			}
		}
		appliedProfiles = append(appliedProfiles, p.Name)
		activeProfile = p.Name
		entries := make([]tune.RuntimeEntry, len(p.Settings))
		for i, s := range p.Settings {
			entries[i] = tune.RuntimeEntry{Key: s.Key, OldValue: "old", NewValue: s.Value, Status: "applied"}
		}
		return &tune.RuntimeState{Profile: p.Name, Entries: entries}, nil
	}

	runRelaySpeedFn = func(ctx context.Context, cfg *config.UserConfig, alias string, opts relayspeed.Options, cb relayspeed.ProgressCallback) (*relayspeed.SpeedResult, error) {
		singleBps := 90_000_000.0
		multiBps := 220_000_000.0
		switch activeProfile {
		case "auto-balanced-bdp":
			singleBps = 260_000_000.0
			multiBps = 360_000_000.0
		case "auto-throughput-max":
			singleBps = 280_000_000.0
			multiBps = 370_000_000.0
		case "auto-conservative-anti-bloat":
			singleBps = 130_000_000.0
			multiBps = 240_000_000.0
		}
		bps := singleBps
		if opts.Threads >= 4 {
			bps = multiBps
		}
		return &relayspeed.SpeedResult{
			Alias:    alias,
			Provider: opts.Provider,
			Download: &relayspeed.SpeedMetrics{
				AvgSpeedBps:    bps,
				IdleLatencyAvg: 130 * time.Millisecond,
				LoadLatencyAvg: 155 * time.Millisecond,
			},
		}, nil
	}

	runWindowMonitorFn = func(ctx context.Context, mcfg tune.WindowMonitorConfig, onTick func(tune.MonitorTick)) (*tune.MonitorSummary, error) {
		<-ctx.Done()
		retrans := 0.25
		sndbuf := 22.0
		switch activeProfile {
		case "auto-balanced-bdp":
			retrans = 0.20
			sndbuf = 1.0
		case "auto-throughput-max":
			retrans = 9.5 // violates retransmission guardrail!
			sndbuf = 0.5
		case "auto-conservative-anti-bloat":
			retrans = 0.15
			sndbuf = 6.0
		}
		return &tune.MonitorSummary{
			Ports:            []uint16{mcfg.RemotePort},
			Transport:        "tcp",
			SamplesCount:     4,
			AvgDownBps:       200_000_000,
			PeakDownBps:      250_000_000,
			MinRTTMs:         128,
			AvgRTTMs:         135,
			P95RTTMs:         150,
			RetransRatePct:   retrans,
			SndbufLimitedPct: sndbuf,
			StopReason:       "completed",
		}, nil
	}

	// 1. --dry-run --json: must NOT apply any sysctl
	tuneAutoRelays = nil // Gateway role auto-selects "dmit"
	tuneAutoProvider = "cloudflare"
	tuneAutoDryRun = true
	tuneAutoBenchAll = false
	tuneAutoYes = false
	tuneAutoJSON = true
	tuneAutoSaveName = ""

	var buf bytes.Buffer
	err := runTuneAutoRelayMode(context.Background(), cfg, 2, caps, bufio.NewReader(strings.NewReader("")), &buf, false)
	if err != nil {
		t.Fatalf("dry-run relay mode failed: %v", err)
	}
	if len(appliedProfiles) != 0 {
		t.Fatalf("dry-run must not apply any profiles, got %v", appliedProfiles)
	}
	var dryRep tuneAutoReport
	if err := json.Unmarshal(buf.Bytes(), &dryRep); err != nil {
		t.Fatalf("dry-run JSON invalid: %v\noutput:\n%s", err, buf.String())
	}
	if dryRep.Mode != "relay" || len(dryRep.RelaysBaseline) != 1 || dryRep.RelaysBaseline[0].Alias != "dmit" {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if dryRep.Stage1 != nil || len(dryRep.Stage2) != 0 {
		t.Fatalf("Pure Relay Mode must skip Stage 1/2 direct speedtests")
	}

	// 2. --bench-all --json: sweeps all candidates, skips guardrail-violating throughput-max, re-applies balanced-bdp winner
	appliedProfiles = nil
	activeProfile = "baseline"
	tuneAutoDryRun = false
	tuneAutoBenchAll = true
	tuneAutoJSON = true
	buf.Reset()

	err = runTuneAutoRelayMode(context.Background(), cfg, 2, caps, bufio.NewReader(strings.NewReader("")), &buf, false)
	if err != nil {
		t.Fatalf("bench-all relay mode failed: %v", err)
	}
	var benchRep tuneAutoReport
	if err := json.Unmarshal(buf.Bytes(), &benchRep); err != nil {
		t.Fatalf("bench-all JSON invalid: %v\noutput:\n%s", err, buf.String())
	}
	if benchRep.AppliedCandidate != "balanced-bdp" {
		t.Fatalf("expected winner 'balanced-bdp' (since throughput-max broke retrans guardrail), got %q", benchRep.AppliedCandidate)
	}
	if len(benchRep.BenchResults) < 2 {
		t.Fatalf("expected >=2 benchmarked candidates, got %d", len(benchRep.BenchResults))
	}
	if len(appliedProfiles) == 0 || appliedProfiles[len(appliedProfiles)-1] != "auto-balanced-bdp" {
		t.Fatalf("expected final active applied profile to be winner 'auto-balanced-bdp', got sequence %v", appliedProfiles)
	}
}

func TestRelayModeUnicodeRenderers(t *testing.T) {
	base := []tune.RelayBenchmarkResult{
		{
			Alias:         "dmit",
			TargetAddr:    "203.0.113.5",
			TargetPort:    443,
			Transport:     "tcp",
			SingleDownBps: 110_000_000,
			MultiDownBps:  240_000_000,
			IdleRTTMs:     132.0,
			LoadRTTMs:     150.0,
			Telemetry: &tune.Stage3Metrics{
				Transport:        "tcp",
				MinRTTMs:         130.0,
				AvgRTTMs:         138.0,
				P95RTTMs:         155.0,
				RetransRatePct:   0.35,
				SndbufLimitedPct: 18.5,
			},
		},
		{
			Alias:         "hy2-jp",
			TargetAddr:    "203.0.113.9",
			TargetPort:    8443,
			Transport:     "udp/nic",
			SingleDownBps: 190_000_000,
			MultiDownBps:  280_000_000,
			IdleRTTMs:     62.0,
			LoadRTTMs:     74.0,
		},
	}

	tbl := renderRelayBenchmarkTable("Relay Baseline", base, false)
	if !strings.Contains(tbl, "╭") || !strings.Contains(tbl, "dmit") || !strings.Contains(tbl, "hy2-jp") || !strings.Contains(tbl, "UDP/NIC") || !strings.Contains(tbl, "18.5%") {
		t.Fatalf("unexpected relay baseline table:\n%s", tbl)
	}

	after := []tune.RelayBenchmarkResult{
		{
			Alias:         "dmit",
			TargetAddr:    "203.0.113.5",
			TargetPort:    443,
			Transport:     "tcp",
			SingleDownBps: 245_000_000,
			MultiDownBps:  350_000_000,
			IdleRTTMs:     130.0,
			LoadRTTMs:     144.0,
			Telemetry: &tune.Stage3Metrics{
				Transport:        "tcp",
				MinRTTMs:         129.0,
				AvgRTTMs:         135.0,
				P95RTTMs:         148.0,
				RetransRatePct:   0.20,
				SndbufLimitedPct: 1.0,
			},
		},
		{
			Alias:         "hy2-jp",
			TargetAddr:    "203.0.113.9",
			TargetPort:    8443,
			Transport:     "udp/nic",
			SingleDownBps: 210_000_000,
			MultiDownBps:  300_000_000,
			IdleRTTMs:     60.0,
			LoadRTTMs:     70.0,
		},
	}

	diag := tune.ClassifyRelayGroup(tune.HostCapabilities{MaxSafeBufBytes: 32 * 1024 * 1024}, base)
	score := tune.ScoreRelayGroup(base, after, diag)
	cmpTbl := renderRelayComparisonTable(base, after, score, "Balanced BDP", false)
	if !strings.Contains(cmpTbl, "╭") || !strings.Contains(cmpTbl, "AGGREGATE") || !strings.Contains(cmpTbl, "PASS") || !strings.Contains(cmpTbl, "dmit") {
		t.Fatalf("unexpected relay comparison table:\n%s", cmpTbl)
	}

	benchTbl := renderBenchAllSummaryTable([]relayBenchCandidateReport{
		{Candidate: tune.TuneCandidate{ID: "balanced-bdp", Label: "Balanced BDP"}, Score: score},
	}, "balanced-bdp", false)
	if !strings.Contains(benchTbl, "╭") || !strings.Contains(benchTbl, "★ WINNER") || !strings.Contains(benchTbl, "balanced-bdp") {
		t.Fatalf("unexpected bench-all summary table:\n%s", benchTbl)
	}
}
