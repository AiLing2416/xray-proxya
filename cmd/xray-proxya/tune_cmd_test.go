package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"xray-proxya/internal/config"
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
			{Mode: config.ModeShadowsocksTCP, Enabled: false, Port: 9999}, // disabled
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
	if m.AvgDownBps != sum.AvgDownBps || m.SndbufLimitedPct != sum.SndbufLimitedPct || m.P95RTTMs != sum.P95RTTMs {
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
	if !strings.Contains(tbl3, "╭") || !strings.Contains(tbl3, "180.0 Mbps") || !strings.Contains(tbl3, "28.0%") {
		t.Fatalf("unexpected Stage 3 table:\n%s", tbl3)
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
