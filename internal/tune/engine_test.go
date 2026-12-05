package tune

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type fakeModuleRegistry struct {
	modules map[string]ModuleInfo
}

func (f *fakeModuleRegistry) Inspect(name string) ModuleInfo {
	if info, ok := f.modules[name]; ok {
		return info
	}
	return ModuleInfo{Name: name, Status: ModuleStatusMissing, Present: false}
}

func (f *fakeModuleRegistry) InspectAll(names []string) map[string]ModuleInfo {
	out := make(map[string]ModuleInfo, len(names))
	for _, n := range names {
		out[n] = f.Inspect(n)
	}
	return out
}

func TestComputeSafeBufCap(t *testing.T) {
	tests := []struct {
		name     string
		ramBytes uint64
		want     uint64
	}{
		{"zero_fallback", 0, 4 * mib},
		{"tky_244MiB", 244 * mib, 4 * mib},
		{"boundary_384MiB", 384 * mib, 4 * mib},
		{"512MiB", 512 * mib, 8 * mib},
		{"remote_967MiB", 967 * mib, 16 * mib},
		{"dmit_1965MiB", 1965 * mib, 32 * mib},
		{"4GiB", 4 * gib, 64 * mib},
		{"8GiB", 8 * gib, 128 * mib},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeSafeBufCap(tc.ramBytes)
			if got != tc.want {
				t.Errorf("ComputeSafeBufCap(%d) = %d, want %d", tc.ramBytes, got, tc.want)
			}
		})
	}
}

func TestDetectHostCapabilities_TkyAndRemote(t *testing.T) {
	origRead := readSysctlFn
	origMem := readMemTotalBytesFn
	origMod := newModuleRegistryFn
	origCPU := numCPUFn
	origKVer := kernelVersionFn
	defer func() {
		readSysctlFn = origRead
		readMemTotalBytesFn = origMem
		newModuleRegistryFn = origMod
		numCPUFn = origCPU
		kernelVersionFn = origKVer
	}()

	t.Run("tky_minimal_244MiB_no_qdisc_no_bbr", func(t *testing.T) {
		readMemTotalBytesFn = func() uint64 { return 244 * mib }
		numCPUFn = func() int { return 1 }
		kernelVersionFn = func() string { return "6.8.0-151" }
		newModuleRegistryFn = func() ModuleRegistry {
			return &fakeModuleRegistry{modules: map[string]ModuleInfo{}}
		}
		readSysctlFn = func(key string) (string, error) {
			switch key {
			case "net.ipv4.tcp_available_congestion_control":
				return "reno cubic", nil
			case "net.ipv4.tcp_congestion_control":
				return "cubic", nil
			case "net.core.default_qdisc":
				return "", ErrUnsupported
			case "net.ipv4.ip_forward":
				return "0", nil
			case "net.ipv6.conf.all.forwarding":
				return "0", nil
			default:
				return "", ErrUnsupported
			}
		}

		caps := DetectHostCapabilities()
		if caps.SupportsQdiscSysctl {
			t.Errorf("expected SupportsQdiscSysctl=false on tky")
		}
		if caps.HasBBR {
			t.Errorf("expected HasBBR=false on tky")
		}
		if caps.MaxSafeBufBytes != 4*mib {
			t.Errorf("MaxSafeBufBytes = %d, want %d", caps.MaxSafeBufBytes, 4*mib)
		}
		if caps.CurrentCC != "cubic" {
			t.Errorf("CurrentCC = %q, want cubic", caps.CurrentCC)
		}
	})

	t.Run("remote_967MiB_loadable_bbr", func(t *testing.T) {
		readMemTotalBytesFn = func() uint64 { return 967 * mib }
		numCPUFn = func() int { return 1 }
		kernelVersionFn = func() string { return "6.12.118" }
		newModuleRegistryFn = func() ModuleRegistry {
			return &fakeModuleRegistry{
				modules: map[string]ModuleInfo{
					"tcp_bbr": {Name: "tcp_bbr", Status: ModuleStatusAvailable, Present: true},
					"sch_fq":  {Name: "sch_fq", Status: ModuleStatusAvailable, Present: true},
				},
			}
		}
		readSysctlFn = func(key string) (string, error) {
			switch key {
			case "net.ipv4.tcp_available_congestion_control":
				return "reno cubic", nil
			case "net.ipv4.tcp_congestion_control":
				return "cubic", nil
			case "net.core.default_qdisc":
				return "fq_codel", nil
			case "net.ipv4.ip_forward":
				return "1", nil
			default:
				return "", ErrUnsupported
			}
		}

		caps := DetectHostCapabilities()
		if !caps.SupportsQdiscSysctl || caps.CurrentQdisc != "fq_codel" {
			t.Errorf("unexpected qdisc state: supports=%v current=%q", caps.SupportsQdiscSysctl, caps.CurrentQdisc)
		}
		if !caps.HasBBR || !caps.HasFQ {
			t.Errorf("expected HasBBR=true and HasFQ=true, got bbr=%v fq=%v", caps.HasBBR, caps.HasFQ)
		}
		if !caps.IPv4Forwarding {
			t.Errorf("expected IPv4Forwarding=true")
		}
		if caps.MaxSafeBufBytes != 16*mib {
			t.Errorf("MaxSafeBufBytes = %d, want %d", caps.MaxSafeBufBytes, 16*mib)
		}
	})
}

func TestClassifyRoute(t *testing.T) {
	capsBBR := HostCapabilities{
		TotalRAMBytes:       1965 * mib,
		MaxSafeBufBytes:     32 * mib,
		SupportsQdiscSysctl: true,
		HasBBR:              true,
		HasFQ:               true,
		CurrentCC:           "bbr",
		CurrentQdisc:        "fq",
		AvailableCC:         []string{"reno", "cubic", "bbr"},
	}

	t.Run("tier1_premium", func(t *testing.T) {
		s1 := &Stage1Summary{MultiDownBps: 500e6, SingleDownBps: 450e6, IdleRTTMs: 15, LoadRTTMs: 18}
		s3 := &Stage3Metrics{AvgDownBps: 420e6, PeakDownBps: 480e6, MinRTTMs: 15, AvgRTTMs: 18, P95RTTMs: 25, RetransRatePct: 0.2, SndbufLimitedPct: 0.5}
		diag := ClassifyRoute(capsBBR, s1, nil, s3)
		if diag.Tier != Tier1Premium {
			t.Errorf("got tier %q, want %q", diag.Tier, Tier1Premium)
		}
	})

	t.Run("tier2_high_bdp", func(t *testing.T) {
		s1 := &Stage1Summary{MultiDownBps: 500e6, SingleDownBps: 400e6, IdleRTTMs: 5}
		s2 := []Stage2RegionSummary{{Region: "us-west", MultiDownBps: 380e6, SingleDownBps: 300e6, IdleRTTMs: 130}}
		s3 := &Stage3Metrics{AvgDownBps: 350e6, PeakDownBps: 400e6, MinRTTMs: 130, AvgRTTMs: 135, P95RTTMs: 150, RetransRatePct: 0.4, SndbufLimitedPct: 1.0}
		diag := ClassifyRoute(capsBBR, s1, s2, s3)
		if diag.Tier != Tier2HighBDP {
			t.Errorf("got tier %q, want %q (bottlenecks=%v)", diag.Tier, Tier2HighBDP, diag.Bottlenecks)
		}
		if diag.EstimatedBDPBytes < 5*mib {
			t.Errorf("expected large BDP >= 5MiB, got %d", diag.EstimatedBDPBytes)
		}
	})

	t.Run("tier2_plus_sndbuf_and_missing_bbr", func(t *testing.T) {
		capsNoBBRActive := capsBBR
		capsNoBBRActive.CurrentCC = "cubic"
		s1 := &Stage1Summary{MultiDownBps: 1000e6, SingleDownBps: 300e6, IdleRTTMs: 10}
		s2 := []Stage2RegionSummary{{Region: "us-west", MultiDownBps: 400e6, SingleDownBps: 120e6, IdleRTTMs: 140}}
		s3 := &Stage3Metrics{AvgDownBps: 150e6, PeakDownBps: 180e6, MinRTTMs: 140, AvgRTTMs: 148, P95RTTMs: 170, RetransRatePct: 0.3, SndbufLimitedPct: 28.0}
		diag := ClassifyRoute(capsNoBBRActive, s1, s2, s3)
		if diag.Tier != Tier2Plus {
			t.Errorf("got tier %q, want %q", diag.Tier, Tier2Plus)
		}
		if diag.TuningPotential != "high" {
			t.Errorf("TuningPotential = %q, want high", diag.TuningPotential)
		}
	})

	t.Run("tier3_congested_lossy", func(t *testing.T) {
		s1 := &Stage1Summary{MultiDownBps: 500e6, SingleDownBps: 400e6, IdleRTTMs: 10}
		s3 := &Stage3Metrics{AvgDownBps: 30e6, MinRTTMs: 160, AvgRTTMs: 210, P95RTTMs: 380, JitterMs: 45, RetransRatePct: 6.5}
		diag := ClassifyRoute(capsBBR, s1, nil, s3)
		if diag.Tier != Tier3Congested {
			t.Errorf("got tier %q, want %q", diag.Tier, Tier3Congested)
		}
	})

	t.Run("ram_clamping_on_244MiB_tky", func(t *testing.T) {
		tkyCaps := HostCapabilities{
			TotalRAMBytes:   244 * mib,
			MaxSafeBufBytes: 4 * mib,
			AvailableCC:     []string{"reno", "cubic"},
			CurrentCC:       "cubic",
		}
		s1 := &Stage1Summary{MultiDownBps: 1000e6, SingleDownBps: 400e6, IdleRTTMs: 5}
		s2 := []Stage2RegionSummary{{Region: "us-west", MultiDownBps: 500e6, SingleDownBps: 200e6, IdleRTTMs: 140}}
		diag := ClassifyRoute(tkyCaps, s1, s2, nil)
		if diag.TargetBufBytes > 4*mib {
			t.Errorf("TargetBufBytes = %d exceeded 4MiB RAM cap on 244MiB node", diag.TargetBufBytes)
		}
	})
}

func TestGenerateCandidates_ConstraintsAndClamping(t *testing.T) {
	t.Run("tky_no_qdisc_no_bbr_4MiB_cap", func(t *testing.T) {
		tkyCaps := HostCapabilities{
			TotalRAMBytes:       244 * mib,
			MaxSafeBufBytes:     4 * mib,
			SupportsQdiscSysctl: false,
			HasBBR:              false,
			AvailableCC:         []string{"reno", "cubic"},
			CurrentCC:           "cubic",
		}
		diag := Diagnosis{Tier: Tier2Plus, TargetBufBytes: 4 * mib}
		cands := GenerateCandidates(tkyCaps, diag, nil)
		if len(cands) == 0 {
			t.Fatal("expected non-empty candidates")
		}
		for _, c := range cands {
			var rmemMax, wmemMax, tcpRmemMax, tcpWmemMax uint64
			for _, s := range c.Settings {
				if s.Key == "net.core.default_qdisc" {
					t.Errorf("candidate %s emitted default_qdisc when SupportsQdiscSysctl=false", c.ID)
				}
				if s.Key == "net.ipv4.tcp_congestion_control" && s.Value == "bbr" {
					t.Errorf("candidate %s emitted bbr when HasBBR=false", c.ID)
				}
				if s.Key == "net.ipv4.ip_forward" || s.Key == "net.ipv6.conf.all.forwarding" {
					t.Errorf("candidate %s must not touch forwarding key %s", c.ID, s.Key)
				}
				switch s.Key {
				case "net.core.rmem_max":
					rmemMax, _ = strconv.ParseUint(s.Value, 10, 64)
				case "net.core.wmem_max":
					wmemMax, _ = strconv.ParseUint(s.Value, 10, 64)
				case "net.ipv4.tcp_rmem":
					fields := strings.Fields(s.Value)
					if len(fields) == 3 {
						tcpRmemMax, _ = strconv.ParseUint(fields[2], 10, 64)
					}
				case "net.ipv4.tcp_wmem":
					fields := strings.Fields(s.Value)
					if len(fields) == 3 {
						tcpWmemMax, _ = strconv.ParseUint(fields[2], 10, 64)
					}
				}
			}
			if rmemMax == 0 || rmemMax > 4*mib || wmemMax == 0 || wmemMax > 4*mib {
				t.Errorf("candidate %s buffer exceeded 4MiB cap: rmem_max=%d wmem_max=%d", c.ID, rmemMax, wmemMax)
			}
			if rmemMax < tcpRmemMax || wmemMax < tcpWmemMax {
				t.Errorf("candidate %s rmem_max/wmem_max smaller than tcp_rmem/tcp_wmem max", c.ID)
			}
		}
	})

	t.Run("bbr_and_fq_emitted_when_supported", func(t *testing.T) {
		caps := HostCapabilities{
			TotalRAMBytes:       1965 * mib,
			MaxSafeBufBytes:     32 * mib,
			SupportsQdiscSysctl: true,
			HasBBR:              true,
			HasFQ:               true,
			AvailableCC:         []string{"reno", "cubic", "bbr"},
			CurrentCC:           "cubic",
			CurrentQdisc:        "fq_codel",
		}
		diag := Diagnosis{Tier: Tier2Plus, TargetBufBytes: 16 * mib}
		cands := GenerateCandidates(caps, diag, nil)
		if len(cands) < 2 {
			t.Fatalf("expected >=2 candidates for Tier2Plus, got %d", len(cands))
		}
		var sawCC, sawQdisc bool
		for _, s := range cands[0].Settings {
			if s.Key == "net.ipv4.tcp_congestion_control" && s.Value == "bbr" {
				sawCC = true
			}
			if s.Key == "net.core.default_qdisc" && s.Value == "fq" {
				sawQdisc = true
			}
		}
		if !sawCC || !sawQdisc {
			t.Errorf("expected bbr and fq in candidate 0: sawCC=%v sawQdisc=%v", sawCC, sawQdisc)
		}
	})
}

func TestScoreMetrics(t *testing.T) {
	base := &Stage3Metrics{
		AvgDownBps:       100e6,
		MinRTTMs:         120,
		AvgRTTMs:         130,
		P95RTTMs:         150,
		RetransRatePct:   0.5,
		SndbufLimitedPct: 25.0,
	}
	diag := Diagnosis{Tier: Tier2Plus}

	t.Run("good_gain_no_guardrail_violation", func(t *testing.T) {
		cand := &Stage3Metrics{
			AvgDownBps:       220e6,
			MinRTTMs:         120,
			AvgRTTMs:         128,
			P95RTTMs:         148,
			RetransRatePct:   0.6,
			SndbufLimitedPct: 0.0,
		}
		res := ScoreMetrics(base, cand, diag)
		if res.GuardrailViolated {
			t.Errorf("unexpected guardrail violation: %v", res.Notes)
		}
		if res.ThroughputGainPct < 100 {
			t.Errorf("expected >=100%% gain, got %.2f", res.ThroughputGainPct)
		}
		if res.TotalScore <= 100 {
			t.Errorf("expected high score > 100, got %.2f", res.TotalScore)
		}
	})

	t.Run("retrans_guardrail_violated", func(t *testing.T) {
		cand := &Stage3Metrics{
			AvgDownBps:       180e6,
			MinRTTMs:         120,
			P95RTTMs:         160,
			RetransRatePct:   7.5,
			SndbufLimitedPct: 0,
		}
		res := ScoreMetrics(base, cand, diag)
		if !res.GuardrailViolated {
			t.Errorf("expected retrans guardrail violation")
		}
	})

	t.Run("bufferbloat_guardrail_violated", func(t *testing.T) {
		cand := &Stage3Metrics{
			AvgDownBps:     150e6,
			MinRTTMs:       120,
			P95RTTMs:       320,
			RetransRatePct: 0.5,
		}
		res := ScoreMetrics(base, cand, diag)
		if !res.GuardrailViolated {
			t.Errorf("expected bufferbloat guardrail violation")
		}
	})
}

func TestCustomProfilesCRUDAndApplyRollback(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)
	origPathFn := customProfilesPathFn
	customProfilesPathFn = func() string {
		return filepath.Join(tempDir, "tune.profiles.json")
	}
	defer func() { customProfilesPathFn = origPathFn }()

	if !IsBuiltinProfile("relay-throughput") {
		t.Fatalf("expected relay-throughput to be built-in")
	}
	if IsBuiltinProfile("my-custom-route") {
		t.Fatalf("did not expect my-custom-route to be built-in")
	}

	// Reject invalid name or overwriting built-in
	if err := SaveCustomProfile(Profile{Name: "bad name!", Settings: []Setting{{Key: "k", Value: "1"}}}); err == nil {
		t.Errorf("expected error for invalid profile name")
	}
	if err := SaveCustomProfile(Profile{Name: "gateway", Settings: []Setting{{Key: "k", Value: "1"}}}); err == nil {
		t.Errorf("expected error when overwriting built-in profile")
	}

	custom := Profile{
		Name:        "us-west-opt",
		Description: "Custom tuned profile for us-west",
		Settings: []Setting{
			{Key: "net.ipv4.tcp_congestion_control", Value: "bbr"},
			{Key: "net.core.rmem_max", Value: "16777216"},
		},
	}
	if err := SaveCustomProfile(custom); err != nil {
		t.Fatalf("SaveCustomProfile err = %v", err)
	}

	// Verify file permissions 0600
	info, err := os.Stat(filepath.Join(tempDir, "tune.profiles.json"))
	if err != nil {
		t.Fatalf("stat tune.profiles.json err = %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("tune.profiles.json perm = %v, want 0600", info.Mode().Perm())
	}

	// Verify integration with Profiles(), ProfileNames(), GetProfile()
	if !slices.Contains(ProfileNames(), "us-west-opt") {
		t.Errorf("ProfileNames() missing us-west-opt")
	}
	got, ok := GetProfile("us-west-opt")
	if !ok || !got.Custom || len(got.Settings) != 2 {
		t.Fatalf("GetProfile(us-west-opt) = (%+v, %v)", got, ok)
	}

	// Apply custom profile with mocked sysctl and modprobe, then rollback
	origRead := readSysctlFn
	origWrite := writeSysctlFn
	origMod := newModuleRegistryFn
	origModprobe := modprobeFn
	defer func() {
		readSysctlFn = origRead
		writeSysctlFn = origWrite
		newModuleRegistryFn = origMod
		modprobeFn = origModprobe
	}()

	mockSysctl := map[string]string{
		"net.ipv4.tcp_congestion_control": "cubic",
		"net.core.rmem_max":               "212992",
	}
	modprobed := ""
	newModuleRegistryFn = func() ModuleRegistry {
		return &fakeModuleRegistry{
			modules: map[string]ModuleInfo{
				"tcp_bbr": {Name: "tcp_bbr", Status: ModuleStatusAvailable, Present: true},
			},
		}
	}
	modprobeFn = func(name string) error {
		modprobed = name
		return nil
	}
	readSysctlFn = func(key string) (string, error) {
		if v, ok := mockSysctl[key]; ok {
			return v, nil
		}
		return "", ErrUnsupported
	}
	writeSysctlFn = func(key, value string) error {
		mockSysctl[key] = value
		return nil
	}

	state, err := ApplyProfile(got)
	if err != nil {
		t.Fatalf("ApplyProfile(custom) err = %v", err)
	}
	if modprobed != "tcp_bbr" {
		t.Errorf("expected modprobe tcp_bbr to be called, got %q", modprobed)
	}
	if mockSysctl["net.core.rmem_max"] != "16777216" {
		t.Errorf("rmem_max = %q, want 16777216", mockSysctl["net.core.rmem_max"])
	}

	if _, err := RollbackRuntimeState(state); err != nil {
		t.Fatalf("RollbackRuntimeState err = %v", err)
	}
	if mockSysctl["net.ipv4.tcp_congestion_control"] != "cubic" || mockSysctl["net.core.rmem_max"] != "212992" {
		t.Errorf("rollback failed: %v", mockSysctl)
	}

	// Delete custom profile
	if err := DeleteCustomProfile("gateway"); err == nil {
		t.Errorf("expected error deleting built-in profile")
	}
	if err := DeleteCustomProfile("us-west-opt"); err != nil {
		t.Fatalf("DeleteCustomProfile err = %v", err)
	}
	if _, ok := GetProfile("us-west-opt"); ok {
		t.Errorf("us-west-opt still present after delete")
	}
}

func TestShowDataForKeysIncludesTCPMemKeys(t *testing.T) {
	origRead := readSysctlFn
	defer func() { readSysctlFn = origRead }()

	readSysctlFn = func(key string) (string, error) {
		return "1", nil
	}
	data := ShowDataForKeys()
	keys := make(map[string]bool)
	for _, v := range data.Values {
		keys[v.Key] = true
	}
	for _, required := range []string{
		"net.ipv4.tcp_rmem",
		"net.ipv4.tcp_wmem",
		"net.ipv4.tcp_notsent_lowat",
		"net.ipv4.tcp_slow_start_after_idle",
	} {
		if !keys[required] {
			t.Errorf("ShowDataForKeys missing key %q", required)
		}
	}
}

func TestClassifyRoute_UDPNIC_RTTFallbackForBDP(t *testing.T) {
	caps := HostCapabilities{
		TotalRAMBytes:       2 * gib,
		CPUCores:            2,
		AvailableCC:         []string{"cubic", "bbr"},
		CurrentCC:           "bbr",
		CurrentQdisc:        "fq",
		SupportsQdiscSysctl: true,
		HasBBR:              true,
		HasFQ:               true,
		MaxSafeBufBytes:     32 * mib,
	}

	s1 := &Stage1Summary{
		SingleDownBps: 500e6,
		MultiDownBps:  800e6,
		IdleRTTMs:     25,
		LoadRTTMs:     120,
	}
	s2 := []Stage2RegionSummary{
		{Region: "US-West", SingleDownBps: 180e6, MultiDownBps: 220e6, IdleRTTMs: 160, LoadRTTMs: 175},
	}
	// Stage 3 ran via udp/nic: throughput is populated, RTT is 0 (no TCP_INFO).
	s3 := &Stage3Metrics{
		AvgDownBps:  240e6,
		PeakDownBps: 300e6,
		AvgRTTMs:    0,
		MinRTTMs:    0,
	}

	diag := ClassifyRoute(caps, s1, s2, s3)
	if diag.Tier != Tier2Plus && diag.Tier != Tier2HighBDP {
		t.Fatalf("expected Tier2 or Tier2+ with Stage 2 RTT fallback (160ms), got %s (%s)", diag.Tier, diag.Summary)
	}
	// BDP = (800e6 / 8) * (160 / 1000) = 16,000,000 bytes (~15.26 MiB)
	if diag.EstimatedBDPBytes < 10*mib {
		t.Fatalf("expected EstimatedBDPBytes >= 10 MiB from Stage 2 RTT fallback, got %d", diag.EstimatedBDPBytes)
	}
	if diag.TargetBufBytes < 16*mib {
		t.Fatalf("expected TargetBufBytes >= 16 MiB, got %d", diag.TargetBufBytes)
	}
}

func TestClassifyRelayGroup(t *testing.T) {
	caps := HostCapabilities{
		TotalRAMBytes:       2 * gib,
		CPUCores:            2,
		AvailableCC:         []string{"cubic", "bbr"},
		CurrentCC:           "cubic",
		CurrentQdisc:        "fq_codel",
		SupportsQdiscSysctl: true,
		HasBBR:              true,
		HasFQ:               true,
		MaxSafeBufBytes:     32 * mib,
	}

	t.Run("single_relay_tier2_plus", func(t *testing.T) {
		results := []RelayBenchmarkResult{
			{
				Alias:         "dmit",
				TargetAddr:    "1.2.3.4",
				TargetPort:    443,
				Transport:     "tcp",
				SingleDownBps: 80e6,
				MultiDownBps:  280e6,
				IdleRTTMs:     150,
				Telemetry: &Stage3Metrics{
					AvgDownBps:       250e6,
					PeakDownBps:      300e6,
					MinRTTMs:         148,
					AvgRTTMs:         155,
					P95RTTMs:         180,
					RetransRatePct:   0.3,
					SndbufLimitedPct: 18.0,
				},
			},
		}
		diag := ClassifyRelayGroup(caps, results)
		if diag.Tier != Tier2Plus {
			t.Fatalf("expected Tier2Plus, got %s (%s)", diag.Tier, diag.Summary)
		}
		if diag.EstimatedBDPBytes < 4*mib {
			t.Fatalf("expected BDP >= 4 MiB, got %d", diag.EstimatedBDPBytes)
		}
		if diag.TargetBufBytes < 8*mib || diag.TargetBufBytes > 32*mib {
			t.Fatalf("unexpected TargetBufBytes: %d", diag.TargetBufBytes)
		}
	})

	t.Run("multi_relay_peak_bdp_and_ram_cap", func(t *testing.T) {
		smallCaps := caps
		smallCaps.MaxSafeBufBytes = 16 * mib

		results := []RelayBenchmarkResult{
			{
				Alias:         "hk",
				SingleDownBps: 200e6,
				MultiDownBps:  220e6,
				IdleRTTMs:     30,
				Telemetry:     &Stage3Metrics{AvgDownBps: 210e6, MinRTTMs: 30, P95RTTMs: 38, RetransRatePct: 0.1},
			},
			{
				Alias:         "us-west",
				SingleDownBps: 150e6,
				MultiDownBps:  600e6,
				IdleRTTMs:     160,
				Telemetry:     &Stage3Metrics{AvgDownBps: 550e6, PeakDownBps: 600e6, MinRTTMs: 160, P95RTTMs: 185, RetransRatePct: 0.4},
			},
		}
		diag := ClassifyRelayGroup(smallCaps, results)
		if diag.Tier != Tier2Plus {
			t.Fatalf("expected Tier2Plus, got %s", diag.Tier)
		}
		// Peak BDP from us-west: 600Mbps * 160ms = 12MB (~11.4 MiB) -> 2*BDP clamped to 16 MiB RAM cap.
		if diag.EstimatedBDPBytes < 10*mib {
			t.Fatalf("expected peak BDP >= 10 MiB from us-west, got %d", diag.EstimatedBDPBytes)
		}
		if diag.TargetBufBytes != 16*mib {
			t.Fatalf("expected TargetBufBytes clamped to 16 MiB RAM cap, got %d", diag.TargetBufBytes)
		}
	})

	t.Run("multi_relay_worst_line_congestion_guardrail", func(t *testing.T) {
		results := []RelayBenchmarkResult{
			{
				Alias:         "us-fast",
				SingleDownBps: 300e6,
				MultiDownBps:  600e6,
				IdleRTTMs:     150,
				Telemetry:     &Stage3Metrics{AvgDownBps: 550e6, MinRTTMs: 150, P95RTTMs: 170, RetransRatePct: 0.2},
			},
			{
				Alias:         "lossy-line",
				SingleDownBps: 40e6,
				MultiDownBps:  60e6,
				IdleRTTMs:     180,
				Telemetry:     &Stage3Metrics{AvgDownBps: 50e6, MinRTTMs: 180, P95RTTMs: 320, JitterMs: 42, RetransRatePct: 4.5},
			},
		}
		diag := ClassifyRelayGroup(caps, results)
		if diag.Tier != Tier3Congested {
			t.Fatalf("expected Tier3Congested due to lossy-line guardrail, got %s", diag.Tier)
		}
		if diag.TargetBufBytes > 8*mib {
			t.Fatalf("expected TargetBufBytes capped at <= 8 MiB under congestion guardrail, got %d", diag.TargetBufBytes)
		}
	})
}

func TestScoreRelayGroup(t *testing.T) {
	diag := Diagnosis{Tier: Tier2Plus}

	baseline := []RelayBenchmarkResult{
		{
			Alias:        "dmit",
			MultiDownBps: 150e6,
			IdleRTTMs:    140,
			Telemetry:    &Stage3Metrics{AvgDownBps: 150e6, MinRTTMs: 140, P95RTTMs: 165, RetransRatePct: 0.4, SndbufLimitedPct: 20},
		},
		{
			Alias:        "hy2-node",
			Transport:    "hysteria2",
			MultiDownBps: 100e6,
			IdleRTTMs:    120,
			LoadRTTMs:    145,
			// No TCP_INFO Telemetry (UDP/Hysteria2 fallback)
		},
	}

	t.Run("all_relays_improve_no_guardrail_violation", func(t *testing.T) {
		cand := []RelayBenchmarkResult{
			{
				Alias:        "dmit",
				MultiDownBps: 300e6,
				IdleRTTMs:    140,
				Telemetry:    &Stage3Metrics{AvgDownBps: 300e6, MinRTTMs: 140, P95RTTMs: 160, RetransRatePct: 0.5, SndbufLimitedPct: 0},
			},
			{
				Alias:        "hy2-node",
				Transport:    "hysteria2",
				MultiDownBps: 150e6,
				IdleRTTMs:    120,
				LoadRTTMs:    140,
			},
		}
		res := ScoreRelayGroup(baseline, cand, diag)
		if res.AnyGuardrailBroken || res.Aggregate.GuardrailViolated {
			t.Fatalf("unexpected guardrail violation: %+v", res)
		}
		if len(res.PerRelay) != 2 {
			t.Fatalf("expected 2 per-relay scores, got %d", len(res.PerRelay))
		}
		// dmit +100%, hy2-node +50% => avg +75%
		if res.Aggregate.ThroughputGainPct < 70 || res.Aggregate.ThroughputGainPct > 80 {
			t.Fatalf("expected aggregate ThroughputGainPct ~75%%, got %.2f", res.Aggregate.ThroughputGainPct)
		}
		if res.Aggregate.TotalScore <= 150 {
			t.Fatalf("expected high aggregate TotalScore > 150, got %.2f", res.Aggregate.TotalScore)
		}
	})

	t.Run("one_relay_violates_retrans_guardrail", func(t *testing.T) {
		cand := []RelayBenchmarkResult{
			{
				Alias:        "dmit",
				MultiDownBps: 300e6,
				IdleRTTMs:    140,
				Telemetry:    &Stage3Metrics{AvgDownBps: 300e6, MinRTTMs: 140, P95RTTMs: 160, RetransRatePct: 0.5},
			},
			{
				Alias:        "hy2-node",
				MultiDownBps: 120e6,
				IdleRTTMs:    120,
				Telemetry:    &Stage3Metrics{AvgDownBps: 120e6, MinRTTMs: 120, P95RTTMs: 150, RetransRatePct: 9.0},
			},
		}
		res := ScoreRelayGroup(baseline, cand, diag)
		if !res.AnyGuardrailBroken || !res.Aggregate.GuardrailViolated {
			t.Fatalf("expected AnyGuardrailBroken=true when hy2-node violates retrans guardrail")
		}
		if res.PerRelay[0].Score.GuardrailViolated {
			t.Fatalf("did not expect dmit to violate guardrail")
		}
		if !res.PerRelay[1].Score.GuardrailViolated {
			t.Fatalf("expected hy2-node to violate guardrail")
		}
	})

	t.Run("prefers_relayspeed_stream_goodput_over_window_avg", func(t *testing.T) {
		// Even when Telemetry.AvgDownBps is identical (mixed 1t/4t window), SingleDownBps
		// improvement (50 -> 150 Mbps) must be rewarded via 0.4*Single + 0.6*Multi.
		base := []RelayBenchmarkResult{
			{
				Alias:         "dmit",
				SingleDownBps: 50e6,
				MultiDownBps:  200e6,
				Telemetry:     &Stage3Metrics{AvgDownBps: 180e6, MinRTTMs: 140, P95RTTMs: 160, RetransRatePct: 0.4},
			},
		}
		cand := []RelayBenchmarkResult{
			{
				Alias:         "dmit",
				SingleDownBps: 150e6,
				MultiDownBps:  200e6,
				Telemetry:     &Stage3Metrics{AvgDownBps: 180e6, MinRTTMs: 140, P95RTTMs: 160, RetransRatePct: 0.4},
			},
		}
		res := ScoreRelayGroup(base, cand, diag)
		// Base goodput = 0.4*50 + 0.6*200 = 140 Mbps; Cand goodput = 0.4*150 + 0.6*200 = 180 Mbps => +28.57%
		if res.Aggregate.ThroughputGainPct < 28.0 || res.Aggregate.ThroughputGainPct > 29.0 {
			t.Fatalf("expected ThroughputGainPct ~28.57%% from weighted stream goodput, got %.2f", res.Aggregate.ThroughputGainPct)
		}
	})
}
