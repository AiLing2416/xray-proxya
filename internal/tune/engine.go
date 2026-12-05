package tune

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

const (
	mib uint64 = 1024 * 1024
	gib uint64 = 1024 * 1024 * 1024
)

// RouteTier classifies a network path based on Stage 1/2/3 measurements.
type RouteTier string

const (
	Tier1Premium   RouteTier = "tier1"
	Tier2HighBDP   RouteTier = "tier2"
	Tier2Plus      RouteTier = "tier2+"
	Tier3Congested RouteTier = "tier3"
)

// HostCapabilities describes the local kernel, memory, and TCP/qdisc support.
type HostCapabilities struct {
	KernelVersion       string   `json:"kernel_version"`
	TotalRAMBytes       uint64   `json:"total_ram_bytes"`
	CPUCores            int      `json:"cpu_cores"`
	AvailableCC         []string `json:"available_cc"`
	CurrentCC           string   `json:"current_cc"`
	CurrentQdisc        string   `json:"current_qdisc"`
	SupportsQdiscSysctl bool     `json:"supports_qdisc_sysctl"`
	HasBBR              bool     `json:"has_bbr"`
	HasFQ               bool     `json:"has_fq"`
	HasFQCodeL          bool     `json:"has_fq_codel"`
	HasCake             bool     `json:"has_cake"`
	IPv4Forwarding      bool     `json:"ipv4_forwarding"`
	IPv6Forwarding      bool     `json:"ipv6_forwarding"`
	MaxSafeBufBytes     uint64   `json:"max_safe_buf_bytes"`
}

// Stage1Summary captures local/nearest speedtest results (machine exit ceiling).
type Stage1Summary struct {
	Provider      string  `json:"provider"`
	CountryCode   string  `json:"country_code"`
	SingleDownBps float64 `json:"single_down_bps"`
	MultiDownBps  float64 `json:"multi_down_bps"`
	UploadBps     float64 `json:"upload_bps"`
	IdleRTTMs     float64 `json:"idle_rtt_ms"`
	LoadRTTMs     float64 `json:"load_rtt_ms"`
}

// Stage2RegionSummary captures cross-region international speedtest results.
type Stage2RegionSummary struct {
	Region        string  `json:"region"`
	Endpoint      string  `json:"endpoint"`
	SingleDownBps float64 `json:"single_down_bps"`
	MultiDownBps  float64 `json:"multi_down_bps"`
	IdleRTTMs     float64 `json:"idle_rtt_ms"`
	LoadRTTMs     float64 `json:"load_rtt_ms"`
	Error         string  `json:"error,omitempty"`
}

// Stage3Metrics captures passive kernel TCP_INFO + throughput aggregates.
type Stage3Metrics struct {
	Transport        string  `json:"transport,omitempty"`
	AvgDownBps       float64 `json:"avg_down_bps"`
	PeakDownBps      float64 `json:"peak_down_bps"`
	AvgUpBps         float64 `json:"avg_up_bps"`
	PeakUpBps        float64 `json:"peak_up_bps"`
	DeliveryRateBps  float64 `json:"delivery_rate_bps"`
	AvgRTTMs         float64 `json:"avg_rtt_ms"`
	MinRTTMs         float64 `json:"min_rtt_ms"`
	P95RTTMs         float64 `json:"p95_rtt_ms"`
	JitterMs         float64 `json:"jitter_ms"`
	RetransRatePct   float64 `json:"retrans_rate_pct"`
	SndbufLimitedPct float64 `json:"sndbuf_limited_pct"`
	RwndLimitedPct   float64 `json:"rwnd_limited_pct"`
}

// Diagnosis summarizes the classified route tier, bottlenecks, and BDP target.
type Diagnosis struct {
	Tier              RouteTier `json:"tier"`
	TierLabel         string    `json:"tier_label"`
	Bottlenecks       []string  `json:"bottlenecks"`
	EstimatedBDPBytes uint64    `json:"estimated_bdp_bytes"`
	TargetBufBytes    uint64    `json:"target_buf_bytes"`
	TuningPotential   string    `json:"tuning_potential"`
	Summary           string    `json:"summary"`
}

// TuneCandidate represents a generated runtime sysctl parameter set.
type TuneCandidate struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Rationale string    `json:"rationale"`
	Settings  []Setting `json:"settings"`
}

// ScoreResult evaluates a candidate's Stage 3 performance against baseline.
type ScoreResult struct {
	TotalScore        float64  `json:"total_score"`
	ThroughputScore   float64  `json:"throughput_score"`
	RetransPenalty    float64  `json:"retrans_penalty"`
	BloatPenalty      float64  `json:"bloat_penalty"`
	SndbufPenalty     float64  `json:"sndbuf_penalty"`
	ThroughputGainPct float64  `json:"throughput_gain_pct"`
	GuardrailViolated bool     `json:"guardrail_violated"`
	Notes             []string `json:"notes"`
}

// RelayBenchmarkResult captures per-relay speedtest and kernel telemetry results
// for pure relay/gateway line-tuning mode.
type RelayBenchmarkResult struct {
	Alias         string         `json:"alias"`
	TargetAddr    string         `json:"target_addr"`
	TargetPort    uint16         `json:"target_port"`
	Transport     string         `json:"transport,omitempty"`
	SingleDownBps float64        `json:"single_down_bps"`
	MultiDownBps  float64        `json:"multi_down_bps"`
	UploadBps     float64        `json:"upload_bps"`
	IdleRTTMs     float64        `json:"idle_rtt_ms"`
	LoadRTTMs     float64        `json:"load_rtt_ms"`
	Telemetry     *Stage3Metrics `json:"telemetry,omitempty"`
	Diagnosis     Diagnosis      `json:"diagnosis,omitempty"`
	Error         string         `json:"error,omitempty"`
}

// RelayScoreEntry pairs a relay alias with its individual ScoreResult.
type RelayScoreEntry struct {
	Alias string      `json:"alias"`
	Score ScoreResult `json:"score"`
}

// MultiRelayScoreResult aggregates per-relay scores and guardrail checks
// across one or more tuned relay lines.
type MultiRelayScoreResult struct {
	Aggregate          ScoreResult       `json:"aggregate"`
	PerRelay           []RelayScoreEntry `json:"per_relay"`
	AnyGuardrailBroken bool              `json:"any_guardrail_broken"`
}

var (
	readMemTotalBytesFn = readMemTotalBytes
	newModuleRegistryFn = NewModuleRegistry
	numCPUFn            = runtime.NumCPU
	kernelVersionFn     = KernelVersion
)

func readMemTotalBytes() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				return kb * 1024
			}
		}
		break
	}
	return 0
}

// ComputeSafeBufCap computes the maximum safe socket buffer size (in bytes)
// based on total physical RAM so tiny nodes (e.g. 244 MiB) never OOM.
func ComputeSafeBufCap(totalRAMBytes uint64) uint64 {
	switch {
	case totalRAMBytes <= 384*mib:
		return 4 * mib
	case totalRAMBytes <= 640*mib:
		return 8 * mib
	case totalRAMBytes <= 1228*mib: // ~1.2 GiB
		return 16 * mib
	case totalRAMBytes <= 2560*mib: // ~2.5 GiB
		return 32 * mib
	case totalRAMBytes <= 5*gib:
		return 64 * mib
	default:
		return 128 * mib
	}
}

// DetectHostCapabilities inspects hardware, kernel sysctls, and available modules.
func DetectHostCapabilities() HostCapabilities {
	totalRAM := readMemTotalBytesFn()
	cores := numCPUFn()
	if cores < 1 {
		cores = 1
	}

	var availCC []string
	if ccStr, err := readSysctlFn("net.ipv4.tcp_available_congestion_control"); err == nil && ccStr != "" {
		availCC = strings.Fields(ccStr)
	}
	currentCC, _ := readSysctlFn("net.ipv4.tcp_congestion_control")

	currentQdisc, qdiscErr := readSysctlFn("net.core.default_qdisc")
	supportsQdisc := qdiscErr == nil

	reg := newModuleRegistryFn()
	hasBBR := slices.Contains(availCC, "bbr")
	if !hasBBR && reg != nil {
		hasBBR = reg.Inspect("tcp_bbr").Present
	}

	hasFQ := supportsQdisc && (currentQdisc == "fq" || (reg != nil && reg.Inspect("sch_fq").Present))
	hasFQCodeL := supportsQdisc && (currentQdisc == "fq_codel" || (reg != nil && reg.Inspect("sch_fq_codel").Present))
	hasCake := supportsQdisc && (currentQdisc == "cake" || (reg != nil && reg.Inspect("sch_cake").Present))

	v4Fwd, v4Err := readSysctlFn("net.ipv4.ip_forward")
	v6Fwd, v6Err := readSysctlFn("net.ipv6.conf.all.forwarding")

	return HostCapabilities{
		KernelVersion:       kernelVersionFn(),
		TotalRAMBytes:       totalRAM,
		CPUCores:            cores,
		AvailableCC:         availCC,
		CurrentCC:           currentCC,
		CurrentQdisc:        currentQdisc,
		SupportsQdiscSysctl: supportsQdisc,
		HasBBR:              hasBBR,
		HasFQ:               hasFQ,
		HasFQCodeL:          hasFQCodeL,
		HasCake:             hasCake,
		IPv4Forwarding:      v4Err == nil && v4Fwd == "1",
		IPv6Forwarding:      v6Err == nil && v6Fwd == "1",
		MaxSafeBufBytes:     ComputeSafeBufCap(totalRAM),
	}
}

// ClassifyRoute analyzes Stage 1, 2, and 3 metrics to determine the route tier,
// bottlenecks, estimated BDP, and safe target buffer size.
func ClassifyRoute(caps HostCapabilities, s1 *Stage1Summary, s2 []Stage2RegionSummary, s3 *Stage3Metrics) Diagnosis {
	ceilingBps := estimateCeilingBps(s1, s2, s3)
	rttMs := estimatePathRTTMs(s1, s2, s3)

	bdpBytes := uint64((ceilingBps / 8.0) * (rttMs / 1000.0))
	if bdpBytes < 64*1024 {
		bdpBytes = 64 * 1024
	}

	safeCap := caps.MaxSafeBufBytes
	if safeCap == 0 {
		safeCap = 4 * mib
	}
	targetBuf := roundUpMiB(bdpBytes * 2)
	minBuf := 4 * mib
	if safeCap < minBuf {
		minBuf = safeCap
	}
	if targetBuf < minBuf {
		targetBuf = minBuf
	}
	if targetBuf > safeCap {
		targetBuf = safeCap
	}

	var bottlenecks []string

	// Check Stage 3 kernel telemetry bottlenecks
	if s3 != nil {
		if s3.SndbufLimitedPct >= 5.0 {
			bottlenecks = append(bottlenecks, fmt.Sprintf("sndbuf_limited %.1f%% (send buffer too small)", s3.SndbufLimitedPct))
		}
		if s3.RwndLimitedPct >= 10.0 {
			bottlenecks = append(bottlenecks, fmt.Sprintf("rwnd_limited %.1f%% (receive window limited)", s3.RwndLimitedPct))
		}
		if s3.RetransRatePct >= 2.0 {
			bottlenecks = append(bottlenecks, fmt.Sprintf("high retransmission rate %.2f%%", s3.RetransRatePct))
		}
		if s3.MinRTTMs > 0 && s3.P95RTTMs > s3.MinRTTMs*2.2 && (s3.P95RTTMs-s3.MinRTTMs) > 40 {
			bottlenecks = append(bottlenecks, fmt.Sprintf("bufferbloat (min RTT %.0fms -> P95 %.0fms)", s3.MinRTTMs, s3.P95RTTMs))
		}
		if s3.JitterMs > 30 {
			bottlenecks = append(bottlenecks, fmt.Sprintf("high RTT jitter %.1fms", s3.JitterMs))
		}
	}

	// Check single-vs-multi stream gap (classic window/CC/pacing bottleneck)
	singleMultiGap := false
	if s1 != nil && s1.SingleDownBps > 0 && s1.MultiDownBps/s1.SingleDownBps >= 1.8 {
		singleMultiGap = true
		bottlenecks = append(bottlenecks, fmt.Sprintf("Stage 1 single/multi gap (%.1fx)", s1.MultiDownBps/s1.SingleDownBps))
	}
	for _, r := range s2 {
		if r.Error == "" && r.SingleDownBps > 0 && r.MultiDownBps/r.SingleDownBps >= 1.8 {
			singleMultiGap = true
			bottlenecks = append(bottlenecks, fmt.Sprintf("Stage 2 (%s) single/multi gap (%.1fx)", r.Region, r.MultiDownBps/r.SingleDownBps))
			break
		}
	}

	// Check Stage 1 bufferbloat if Stage 3 absent or has no RTT telemetry (e.g. UDP/NIC fallback)
	if (s3 == nil || (s3.MinRTTMs == 0 && s3.AvgRTTMs == 0)) && s1 != nil && s1.IdleRTTMs > 0 && s1.LoadRTTMs > s1.IdleRTTMs*2.5 && (s1.LoadRTTMs-s1.IdleRTTMs) > 40 {
		bottlenecks = append(bottlenecks, fmt.Sprintf("Stage 1 load RTT bloat (%.0fms -> %.0fms)", s1.IdleRTTMs, s1.LoadRTTMs))
	}

	// Check host CC / qdisc state
	if caps.HasBBR && caps.CurrentCC != "bbr" {
		bottlenecks = append(bottlenecks, fmt.Sprintf("CC is %q (BBR available)", caps.CurrentCC))
	}
	if caps.SupportsQdiscSysctl && caps.HasFQ && caps.CurrentQdisc != "fq" {
		bottlenecks = append(bottlenecks, fmt.Sprintf("qdisc is %q (fq available)", caps.CurrentQdisc))
	}

	// Classify tier
	tier, label, potential := determineTier(caps, s1, s2, s3, rttMs, bdpBytes, singleMultiGap)
	summary := fmt.Sprintf("%s | BDP ~%.2f MiB (RTT %.0fms) | Target buf %d MiB (RAM cap %d MiB) | Potential: %s",
		label, float64(bdpBytes)/float64(mib), rttMs, targetBuf/mib, safeCap/mib, potential)

	return Diagnosis{
		Tier:              tier,
		TierLabel:         label,
		Bottlenecks:       bottlenecks,
		EstimatedBDPBytes: bdpBytes,
		TargetBufBytes:    targetBuf,
		TuningPotential:   potential,
		Summary:           summary,
	}
}

func determineTier(caps HostCapabilities, s1 *Stage1Summary, s2 []Stage2RegionSummary, s3 *Stage3Metrics, rttMs float64, bdpBytes uint64, singleMultiGap bool) (RouteTier, string, string) {
	// Tier 3: Congested / lossy
	if s3 != nil && (s3.RetransRatePct >= 3.0 || (s3.RetransRatePct >= 1.5 && s3.JitterMs > 35)) {
		return Tier3Congested, "Tier 3 (Congested / Lossy)", "limited"
	}
	if s3 == nil && s1 != nil && s1.MultiDownBps >= 100e6 && len(s2) > 0 {
		bestS2 := maxStage2Bps(s2)
		if bestS2 > 0 && bestS2 < 10e6 && rttMs > 120 {
			return Tier3Congested, "Tier 3 (Congested / Lossy)", "limited"
		}
	}

	// Tier 2+: High-potential route with clear tunable bottlenecks
	hasSndbufBottleneck := s3 != nil && s3.SndbufLimitedPct >= 5.0
	missingBBR := caps.HasBBR && caps.CurrentCC != "bbr"
	highBDP := rttMs >= 60 || bdpBytes >= mib
	lowThroughputVsCeiling := false
	if s3 != nil && s1 != nil && s1.MultiDownBps > 0 {
		eff := math.Max(s3.PeakDownBps, s3.AvgDownBps)
		if eff > 0 && eff < s1.MultiDownBps*0.60 && s3.RetransRatePct < 1.5 {
			lowThroughputVsCeiling = true
		}
	}
	if (highBDP || lowThroughputVsCeiling) && (hasSndbufBottleneck || singleMultiGap || missingBBR || lowThroughputVsCeiling) {
		return Tier2Plus, "Tier 2+ (High-Potential / Tunable Bottleneck)", "high"
	}

	// Tier 2: High-BDP cross-region route
	if highBDP {
		return Tier2HighBDP, "Tier 2 (High-BDP Cross-Region)", "moderate"
	}

	// Tier 1: Premium / already well-optimized
	return Tier1Premium, "Tier 1 (Premium / Well-Optimized)", "low"
}

// GenerateCandidates produces safe, RAM-clamped sysctl tuning candidates
// tailored to the host's capabilities and route diagnosis.
func GenerateCandidates(caps HostCapabilities, diag Diagnosis, currentSysctl map[string]string) []TuneCandidate {
	safeCap := caps.MaxSafeBufBytes
	if safeCap == 0 {
		safeCap = 4 * mib
	}

	targetBuf := diag.TargetBufBytes
	if targetBuf == 0 {
		targetBuf = 4 * mib
	}
	if targetBuf > safeCap {
		targetBuf = safeCap
	}

	cc := selectBestCC(caps)
	qdisc := selectBestQdisc(caps)

	// Candidate 1: Balanced BDP + Low Bloat
	balancedSettings := buildCommonSettings(caps, cc, qdisc, targetBuf, 131072, 0)
	balanced := TuneCandidate{
		ID:        "balanced-bdp",
		Label:     "Balanced BDP + Low Bloat",
		Rationale: fmt.Sprintf("Sizes TCP buffers to %d MiB (RAM cap %d MiB) with %s pacing and moderate tcp_notsent_lowat to eliminate stalls without bufferbloat.", targetBuf/mib, safeCap/mib, ccOrCurrent(cc, caps.CurrentCC)),
		Settings:  balancedSettings,
	}

	// Candidate 2: Max Throughput (aggressive buffer headroom)
	maxBuf := roundUpMiB(targetBuf * 2)
	if maxBuf < 16*mib {
		maxBuf = 16 * mib
	}
	if maxBuf > safeCap {
		maxBuf = safeCap
	}
	notsentMax := uint64(4294967295) // UINT32_MAX: disable notsent throttling for max bulk throughput
	if diag.Tier == Tier3Congested {
		notsentMax = 524288 // keep bounded on lossy paths to avoid queue bloat
	}
	throughput := TuneCandidate{
		ID:        "throughput-max",
		Label:     "Max Throughput (Eliminate Sndbuf Limit)",
		Rationale: fmt.Sprintf("Maximizes socket buffers to %d MiB within RAM safety cap and relaxes tcp_notsent_lowat to eliminate sndbuf_limited stalls.", maxBuf/mib),
		Settings:  buildCommonSettings(caps, cc, qdisc, maxBuf, notsentMax, 0),
	}

	// Candidate 3: Conservative Anti-Bloat
	consBuf := targetBuf / 2
	if consBuf < 4*mib {
		consBuf = 4 * mib
	}
	if consBuf > safeCap {
		consBuf = safeCap
	}
	consQdisc := qdisc
	if caps.SupportsQdiscSysctl && diag.Tier == Tier3Congested && caps.HasFQCodeL && !caps.HasBBR {
		consQdisc = "fq_codel"
	}
	conservative := TuneCandidate{
		ID:        "conservative-anti-bloat",
		Label:     "Conservative / Anti-Bufferbloat",
		Rationale: fmt.Sprintf("Uses conservative %d MiB buffers and low tcp_notsent_lowat (16 KiB) to minimize queueing delay and retransmissions.", consBuf/mib),
		Settings:  buildCommonSettings(caps, cc, consQdisc, consBuf, 16384, 0),
	}

	switch diag.Tier {
	case Tier2Plus, Tier2HighBDP:
		return []TuneCandidate{balanced, throughput, conservative}
	case Tier3Congested:
		return []TuneCandidate{conservative, balanced}
	default: // Tier1Premium
		return []TuneCandidate{balanced, conservative}
	}
}

func buildCommonSettings(caps HostCapabilities, cc, qdisc string, maxBuf, notsentLowat uint64, slowStartAfterIdle int) []Setting {
	var settings []Setting

	if caps.SupportsQdiscSysctl && qdisc != "" {
		settings = append(settings, Setting{Key: "net.core.default_qdisc", Value: qdisc})
	}
	if cc != "" {
		settings = append(settings, Setting{Key: "net.ipv4.tcp_congestion_control", Value: cc})
	}

	// Ensure rmem_max >= tcp_rmem_max and wmem_max >= tcp_wmem_max
	defaultTCPBuf := uint64(262144) // 256 KiB
	if defaultTCPBuf > maxBuf {
		defaultTCPBuf = maxBuf / 2
	}
	tcpRmem := fmt.Sprintf("4096 %d %d", defaultTCPBuf, maxBuf)
	tcpWmem := fmt.Sprintf("4096 %d %d", defaultTCPBuf, maxBuf)
	maxBufStr := strconv.FormatUint(maxBuf, 10)

	settings = append(settings,
		Setting{Key: "net.core.rmem_max", Value: maxBufStr},
		Setting{Key: "net.core.wmem_max", Value: maxBufStr},
		Setting{Key: "net.ipv4.tcp_rmem", Value: tcpRmem},
		Setting{Key: "net.ipv4.tcp_wmem", Value: tcpWmem},
		Setting{Key: "net.ipv4.tcp_slow_start_after_idle", Value: strconv.Itoa(slowStartAfterIdle)},
		Setting{Key: "net.ipv4.tcp_notsent_lowat", Value: strconv.FormatUint(notsentLowat, 10)},
		Setting{Key: "net.ipv4.tcp_mtu_probing", Value: "1"},
		Setting{Key: "net.ipv4.tcp_window_scaling", Value: "1"},
		Setting{Key: "net.ipv4.tcp_sack", Value: "1"},
	)

	return settings
}

func selectBestCC(caps HostCapabilities) string {
	if caps.HasBBR {
		return "bbr"
	}
	if slices.Contains(caps.AvailableCC, "cubic") {
		return "cubic"
	}
	if caps.CurrentCC != "" {
		return caps.CurrentCC
	}
	if len(caps.AvailableCC) > 0 {
		return caps.AvailableCC[0]
	}
	return ""
}

func selectBestQdisc(caps HostCapabilities) string {
	if !caps.SupportsQdiscSysctl {
		return ""
	}
	if caps.HasFQ {
		return "fq"
	}
	if caps.HasFQCodeL {
		return "fq_codel"
	}
	if caps.HasCake {
		return "cake"
	}
	return caps.CurrentQdisc
}

func ccOrCurrent(cc, current string) string {
	if cc != "" {
		return cc
	}
	if current != "" {
		return current
	}
	return "default"
}

// ScoreMetrics evaluates candidate Stage 3 metrics against baseline with
// throughput-first scoring and retransmission/bufferbloat guardrails.
func ScoreMetrics(baseline *Stage3Metrics, candidate *Stage3Metrics, diag Diagnosis) ScoreResult {
	if candidate == nil {
		return ScoreResult{
			GuardrailViolated: true,
			Notes:             []string{"missing candidate metrics"},
		}
	}

	candTP := effectiveThroughputBps(candidate)
	var baseTP float64
	if baseline != nil {
		baseTP = effectiveThroughputBps(baseline)
	}

	var gainPct float64
	var tpScore float64
	var notes []string

	if baseTP > 0 {
		gainPct = ((candTP - baseTP) / baseTP) * 100.0
		tpScore = 100.0 + gainPct
		if gainPct >= 10 {
			notes = append(notes, fmt.Sprintf("throughput improved +%.1f%%", gainPct))
		} else if gainPct <= -10 {
			notes = append(notes, fmt.Sprintf("throughput regressed %.1f%%", gainPct))
		}
	} else {
		// Standalone scoring when no baseline is available
		tpScore = math.Min(candTP/1e6, 200.0)
	}

	// Retransmission penalty & guardrail
	retransPenalty := candidate.RetransRatePct * 8.0
	guardrailViolated := false
	if baseline != nil {
		maxAllowedRetrans := math.Max(baseline.RetransRatePct*1.5+1.0, 5.0)
		if candidate.RetransRatePct > maxAllowedRetrans {
			guardrailViolated = true
			notes = append(notes, fmt.Sprintf("retrans guardrail violated: %.2f%% > %.2f%%", candidate.RetransRatePct, maxAllowedRetrans))
		}
	} else if candidate.RetransRatePct > 8.0 {
		guardrailViolated = true
		notes = append(notes, fmt.Sprintf("retrans guardrail violated: %.2f%% > 8.0%%", candidate.RetransRatePct))
	}

	// Bufferbloat penalty & guardrail
	var bloatPenalty float64
	if candidate.MinRTTMs > 0 && candidate.P95RTTMs > candidate.MinRTTMs {
		bloatRatio := candidate.P95RTTMs / candidate.MinRTTMs
		if bloatRatio > 1.5 {
			bloatPenalty = (bloatRatio - 1.5) * 15.0
		}
		if baseline != nil && baseline.P95RTTMs > 0 {
			if candidate.P95RTTMs > baseline.P95RTTMs*1.6 && (candidate.P95RTTMs-baseline.P95RTTMs) > 60 {
				guardrailViolated = true
				notes = append(notes, fmt.Sprintf("bufferbloat guardrail violated: P95 RTT %.0fms vs baseline %.0fms", candidate.P95RTTMs, baseline.P95RTTMs))
			}
		}
	}

	// Sndbuf limited penalty
	sndbufPenalty := candidate.SndbufLimitedPct * 1.5
	if baseline != nil && baseline.SndbufLimitedPct >= 5.0 && candidate.SndbufLimitedPct < baseline.SndbufLimitedPct*0.5 {
		notes = append(notes, fmt.Sprintf("sndbuf_limited reduced %.1f%% -> %.1f%%", baseline.SndbufLimitedPct, candidate.SndbufLimitedPct))
	}

	total := tpScore - retransPenalty - bloatPenalty - sndbufPenalty
	if guardrailViolated {
		total -= 100.0
	}

	return ScoreResult{
		TotalScore:        math.Round(total*100) / 100,
		ThroughputScore:   math.Round(tpScore*100) / 100,
		RetransPenalty:    math.Round(retransPenalty*100) / 100,
		BloatPenalty:      math.Round(bloatPenalty*100) / 100,
		SndbufPenalty:     math.Round(sndbufPenalty*100) / 100,
		ThroughputGainPct: math.Round(gainPct*100) / 100,
		GuardrailViolated: guardrailViolated,
		Notes:             notes,
	}
}

func effectiveThroughputBps(m *Stage3Metrics) float64 {
	if m == nil {
		return 0
	}
	if m.AvgDownBps > 0 {
		return m.AvgDownBps
	}
	if m.DeliveryRateBps > 0 {
		return m.DeliveryRateBps
	}
	if m.PeakDownBps > 0 {
		return m.PeakDownBps
	}
	return m.AvgUpBps
}

func estimateCeilingBps(s1 *Stage1Summary, s2 []Stage2RegionSummary, s3 *Stage3Metrics) float64 {
	var best float64
	if s1 != nil {
		best = math.Max(best, math.Max(s1.MultiDownBps, math.Max(s1.SingleDownBps, s1.UploadBps)))
	}
	for _, r := range s2 {
		if r.Error == "" {
			best = math.Max(best, math.Max(r.MultiDownBps, r.SingleDownBps))
		}
	}
	if s3 != nil {
		best = math.Max(best, math.Max(s3.PeakDownBps, math.Max(s3.AvgDownBps, s3.DeliveryRateBps)))
	}
	if best <= 0 {
		return 100e6 // 100 Mbps conservative default
	}
	return best
}

func maxStage2Bps(s2 []Stage2RegionSummary) float64 {
	var best float64
	for _, r := range s2 {
		if r.Error == "" {
			best = math.Max(best, math.Max(r.MultiDownBps, r.SingleDownBps))
		}
	}
	return best
}

func estimatePathRTTMs(s1 *Stage1Summary, s2 []Stage2RegionSummary, s3 *Stage3Metrics) float64 {
	if s3 != nil {
		if s3.MinRTTMs > 0 {
			return s3.MinRTTMs
		}
		if s3.AvgRTTMs > 0 {
			return s3.AvgRTTMs
		}
	}
	var maxS2RTT float64
	for _, r := range s2 {
		if r.Error == "" && r.IdleRTTMs > maxS2RTT {
			maxS2RTT = r.IdleRTTMs
		}
	}
	if maxS2RTT > 0 {
		return maxS2RTT
	}
	if s1 != nil && s1.IdleRTTMs > 0 {
		return s1.IdleRTTMs
	}
	return 50.0
}

func roundUpMiB(bytes uint64) uint64 {
	if bytes == 0 {
		return mib
	}
	return ((bytes + mib - 1) / mib) * mib
}

// ClassifyRelayGroup diagnoses one or more relay lines in Pure Relay Mode.
// For a single relay, it returns that relay's exact BDP and tier.
// For multiple relays, it uses the peak BDP across relays for buffer sizing
// (clamped to RAM cap) while applying worst-line retrans/jitter guardrails.
func ClassifyRelayGroup(caps HostCapabilities, results []RelayBenchmarkResult) Diagnosis {
	safeCap := caps.MaxSafeBufBytes
	if safeCap == 0 {
		safeCap = 4 * mib
	}
	minBuf := 4 * mib
	if safeCap < minBuf {
		minBuf = safeCap
	}

	var valid []RelayBenchmarkResult
	for _, r := range results {
		if r.Error == "" {
			valid = append(valid, r)
		}
	}
	if len(valid) == 0 {
		return Diagnosis{
			Tier:              Tier1Premium,
			TierLabel:         "Tier 1 (No Valid Relay Benchmarks)",
			Bottlenecks:       []string{"no valid relay benchmark results"},
			EstimatedBDPBytes: 64 * 1024,
			TargetBufBytes:    minBuf,
			TuningPotential:   "low",
			Summary:           fmt.Sprintf("No valid relay benchmarks | Target buf %d MiB (RAM cap %d MiB)", minBuf/mib, safeCap/mib),
		}
	}

	if len(valid) == 1 {
		return classifySingleRelay(caps, valid[0])
	}

	var peakBDP uint64
	var maxRTTMs float64
	var hasCongested, hasTier2Plus, hasTier2 bool
	var bottlenecks []string
	seenHostBottleneck := make(map[string]bool)

	for _, r := range valid {
		d := classifySingleRelay(caps, r)
		if d.EstimatedBDPBytes > peakBDP {
			peakBDP = d.EstimatedBDPBytes
		}
		s1 := relayToStage1Summary(r)
		if rtt := estimatePathRTTMs(s1, nil, r.Telemetry); rtt > maxRTTMs {
			maxRTTMs = rtt
		}

		switch d.Tier {
		case Tier3Congested:
			hasCongested = true
		case Tier2Plus:
			hasTier2Plus = true
		case Tier2HighBDP:
			hasTier2 = true
		}

		for _, b := range d.Bottlenecks {
			if strings.HasPrefix(b, "CC is ") || strings.HasPrefix(b, "qdisc is ") {
				if !seenHostBottleneck[b] {
					seenHostBottleneck[b] = true
					bottlenecks = append(bottlenecks, b)
				}
				continue
			}
			bottlenecks = append(bottlenecks, fmt.Sprintf("[%s] %s", r.Alias, b))
		}
	}

	targetBuf := roundUpMiB(peakBDP * 2)
	if targetBuf < minBuf {
		targetBuf = minBuf
	}
	if targetBuf > safeCap {
		targetBuf = safeCap
	}

	var tier RouteTier
	var label, potential string
	switch {
	case hasCongested:
		tier = Tier3Congested
		label = "Tier 3 (Congested / Lossy Line Guardrail)"
		potential = "limited"
		// Avoid overly aggressive buffers when any line in the group is severely congested/lossy.
		const congestedMaxBuf = 8 * mib
		if targetBuf > congestedMaxBuf {
			targetBuf = congestedMaxBuf
		}
		if targetBuf < minBuf {
			targetBuf = minBuf
		}
		bottlenecks = append(bottlenecks, fmt.Sprintf("worst-line congestion guardrail active (target buf capped at %d MiB)", targetBuf/mib))
	case hasTier2Plus:
		tier = Tier2Plus
		label = "Tier 2+ (High-Potential / Tunable Bottleneck)"
		potential = "high"
	case hasTier2:
		tier = Tier2HighBDP
		label = "Tier 2 (High-BDP Cross-Region)"
		potential = "moderate"
	default:
		tier = Tier1Premium
		label = "Tier 1 (Premium / Well-Optimized)"
		potential = "low"
	}

	summary := fmt.Sprintf("%s | %d relays | Peak BDP ~%.2f MiB (max RTT %.0fms) | Target buf %d MiB (RAM cap %d MiB) | Potential: %s",
		label, len(valid), float64(peakBDP)/float64(mib), maxRTTMs, targetBuf/mib, safeCap/mib, potential)

	return Diagnosis{
		Tier:              tier,
		TierLabel:         label,
		Bottlenecks:       bottlenecks,
		EstimatedBDPBytes: peakBDP,
		TargetBufBytes:    targetBuf,
		TuningPotential:   potential,
		Summary:           summary,
	}
}

func classifySingleRelay(caps HostCapabilities, r RelayBenchmarkResult) Diagnosis {
	return ClassifyRoute(caps, relayToStage1Summary(r), nil, r.Telemetry)
}

func relayToStage1Summary(r RelayBenchmarkResult) *Stage1Summary {
	return &Stage1Summary{
		Provider:      r.Alias,
		SingleDownBps: r.SingleDownBps,
		MultiDownBps:  r.MultiDownBps,
		UploadBps:     r.UploadBps,
		IdleRTTMs:     r.IdleRTTMs,
		LoadRTTMs:     r.LoadRTTMs,
	}
}

func relayGoodputBps(r RelayBenchmarkResult) float64 {
	switch {
	case r.SingleDownBps > 0 && r.MultiDownBps > 0:
		return 0.4*r.SingleDownBps + 0.6*r.MultiDownBps
	case r.MultiDownBps > 0:
		return r.MultiDownBps
	case r.SingleDownBps > 0:
		return r.SingleDownBps
	default:
		return 0
	}
}

func relayResultToStage3Metrics(r RelayBenchmarkResult) *Stage3Metrics {
	gp := relayGoodputBps(r)
	if r.Telemetry != nil {
		cp := *r.Telemetry
		if gp > 0 {
			cp.AvgDownBps = gp
		}
		if cp.PeakDownBps <= 0 {
			cp.PeakDownBps = math.Max(r.MultiDownBps, r.SingleDownBps)
		}
		if cp.AvgUpBps <= 0 && r.UploadBps > 0 {
			cp.AvgUpBps = r.UploadBps
		}
		if cp.MinRTTMs <= 0 && r.IdleRTTMs > 0 {
			cp.MinRTTMs = r.IdleRTTMs
		}
		if cp.P95RTTMs <= 0 && r.LoadRTTMs > 0 {
			cp.P95RTTMs = r.LoadRTTMs
		}
		return &cp
	}
	if gp <= 0 && r.UploadBps <= 0 {
		return nil
	}
	return &Stage3Metrics{
		Transport:   r.Transport,
		AvgDownBps:  gp,
		PeakDownBps: math.Max(r.MultiDownBps, r.SingleDownBps),
		AvgUpBps:    r.UploadBps,
		MinRTTMs:    r.IdleRTTMs,
		P95RTTMs:    r.LoadRTTMs,
	}
}

// ScoreRelayGroup scores a candidate run across one or more relays against
// their corresponding baseline benchmarks and checks per-relay guardrails.
func ScoreRelayGroup(baseline, candidate []RelayBenchmarkResult, diag Diagnosis) MultiRelayScoreResult {
	baseByAlias := make(map[string]RelayBenchmarkResult, len(baseline))
	for _, b := range baseline {
		if b.Error == "" {
			baseByAlias[b.Alias] = b
		}
	}

	perRelay := make([]RelayScoreEntry, 0, len(candidate))
	var anyBroken bool
	var sumTotal, sumTP, sumRetrans, sumBloat, sumSndbuf, sumGain float64
	var notes []string

	for _, c := range candidate {
		if c.Error != "" {
			anyBroken = true
			sr := ScoreResult{
				GuardrailViolated: true,
				Notes:             []string{"benchmark error: " + c.Error},
			}
			perRelay = append(perRelay, RelayScoreEntry{Alias: c.Alias, Score: sr})
			notes = append(notes, fmt.Sprintf("[%s] benchmark error: %s", c.Alias, c.Error))
			continue
		}

		var baseM *Stage3Metrics
		if b, ok := baseByAlias[c.Alias]; ok {
			baseM = relayResultToStage3Metrics(b)
		}
		candM := relayResultToStage3Metrics(c)
		sr := ScoreMetrics(baseM, candM, diag)
		if sr.GuardrailViolated {
			anyBroken = true
		}
		for _, n := range sr.Notes {
			notes = append(notes, fmt.Sprintf("[%s] %s", c.Alias, n))
		}
		perRelay = append(perRelay, RelayScoreEntry{Alias: c.Alias, Score: sr})

		sumTotal += sr.TotalScore
		sumTP += sr.ThroughputScore
		sumRetrans += sr.RetransPenalty
		sumBloat += sr.BloatPenalty
		sumSndbuf += sr.SndbufPenalty
		sumGain += sr.ThroughputGainPct
	}

	if len(perRelay) == 0 {
		return MultiRelayScoreResult{
			Aggregate: ScoreResult{
				GuardrailViolated: true,
				Notes:             []string{"no relay results to score"},
			},
			AnyGuardrailBroken: true,
		}
	}

	n := float64(len(perRelay))
	agg := ScoreResult{
		TotalScore:        math.Round((sumTotal/n)*100) / 100,
		ThroughputScore:   math.Round((sumTP/n)*100) / 100,
		RetransPenalty:    math.Round((sumRetrans/n)*100) / 100,
		BloatPenalty:      math.Round((sumBloat/n)*100) / 100,
		SndbufPenalty:     math.Round((sumSndbuf/n)*100) / 100,
		ThroughputGainPct: math.Round((sumGain/n)*100) / 100,
		GuardrailViolated: anyBroken,
		Notes:             notes,
	}

	return MultiRelayScoreResult{
		Aggregate:          agg,
		PerRelay:           perRelay,
		AnyGuardrailBroken: anyBroken,
	}
}
