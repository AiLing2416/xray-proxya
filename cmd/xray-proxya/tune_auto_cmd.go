package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/relayspeed"
	"xray-proxya/internal/sharelink"
	"xray-proxya/internal/tune"
	"xray-proxya/internal/ui"
	"xray-proxya/pkg/utils"

	"github.com/spf13/cobra"
)

var (
	tuneAutoRelays      []string
	tuneAutoProvider    string
	tuneAutoBenchAll    bool
	tuneAutoRegions     []string
	tuneAutoOoklaSearch []string
	tuneAutoPorts       []string
	tuneAutoCooldown    time.Duration
	tuneAutoDuration    int
	tuneAutoWaitTimeout time.Duration
	tuneAutoSkipStage1  bool
	tuneAutoSkipStage2  bool
	tuneAutoSkipStage3  bool
	tuneAutoDryRun      bool
	tuneAutoYes         bool
	tuneAutoSaveName    string
	tuneAutoJSON        bool
)

var (
	loadTuneConfigFn   = func() (*config.UserConfig, error) { return config.LoadConfigEx(true) }
	runRelaySpeedFn    = relayspeed.RunSpeed
	runWindowMonitorFn = tune.RunWindowMonitor
	lookupIPAddrFn     = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	applyTuneProfileFn = tune.ApplyProfile
	requireRootFn      = utils.RequireRootOnly
)

var tuneAutoCmd = &cobra.Command{
	Use:     "auto",
	Aliases: []string{"smart", "wizard", "bench"},
	Short:   "Run intelligent route diagnosis, kernel telemetry, and safe runtime tuning",
	Long: `Execute an intelligent kernel tuning workflow tailored to the host role:

  Server Mode (default on server nodes when -r/--relay is omitted):
    Stage 1: Local/nearest speedtest (machine exit ceiling via relayspeed)
    Stage 2: Cross-region international speedtest (curated Looking Glass + Ookla search)
    Stage 3: User-confirmed passive Linux kernel telemetry (INET_DIAG / TCP_INFO + UDP/NIC)
             on Xray port(s) with automatic idle-cooldown stop.

  Pure Relay / Gateway Mode (triggered by -r/--relay or automatically on gateway nodes):
    Skips all direct Stage 1/2 speedtests and benchmarks selected relay line(s) directly
    via relayspeed (1-stream + 4-stream) while collecting outbound TCP_INFO (RemoteIP:Port)
    or UDP/NIC telemetry, computing single/multi-relay joint diagnosis, candidate tuning,
    automatic before/after comparison (or --bench-all candidate sweep), and safe rollback.`,
	Args: cobra.NoArgs,
	RunE: runTuneAuto,
}

func init() {
	f := tuneAutoCmd.Flags()
	f.StringSliceVarP(&tuneAutoRelays, "relay", "r", nil, "Pure relay line-tuning mode: relay alias(es), comma-separated or 'all' (skips direct Stage 1/2)")
	f.StringVar(&tuneAutoProvider, "provider", "cloudflare", "Speedtest provider for relay tuning mode (cloudflare, fast, mlab, ookla)")
	f.BoolVar(&tuneAutoBenchAll, "bench-all", false, "Relay mode: automatically benchmark all generated candidates and apply the highest-scoring one")
	f.StringSliceVar(&tuneAutoRegions, "region", nil, "Stage 2 international regions (us-west, us-east, eu, ap-jp, ap-sg, or auto)")
	f.StringSliceVar(&tuneAutoOoklaSearch, "ookla-search", nil, "Stage 2 Ookla city search terms (e.g. 'Los Angeles,Frankfurt')")
	f.StringSliceVarP(&tuneAutoPorts, "port", "p", nil, "Override Xray TCP port(s) for Stage 3 passive monitoring (UDP/NIC fallback stays enabled)")
	f.DurationVar(&tuneAutoCooldown, "cooldown", 4*time.Second, "Stage 3 idle cooldown before automatically stopping monitor")
	f.IntVar(&tuneAutoDuration, "duration", 6, "Per-test duration in seconds (Stage 1/2 in server mode; per-pass 1t/4t in relay mode)")
	f.DurationVar(&tuneAutoWaitTimeout, "wait-timeout", 120*time.Second, "Stage 3 maximum wait for initial proxy traffic")
	f.BoolVar(&tuneAutoSkipStage1, "skip-stage1", false, "Skip Stage 1 local speedtest (server mode)")
	f.BoolVar(&tuneAutoSkipStage2, "skip-stage2", false, "Skip Stage 2 international speedtest (server mode)")
	f.BoolVar(&tuneAutoSkipStage3, "skip-stage3", false, "Skip Stage 3 passive kernel monitoring (server mode)")
	f.BoolVar(&tuneAutoDryRun, "dry-run", false, "Diagnose and preview candidates without modifying any runtime sysctl")
	f.BoolVarP(&tuneAutoYes, "yes", "y", false, "Non-interactively apply the top recommended candidate (ignored with --dry-run)")
	f.StringVar(&tuneAutoSaveName, "save", "", "Save the applied/selected candidate as a custom profile name")
	f.BoolVar(&tuneAutoJSON, "json", false, "Output structured JSON report (implies non-interactive diagnosis)")

	_ = tuneAutoCmd.RegisterFlagCompletionFunc("relay", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		aliases := getRelayAliases()
		out := make([]string, 0, len(aliases)+1)
		out = append(out, aliases...)
		out = append(out, "all")
		return out, cobra.ShellCompDirectiveNoFileComp
	})
	_ = tuneAutoCmd.RegisterFlagCompletionFunc("provider", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return relayspeed.SupportedProviders(), cobra.ShellCompDirectiveNoFileComp
	})
	_ = tuneAutoCmd.RegisterFlagCompletionFunc("region", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		regs := relayspeed.SupportedIntlRegions()
		out := make([]string, 0, len(regs)+1)
		out = append(out, regs...)
		out = append(out, "auto")
		return out, cobra.ShellCompDirectiveNoFileComp
	})
}

type relayBenchCandidateReport struct {
	Candidate tune.TuneCandidate          `json:"candidate"`
	Results   []tune.RelayBenchmarkResult `json:"results"`
	Score     tune.MultiRelayScoreResult  `json:"score"`
}

type tuneAutoReport struct {
	Mode             string                      `json:"mode,omitempty"`
	Provider         string                      `json:"provider,omitempty"`
	HostCapabilities tune.HostCapabilities       `json:"host_capabilities"`
	Stage1           *tune.Stage1Summary         `json:"stage1,omitempty"`
	Stage2           []tune.Stage2RegionSummary  `json:"stage2,omitempty"`
	Stage3Baseline   *tune.MonitorSummary        `json:"stage3_baseline,omitempty"`
	RelaysBaseline   []tune.RelayBenchmarkResult `json:"relays_baseline,omitempty"`
	Diagnosis        tune.Diagnosis              `json:"diagnosis"`
	Candidates       []tune.TuneCandidate        `json:"candidates"`
	BenchResults     []relayBenchCandidateReport `json:"bench_results,omitempty"`
	AppliedCandidate string                      `json:"applied_candidate,omitempty"`
	SavedProfile     string                      `json:"saved_profile,omitempty"`
	Stage3After      *tune.MonitorSummary        `json:"stage3_after,omitempty"`
	Score            *tune.ScoreResult           `json:"score,omitempty"`
	RelaysAfter      []tune.RelayBenchmarkResult `json:"relays_after,omitempty"`
	MultiScore       *tune.MultiRelayScoreResult `json:"multi_score,omitempty"`
}

func runTuneAuto(cmd *cobra.Command, args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	out := cmd.OutOrStdout()
	in := cmd.InOrStdin()
	reader := bufio.NewReader(in)
	colorEnabled := ui.IsColorEnabled() && !tuneAutoJSON
	isTTY := ui.IsTerminal(os.Stdout.Fd()) && !tuneAutoJSON

	dur := tuneAutoDuration
	if dur < 2 {
		dur = 2
	}

	caps := tune.DetectHostCapabilities()

	// Dispatch to Pure Relay / Gateway Mode when -r/--relay is given or host role is gateway.
	cfg, _ := loadTuneConfigFn()
	if isPureRelayMode(cfg, tuneAutoRelays) {
		return runTuneAutoRelayMode(ctx, cfg, dur, caps, reader, out, colorEnabled)
	}

	report := tuneAutoReport{
		Mode:             "server",
		HostCapabilities: caps,
	}

	if !tuneAutoJSON {
		fmt.Fprintln(out)
		fmt.Fprintln(out, renderHostCapsBanner(caps, colorEnabled))
	}

	// ── Stage 1: Local / Nearest Machine Exit Ceiling ───────────────────────
	var localCC string
	if !tuneAutoSkipStage1 {
		if !tuneAutoJSON {
			fmt.Fprintf(out, "\n%s\n", ui.Cyan("▶ Stage 1/3: Measuring local exit ceiling (nearest Ookla server)...", colorEnabled))
		}
		s1, cc, err := runStage1Local(ctx, dur, out, !tuneAutoJSON)
		if err != nil {
			if !tuneAutoJSON {
				fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Stage 1 incomplete: %v", err)))
			}
		} else {
			report.Stage1 = s1
			localCC = cc
		}
	}

	// ── Stage 2: Cross-Region International Speedtest ───────────────────────
	if !tuneAutoSkipStage2 {
		if !tuneAutoJSON {
			fmt.Fprintf(out, "\n%s\n", ui.Cyan("▶ Stage 2/3: Measuring international cross-region connectivity...", colorEnabled))
		}
		s2, err := runStage2Intl(ctx, dur, localCC, tuneAutoRegions, tuneAutoOoklaSearch, out, !tuneAutoJSON)
		if err != nil {
			if !tuneAutoJSON {
				fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Stage 2 incomplete: %v", err)))
			}
		} else {
			report.Stage2 = s2
		}
	}

	// ── Stage 1 & 2 Unicode Summary Table ───────────────────────────────────
	if !tuneAutoJSON && (report.Stage1 != nil || len(report.Stage2) > 0) {
		fmt.Fprintln(out)
		fmt.Fprint(out, renderStage12Table(report.Stage1, report.Stage2, colorEnabled))
		fmt.Fprintln(out)
	}

	// ── Stage 3: User-Confirmed Passive Kernel Monitoring ───────────────────
	var tcpPorts, udpPorts []uint16
	if !tuneAutoSkipStage3 {
		var err error
		tcpPorts, udpPorts, err = resolveMonitorPorts(tuneAutoPorts)
		if err != nil {
			return err
		}

		runS3 := true
		if !tuneAutoJSON {
			fmt.Fprintf(out, "\n%s\n", ui.Cyan("▶ Stage 3/3: Passive Linux Kernel Telemetry (INET_DIAG / TCP_INFO + UDP/NIC)", colorEnabled))
			portDesc := formatMonitorPorts(tcpPorts, udpPorts)
			fmt.Fprintln(out, ui.Callout(
				"Stage 3 Ready — Run a Speedtest Through Your Proxy",
				fmt.Sprintf("Monitored Xray port(s): %s", portDesc),
				fmt.Sprintf("Auto-stop cooldown: %s of idle traffic after active ramp-up", tuneAutoCooldown),
				"After pressing Enter, run any speedtest (fast.com / speedtest.net / cloudflare)",
				"via your proxy client. Monitoring stops automatically once traffic finishes.",
			))
			fmt.Fprint(out, "\nPress Enter to start passive monitoring (or type 'skip' to continue without Stage 3): ")
			line, readErr := reader.ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return readErr
			}
			ans := strings.ToLower(strings.TrimSpace(line))
			if ans == "skip" || ans == "s" || ans == "n" || ans == "no" || (errors.Is(readErr, io.EOF) && ans == "") {
				runS3 = false
				fmt.Fprintln(out, ui.Notice("Stage 3 skipped."))
			}
		}

		if runS3 {
			summary, err := executeStage3Monitor(ctx, tcpPorts, udpPorts, tuneAutoCooldown, tuneAutoWaitTimeout, out, isTTY, !tuneAutoJSON)
			if err != nil {
				if !tuneAutoJSON {
					fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Stage 3 monitor failed: %v", err)))
				}
			} else if summary != nil {
				report.Stage3Baseline = summary
				if !tuneAutoJSON {
					fmt.Fprintln(out)
					fmt.Fprint(out, renderStage3Table("Stage 3 Passive Telemetry (Baseline)", summary, colorEnabled))
					fmt.Fprintln(out)
				}
			}
		}
	}

	// ── Intelligent Classification & Candidate Generation ───────────────────
	baselineS3 := monitorSummaryToStage3Metrics(report.Stage3Baseline)
	currentSysctl := readCurrentTuneSysctlMap()
	diag := tune.ClassifyRoute(caps, report.Stage1, report.Stage2, baselineS3)
	candidates := tune.GenerateCandidates(caps, diag, currentSysctl)
	report.Diagnosis = diag
	report.Candidates = candidates

	if !tuneAutoJSON {
		fmt.Fprintln(out)
		fmt.Fprint(out, renderDiagnosisTable(diag, caps, colorEnabled))
		fmt.Fprintln(out)
		fmt.Fprint(out, renderCandidatesTable(candidates, currentSysctl, colorEnabled))
		fmt.Fprintln(out)
	}

	// ── Dry-run or JSON exit ────────────────────────────────────────────────
	if tuneAutoDryRun || tuneAutoJSON {
		if tuneAutoDryRun && !tuneAutoJSON {
			fmt.Fprintln(out, ui.Notice("Dry-run mode: no runtime sysctl values were modified."))
		}
		if tuneAutoJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(report)
		}
		return nil
	}

	if len(candidates) == 0 {
		fmt.Fprintln(out, ui.Warning("No tuning candidates generated for this host."))
		return nil
	}

	// ── Non-interactive --yes apply ─────────────────────────────────────────
	if tuneAutoYes {
		if err := requireRootFn("tune auto"); err != nil {
			return err
		}
		chosen := candidates[0]
		if err := applyCandidateWithReport(chosen, out, colorEnabled); err != nil {
			return err
		}
		report.AppliedCandidate = chosen.ID
		if tuneAutoSaveName != "" {
			if err := saveCandidateProfile(tuneAutoSaveName, chosen, diag); err != nil {
				return err
			}
			report.SavedProfile = tuneAutoSaveName
			fmt.Fprintln(out, ui.Success(fmt.Sprintf("Saved custom profile '%s'. Use `xray-proxya tune use %s` or `tune rollback` anytime.", tuneAutoSaveName, tuneAutoSaveName)))
		}
		return nil
	}

	// ── Interactive Apply / Re-Test Comparison / Save / Rollback Loop ───────
	return runInteractiveTuneLoop(ctx, reader, out, colorEnabled, isTTY, diag, candidates, baselineS3, tcpPorts, udpPorts)
}

func runStage1Local(ctx context.Context, dur int, out io.Writer, verbose bool) (*tune.Stage1Summary, string, error) {
	ooklaProv := relayspeed.NewOoklaProvider(relayspeed.OoklaOptions{})
	var prov relayspeed.Provider = ooklaProv

	if verbose {
		fmt.Fprintf(out, "  • Local single-stream download (%ds)...\n", dur)
	}
	singleRes, err := relayspeed.RunDirectSpeed(ctx, prov, "local-1t", relayspeed.Options{
		Direction:       relayspeed.DirectionDownload,
		DurationSeconds: dur,
		Threads:         1,
	}, nil)
	if err != nil || (singleRes != nil && singleRes.Error != "" && singleRes.Download == nil) {
		if verbose {
			fmt.Fprintf(out, "  • Nearest Ookla unavailable; falling back to Cloudflare edge (%ds)...\n", dur)
		}
		prov = &relayspeed.CloudflareProvider{}
		singleRes, err = relayspeed.RunDirectSpeed(ctx, prov, "local-cf-1t", relayspeed.Options{
			Direction:       relayspeed.DirectionDownload,
			DurationSeconds: dur,
			Threads:         1,
		}, nil)
		if err != nil {
			return nil, "", err
		}
		if singleRes.Error != "" && singleRes.Download == nil {
			return nil, "", errors.New(singleRes.Error)
		}
	}

	if verbose {
		fmt.Fprintf(out, "  • Local multi-stream (4 threads) download + upload (%ds)...\n", dur)
	}
	multiRes, err := relayspeed.RunDirectSpeed(ctx, prov, "local-4t", relayspeed.Options{
		Direction:       relayspeed.DirectionBoth,
		DurationSeconds: dur,
		Threads:         4,
	}, nil)
	if err != nil {
		// Fall back to single-stream data if multi-stream failed
		multiRes = singleRes
	}

	summary := &tune.Stage1Summary{
		Provider: prov.DisplayName(),
	}
	if singleRes.Download != nil {
		summary.SingleDownBps = singleRes.Download.AvgSpeedBps
		summary.IdleRTTMs = float64(singleRes.Download.IdleLatencyAvg) / float64(time.Millisecond)
		summary.LoadRTTMs = float64(singleRes.Download.LoadLatencyAvg) / float64(time.Millisecond)
	}
	if multiRes != nil && multiRes.Download != nil {
		summary.MultiDownBps = multiRes.Download.AvgSpeedBps
		if summary.IdleRTTMs == 0 {
			summary.IdleRTTMs = float64(multiRes.Download.IdleLatencyAvg) / float64(time.Millisecond)
		}
		if multiRes.Download.LoadLatencyAvg > 0 {
			summary.LoadRTTMs = float64(multiRes.Download.LoadLatencyAvg) / float64(time.Millisecond)
		}
	}
	if multiRes != nil && multiRes.Upload != nil {
		summary.UploadBps = multiRes.Upload.AvgSpeedBps
	}
	if summary.MultiDownBps == 0 {
		summary.MultiDownBps = summary.SingleDownBps
	}

	var cc string
	if prov == ooklaProv {
		if info := ooklaProv.SelectedServer(); info != nil {
			cc = strings.ToUpper(strings.TrimSpace(info.CC))
			summary.CountryCode = cc
		}
	}
	return summary, cc, nil
}

func runStage2Intl(
	ctx context.Context,
	dur int,
	localCC string,
	regionArgs []string,
	ooklaSearches []string,
	out io.Writer,
	verbose bool,
) ([]tune.Stage2RegionSummary, error) {
	client := relayspeed.NewDirectHTTPClient()
	defer client.CloseIdleConnections()

	type targetSpec struct {
		region      string
		ooklaSearch string
	}
	var specs []targetSpec

	if len(ooklaSearches) > 0 {
		for _, raw := range ooklaSearches {
			for _, part := range strings.Split(raw, ",") {
				city := strings.TrimSpace(part)
				if city != "" {
					specs = append(specs, targetSpec{region: "ookla:" + city, ooklaSearch: city})
				}
			}
		}
	} else {
		regions, err := parseRegionList(regionArgs, localCC)
		if err != nil {
			return nil, err
		}
		for _, r := range regions {
			specs = append(specs, targetSpec{region: r})
		}
	}

	results := make([]tune.Stage2RegionSummary, 0, len(specs))
	for _, spec := range specs {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}

		var (
			prov     relayspeed.Provider
			endpoint string
			err      error
		)
		if spec.ooklaSearch != "" {
			prov = relayspeed.NewOoklaProvider(relayspeed.OoklaOptions{Search: spec.ooklaSearch})
			endpoint = fmt.Sprintf("Ookla (%s)", spec.ooklaSearch)
		} else {
			var ep *relayspeed.IntlEndpoint
			prov, ep, err = relayspeed.NewIntlProvider(ctx, client, spec.region)
			if err != nil {
				results = append(results, tune.Stage2RegionSummary{
					Region: spec.region,
					Error:  err.Error(),
				})
				continue
			}
			if ep != nil {
				endpoint = fmt.Sprintf("%s %s", ep.Provider, ep.City)
			} else {
				endpoint = prov.DisplayName()
			}
		}

		if verbose {
			fmt.Fprintf(out, "  • [%s] %s — single-stream & 4-stream (%ds each)...\n", spec.region, endpoint, dur)
		}

		res1, err1 := relayspeed.RunDirectSpeed(ctx, prov, spec.region+"-1t", relayspeed.Options{
			Direction:       relayspeed.DirectionDownload,
			DurationSeconds: dur,
			Threads:         1,
		}, nil)
		res4, err4 := relayspeed.RunDirectSpeed(ctx, prov, spec.region+"-4t", relayspeed.Options{
			Direction:       relayspeed.DirectionDownload,
			DurationSeconds: dur,
			Threads:         4,
		}, nil)

		if spec.ooklaSearch != "" {
			endpoint = prov.DisplayName()
		}

		item := tune.Stage2RegionSummary{
			Region:   spec.region,
			Endpoint: endpoint,
		}
		if err1 != nil && err4 != nil {
			item.Error = err1.Error()
			results = append(results, item)
			continue
		}
		if res1 != nil && res1.Download != nil {
			item.SingleDownBps = res1.Download.AvgSpeedBps
			item.IdleRTTMs = float64(res1.Download.IdleLatencyAvg) / float64(time.Millisecond)
			item.LoadRTTMs = float64(res1.Download.LoadLatencyAvg) / float64(time.Millisecond)
		} else if res1 != nil && res1.Error != "" && (res4 == nil || res4.Download == nil) {
			item.Error = res1.Error
		}
		if res4 != nil && res4.Download != nil {
			item.MultiDownBps = res4.Download.AvgSpeedBps
			if item.IdleRTTMs == 0 {
				item.IdleRTTMs = float64(res4.Download.IdleLatencyAvg) / float64(time.Millisecond)
			}
			if res4.Download.LoadLatencyAvg > 0 {
				item.LoadRTTMs = float64(res4.Download.LoadLatencyAvg) / float64(time.Millisecond)
			}
		}
		if item.MultiDownBps == 0 {
			item.MultiDownBps = item.SingleDownBps
		}
		results = append(results, item)
	}

	return results, nil
}

func executeStage3Monitor(
	ctx context.Context,
	tcpPorts []uint16,
	udpPorts []uint16,
	cooldown time.Duration,
	waitTimeout time.Duration,
	out io.Writer,
	isTTY bool,
	verbose bool,
) (*tune.MonitorSummary, error) {
	cfg := tune.MonitorConfig{
		Ports:             tcpPorts,
		UDPPorts:          udpPorts,
		SampleInterval:    time.Second,
		CooldownDuration:  cooldown,
		WaitTimeout:       waitTimeout,
		MaxActiveDuration: 120 * time.Second,
	}

	portDesc := formatMonitorPorts(tcpPorts, udpPorts)
	var lastPrintedLine bool
	onTick := func(tick tune.MonitorTick) {
		if !verbose {
			return
		}
		line := formatStage3TickLine(tick, portDesc)
		if line == "" {
			return
		}
		if isTTY {
			fmt.Fprintf(out, "\r\033[K%s", line)
			lastPrintedLine = true
		} else {
			fmt.Fprintln(out, line)
		}
	}

	summary, err := tune.RunPassiveMonitor(ctx, cfg, onTick)
	if isTTY && lastPrintedLine {
		fmt.Fprintln(out)
	}
	return summary, err
}

func formatStage3TickLine(tick tune.MonitorTick, portDesc string) string {
	switch tick.State {
	case tune.MonitorStateWaiting:
		return fmt.Sprintf("  ⏳ Waiting for proxy traffic on %s... (%ds elapsed, %d TCP sock)",
			portDesc, int(tick.Elapsed.Seconds()), tick.ActiveSockets)
	case tune.MonitorStateActive:
		trLabel := formatTransportLabel(tick.Transport)
		if trLabel == "-" {
			trLabel = "TCP"
		}
		if tick.Transport == "udp/nic" {
			return fmt.Sprintf("  📡 Active [%s]: ↓ %s | ↑ %s | UDP %d pkt/s (NIC telemetry)",
				trLabel, formatMbps(tick.DownBps), formatMbps(tick.UpBps), tick.UDPPackets)
		}
		return fmt.Sprintf("  📡 Active [%s | %d sock]: ↓ %s | ↑ %s | RTT %.1fms | Retrans %.2f%% | SndBufLim %.1f%%",
			trLabel, tick.ActiveSockets, formatMbps(tick.DownBps), formatMbps(tick.UpBps),
			tick.AvgRTTMs, tick.RetransRatePct, tick.SndbufLimitedPct)
	case tune.MonitorStateCooldown:
		if trLabel := formatTransportLabel(tick.Transport); trLabel != "-" {
			return fmt.Sprintf("  ⏸  Traffic idle [%s] — stopping in %ds... (↓ %s | ↑ %s)",
				trLabel, int(math.Ceil(tick.CooldownRem.Seconds())), formatMbps(tick.DownBps), formatMbps(tick.UpBps))
		}
		return fmt.Sprintf("  ⏸  Traffic idle — stopping in %ds... (↓ %s | ↑ %s)",
			int(math.Ceil(tick.CooldownRem.Seconds())), formatMbps(tick.DownBps), formatMbps(tick.UpBps))
	default:
		return ""
	}
}

func runInteractiveTuneLoop(
	ctx context.Context,
	reader *bufio.Reader,
	out io.Writer,
	colorEnabled bool,
	isTTY bool,
	diag tune.Diagnosis,
	candidates []tune.TuneCandidate,
	baselineS3 *tune.Stage3Metrics,
	tcpPorts []uint16,
	udpPorts []uint16,
) error {
	var appliedCandidate *tune.TuneCandidate
	var appliedOnce bool

	for {
		fmt.Fprintf(out, "Select candidate to apply [1-%d], 'r' to rollback, 's' to save current, or 'q' to finish [1]: ", len(candidates))
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		choice := strings.ToLower(strings.TrimSpace(line))
		if errors.Is(err, io.EOF) && choice == "" {
			return nil
		}
		if choice == "" {
			if appliedCandidate != nil {
				choice = "q"
			} else {
				choice = "1"
			}
		}

		switch choice {
		case "q", "quit", "exit":
			return nil
		case "r", "rollback":
			if err := utils.RequireRootOnly("tune rollback"); err != nil {
				fmt.Fprintln(out, ui.Error(err.Error()))
				continue
			}
			state, loadErr := tune.LoadRuntimeState()
			if loadErr != nil {
				fmt.Fprintln(out, ui.Warning("No runtime tune state found to rollback."))
				continue
			}
			_, rbErr := tune.RollbackRuntimeState(state)
			if rbErr != nil {
				fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Rollback completed with warnings: %v", rbErr)))
			} else {
				fmt.Fprintln(out, ui.Success("Rolled back runtime sysctl settings to original pre-tune baseline."))
			}
			appliedCandidate = nil
			appliedOnce = false
			continue
		case "s", "save":
			if appliedCandidate == nil {
				fmt.Fprintln(out, ui.Warning("Apply a candidate first before saving."))
				continue
			}
			if err := promptAndSaveCustomProfile(reader, out, *appliedCandidate, diag); err != nil {
				fmt.Fprintln(out, ui.Error(err.Error()))
			}
			continue
		}

		idx, convErr := strconv.Atoi(choice)
		if convErr != nil || idx < 1 || idx > len(candidates) {
			fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Invalid selection %q. Enter 1-%d, 'r', 's', or 'q'.", choice, len(candidates))))
			continue
		}

		if err := utils.RequireRootOnly("tune auto"); err != nil {
			fmt.Fprintln(out, ui.Error(err.Error()))
			return nil
		}

		chosen := candidates[idx-1]
		if err := applyCandidateWithReport(chosen, out, colorEnabled); err != nil {
			fmt.Fprintln(out, ui.Error(fmt.Sprintf("Failed to apply candidate %s: %v", chosen.ID, err)))
			continue
		}
		appliedCandidate = &chosen
		appliedOnce = true

		// Offer Stage 3 re-test comparison when we have a baseline (or ports)
		if !tuneAutoSkipStage3 {
			fmt.Fprint(out, "\nRe-run Stage 3 passive speedtest to verify & compare before/after? [Y/n]: ")
			reLine, reErr := reader.ReadString('\n')
			if reErr != nil && !errors.Is(reErr, io.EOF) {
				return reErr
			}
			reAns := strings.ToLower(strings.TrimSpace(reLine))
			if reAns == "" || reAns == "y" || reAns == "yes" {
				if len(tcpPorts) == 0 && len(udpPorts) == 0 {
					tcpPorts, udpPorts, _ = resolveMonitorPorts(tuneAutoPorts)
				}
				fmt.Fprintf(out, "\n%s\n", ui.Cyan("▶ Re-running Stage 3 passive monitoring — start your proxy speedtest now...", colorEnabled))
				afterSum, monErr := executeStage3Monitor(ctx, tcpPorts, udpPorts, tuneAutoCooldown, tuneAutoWaitTimeout, out, isTTY, true)
				if monErr != nil {
					fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Stage 3 re-test failed: %v", monErr)))
				} else if afterSum != nil {
					afterS3 := monitorSummaryToStage3Metrics(afterSum)
					score := tune.ScoreMetrics(baselineS3, afterS3, diag)
					fmt.Fprintln(out)
					fmt.Fprint(out, renderComparisonTable(baselineS3, afterS3, score, chosen.Label, colorEnabled))
					fmt.Fprintln(out)
				}
			}
		}

		if appliedOnce {
			fmt.Fprint(out, "Save this tuning profile persistently for `tune use <name>`? [N/y]: ")
			svLine, svErr := reader.ReadString('\n')
			if svErr != nil && !errors.Is(svErr, io.EOF) {
				return svErr
			}
			svAns := strings.ToLower(strings.TrimSpace(svLine))
			if svAns == "y" || svAns == "yes" {
				if err := promptAndSaveCustomProfile(reader, out, chosen, diag); err != nil {
					fmt.Fprintln(out, ui.Error(err.Error()))
				}
			}
		}
	}
}

func promptAndSaveCustomProfile(reader *bufio.Reader, out io.Writer, cand tune.TuneCandidate, diag tune.Diagnosis) error {
	defaultName := tuneAutoSaveName
	if defaultName == "" {
		defaultName = fmt.Sprintf("auto-%s", cand.ID)
	}
	fmt.Fprintf(out, "Profile name [%s]: ", defaultName)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	name := strings.TrimSpace(line)
	if name == "" {
		name = defaultName
	}
	if err := saveCandidateProfile(name, cand, diag); err != nil {
		return err
	}
	fmt.Fprintln(out, ui.Success(fmt.Sprintf("Saved custom profile '%s' (%d settings). Apply anytime via `xray-proxya tune use %s`.", name, len(cand.Settings), name)))
	return nil
}

func saveCandidateProfile(name string, cand tune.TuneCandidate, diag tune.Diagnosis) error {
	desc := fmt.Sprintf("%s (%s, BDP %s)", cand.Label, diag.TierLabel, formatBytesCompact(diag.EstimatedBDPBytes))
	return tune.SaveCustomProfile(tune.Profile{
		Name:        name,
		Description: desc,
		Settings:    cand.Settings,
		Custom:      true,
	})
}

func applyCandidateWithReport(cand tune.TuneCandidate, out io.Writer, colorEnabled bool) error {
	prof := tune.Profile{
		Name:        "auto-" + cand.ID,
		Description: cand.Label,
		Settings:    cand.Settings,
	}
	state, applyErr := applyTuneProfileFn(prof)

	fmt.Fprintf(out, "\nApplied candidate: %s (%s)\n\n", cand.ID, cand.Label)
	t := ui.NewTable("KEY", "STATUS", "OLD", "NEW")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignment(1, ui.AlignCenter)
	for _, entry := range state.Entries {
		oldVal := entry.OldValue
		if oldVal == "" {
			oldVal = ui.Gray("-", colorEnabled)
		}
		newVal := entry.NewValue
		if newVal == "" {
			newVal = ui.Gray("-", colorEnabled)
		}
		if entry.Error != "" {
			newVal = ui.Red(entry.Error, colorEnabled)
		}
		t.AddRow(entry.Key, formatTuneStatus(entry.Status, colorEnabled), oldVal, newVal)
	}
	fmt.Fprint(out, t.Render())
	fmt.Fprintln(out)

	appliedCount, okCount, failedCount := countEntryStatuses(state.Entries)
	if applyErr != nil {
		// On container kernels (e.g. tky), net.core.* may be read-only (EROFS/EPERM)
		// while per-netns net.ipv4.tcp_* succeed. Treat partial success as a warning.
		if appliedCount+okCount > 0 {
			fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Partial apply: %d applied, %d unchanged, %d failed/read-only (%v)", appliedCount, okCount, failedCount, applyErr)))
			return nil
		}
		return applyErr
	}
	fmt.Fprintln(out, ui.Success(fmt.Sprintf("Runtime sysctl applied (%d changed, %d already optimal). Original baseline preserved for `tune rollback`.", appliedCount, okCount)))
	return nil
}

func countEntryStatuses(entries []tune.RuntimeEntry) (applied, ok, failed int) {
	for _, e := range entries {
		switch e.Status {
		case "applied":
			applied++
		case "ok":
			ok++
		case "failed":
			failed++
		}
	}
	return applied, ok, failed
}

// discoverXrayPorts returns active external Xray TCP and UDP listening ports
// from UserConfig.Presets, explicitly excluding loopback/helper ports (api,
// test-socks, sub, guest-sub, skin).
func discoverXrayPorts() (tcpPorts []uint16, udpPorts []uint16) {
	cfg, err := config.LoadConfig()
	if err != nil || cfg == nil {
		return nil, nil
	}
	return discoverXrayPortsFromConfig(cfg)
}

// discoverXrayTCPPorts returns active external Xray TCP listening ports.
func discoverXrayTCPPorts() []uint16 {
	tcpPorts, _ := discoverXrayPorts()
	return tcpPorts
}

func discoverXrayTCPPortsFromConfig(cfg *config.UserConfig) []uint16 {
	tcpPorts, _ := discoverXrayPortsFromConfig(cfg)
	return tcpPorts
}

func discoverXrayPortsFromConfig(cfg *config.UserConfig) (tcpPorts []uint16, udpPorts []uint16) {
	if cfg == nil {
		return nil, nil
	}
	excluded := map[int]bool{
		cfg.APIInbound:   true,
		cfg.TestInbound:  true,
		cfg.SubPort:      true,
		cfg.GuestSubPort: true,
		cfg.SkinPort:     true,
	}
	seenTCP := make(map[uint16]bool)
	seenUDP := make(map[uint16]bool)
	for _, m := range cfg.Presets {
		if !m.Enabled || m.Port <= 0 || m.Port > 65535 {
			continue
		}
		if excluded[m.Port] {
			continue
		}
		p := uint16(m.Port)
		switch m.Mode {
		case config.ModeHysteria2:
			if !seenUDP[p] {
				seenUDP[p] = true
				udpPorts = append(udpPorts, p)
			}
		case config.ModeShadowsocks:
			if !seenTCP[p] {
				seenTCP[p] = true
				tcpPorts = append(tcpPorts, p)
			}
			if !seenUDP[p] {
				seenUDP[p] = true
				udpPorts = append(udpPorts, p)
			}
		default:
			if !seenTCP[p] {
				seenTCP[p] = true
				tcpPorts = append(tcpPorts, p)
			}
		}
	}
	sort.Slice(tcpPorts, func(i, j int) bool { return tcpPorts[i] < tcpPorts[j] })
	sort.Slice(udpPorts, func(i, j int) bool { return udpPorts[i] < udpPorts[j] })
	return tcpPorts, udpPorts
}

func resolveMonitorPorts(portArgs []string) ([]uint16, []uint16, error) {
	if len(portArgs) > 0 {
		ports, err := parsePortList(portArgs)
		return ports, nil, err
	}
	tcpPorts, udpPorts := discoverXrayPorts()
	return tcpPorts, udpPorts, nil
}

func parsePortList(args []string) ([]uint16, error) {
	seen := make(map[uint16]bool)
	var ports []uint16
	for _, raw := range args {
		for _, part := range strings.Split(raw, ",") {
			s := strings.TrimSpace(part)
			if s == "" {
				continue
			}
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("invalid port %q: must be between 1 and 65535", s)
			}
			p := uint16(n)
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports, nil
}

func parseRegionList(regionArgs []string, localCC string) ([]string, error) {
	supported := relayspeed.SupportedIntlRegions()
	if len(regionArgs) == 0 {
		return relayspeed.AutoSelectIntlRegions(localCC), nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, raw := range regionArgs {
		for _, part := range strings.Split(raw, ",") {
			r := strings.ToLower(strings.TrimSpace(part))
			if r == "" {
				continue
			}
			if r == "auto" {
				for _, autoR := range relayspeed.AutoSelectIntlRegions(localCC) {
					if !seen[autoR] {
						seen[autoR] = true
						out = append(out, autoR)
					}
				}
				continue
			}
			if !slices.Contains(supported, r) {
				return nil, fmt.Errorf("unknown region %q (supported: %s, auto)", r, strings.Join(supported, ", "))
			}
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	if len(out) == 0 {
		return relayspeed.AutoSelectIntlRegions(localCC), nil
	}
	return out, nil
}

func monitorSummaryToStage3Metrics(s *tune.MonitorSummary) *tune.Stage3Metrics {
	if s == nil {
		return nil
	}
	return &tune.Stage3Metrics{
		Transport:        s.Transport,
		AvgDownBps:       s.AvgDownBps,
		PeakDownBps:      s.PeakDownBps,
		AvgUpBps:         s.AvgUpBps,
		PeakUpBps:        s.PeakUpBps,
		DeliveryRateBps:  s.DeliveryRateBps,
		AvgRTTMs:         s.AvgRTTMs,
		MinRTTMs:         s.MinRTTMs,
		P95RTTMs:         s.P95RTTMs,
		JitterMs:         s.JitterMs,
		RetransRatePct:   s.RetransRatePct,
		SndbufLimitedPct: s.SndbufLimitedPct,
		RwndLimitedPct:   s.RwndLimitedPct,
	}
}

func readCurrentTuneSysctlMap() map[string]string {
	keys := []string{
		"net.core.default_qdisc",
		"net.ipv4.tcp_congestion_control",
		"net.core.rmem_max",
		"net.core.wmem_max",
		"net.ipv4.tcp_rmem",
		"net.ipv4.tcp_wmem",
		"net.ipv4.tcp_notsent_lowat",
		"net.ipv4.tcp_slow_start_after_idle",
		"net.ipv4.tcp_mtu_probing",
		"net.ipv4.tcp_window_scaling",
		"net.ipv4.tcp_sack",
	}
	m := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, err := tune.ReadSysctl(k); err == nil {
			m[k] = v
		}
	}
	return m
}

// ── Unicode Table & Banner Renderers ────────────────────────────────────────

func renderHostCapsBanner(caps tune.HostCapabilities, colorEnabled bool) string {
	ramMiB := caps.TotalRAMBytes / (1024 * 1024)
	capMiB := caps.MaxSafeBufBytes / (1024 * 1024)
	cc := caps.CurrentCC
	if cc == "" {
		cc = "N/A"
	}
	qdisc := caps.CurrentQdisc
	if !caps.SupportsQdiscSysctl {
		qdisc = "unsupported (container)"
	} else if qdisc == "" {
		qdisc = "N/A"
	}
	bbrState := "no"
	if caps.HasBBR {
		bbrState = "yes"
	}
	return ui.Callout(
		"Intelligent Kernel Tune",
		fmt.Sprintf("Kernel: %s  |  CPU: %d vCPU  |  RAM: %d MiB (safe buf cap: %d MiB)", caps.KernelVersion, caps.CPUCores, ramMiB, capMiB),
		fmt.Sprintf("TCP CC: %s (BBR available: %s)  |  Qdisc: %s", cc, bbrState, qdisc),
	)
}

func renderStage12Table(s1 *tune.Stage1Summary, s2 []tune.Stage2RegionSummary, colorEnabled bool) string {
	t := ui.NewTable("STAGE", "TARGET / ENDPOINT", "1-STREAM", "MULTI-STREAM", "IDLE RTT", "LOAD RTT", "BDP EST.")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignLeft, ui.AlignLeft, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight)

	if s1 != nil {
		target := s1.Provider
		if s1.CountryCode != "" {
			target = fmt.Sprintf("%s [%s]", target, s1.CountryCode)
		}
		bdp := estimateBDPBytes(math.Max(s1.SingleDownBps, s1.MultiDownBps), s1.IdleRTTMs)
		t.AddRow(
			ui.Cyan("Stage 1 (Local)", colorEnabled),
			target,
			formatMbps(s1.SingleDownBps),
			formatMbps(s1.MultiDownBps),
			formatMs(s1.IdleRTTMs),
			formatMs(s1.LoadRTTMs),
			formatBytesCompact(bdp),
		)
	}
	for _, r := range s2 {
		if r.Error != "" && r.SingleDownBps == 0 && r.MultiDownBps == 0 {
			t.AddRow(
				fmt.Sprintf("Stage 2 (%s)", r.Region),
				ui.Red(r.Error, colorEnabled),
				"-", "-", "-", "-", "-",
			)
			continue
		}
		bdp := estimateBDPBytes(math.Max(r.SingleDownBps, r.MultiDownBps), r.IdleRTTMs)
		ep := r.Endpoint
		if ep == "" {
			ep = r.Region
		}
		t.AddRow(
			fmt.Sprintf("Stage 2 (%s)", r.Region),
			ep,
			formatMbps(r.SingleDownBps),
			formatMbps(r.MultiDownBps),
			formatMs(r.IdleRTTMs),
			formatMs(r.LoadRTTMs),
			formatBytesCompact(bdp),
		)
	}
	return t.Render()
}

func renderStage3Table(title string, s *tune.MonitorSummary, colorEnabled bool) string {
	t := ui.NewTable(title, "VALUE")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignLeft, ui.AlignRight)

	t.AddRow("Monitored Port(s)", formatMonitorPorts(s.Ports, s.UDPPorts))
	t.AddRow("Active Transport", formatTransportLabel(s.Transport))
	t.AddRow("Active Duration / Peak Sockets", fmt.Sprintf("%s / %d", s.ActiveDuration.Round(100*time.Millisecond), s.PeakSockets))
	t.AddRow("Download (Avg / Peak)", fmt.Sprintf("%s / %s", formatMbps(s.AvgDownBps), formatMbps(s.PeakDownBps)))
	t.AddRow("Upload (Avg / Peak)", fmt.Sprintf("%s / %s", formatMbps(s.AvgUpBps), formatMbps(s.PeakUpBps)))
	if s.UDPPackets > 0 || s.Transport == "udp/nic" {
		t.AddRow("UDP Datagrams", strconv.FormatUint(s.UDPPackets, 10))
	}
	t.AddRow("Kernel Delivery Rate", formatMbps(s.DeliveryRateBps))
	t.AddRow("RTT (Min / Avg / P95)", fmt.Sprintf("%s / %s / %s", formatMs(s.MinRTTMs), formatMs(s.AvgRTTMs), formatMs(s.P95RTTMs)))
	t.AddRow("Jitter (RTTVar)", formatMs(s.JitterMs))
	if s.Transport == "udp/nic" {
		t.AddRow("Retrans Rate (Socket / SNMP)", "-")
		t.AddRow("sndbuf_limited / rwnd_limited", "-")
	} else {
		t.AddRow("Retrans Rate (Socket / SNMP)", fmt.Sprintf("%.2f%% / %.2f%%", s.RetransRatePct, s.SNMPRetransRatePct))
		t.AddRow("sndbuf_limited / rwnd_limited", fmt.Sprintf("%.1f%% / %.1f%%", s.SndbufLimitedPct, s.RwndLimitedPct))
	}
	t.AddRow("Stop Reason", s.StopReason)
	return t.Render()
}

func renderDiagnosisTable(diag tune.Diagnosis, caps tune.HostCapabilities, colorEnabled bool) string {
	t := ui.NewTable("DIAGNOSIS FIELD", "RESULT")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignLeft, ui.AlignLeft)

	tierStr := fmt.Sprintf("%s (%s)", diag.Tier, diag.TierLabel)
	switch diag.Tier {
	case tune.Tier1Premium:
		tierStr = ui.Green(tierStr, colorEnabled)
	case tune.Tier2HighBDP, tune.Tier2Plus:
		tierStr = ui.Cyan(tierStr, colorEnabled)
	case tune.Tier3Congested:
		tierStr = ui.Yellow(tierStr, colorEnabled)
	}

	bottlenecks := "none detected"
	if len(diag.Bottlenecks) > 0 {
		bottlenecks = strings.Join(diag.Bottlenecks, "; ")
	}
	t.AddRow("Route Tier", tierStr)
	t.AddRow("Tuning Potential", strings.ToUpper(diag.TuningPotential))
	t.AddRow("Estimated BDP / Target Buffer", fmt.Sprintf("%s / %s (RAM cap: %s)",
		formatBytesCompact(diag.EstimatedBDPBytes), formatBytesCompact(diag.TargetBufBytes), formatBytesCompact(caps.MaxSafeBufBytes)))
	t.AddRow("Bottlenecks", bottlenecks)
	t.AddRow("Summary", diag.Summary)
	return t.Render()
}

func renderCandidatesTable(candidates []tune.TuneCandidate, currentSysctl map[string]string, colorEnabled bool) string {
	t := ui.NewTable("#", "CANDIDATE", "KEY CHANGES", "RATIONALE")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignCenter, ui.AlignLeft, ui.AlignLeft, ui.AlignLeft)

	for i, c := range candidates {
		changes := summarizeCandidateChanges(c.Settings, currentSysctl)
		name := fmt.Sprintf("%s\n%s", ui.Cyan(c.ID, colorEnabled), c.Label)
		t.AddRow(fmt.Sprintf("%d", i+1), name, changes, c.Rationale)
	}
	return t.Render()
}

func renderComparisonTable(base, after *tune.Stage3Metrics, score tune.ScoreResult, candLabel string, colorEnabled bool) string {
	t := ui.NewTable("METRIC ("+candLabel+")", "BEFORE", "AFTER", "DELTA")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignLeft, ui.AlignRight, ui.AlignRight, ui.AlignRight)

	if base != nil && after != nil {
		t.AddRow("Avg Download", formatMbps(base.AvgDownBps), formatMbps(after.AvgDownBps), formatPctDelta(base.AvgDownBps, after.AvgDownBps, true, colorEnabled))
		t.AddRow("Peak Download", formatMbps(base.PeakDownBps), formatMbps(after.PeakDownBps), formatPctDelta(base.PeakDownBps, after.PeakDownBps, true, colorEnabled))
		t.AddRow("Avg RTT", formatMs(base.AvgRTTMs), formatMs(after.AvgRTTMs), formatAbsDeltaMs(base.AvgRTTMs, after.AvgRTTMs))
		t.AddRow("P95 RTT", formatMs(base.P95RTTMs), formatMs(after.P95RTTMs), formatAbsDeltaMs(base.P95RTTMs, after.P95RTTMs))
		t.AddRow("Retrans Rate", fmt.Sprintf("%.2f%%", base.RetransRatePct), fmt.Sprintf("%.2f%%", after.RetransRatePct), fmt.Sprintf("%+.2f%%", after.RetransRatePct-base.RetransRatePct))
		t.AddRow("sndbuf_limited", fmt.Sprintf("%.1f%%", base.SndbufLimitedPct), fmt.Sprintf("%.1f%%", after.SndbufLimitedPct), fmt.Sprintf("%+.1f%%", after.SndbufLimitedPct-base.SndbufLimitedPct))
	} else if after != nil {
		t.AddRow("Avg Download", "-", formatMbps(after.AvgDownBps), "-")
		t.AddRow("Peak Download", "-", formatMbps(after.PeakDownBps), "-")
		t.AddRow("Avg RTT", "-", formatMs(after.AvgRTTMs), "-")
		t.AddRow("Retrans Rate", "-", fmt.Sprintf("%.2f%%", after.RetransRatePct), "-")
		t.AddRow("sndbuf_limited", "-", fmt.Sprintf("%.1f%%", after.SndbufLimitedPct), "-")
	}

	guardStr := ui.Green("PASS", colorEnabled)
	if score.GuardrailViolated {
		guardStr = ui.Red("VIOLATED", colorEnabled)
	}
	t.AddRow("Score / Guardrails", "-", fmt.Sprintf("%.1f", score.TotalScore), guardStr)
	if len(score.Notes) > 0 {
		t.AddSpannedRow("Notes: "+strings.Join(score.Notes, "; "), "")
	}
	return t.Render()
}

func summarizeCandidateChanges(settings []tune.Setting, current map[string]string) string {
	var parts []string
	for _, s := range settings {
		shortKey := s.Key
		if idx := strings.LastIndex(s.Key, "."); idx >= 0 {
			shortKey = s.Key[idx+1:]
		}
		cur := current[s.Key]
		if cur == s.Value {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%s", shortKey, s.Value))
	}
	if len(parts) == 0 {
		return "(already matches current sysctl)"
	}
	return strings.Join(parts, ", ")
}

func estimateBDPBytes(bps, rttMs float64) uint64 {
	if bps <= 0 || rttMs <= 0 {
		return 0
	}
	return uint64((bps / 8.0) * (rttMs / 1000.0))
}

func formatMbps(bps float64) string {
	if bps <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f Mbps", bps/1_000_000.0)
}

func formatMs(ms float64) string {
	if ms <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f ms", ms)
}

func formatBytesCompact(b uint64) string {
	if b == 0 {
		return "-"
	}
	const mib = 1024 * 1024
	const kib = 1024
	if b >= mib {
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	}
	if b >= kib {
		return fmt.Sprintf("%.0f KiB", float64(b)/float64(kib))
	}
	return fmt.Sprintf("%d B", b)
}

func formatPortList(ports []uint16) string {
	if len(ports) == 0 {
		return "all non-loopback TCP sockets"
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(int(p))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func formatMonitorPorts(tcpPorts, udpPorts []uint16) string {
	var parts []string
	if len(tcpPorts) > 0 {
		parts = append(parts, "TCP "+formatPortList(tcpPorts))
	}
	if len(udpPorts) > 0 {
		parts = append(parts, "UDP "+formatPortList(udpPorts))
	}
	if len(parts) == 0 {
		return "all non-loopback sockets (NIC fallback enabled)"
	}
	return strings.Join(parts, ", ") + " (NIC fallback enabled)"
}

func formatTransportLabel(transport string) string {
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "tcp":
		return "TCP"
	case "udp/nic", "udp":
		return "UDP/NIC"
	case "hysteria2", "hysteria":
		return "HY2/UDP"
	case "mixed":
		return "MIXED"
	default:
		return "-"
	}
}

func formatPctDelta(before, after float64, higherIsBetter bool, colorEnabled bool) string {
	if before <= 0 {
		return "-"
	}
	pct := ((after - before) / before) * 100.0
	s := fmt.Sprintf("%+.1f%%", pct)
	if higherIsBetter {
		if pct >= 5 {
			return ui.Green(s, colorEnabled)
		}
		if pct <= -5 {
			return ui.Red(s, colorEnabled)
		}
	}
	return s
}

func formatAbsDeltaMs(before, after float64) string {
	if before <= 0 || after <= 0 {
		return "-"
	}
	return fmt.Sprintf("%+.1f ms", after-before)
}

// ── Pure Relay / Gateway Line-Tuning Mode ───────────────────────────────────

type relayEndpointInfo struct {
	Host          string
	Port          uint16
	RemoteIPs     []net.IP
	Protocol      string
	TransportHint string
}

func parseRelayArgTokens(relayArgs []string) []string {
	var tokens []string
	for _, raw := range relayArgs {
		for _, part := range strings.Split(raw, ",") {
			tok := strings.TrimSpace(part)
			if tok != "" {
				tokens = append(tokens, tok)
			}
		}
	}
	return tokens
}

func isPureRelayMode(cfg *config.UserConfig, relayArgs []string) bool {
	if len(parseRelayArgTokens(relayArgs)) > 0 {
		return true
	}
	return cfg != nil && cfg.Role == config.RoleGateway
}

func resolveRelayTargets(cfg *config.UserConfig, relayArgs []string) ([]config.CustomOutbound, error) {
	if cfg == nil {
		return nil, fmt.Errorf("no xray-proxya configuration found; initialize with 'xray-proxya init' and add a relay via 'xray-proxya relay add'")
	}

	byAlias := make(map[string]config.CustomOutbound, len(cfg.CustomOutbounds))
	allAliases := make([]string, 0, len(cfg.CustomOutbounds))
	for _, co := range cfg.CustomOutbounds {
		byAlias[co.Alias] = co
		allAliases = append(allAliases, co.Alias)
	}

	selectAllOutbounds := func() []config.CustomOutbound {
		var enabled []config.CustomOutbound
		for _, co := range cfg.CustomOutbounds {
			if co.Enabled {
				enabled = append(enabled, co)
			}
		}
		if len(enabled) > 0 {
			return enabled
		}
		out := make([]config.CustomOutbound, len(cfg.CustomOutbounds))
		copy(out, cfg.CustomOutbounds)
		return out
	}

	tokens := parseRelayArgTokens(relayArgs)
	if len(tokens) > 0 {
		for _, tok := range tokens {
			if strings.EqualFold(tok, "all") {
				selected := selectAllOutbounds()
				if len(selected) == 0 {
					return nil, fmt.Errorf("no relay nodes configured; add one with 'xray-proxya relay add <link> [alias]'")
				}
				return selected, nil
			}
		}

		seen := make(map[string]bool, len(tokens))
		selected := make([]config.CustomOutbound, 0, len(tokens))
		for _, tok := range tokens {
			if seen[tok] {
				continue
			}
			co, ok := byAlias[tok]
			if !ok {
				if len(allAliases) == 0 {
					return nil, fmt.Errorf("relay %q not found (no relays configured; add one with 'xray-proxya relay add')", tok)
				}
				return nil, fmt.Errorf("relay %q not found (available: %s)", tok, strings.Join(allAliases, ", "))
			}
			seen[tok] = true
			selected = append(selected, co)
		}
		return selected, nil
	}

	// Gateway auto-selection when -r/--relay is omitted: collect bound/default relay(s)
	// in deterministic priority order, falling back to enabled custom outbounds.
	seen := make(map[string]bool)
	var selected []config.CustomOutbound
	addIfValid := func(alias string) {
		alias = strings.TrimSpace(alias)
		if alias == "" || alias == "direct" || alias == "block" || seen[alias] {
			return
		}
		co, ok := byAlias[alias]
		if !ok {
			return
		}
		seen[alias] = true
		selected = append(selected, co)
	}

	addIfValid(cfg.Gateway.RelayAlias)
	addIfValid(cfg.Gateway.TCPRelay)
	addIfValid(cfg.Gateway.UDPRelay)
	addIfValid(cfg.Gateway.LocalRelay)
	addIfValid(cfg.Gateway.LocalTCPRelay)
	addIfValid(cfg.Gateway.LocalUDPRelay)
	addZoneMap := func(m map[string]string) {
		if len(m) == 0 {
			return
		}
		ifaces := make([]string, 0, len(m))
		for iface := range m {
			ifaces = append(ifaces, iface)
		}
		sort.Strings(ifaces)
		for _, iface := range ifaces {
			addIfValid(m[iface])
		}
	}
	addZoneMap(cfg.Gateway.ZoneDefaultRelays)
	addZoneMap(cfg.Gateway.ZoneDefaultTCPRelays)
	addZoneMap(cfg.Gateway.ZoneDefaultUDPRelays)
	for _, rule := range cfg.Gateway.Rules {
		addIfValid(rule.Target)
		addIfValid(rule.TCPTarget)
		addIfValid(rule.UDPTarget)
	}
	if len(selected) == 0 {
		selected = selectAllOutbounds()
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("gateway role has no relay configured; add one with 'xray-proxya relay add <link> [alias]' or specify '-r <alias>'")
	}
	return selected, nil
}

func extractRelayEndpoint(ctx context.Context, co config.CustomOutbound) relayEndpointInfo {
	spec := sharelink.FromOutbound(co.Config)
	host := strings.TrimSpace(spec.Address)
	port := spec.Port
	proto := strings.ToLower(strings.TrimSpace(spec.Protocol))
	network := strings.ToLower(strings.TrimSpace(spec.Transport))

	// Fallback raw map extraction for protocols not handled in sharelink.FromOutbound
	// (such as trojan or custom raw JSON outbounds).
	if co.Config != nil {
		if proto == "" || proto == "unknown" {
			if p, ok := co.Config["protocol"].(string); ok {
				proto = strings.ToLower(strings.TrimSpace(p))
			}
		}
		if network == "" {
			if ss, ok := co.Config["streamSettings"].(map[string]interface{}); ok {
				if netStr, ok := ss["network"].(string); ok {
					network = strings.ToLower(strings.TrimSpace(netStr))
				}
			}
		}
		if host == "" || port <= 0 {
			rawHost, rawPort := extractRawOutboundHostPort(co.Config)
			if host == "" {
				host = rawHost
			}
			if port <= 0 {
				port = rawPort
			}
		}
	}

	hint := classifyRelayTransportHint(proto, network)

	var port16 uint16
	if port > 0 && port <= 65535 {
		port16 = uint16(port)
	}

	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	var remoteIPs []net.IP
	if cleanHost != "" {
		if ip := net.ParseIP(cleanHost); ip != nil {
			remoteIPs = []net.IP{ip}
		} else {
			resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			addrs, err := lookupIPAddrFn(resolveCtx, cleanHost)
			cancel()
			if err == nil {
				seenIP := make(map[string]bool, len(addrs))
				for _, a := range addrs {
					if len(a.IP) == 0 {
						continue
					}
					key := a.IP.String()
					if !seenIP[key] {
						seenIP[key] = true
						remoteIPs = append(remoteIPs, a.IP)
					}
				}
			}
		}
	}

	return relayEndpointInfo{
		Host:          cleanHost,
		Port:          port16,
		RemoteIPs:     remoteIPs,
		Protocol:      proto,
		TransportHint: hint,
	}
}

func extractRawOutboundHostPort(outbound map[string]interface{}) (string, int) {
	settings, ok := outbound["settings"].(map[string]interface{})
	if !ok || settings == nil {
		return "", 0
	}
	parsePortAny := func(v interface{}) int {
		switch p := v.(type) {
		case int:
			return p
		case int64:
			return int(p)
		case float64:
			return int(p)
		case string:
			n, _ := strconv.Atoi(strings.TrimSpace(p))
			return n
		default:
			return 0
		}
	}

	if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
		if first, ok := vnext[0].(map[string]interface{}); ok {
			addr, _ := first["address"].(string)
			return strings.TrimSpace(addr), parsePortAny(first["port"])
		}
	}
	if servers, ok := settings["servers"].([]interface{}); ok && len(servers) > 0 {
		if first, ok := servers[0].(map[string]interface{}); ok {
			addr, _ := first["address"].(string)
			return strings.TrimSpace(addr), parsePortAny(first["port"])
		}
	}
	if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
		if first, ok := peers[0].(map[string]interface{}); ok {
			if ep, ok := first["endpoint"].(string); ok {
				if h, pStr, err := net.SplitHostPort(strings.TrimSpace(ep)); err == nil {
					p, _ := strconv.Atoi(pStr)
					return strings.TrimSpace(h), p
				}
				return strings.TrimSpace(ep), 0
			}
		}
	}
	if addr, ok := settings["address"].(string); ok && strings.TrimSpace(addr) != "" {
		return strings.TrimSpace(addr), parsePortAny(settings["port"])
	}
	return "", 0
}

func classifyRelayTransportHint(proto, network string) string {
	switch proto {
	case "hysteria2", "hysteria":
		return "hysteria2"
	case "wireguard":
		return "udp"
	}
	switch network {
	case "hysteria2", "hysteria":
		return "hysteria2"
	case "kcp", "mkcp", "quic", "udp":
		return "udp"
	}
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
		return "tcp"
	}
	return ""
}

func filterSafeGatewayCandidates(candidates []tune.TuneCandidate) []tune.TuneCandidate {
	out := make([]tune.TuneCandidate, len(candidates))
	for i, c := range candidates {
		cp := c
		filtered := make([]tune.Setting, 0, len(c.Settings))
		for _, s := range c.Settings {
			if s.Key == "net.ipv4.ip_forward" || s.Key == "net.ipv6.conf.all.forwarding" {
				continue
			}
			filtered = append(filtered, s)
		}
		cp.Settings = filtered
		out[i] = cp
	}
	return out
}

func runTuneAutoRelayMode(
	ctx context.Context,
	cfg *config.UserConfig,
	dur int,
	caps tune.HostCapabilities,
	reader *bufio.Reader,
	out io.Writer,
	colorEnabled bool,
) error {
	provider := strings.TrimSpace(tuneAutoProvider)
	if provider == "" {
		provider = "cloudflare"
	}
	if _, err := relayspeed.GetProvider(provider, "", ""); err != nil {
		return err
	}

	targets, err := resolveRelayTargets(cfg, tuneAutoRelays)
	if err != nil {
		return err
	}

	report := tuneAutoReport{
		Mode:             "relay",
		Provider:         provider,
		HostCapabilities: caps,
	}

	targetAliases := make([]string, len(targets))
	for i, co := range targets {
		targetAliases[i] = co.Alias
	}

	if !tuneAutoJSON {
		fmt.Fprintln(out)
		fmt.Fprintln(out, renderHostCapsBanner(caps, colorEnabled))
		fmt.Fprintf(out, "\n%s\n", ui.Cyan(
			fmt.Sprintf("▶ Pure Relay Line-Tuning Mode: %d relay(s) [%s] | provider: %s | %ds/pass (0 direct speedtests)",
				len(targets), strings.Join(targetAliases, ", "), provider, dur),
			colorEnabled,
		))
	}

	// ── Baseline Per-Relay Benchmark + Outbound Kernel Telemetry ────────────
	baselineResults := runRelayBenchmarkSuite(ctx, cfg, targets, caps, dur, provider, out, !tuneAutoJSON)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	report.RelaysBaseline = baselineResults

	currentSysctl := readCurrentTuneSysctlMap()
	diag := tune.ClassifyRelayGroup(caps, baselineResults)
	candidates := filterSafeGatewayCandidates(tune.GenerateCandidates(caps, diag, currentSysctl))
	report.Diagnosis = diag
	report.Candidates = candidates

	if !tuneAutoJSON {
		fmt.Fprintln(out)
		fmt.Fprint(out, renderRelayBenchmarkTable("Relay Baseline Benchmark + Outbound Kernel Telemetry", baselineResults, colorEnabled))
		fmt.Fprintln(out)
	}

	if allRelaysFailed(baselineResults) && !tuneAutoDryRun && !tuneAutoJSON {
		return fmt.Errorf("all relay benchmarks failed; aborting runtime tuning")
	}

	if !tuneAutoJSON {
		fmt.Fprint(out, renderDiagnosisTable(diag, caps, colorEnabled))
		fmt.Fprintln(out)
		fmt.Fprint(out, renderCandidatesTable(candidates, currentSysctl, colorEnabled))
		fmt.Fprintln(out)
	}

	// ── Dry-run exit (never mutates sysctl, even with --bench-all / --yes) ──
	if tuneAutoDryRun {
		if tuneAutoJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(report)
		}
		fmt.Fprintln(out, ui.Notice("Dry-run mode: no runtime sysctl values were modified."))
		return nil
	}

	if len(candidates) == 0 {
		if tuneAutoJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(report)
		}
		fmt.Fprintln(out, ui.Warning("No tuning candidates generated for this host."))
		return nil
	}

	// ── Automatic Candidate Sweep (--bench-all) ─────────────────────────────
	if tuneAutoBenchAll {
		if err := requireRootFn("tune auto --bench-all"); err != nil {
			return err
		}
		benchReports, winnerIdx, benchErr := executeRelayBenchAll(ctx, cfg, targets, caps, dur, provider, diag, candidates, baselineResults, out, colorEnabled, !tuneAutoJSON)
		if benchErr != nil {
			return benchErr
		}
		report.BenchResults = benchReports
		if winnerIdx >= 0 && winnerIdx < len(benchReports) {
			winner := benchReports[winnerIdx]
			report.AppliedCandidate = winner.Candidate.ID
			report.RelaysAfter = winner.Results
			scoreCopy := winner.Score
			report.MultiScore = &scoreCopy

			if tuneAutoSaveName != "" {
				if err := saveCandidateProfile(tuneAutoSaveName, winner.Candidate, diag); err != nil {
					return err
				}
				report.SavedProfile = tuneAutoSaveName
				if !tuneAutoJSON {
					fmt.Fprintln(out, ui.Success(fmt.Sprintf("Saved winning profile '%s'. Use `xray-proxya tune use %s` or `tune rollback` anytime.", tuneAutoSaveName, tuneAutoSaveName)))
				}
			}
		}
		if tuneAutoJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(report)
		}
		return nil
	}

	// ── Non-interactive JSON diagnosis exit ─────────────────────────────────
	if tuneAutoJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	// ── Non-interactive --yes apply + automatic verification ────────────────
	if tuneAutoYes {
		if err := requireRootFn("tune auto"); err != nil {
			return err
		}
		chosen := candidates[0]
		if err := applyCandidateWithReport(chosen, out, colorEnabled); err != nil {
			return err
		}
		report.AppliedCandidate = chosen.ID

		fmt.Fprintf(out, "\n%s\n", ui.Cyan(fmt.Sprintf("▶ Re-testing %d relay(s) to verify candidate %s...", len(targets), chosen.ID), colorEnabled))
		afterResults := runRelayBenchmarkSuite(ctx, cfg, targets, caps, dur, provider, out, true)
		if ctx.Err() == nil {
			score := tune.ScoreRelayGroup(baselineResults, afterResults, diag)
			report.RelaysAfter = afterResults
			report.MultiScore = &score
			fmt.Fprintln(out)
			fmt.Fprint(out, renderRelayComparisonTable(baselineResults, afterResults, score, chosen.Label, colorEnabled))
			fmt.Fprintln(out)
		}

		if tuneAutoSaveName != "" {
			if err := saveCandidateProfile(tuneAutoSaveName, chosen, diag); err != nil {
				return err
			}
			report.SavedProfile = tuneAutoSaveName
			fmt.Fprintln(out, ui.Success(fmt.Sprintf("Saved custom profile '%s'. Use `xray-proxya tune use %s` or `tune rollback` anytime.", tuneAutoSaveName, tuneAutoSaveName)))
		}
		return nil
	}

	// ── Interactive Apply / Re-Test / Bench-All / Save / Rollback Loop ──────
	return runInteractiveRelayTuneLoop(ctx, cfg, targets, caps, dur, provider, reader, out, colorEnabled, diag, candidates, baselineResults)
}

func runRelayBenchmarkSuite(
	ctx context.Context,
	cfg *config.UserConfig,
	targets []config.CustomOutbound,
	caps tune.HostCapabilities,
	dur int,
	provider string,
	out io.Writer,
	verbose bool,
) []tune.RelayBenchmarkResult {
	results := make([]tune.RelayBenchmarkResult, 0, len(targets))
	for idx, co := range targets {
		select {
		case <-ctx.Done():
			return results
		default:
		}
		res := benchmarkSingleRelay(ctx, cfg, co, caps, dur, provider, idx+1, len(targets), out, verbose)
		results = append(results, res)
	}
	return results
}

func benchmarkSingleRelay(
	ctx context.Context,
	cfg *config.UserConfig,
	co config.CustomOutbound,
	caps tune.HostCapabilities,
	dur int,
	provider string,
	index int,
	total int,
	out io.Writer,
	verbose bool,
) tune.RelayBenchmarkResult {
	ep := extractRelayEndpoint(ctx, co)
	res := tune.RelayBenchmarkResult{
		Alias:      co.Alias,
		TargetAddr: ep.Host,
		TargetPort: ep.Port,
		Transport:  ep.TransportHint,
	}

	targetDesc := ep.Host
	if targetDesc == "" {
		targetDesc = "auto"
	}
	if ep.Port > 0 {
		targetDesc = fmt.Sprintf("%s:%d", targetDesc, ep.Port)
	}

	if verbose {
		fmt.Fprintf(out, "  • [%d/%d] Relay %q (%s) — 1-stream & 4-stream download (%ds each via %s)...\n",
			index, total, co.Alias, targetDesc, dur, provider)
	}

	type monitorOutcome struct {
		summary *tune.MonitorSummary
		err     error
	}
	monCtx, monCancel := context.WithCancel(ctx)
	monDone := make(chan monitorOutcome, 1)
	go func() {
		sum, err := runWindowMonitorFn(monCtx, tune.WindowMonitorConfig{
			RemoteIPs:      ep.RemoteIPs,
			RemotePort:     ep.Port,
			TransportHint:  ep.TransportHint,
			SampleInterval: 500 * time.Millisecond,
		}, nil)
		monDone <- monitorOutcome{summary: sum, err: err}
	}()

	res1, err1 := runRelaySpeedFn(ctx, cfg, co.Alias, relayspeed.Options{
		Provider:        provider,
		Direction:       relayspeed.DirectionDownload,
		DurationSeconds: dur,
		Threads:         1,
	}, nil)

	var res4 *relayspeed.SpeedResult
	var err4 error
	hasSingleData := err1 == nil && res1 != nil && res1.Download != nil && res1.Download.AvgSpeedBps > 0
	if ctx.Err() == nil && (hasSingleData || (err1 == nil && (res1 == nil || res1.Error == ""))) {
		res4, err4 = runRelaySpeedFn(ctx, cfg, co.Alias, relayspeed.Options{
			Provider:        provider,
			Direction:       relayspeed.DirectionDownload,
			DurationSeconds: dur,
			Threads:         4,
		}, nil)
	}

	monCancel()
	monOut := <-monDone

	if monOut.err == nil && monOut.summary != nil {
		if monOut.summary.SamplesCount > 0 || monOut.summary.AvgDownBps > 0 || monOut.summary.AvgRTTMs > 0 {
			res.Telemetry = monitorSummaryToStage3Metrics(monOut.summary)
		}
		if monOut.summary.Transport != "" {
			res.Transport = monOut.summary.Transport
		}
	}

	if err1 != nil && (res4 == nil || err4 != nil) {
		res.Error = err1.Error()
		return res
	}

	if res1 != nil && res1.Download != nil {
		res.SingleDownBps = res1.Download.AvgSpeedBps
		res.IdleRTTMs = float64(res1.Download.IdleLatencyAvg) / float64(time.Millisecond)
		res.LoadRTTMs = float64(res1.Download.LoadLatencyAvg) / float64(time.Millisecond)
	}
	if res4 != nil && res4.Download != nil {
		res.MultiDownBps = res4.Download.AvgSpeedBps
		if res.IdleRTTMs == 0 {
			res.IdleRTTMs = float64(res4.Download.IdleLatencyAvg) / float64(time.Millisecond)
		}
		if res4.Download.LoadLatencyAvg > 0 {
			res.LoadRTTMs = float64(res4.Download.LoadLatencyAvg) / float64(time.Millisecond)
		}
	}
	if res.MultiDownBps == 0 {
		res.MultiDownBps = res.SingleDownBps
	}

	if res.SingleDownBps == 0 && res.MultiDownBps == 0 {
		switch {
		case res1 != nil && res1.Error != "":
			res.Error = res1.Error
		case err1 != nil:
			res.Error = err1.Error()
		case res4 != nil && res4.Error != "":
			res.Error = res4.Error
		case err4 != nil:
			res.Error = err4.Error()
		default:
			res.Error = "no throughput data collected"
		}
		return res
	}

	res.Diagnosis = tune.ClassifyRelayGroup(caps, []tune.RelayBenchmarkResult{res})
	return res
}

func executeRelayBenchAll(
	ctx context.Context,
	cfg *config.UserConfig,
	targets []config.CustomOutbound,
	caps tune.HostCapabilities,
	dur int,
	provider string,
	diag tune.Diagnosis,
	candidates []tune.TuneCandidate,
	baseline []tune.RelayBenchmarkResult,
	out io.Writer,
	colorEnabled bool,
	verbose bool,
) ([]relayBenchCandidateReport, int, error) {
	reports := make([]relayBenchCandidateReport, 0, len(candidates))
	lastAppliedIdx := -1

	for i, cand := range candidates {
		select {
		case <-ctx.Done():
			return reports, -1, ctx.Err()
		default:
		}

		if verbose {
			fmt.Fprintf(out, "\n%s\n", ui.Cyan(
				fmt.Sprintf("▶ Bench-All [%d/%d]: Testing candidate %s (%s)...", i+1, len(candidates), cand.ID, cand.Label),
				colorEnabled,
			))
			if err := applyCandidateWithReport(cand, out, colorEnabled); err != nil {
				fmt.Fprintln(out, ui.Error(fmt.Sprintf("Failed to apply candidate %s: %v", cand.ID, err)))
				continue
			}
		} else {
			if err := applyCandidateQuiet(cand); err != nil {
				continue
			}
		}
		lastAppliedIdx = i

		afterResults := runRelayBenchmarkSuite(ctx, cfg, targets, caps, dur, provider, out, verbose)
		if ctx.Err() != nil {
			return reports, -1, ctx.Err()
		}

		score := tune.ScoreRelayGroup(baseline, afterResults, diag)
		reports = append(reports, relayBenchCandidateReport{
			Candidate: cand,
			Results:   afterResults,
			Score:     score,
		})

		if verbose {
			fmt.Fprintln(out)
			fmt.Fprint(out, renderRelayComparisonTable(baseline, afterResults, score, cand.Label, colorEnabled))
			fmt.Fprintln(out)
		}
	}

	if len(reports) == 0 {
		return nil, -1, fmt.Errorf("all tuning candidates failed to apply during --bench-all")
	}

	winnerIdx := selectBestBenchCandidate(reports)
	winner := reports[winnerIdx]

	// Ensure the winning candidate's sysctl values are active on the host.
	if winnerIdx >= 0 && lastAppliedIdx != -1 && candidates[lastAppliedIdx].ID != winner.Candidate.ID {
		if verbose {
			fmt.Fprintf(out, "\n%s\n", ui.Cyan(fmt.Sprintf("▶ Applying winning candidate: %s (%s)...", winner.Candidate.ID, winner.Candidate.Label), colorEnabled))
			if err := applyCandidateWithReport(winner.Candidate, out, colorEnabled); err != nil {
				return reports, winnerIdx, err
			}
		} else {
			if err := applyCandidateQuiet(winner.Candidate); err != nil {
				return reports, winnerIdx, err
			}
		}
	}

	if verbose {
		fmt.Fprintln(out)
		fmt.Fprint(out, renderBenchAllSummaryTable(reports, winner.Candidate.ID, colorEnabled))
		fmt.Fprintln(out)
		if winner.Score.AnyGuardrailBroken {
			fmt.Fprintln(out, ui.Warning(fmt.Sprintf("All candidates triggered at least one guardrail; selected highest-scoring candidate '%s' (score %.1f). Run `xray-proxya tune rollback` to restore baseline.", winner.Candidate.ID, winner.Score.Aggregate.TotalScore)))
		} else {
			fmt.Fprintln(out, ui.Success(fmt.Sprintf("Selected & applied winning candidate '%s' (%s, score %.1f, throughput %+.1f%%). Run `xray-proxya tune rollback` anytime.",
				winner.Candidate.ID, winner.Candidate.Label, winner.Score.Aggregate.TotalScore, winner.Score.Aggregate.ThroughputGainPct)))
		}
	}

	return reports, winnerIdx, nil
}

func applyCandidateQuiet(cand tune.TuneCandidate) error {
	prof := tune.Profile{
		Name:        "auto-" + cand.ID,
		Description: cand.Label,
		Settings:    cand.Settings,
	}
	state, applyErr := applyTuneProfileFn(prof)
	if applyErr != nil {
		if state != nil {
			appliedCount, okCount, _ := countEntryStatuses(state.Entries)
			if appliedCount+okCount > 0 {
				return nil
			}
		}
		return applyErr
	}
	return nil
}

func selectBestBenchCandidate(reports []relayBenchCandidateReport) int {
	if len(reports) == 0 {
		return -1
	}
	bestClean := -1
	bestAny := 0
	for i, r := range reports {
		if r.Score.Aggregate.TotalScore > reports[bestAny].Score.Aggregate.TotalScore {
			bestAny = i
		}
		if !r.Score.AnyGuardrailBroken {
			if bestClean == -1 || r.Score.Aggregate.TotalScore > reports[bestClean].Score.Aggregate.TotalScore {
				bestClean = i
			}
		}
	}
	if bestClean >= 0 {
		return bestClean
	}
	return bestAny
}

func runInteractiveRelayTuneLoop(
	ctx context.Context,
	cfg *config.UserConfig,
	targets []config.CustomOutbound,
	caps tune.HostCapabilities,
	dur int,
	provider string,
	reader *bufio.Reader,
	out io.Writer,
	colorEnabled bool,
	diag tune.Diagnosis,
	candidates []tune.TuneCandidate,
	baseline []tune.RelayBenchmarkResult,
) error {
	var appliedCandidate *tune.TuneCandidate

	for {
		fmt.Fprintf(out, "Select candidate [1-%d], 'b' to bench-all, 'r' to rollback, 's' to save current, or 'q' to finish [1]: ", len(candidates))
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		choice := strings.ToLower(strings.TrimSpace(line))
		if errors.Is(err, io.EOF) && choice == "" {
			return nil
		}
		if choice == "" {
			if appliedCandidate != nil {
				choice = "q"
			} else {
				choice = "1"
			}
		}

		switch choice {
		case "q", "quit", "exit":
			return nil
		case "r", "rollback":
			if err := requireRootFn("tune rollback"); err != nil {
				fmt.Fprintln(out, ui.Error(err.Error()))
				continue
			}
			state, loadErr := tune.LoadRuntimeState()
			if loadErr != nil {
				fmt.Fprintln(out, ui.Warning("No runtime tune state found to rollback."))
				continue
			}
			_, rbErr := tune.RollbackRuntimeState(state)
			if rbErr != nil {
				fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Rollback completed with warnings: %v", rbErr)))
			} else {
				fmt.Fprintln(out, ui.Success("Rolled back runtime sysctl settings to original pre-tune baseline."))
			}
			appliedCandidate = nil
			continue
		case "s", "save":
			if appliedCandidate == nil {
				fmt.Fprintln(out, ui.Warning("Apply a candidate first before saving."))
				continue
			}
			if err := promptAndSaveCustomProfile(reader, out, *appliedCandidate, diag); err != nil {
				fmt.Fprintln(out, ui.Error(err.Error()))
			}
			continue
		case "b", "bench", "bench-all":
			if err := requireRootFn("tune auto --bench-all"); err != nil {
				fmt.Fprintln(out, ui.Error(err.Error()))
				return nil
			}
			benchReports, winnerIdx, benchErr := executeRelayBenchAll(ctx, cfg, targets, caps, dur, provider, diag, candidates, baseline, out, colorEnabled, true)
			if benchErr != nil {
				fmt.Fprintln(out, ui.Error(benchErr.Error()))
				continue
			}
			if winnerIdx >= 0 && winnerIdx < len(benchReports) {
				winnerCand := benchReports[winnerIdx].Candidate
				appliedCandidate = &winnerCand
				fmt.Fprint(out, "Save winning tuning profile persistently for `tune use <name>`? [N/y]: ")
				svLine, svErr := reader.ReadString('\n')
				if svErr != nil && !errors.Is(svErr, io.EOF) {
					return svErr
				}
				svAns := strings.ToLower(strings.TrimSpace(svLine))
				if svAns == "y" || svAns == "yes" {
					if err := promptAndSaveCustomProfile(reader, out, winnerCand, diag); err != nil {
						fmt.Fprintln(out, ui.Error(err.Error()))
					}
				}
			}
			continue
		}

		idx, convErr := strconv.Atoi(choice)
		if convErr != nil || idx < 1 || idx > len(candidates) {
			fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Invalid selection %q. Enter 1-%d, 'b', 'r', 's', or 'q'.", choice, len(candidates))))
			continue
		}

		if err := requireRootFn("tune auto"); err != nil {
			fmt.Fprintln(out, ui.Error(err.Error()))
			return nil
		}

		chosen := candidates[idx-1]
		if err := applyCandidateWithReport(chosen, out, colorEnabled); err != nil {
			fmt.Fprintln(out, ui.Error(fmt.Sprintf("Failed to apply candidate %s: %v", chosen.ID, err)))
			continue
		}
		appliedCandidate = &chosen

		fmt.Fprint(out, "\nRe-run relay benchmark to verify & compare before/after? [Y/n]: ")
		reLine, reErr := reader.ReadString('\n')
		if reErr != nil && !errors.Is(reErr, io.EOF) {
			return reErr
		}
		reAns := strings.ToLower(strings.TrimSpace(reLine))
		if reAns == "" || reAns == "y" || reAns == "yes" {
			fmt.Fprintf(out, "\n%s\n", ui.Cyan(fmt.Sprintf("▶ Re-testing %d relay(s) under candidate %s...", len(targets), chosen.ID), colorEnabled))
			afterResults := runRelayBenchmarkSuite(ctx, cfg, targets, caps, dur, provider, out, true)
			if ctx.Err() == nil {
				score := tune.ScoreRelayGroup(baseline, afterResults, diag)
				fmt.Fprintln(out)
				fmt.Fprint(out, renderRelayComparisonTable(baseline, afterResults, score, chosen.Label, colorEnabled))
				fmt.Fprintln(out)
			}
		}

		fmt.Fprint(out, "Save this tuning profile persistently for `tune use <name>`? [N/y]: ")
		svLine, svErr := reader.ReadString('\n')
		if svErr != nil && !errors.Is(svErr, io.EOF) {
			return svErr
		}
		svAns := strings.ToLower(strings.TrimSpace(svLine))
		if svAns == "y" || svAns == "yes" {
			if err := promptAndSaveCustomProfile(reader, out, chosen, diag); err != nil {
				fmt.Fprintln(out, ui.Error(err.Error()))
			}
		}
	}
}

func allRelaysFailed(results []tune.RelayBenchmarkResult) bool {
	if len(results) == 0 {
		return true
	}
	for _, r := range results {
		if r.Error == "" {
			return false
		}
	}
	return true
}

// ── Relay Mode Unicode Table Renderers ──────────────────────────────────────

func renderRelayBenchmarkTable(title string, results []tune.RelayBenchmarkResult, colorEnabled bool) string {
	t := ui.NewTable("RELAY", "TARGET", "TRANSPORT", "1-STREAM", "4-STREAM", "RTT (IDLE/KRN)", "RETRANS", "SNDBUF LIM", "BDP EST.")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignLeft, ui.AlignLeft, ui.AlignCenter, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight)

	for _, r := range results {
		target := r.TargetAddr
		if target == "" {
			target = "-"
		} else if r.TargetPort > 0 {
			target = fmt.Sprintf("%s:%d", target, r.TargetPort)
		}

		trLabel := formatTransportLabel(r.Transport)
		if r.Error != "" {
			t.AddRow(r.Alias, ui.Red(r.Error, colorEnabled), trLabel, "-", "-", "-", "-", "-", "-")
			continue
		}

		krnRTT := 0.0
		retransStr := "-"
		sndbufStr := "-"
		isTCP := strings.ToLower(strings.TrimSpace(r.Transport)) == "tcp" || strings.ToLower(strings.TrimSpace(r.Transport)) == "mixed"
		if r.Telemetry != nil {
			if r.Telemetry.AvgRTTMs > 0 {
				krnRTT = r.Telemetry.AvgRTTMs
			} else if r.Telemetry.MinRTTMs > 0 {
				krnRTT = r.Telemetry.MinRTTMs
			}
			if isTCP && r.Telemetry.Transport != "udp/nic" {
				retransStr = fmt.Sprintf("%.2f%%", r.Telemetry.RetransRatePct)
				sndbufStr = fmt.Sprintf("%.1f%%", r.Telemetry.SndbufLimitedPct)
			}
		}

		rttStr := fmt.Sprintf("%s / %s", formatMs(r.IdleRTTMs), formatMs(krnRTT))
		rttForBDP := krnRTT
		if r.Telemetry != nil && r.Telemetry.MinRTTMs > 0 {
			rttForBDP = r.Telemetry.MinRTTMs
		}
		if rttForBDP <= 0 {
			rttForBDP = r.IdleRTTMs
		}
		bdp := estimateBDPBytes(math.Max(r.SingleDownBps, r.MultiDownBps), rttForBDP)

		t.AddRow(
			ui.Cyan(r.Alias, colorEnabled),
			target,
			trLabel,
			formatMbps(r.SingleDownBps),
			formatMbps(r.MultiDownBps),
			rttStr,
			retransStr,
			sndbufStr,
			formatBytesCompact(bdp),
		)
	}

	if title != "" {
		return ui.Cyan(title, colorEnabled) + "\n" + t.Render()
	}
	return t.Render()
}

func renderRelayComparisonTable(
	baseline []tune.RelayBenchmarkResult,
	after []tune.RelayBenchmarkResult,
	score tune.MultiRelayScoreResult,
	candLabel string,
	colorEnabled bool,
) string {
	t := ui.NewTable("RELAY ("+candLabel+")", "1-STREAM (B→A)", "4-STREAM (B→A)", "GAIN", "RTT / P95", "RETRANS", "SNDBUF", "SCORE", "GUARD")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignLeft, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignRight, ui.AlignCenter)

	baseByAlias := make(map[string]tune.RelayBenchmarkResult, len(baseline))
	for _, b := range baseline {
		baseByAlias[b.Alias] = b
	}
	scoreByAlias := make(map[string]tune.ScoreResult, len(score.PerRelay))
	for _, entry := range score.PerRelay {
		scoreByAlias[entry.Alias] = entry.Score
	}

	for _, a := range after {
		b, hasBase := baseByAlias[a.Alias]
		sr := scoreByAlias[a.Alias]
		guardStr := ui.Green("PASS", colorEnabled)
		if sr.GuardrailViolated {
			guardStr = ui.Red("VIOLATED", colorEnabled)
		}

		if a.Error != "" {
			t.AddRow(a.Alias, ui.Red(a.Error, colorEnabled), "-", "-", "-", "-", "-", fmt.Sprintf("%.1f", sr.TotalScore), guardStr)
			continue
		}

		s1Col := formatMbps(a.SingleDownBps)
		s4Col := formatMbps(a.MultiDownBps)
		if hasBase && b.Error == "" {
			s1Col = fmt.Sprintf("%s → %s", formatMbpsCompact(b.SingleDownBps), formatMbpsCompact(a.SingleDownBps))
			s4Col = fmt.Sprintf("%s → %s", formatMbpsCompact(b.MultiDownBps), formatMbpsCompact(a.MultiDownBps))
		}

		gainStr := formatGainPct(sr.ThroughputGainPct, colorEnabled)

		rttStr := formatMs(a.IdleRTTMs)
		retransStr := "-"
		sndbufStr := "-"
		if a.Telemetry != nil {
			if a.Telemetry.AvgRTTMs > 0 || a.Telemetry.P95RTTMs > 0 {
				rttStr = fmt.Sprintf("%s / %s", formatMs(a.Telemetry.AvgRTTMs), formatMs(a.Telemetry.P95RTTMs))
			} else if a.LoadRTTMs > 0 {
				rttStr = fmt.Sprintf("%s / %s", formatMs(a.IdleRTTMs), formatMs(a.LoadRTTMs))
			}
			if a.Telemetry.Transport != "udp/nic" && strings.ToLower(a.Transport) != "udp/nic" && strings.ToLower(a.Transport) != "hysteria2" {
				retransStr = fmt.Sprintf("%.2f%%", a.Telemetry.RetransRatePct)
				sndbufStr = fmt.Sprintf("%.1f%%", a.Telemetry.SndbufLimitedPct)
			}
		} else if a.LoadRTTMs > 0 {
			rttStr = fmt.Sprintf("%s / %s", formatMs(a.IdleRTTMs), formatMs(a.LoadRTTMs))
		}

		t.AddRow(
			ui.Cyan(a.Alias, colorEnabled),
			s1Col,
			s4Col,
			gainStr,
			rttStr,
			retransStr,
			sndbufStr,
			fmt.Sprintf("%.1f", sr.TotalScore),
			guardStr,
		)
	}

	aggGuard := ui.Green("PASS", colorEnabled)
	if score.AnyGuardrailBroken {
		aggGuard = ui.Red("VIOLATED", colorEnabled)
	}
	t.AddRow(
		"AGGREGATE",
		"-",
		"-",
		formatGainPct(score.Aggregate.ThroughputGainPct, colorEnabled),
		"-",
		fmt.Sprintf("-%.1f", score.Aggregate.RetransPenalty),
		fmt.Sprintf("-%.1f", score.Aggregate.SndbufPenalty),
		fmt.Sprintf("%.1f", score.Aggregate.TotalScore),
		aggGuard,
	)

	if len(score.Aggregate.Notes) > 0 {
		t.AddSpannedRow("Notes: "+strings.Join(score.Aggregate.Notes, "; "), "")
	}
	return t.Render()
}

func renderBenchAllSummaryTable(reports []relayBenchCandidateReport, winnerID string, colorEnabled bool) string {
	t := ui.NewTable("#", "CANDIDATE", "AVG GAIN", "AGG SCORE", "GUARDRAILS", "STATUS")
	t.SetStyle(ui.StyleRounded)
	t.SetAlignments(ui.AlignCenter, ui.AlignLeft, ui.AlignRight, ui.AlignRight, ui.AlignCenter, ui.AlignCenter)

	for i, r := range reports {
		guardStr := ui.Green("PASS", colorEnabled)
		if r.Score.AnyGuardrailBroken {
			guardStr = ui.Red("VIOLATED", colorEnabled)
		}
		status := ui.Gray("tested", colorEnabled)
		if r.Candidate.ID == winnerID {
			status = ui.Green("★ WINNER", colorEnabled)
		}
		t.AddRow(
			strconv.Itoa(i+1),
			fmt.Sprintf("%s (%s)", r.Candidate.ID, r.Candidate.Label),
			formatGainPct(r.Score.Aggregate.ThroughputGainPct, colorEnabled),
			fmt.Sprintf("%.1f", r.Score.Aggregate.TotalScore),
			guardStr,
			status,
		)
	}
	return t.Render()
}

func formatMbpsCompact(bps float64) string {
	if bps <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1fM", bps/1_000_000.0)
}

func formatGainPct(pct float64, colorEnabled bool) string {
	s := fmt.Sprintf("%+.1f%%", pct)
	if pct >= 5 {
		return ui.Green(s, colorEnabled)
	}
	if pct <= -5 {
		return ui.Red(s, colorEnabled)
	}
	return s
}
