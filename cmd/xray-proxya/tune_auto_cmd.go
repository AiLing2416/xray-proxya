package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	"xray-proxya/internal/tune"
	"xray-proxya/internal/ui"
	"xray-proxya/pkg/utils"

	"github.com/spf13/cobra"
)

var (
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

var tuneAutoCmd = &cobra.Command{
	Use:     "auto",
	Aliases: []string{"smart", "wizard", "bench"},
	Short:   "Run 3-stage intelligent route diagnosis, passive TCP/UDP monitoring, and safe runtime tuning",
	Long: `Execute a 3-stage intelligent kernel tuning workflow:
  Stage 1: Local/nearest speedtest (machine exit ceiling via relayspeed)
  Stage 2: Cross-region international speedtest (curated Looking Glass + Ookla search with failover)
  Stage 3: User-confirmed passive Linux kernel telemetry (INET_DIAG / TCP_INFO + UDP/NIC fallback + SNMP)
           on Xray port(s) with automatic idle-cooldown stop, route tier classification, candidate tuning,
           before/after comparison, and persistent custom profile saving.`,
	Args: cobra.NoArgs,
	RunE: runTuneAuto,
}

func init() {
	f := tuneAutoCmd.Flags()
	f.StringSliceVarP(&tuneAutoRegions, "region", "r", nil, "Stage 2 international regions (us-west, us-east, eu, ap-jp, ap-sg, or auto)")
	f.StringSliceVar(&tuneAutoOoklaSearch, "ookla-search", nil, "Stage 2 Ookla city search terms (e.g. 'Los Angeles,Frankfurt')")
	f.StringSliceVarP(&tuneAutoPorts, "port", "p", nil, "Override Xray TCP port(s) for Stage 3 passive monitoring (UDP/NIC fallback stays enabled)")
	f.DurationVar(&tuneAutoCooldown, "cooldown", 4*time.Second, "Stage 3 idle cooldown before automatically stopping monitor")
	f.IntVar(&tuneAutoDuration, "duration", 6, "Per-test duration in seconds for Stage 1 and Stage 2")
	f.DurationVar(&tuneAutoWaitTimeout, "wait-timeout", 120*time.Second, "Stage 3 maximum wait for initial proxy traffic")
	f.BoolVar(&tuneAutoSkipStage1, "skip-stage1", false, "Skip Stage 1 local speedtest")
	f.BoolVar(&tuneAutoSkipStage2, "skip-stage2", false, "Skip Stage 2 international speedtest")
	f.BoolVar(&tuneAutoSkipStage3, "skip-stage3", false, "Skip Stage 3 passive kernel monitoring")
	f.BoolVar(&tuneAutoDryRun, "dry-run", false, "Diagnose and preview candidates without modifying any runtime sysctl")
	f.BoolVarP(&tuneAutoYes, "yes", "y", false, "Non-interactively apply the top recommended candidate (ignored with --dry-run)")
	f.StringVar(&tuneAutoSaveName, "save", "", "Save the applied/selected candidate as a custom profile name")
	f.BoolVar(&tuneAutoJSON, "json", false, "Output structured JSON report (implies non-interactive diagnosis)")
}

type tuneAutoReport struct {
	HostCapabilities tune.HostCapabilities      `json:"host_capabilities"`
	Stage1           *tune.Stage1Summary        `json:"stage1,omitempty"`
	Stage2           []tune.Stage2RegionSummary `json:"stage2,omitempty"`
	Stage3Baseline   *tune.MonitorSummary       `json:"stage3_baseline,omitempty"`
	Diagnosis        tune.Diagnosis             `json:"diagnosis"`
	Candidates       []tune.TuneCandidate       `json:"candidates"`
	AppliedCandidate string                     `json:"applied_candidate,omitempty"`
	SavedProfile     string                     `json:"saved_profile,omitempty"`
	Stage3After      *tune.MonitorSummary       `json:"stage3_after,omitempty"`
	Score            *tune.ScoreResult          `json:"score,omitempty"`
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
	report := tuneAutoReport{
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
		if err := utils.RequireRootOnly("tune auto"); err != nil {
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
			fmt.Fprint(out, "Save this tuning profile persistently for `tune use <name>`? [y/N]: ")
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
	state, applyErr := tune.ApplyProfile(prof)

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
		if m.Mode == config.ModeHysteria2 {
			if !seenUDP[p] {
				seenUDP[p] = true
				udpPorts = append(udpPorts, p)
			}
			continue
		}
		if !seenTCP[p] {
			seenTCP[p] = true
			tcpPorts = append(tcpPorts, p)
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
	case "udp/nic":
		return "UDP/NIC"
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
