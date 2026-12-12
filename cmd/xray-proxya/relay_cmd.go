package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/relayinfo"
	"xray-proxya/internal/relayspeed"
	"xray-proxya/internal/relaytest"
	"xray-proxya/internal/sharelink"
	"xray-proxya/internal/ui"
	"xray-proxya/internal/xray"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

var (
	relayListJSON        bool
	relayTestFull        bool
	relayTestJSON        bool
	relayTestConcurrency int
	relayTestNoProgress  bool
	relayTestFailFast    bool
	relayInfoFull        bool
	relayInfoJSON        bool
	relayInfoConcurrency int
	relayInfoIPv4        bool
	relayInfoIPv6        bool
	relayInfoNatural     bool
	relayInfoNoProgress  bool
	relayInfoFailFast    bool
	outboundIPv4         bool
	outboundIPv6         bool
	relaySpeedProvider   string
	relaySpeedJSON       bool
	relaySpeedDownload   bool
	relaySpeedUpload     bool
	relaySpeedBoth       bool
	relaySpeedSize       string
	relaySpeedTime       string
	relaySpeedLink       string
	relaySpeedLinkDL     string
	relaySpeedLinkUL     string
	relaySpeedThreads    int
	relaySpeedAuto       bool
	relaySpeedNoProgress bool
	relaySpeedChart      bool
)

var outboundCmd = &cobra.Command{
	Use:     "relay",
	Aliases: []string{"relays", "outbound", "outbounds", "node"},
	Short:   "Manage relay nodes (custom outbounds) (STAGING)",
}

func getRelayAliases() []string {
	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		return nil
	}
	var aliases []string
	for _, co := range cfg.CustomOutbounds {
		aliases = append(aliases, co.Alias)
	}
	return aliases
}

func completeRelayAliasesArg(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return getRelayAliases(), cobra.ShellCompDirectiveNoFileComp
}

func aliasExists(cfg *config.UserConfig, alias string) bool {
	if cfg == nil {
		return false
	}
	for _, co := range cfg.CustomOutbounds {
		if co.Alias == alias {
			return true
		}
	}
	return false
}

func nextAvailableRelayAlias(cfg *config.UserConfig, prefix string) string {
	for n := 1; ; n++ {
		candidate := fmt.Sprintf("%s-%d", prefix, n)
		if !aliasExists(cfg, candidate) {
			return candidate
		}
	}
}

func runAddOutbound(cmd *cobra.Command, args []string) error {
	var explicitAlias bool
	var alias, link string
	if len(args) == 1 {
		link = strings.TrimSpace(args[0])
		explicitAlias = false
	} else {
		explicitAlias = true
		if strings.Contains(args[0], "://") && !strings.Contains(args[1], "://") {
			link = strings.TrimSpace(args[0])
			alias = strings.TrimSpace(args[1])
		} else {
			alias = strings.TrimSpace(args[0])
			link = strings.TrimSpace(args[1])
		}
	}

	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		cfg = &config.UserConfig{UUID: uuid.New().String(), Role: config.RoleServer}
	}

	out, remark, err := xray.ParseProxyLinkWithRemark(link)
	if err != nil {
		return fmt.Errorf("Failed to parse link: %w", err)
	}

	if !explicitAlias {
		cleanedRemark := strings.TrimSpace(remark)
		if cleanedRemark != "" {
			alias = cleanedRemark
		} else {
			alias = nextAvailableRelayAlias(cfg, "Relay")
		}
	}

	if aliasExists(cfg, alias) {
		if explicitAlias {
			return fmt.Errorf("Alias '%s' already exists.", alias)
		}
		base := alias
		for i := 2; ; i++ {
			candidate := fmt.Sprintf("%s-%d", base, i)
			if !aliasExists(cfg, candidate) {
				alias = candidate
				break
			}
		}
	}

	newCO := config.CustomOutbound{Alias: alias, Enabled: true, UserUUID: uuid.New().String(), Config: out}
	cfg.CustomOutbounds = append(cfg.CustomOutbounds, newCO)
	fmt.Printf("→ Testing node '%s' connectivity...\n", alias)
	res, err := relaytest.RunTest(context.Background(), cfg, alias, relaytest.ModeSimple)
	if err != nil || res == nil {
		fmt.Printf("✖ Test failed: %v\n", err)
	} else {
		fmt.Print(relaytest.RenderTerminal([]*relaytest.TestResult{res}))
		fmt.Println()
	}
	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("Failed to save staging config: %w", err)
	}
	fmt.Printf("✔ Relay node '%s' added to STAGING. Run 'apply' to commit.\n", alias)
	return nil
}

var addOutboundCmd = &cobra.Command{
	Use:   "add <alias> [link]",
	Short: "Import a relay node from a link (STAGING)",
	Long: strings.TrimSpace(`
Import a proxy node into STAGING from a proxy link (e.g. vless://, vmess://, ss://).
The alias is optional. If omitted, the remark in the link will be used as the alias;
if no remark is present, an alias like Relay-1 will be automatically generated.
`),
	Args: cobra.RangeArgs(1, 2),
	RunE: runAddOutbound,
}

type RelayListItemJSON struct {
	ID                  int      `json:"id"`
	Alias               string   `json:"alias"`
	Enabled             bool     `json:"enabled"`
	Protocol            string   `json:"protocol"`
	Remote              string   `json:"remote"`
	Transport           string   `json:"transport"`
	InternalProxy       string   `json:"internal_proxy"`
	InternalProxyPort   int      `json:"internal_proxy_port,omitempty"`
	InternalHttpPort    int      `json:"internal_http_port,omitempty"`
	InternalListenAddr  string   `json:"internal_listen_addr,omitempty"`
	AllowPrivateTargets bool     `json:"allow_private_targets"`
	DNSStrategy         string   `json:"dns_strategy"`
	DNSServers          []string `json:"dns_servers,omitempty"`
}

func runListOutbound(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}

	if relayListJSON {
		items := make([]RelayListItemJSON, 0, len(cfg.CustomOutbounds))
		for i, co := range cfg.CustomOutbounds {
			internal := formatInternalProxySummary(co)
			strategy := co.DNSStrategy
			if strategy == "" {
				strategy = "default"
			}
			items = append(items, RelayListItemJSON{
				ID:                  i + 1,
				Alias:               co.Alias,
				Enabled:             co.Enabled,
				Protocol:            outboundProtocol(co),
				Remote:              outboundRemoteSummary(co),
				Transport:           outboundTransportSummary(co),
				InternalProxy:       internal,
				InternalProxyPort:   co.InternalProxyPort,
				InternalHttpPort:    co.InternalHttpPort,
				InternalListenAddr:  co.InternalListenAddr,
				AllowPrivateTargets: co.AllowPrivateTargets,
				DNSStrategy:         strategy,
				DNSServers:          co.DNSServers,
			})
		}
		data, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return fmt.Errorf("Failed to serialize relay JSON: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	table := ui.NewTable("ID", "ALIAS", "STATE", "PROTO", "REMOTE", "TRANSPORT", "INTERNAL", "PRIVATE", "DNS")
	table.SetAlignment(0, ui.AlignRight)
	table.SetAlignment(2, ui.AlignCenter)
	table.SetAlignment(7, ui.AlignCenter)
	colorEnabled := ui.IsColorEnabled()

	for i, co := range cfg.CustomOutbounds {
		status := "OFF"
		if co.Enabled {
			status = ui.Green("ON", colorEnabled)
		} else {
			status = ui.Gray("OFF", colorEnabled)
		}
		internal := formatInternalProxySummary(co)
		strategy := co.DNSStrategy
		if strategy == "" {
			strategy = "default"
		}
		privateTargets := "BLOCKED"
		if co.AllowPrivateTargets {
			privateTargets = ui.Green("ALLOWED", colorEnabled)
		} else {
			privateTargets = ui.Gray("BLOCKED", colorEnabled)
		}
		table.AddRow(
			strconv.Itoa(i+1),
			co.Alias,
			status,
			outboundProtocol(co),
			outboundRemoteSummary(co),
			outboundTransportSummary(co),
			internal,
			privateTargets,
			outboundDNSSummary(co, strategy),
		)
	}

	fmt.Println()
	fmt.Print(table.Render())
	fmt.Println()
	return nil
}

var listOutboundCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List relay nodes with remote endpoint and local bind details",
	Args:    cobra.NoArgs,
	RunE:    runListOutbound,
}

func outboundProtocol(co config.CustomOutbound) string {
	return sharelink.FromOutbound(co.Config).DisplayProtocol()
}

func outboundRemoteSummary(co config.CustomOutbound) string {
	server := sharelink.FromOutbound(co.Config).ServerSpec()
	if server == "" {
		return "-"
	}
	return trimText(server, 30)
}

func outboundServerSpec(co config.CustomOutbound) string {
	return sharelink.FromOutbound(co.Config).ServerSpec()
}

func outboundTransportSummary(co config.CustomOutbound) string {
	return trimText(sharelink.FromOutbound(co.Config).TransportSummary(), 20)
}

func outboundDNSSummary(co config.CustomOutbound, fallback string) string {
	if len(co.DNSServers) == 0 {
		return fallback
	}
	return trimText(fallback+" "+strings.Join(co.DNSServers, ","), 48)
}

func normalizeDNSFlags(strategy string, servers []string, reset bool) (string, []string, error) {
	if reset {
		if strings.TrimSpace(strategy) != "" || len(servers) > 0 {
			return "", nil, fmt.Errorf("--reset cannot be combined with --strategy or --servers")
		}
		return "", nil, nil
	}

	normalizedServers := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, server := range servers {
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		normalizedServers = append(normalizedServers, server)
	}

	strategy = strings.TrimSpace(strategy)
	if strategy == "" {
		return "", normalizedServers, nil
	}

	normalizedStrategy, ok := xray.NormalizeDNSQueryStrategy(strategy)
	if !ok {
		return "", nil, fmt.Errorf("unsupported strategy %q (allowed: UseIP, UseIPv4, UseIPv6)", strategy)
	}
	return normalizedStrategy, normalizedServers, nil
}

func applyDNSConfigUpdate(co *config.CustomOutbound, strategy string, servers []string, reset bool) {
	if reset {
		co.DNSStrategy = ""
		co.DNSServers = nil
		return
	}
	if strategy != "" {
		co.DNSStrategy = strategy
	}
	if len(servers) > 0 {
		co.DNSServers = servers
	}
}

func trimText(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	if limit <= 3 {
		return value[:limit]
	}
	return value[:limit-3] + "..."
}

// outputIsTerminal reports whether the command output writer is a terminal.
func outputIsTerminal(out io.Writer) bool {
	f, ok := out.(*os.File)
	return ok && ui.IsTerminal(f.Fd())
}

// printRelayCompletion writes a locked completion line for concurrent
// multi-node queues, where a single-node spinner cannot represent progress.
func printRelayCompletion(out io.Writer, colorEnabled bool, alias string, success bool, summary string) {
	glyph := ui.Green(ui.SymCheck, colorEnabled)
	if !success {
		glyph = ui.Red(ui.SymCross, colorEnabled)
	}
	fmt.Fprintf(out, "%s [%s] %s\n", glyph, alias, summary)
}

var testOutboundCmd = &cobra.Command{
	Use:   "test [alias...]",
	Short: "Verify relay node connectivity and protocol health",
	Long: strings.TrimSpace(`
Test relay node connectivity (TCP/UDP transport and exit IP).
With no alias, all configured nodes are queued. --concurrency controls how
many nodes are tested in parallel across the queue; probes within a single
node already run in parallel.
`),
	Example: strings.TrimSpace(`
  xray-proxya relay test
  xray-proxya relay test hk-01
  xray-proxya relay test --full --concurrency 2
  xray-proxya relay test hk-01 jp-02 --json
`),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE: func(cmd *cobra.Command, args []string) error {
		if relayTestConcurrency < 1 || relayTestConcurrency > 16 {
			return fmt.Errorf("Invalid concurrency: %d (must be between 1 and 16)", relayTestConcurrency)
		}
		out := cmd.OutOrStdout()
		colorEnabled := ui.IsColorEnabled()
		cfg, _ := config.LoadConfigEx(true)
		if cfg == nil {
			return fmt.Errorf("Failed to load staging config.")
		}

		mode := relaytest.ModeSimple
		if relayTestFull {
			mode = relaytest.ModeFull
		}

		ctx := context.Background()

		progressTTY := outputIsTerminal(out) && !relayTestNoProgress
		disabled := relayTestJSON || relayTestNoProgress

		// 1. Single node test
		if len(args) == 1 {
			target := args[0]
			found := false
			for _, co := range cfg.CustomOutbounds {
				if co.Alias == target {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("Relay '%s' not found.", target)
			}

			renderer := ui.NewProgressRenderer(out, progressTTY, disabled)
			renderer.Start(target, "Testing transport (TCP & UDP)...")

			res, err := relaytest.RunTest(ctx, cfg, target, mode)
			if err != nil {
				res = &relaytest.TestResult{
					Alias:  target,
					Mode:   mode,
					Status: relaytest.StatusFail,
					Error:  err.Error(),
				}
			}
			isSuccess := res.Status == relaytest.StatusPass || res.Status == relaytest.StatusWarn
			renderer.Complete(target, isSuccess, relaytest.FormatDoneSummary(res))
			renderer.Stop()

			if relayTestJSON {
				jsonOut, _ := relaytest.RenderJSON(res)
				fmt.Fprintln(out, jsonOut)
			} else {
				if !relayTestNoProgress {
					fmt.Fprintln(out)
				}
				fmt.Fprint(out, relaytest.RenderSingleCard(res))
			}
			if res.Status == relaytest.StatusFail {
				return &SilentError{Err: fmt.Errorf("relay test failed for '%s'", target)}
			}
			return nil
		}

		// 2. Multiple nodes or all nodes (Queue execution)
		var targets []string
		if len(args) > 1 {
			for _, a := range args {
				found := false
				for _, co := range cfg.CustomOutbounds {
					if co.Alias == a {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("Relay '%s' not found.", a)
				}
				targets = append(targets, a)
			}
		} else {
			if len(cfg.CustomOutbounds) == 0 {
				if relayTestJSON {
					fmt.Fprintln(out, "[]")
					return nil
				}
				fmt.Fprintln(out, ui.Notice("No custom relay nodes configured."))
				return nil
			}
			for _, co := range cfg.CustomOutbounds {
				targets = append(targets, co.Alias)
			}
		}

		if !relayTestJSON {
			modeLabel := "Simple"
			if relayTestFull {
				modeLabel = "Full Diagnostics"
			}
			concSuffix := ""
			if relayTestConcurrency > 1 {
				concSuffix = fmt.Sprintf(", Concurrency: %d", relayTestConcurrency)
			}
			fmt.Fprintf(out, "%s Starting relay connectivity test queue (%d nodes, Mode: %s%s)...\n\n", ui.Cyan("▸", colorEnabled), len(targets), modeLabel, concSuffix)
		}

		var results []*relaytest.TestResult
		if relayTestConcurrency > 1 {
			var onComplete func(*relaytest.TestResult)
			if !disabled {
				onComplete = func(res *relaytest.TestResult) {
					success := res.Status == relaytest.StatusPass || res.Status == relaytest.StatusWarn
					printRelayCompletion(out, colorEnabled, res.Alias, success, relaytest.FormatDoneSummary(res))
				}
			}
			results, _ = relaytest.RunTestsWithProgress(ctx, cfg, targets, mode, relayTestConcurrency, relayTestFailFast, onComplete)
		} else {
			renderer := ui.NewProgressRenderer(out, progressTTY, disabled)
			defer renderer.Stop()
			for _, target := range targets {
				select {
				case <-ctx.Done():
					return ctx.Err()
				default:
				}

				renderer.Start(target, "Testing transport (TCP & UDP)...")
				res, err := relaytest.RunTest(ctx, cfg, target, mode)
				if err != nil {
					res = &relaytest.TestResult{
						Alias:  target,
						Mode:   mode,
						Status: relaytest.StatusFail,
						Error:  err.Error(),
					}
				}
				isSuccess := res.Status == relaytest.StatusPass || res.Status == relaytest.StatusWarn
				renderer.Complete(target, isSuccess, relaytest.FormatDoneSummary(res))
				results = append(results, res)

				if relayTestFailFast && res.Status == relaytest.StatusFail {
					break
				}
			}
		}

		if relayTestJSON {
			jsonOut, _ := relaytest.RenderJSON(results)
			fmt.Fprintln(out, jsonOut)
		} else {
			if !disabled {
				fmt.Fprintln(out)
			}
			fmt.Fprint(out, relaytest.RenderTable(results))
		}
		for _, res := range results {
			if res != nil && res.Status == relaytest.StatusFail {
				return &SilentError{Err: fmt.Errorf("relay test failed")}
			}
		}
		return nil
	},
}

var infoOutboundCmd = &cobra.Command{
	Use:   "info [alias...]",
	Short: "Fetch detailed landing profile and media unlock status",
	Long: strings.TrimSpace(`
Fetch the landing profile (exit IP, geo, ASN) and streaming/AI unlock status
for a relay node. With no alias, all configured nodes are queued.
--concurrency controls how many nodes are probed in parallel across the
queue; probes within a single node already run in parallel.
`),
	Example: strings.TrimSpace(`
  xray-proxya relay info
  xray-proxya relay info hk-01 --full
  xray-proxya relay info --ipv4 --concurrency 2
  xray-proxya relay info hk-01 jp-02 --json
`),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE: func(cmd *cobra.Command, args []string) error {
		if relayInfoConcurrency < 1 || relayInfoConcurrency > 16 {
			return fmt.Errorf("Invalid concurrency: %d (must be between 1 and 16)", relayInfoConcurrency)
		}
		out := cmd.OutOrStdout()
		colorEnabled := ui.IsColorEnabled()
		cfg, _ := config.LoadConfigEx(true)
		if cfg == nil {
			return fmt.Errorf("Failed to load staging config.")
		}

		mode := relayinfo.ModeSimple
		if relayInfoFull {
			mode = relayinfo.ModeFull
		}

		family := relayinfo.IPFamilyAuto
		if relayInfoNatural {
			family = relayinfo.IPFamilyNatural
		} else if relayInfoIPv6 && !relayInfoIPv4 {
			family = relayinfo.IPFamilyIPv6
		} else if relayInfoIPv4 && !relayInfoIPv6 {
			family = relayinfo.IPFamilyIPv4
		}

		ctx := context.Background()

		progressTTY := outputIsTerminal(out) && !relayInfoNoProgress
		disabled := relayInfoJSON || relayInfoNoProgress

		// 1. Single node
		if len(args) == 1 {
			target := args[0]
			found := false
			for _, co := range cfg.CustomOutbounds {
				if co.Alias == target {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("Relay '%s' not found.", target)
			}

			renderer := ui.NewProgressRenderer(out, progressTTY, disabled)
			renderer.Start(target, "Probing exit IP and streaming unlocks...")

			res, err := relayinfo.RunInfo(ctx, cfg, target, mode, family)
			if err != nil {
				res = &relayinfo.InfoResult{
					Alias:  target,
					Mode:   mode,
					Family: family,
					Error:  err.Error(),
				}
			}
			renderer.Complete(target, !res.Failed(), relayinfo.FormatDoneSummary(res))
			renderer.Stop()

			if relayInfoJSON {
				jsonOut, _ := relayinfo.RenderJSON(res)
				fmt.Fprintln(out, jsonOut)
			} else {
				if !relayInfoNoProgress {
					fmt.Fprintln(out)
				}
				fmt.Fprint(out, relayinfo.RenderSingleCard(res))
			}
			if res.Failed() {
				return &SilentError{Err: fmt.Errorf("relay info probe failed for '%s'", target)}
			}
			return nil
		}

		// 2. Multiple nodes or all nodes (Queue execution)
		var targets []string
		if len(args) > 1 {
			for _, a := range args {
				found := false
				for _, co := range cfg.CustomOutbounds {
					if co.Alias == a {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("Relay '%s' not found.", a)
				}
				targets = append(targets, a)
			}
		} else {
			if len(cfg.CustomOutbounds) == 0 {
				if relayInfoJSON {
					fmt.Fprintln(out, "[]")
					return nil
				}
				fmt.Fprintln(out, ui.Notice("No custom relay nodes configured."))
				return nil
			}
			for _, co := range cfg.CustomOutbounds {
				targets = append(targets, co.Alias)
			}
		}

		if !relayInfoJSON {
			concSuffix := ""
			if relayInfoConcurrency > 1 {
				concSuffix = fmt.Sprintf(", Concurrency: %d", relayInfoConcurrency)
			}
			fmt.Fprintf(out, "%s Starting relay info probe queue (%d nodes, Family: %s%s)...\n\n", ui.Cyan("▸", colorEnabled), len(targets), family, concSuffix)
		}

		var results []*relayinfo.InfoResult
		if relayInfoConcurrency > 1 {
			var onComplete func(*relayinfo.InfoResult)
			if !disabled {
				onComplete = func(res *relayinfo.InfoResult) {
					printRelayCompletion(out, colorEnabled, res.Alias, !res.Failed(), relayinfo.FormatDoneSummary(res))
				}
			}
			results, _ = relayinfo.RunInfosWithProgress(ctx, cfg, targets, mode, family, relayInfoConcurrency, relayInfoFailFast, onComplete)
		} else {
			renderer := ui.NewProgressRenderer(out, progressTTY, disabled)
			defer renderer.Stop()
			for _, target := range targets {
				select {
				case <-ctx.Done():
					return ctx.Err()
				default:
				}

				renderer.Start(target, "Probing exit IP and streaming unlocks...")
				res, err := relayinfo.RunInfo(ctx, cfg, target, mode, family)
				if err != nil {
					res = &relayinfo.InfoResult{
						Alias:  target,
						Mode:   mode,
						Family: family,
						Error:  err.Error(),
					}
				}
				renderer.Complete(target, !res.Failed(), relayinfo.FormatDoneSummary(res))
				results = append(results, res)

				if relayInfoFailFast && res.Failed() {
					break
				}
			}
		}

		if relayInfoJSON {
			jsonOut, _ := relayinfo.RenderJSON(results)
			fmt.Fprintln(out, jsonOut)
		} else {
			if !disabled {
				fmt.Fprintln(out)
			}
			fmt.Fprint(out, relayinfo.RenderTable(results))
		}
		for _, res := range results {
			if res != nil && res.Failed() {
				return &SilentError{Err: fmt.Errorf("relay info probe failed")}
			}
		}
		return nil
	},
}

func fetchText(client *http.Client, url string) string {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "xray-proxya/"+Version)
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func fetchFamilyIP(client *http.Client, family string) string {
	var urls []string
	switch family {
	case "4":
		urls = []string{"https://v4.ident.me", "https://ipv4.icanhazip.com", "https://api4.ipify.org"}
	case "6":
		urls = []string{"https://v6.ident.me", "https://ipv6.icanhazip.com", "https://api6.ipify.org"}
	default:
		urls = []string{"https://ident.me", "https://icanhazip.com", "https://api.ipify.org"}
	}
	for _, url := range urls {
		if ip := fetchText(client, url); ip != "" {
			return ip
		}
	}
	return ""
}

var probeLocalOutboundCmd = &cobra.Command{
	Use:               "probe-local <alias>",
	Short:             "Probe a relay's bound local socks/http listeners",
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE: func(cmd *cobra.Command, args []string) error {
		alias := args[0]
		cfg, _ := config.LoadConfigEx(true)
		if cfg == nil {
			return fmt.Errorf("Failed to load staging config.")
		}
		for _, co := range cfg.CustomOutbounds {
			if co.Alias != alias {
				continue
			}
			if !co.HasLocalProxy() {
				return fmt.Errorf("Relay '%s' has no bound local proxy. Use 'xray-proxya proxy set %s -p <socks_port>' or '--http-port <http_port>'.", alias, alias)
			}
			runProxyProbeTarget(alias, co)
			return nil
		}
		return fmt.Errorf("Relay '%s' not found.", alias)
	},
}

var resolveOutboundCmd = &cobra.Command{
	Use:   "resolve <alias> <domain>",
	Short: "Resolve a domain through a relay's DNS path",
	Long: strings.TrimSpace(`
Start a temporary Xray instance with the selected relay and send explicit DNS
queries through that relay's configured DNS path.

This is useful for verifying per-relay DNS overrides from 'relay set-dns'
without changing the running service.
`),
	Example: strings.TrimSpace(`
  xray-proxya relay resolve test1 openai.com
  xray-proxya relay resolve via-a-test1 example.org
`),
	Args: cobra.ExactArgs(2),
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) == 0 {
			return getRelayAliases(), cobra.ShellCompDirectiveNoFileComp
		}
		return nil, cobra.ShellCompDirectiveNoFileComp
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		alias, domain := args[0], args[1]
		cfg, _ := config.LoadConfigEx(true)
		if cfg == nil {
			return fmt.Errorf("Failed to load staging config.")
		}

		found := false
		for _, co := range cfg.CustomOutbounds {
			if co.Alias == alias {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("Relay '%s' not found.", alias)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		session, err := relaytest.StartTestSession(ctx, cfg, alias, relaytest.WithDNS())
		if err != nil {
			return fmt.Errorf("Failed to start test session: %w", err)
		}
		defer session.Close()

		for _, queryType := range []struct {
			label string
			value uint16
		}{
			{label: "A", value: xray.DNSTypeA},
			{label: "AAAA", value: xray.DNSTypeAAAA},
		} {
			answers, duration, err := session.ResolveDNS(domain, queryType.value, 3)
			if err != nil {
				fmt.Printf("%s  %s  ✖ %v\n", alias, queryType.label, err)
				continue
			}
			if len(answers) == 0 {
				fmt.Printf("%s  %s  ▲ no records (%dms)\n", alias, queryType.label, duration.Milliseconds())
				continue
			}
			fmt.Printf("%s  %s  %s  (%dms)\n", alias, queryType.label, strings.Join(answers, ", "), duration.Milliseconds())
		}
		return nil
	},
}

var speedOutboundCmd = &cobra.Command{
	Use:   "speed [alias...]",
	Short: "Measure relay throughput and latency across providers",
	Long: strings.TrimSpace(`
Measure relay throughput and latency through a speed test provider.
With no alias, all configured nodes are queued. Nodes are tested
sequentially (FIFO) so parallel traffic cannot distort measurements;
use --threads or --auto to parallelize streams within a single node.
`),
	Example: strings.TrimSpace(`
  xray-proxya relay speed hk-01 --auto --chart
  xray-proxya relay speed --provider mlab --both
  xray-proxya relay speed hk-01 jp-02 --json
`),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		colorEnabled := ui.IsColorEnabled()
		cfg, _ := config.LoadConfigEx(true)
		if cfg == nil {
			return fmt.Errorf("Failed to load staging config.")
		}

		sizeLimit := int64(25 * 1024 * 1024)
		if relaySpeedSize != "" {
			var err error
			sizeLimit, err = relayspeed.ParseSize(relaySpeedSize)
			if err != nil {
				return fmt.Errorf("Invalid size: %w", err)
			}
		}

		direction := relayspeed.DirectionDownload
		if relaySpeedBoth || (relaySpeedDownload && relaySpeedUpload) {
			direction = relayspeed.DirectionBoth
		} else if relaySpeedUpload {
			direction = relayspeed.DirectionUpload
		}

		if relaySpeedThreads < 1 || relaySpeedThreads > 16 {
			return fmt.Errorf("Invalid threads: %d (must be between 1 and 16)", relaySpeedThreads)
		}

		customDL := relaySpeedLink
		if relaySpeedLinkDL != "" {
			customDL = relaySpeedLinkDL
		}
		customUL := relaySpeedLink
		if relaySpeedLinkUL != "" {
			customUL = relaySpeedLinkUL
		}

		durationSec := 0
		if relaySpeedTime != "" {
			var err error
			durationSec, err = relayspeed.ParseTime(relaySpeedTime)
			if err != nil {
				return fmt.Errorf("Invalid time duration: %w", err)
			}
		}

		fixedSize := cmd.Flags().Changed("size")
		autoMode := relaySpeedAuto && !fixedSize

		threads := relaySpeedThreads
		if !cmd.Flags().Changed("threads") {
			if relaySpeedProvider == "fast" || relaySpeedProvider == "netflix" {
				threads = 8
			} else if relaySpeedProvider == "ookla" || relaySpeedProvider == "speedtest" {
				threads = 4
			}
		}

		opts := relayspeed.Options{
			Provider:          relaySpeedProvider,
			Direction:         direction,
			SizeBytes:         sizeLimit,
			DurationSeconds:   durationSec,
			Threads:           threads,
			CustomDownloadURL: customDL,
			CustomUploadURL:   customUL,
			Auto:              autoMode,
			FixedSize:         fixedSize,
		}

		ctx := context.Background()

		progressTTY := outputIsTerminal(out) && !relaySpeedNoProgress
		disabled := relaySpeedJSON || relaySpeedNoProgress

		// Single node test
		if len(args) == 1 {
			target := args[0]
			found := false
			for _, co := range cfg.CustomOutbounds {
				if co.Alias == target {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("Relay '%s' not found.", target)
			}

			renderer := relayspeed.NewProgressRenderer(out, progressTTY, disabled)
			renderer.StartNode(target)

			res, err := relayspeed.RunSpeed(ctx, cfg, target, opts, renderer.ProgressCallback())
			if err != nil {
				res = &relayspeed.SpeedResult{
					Alias:    target,
					Provider: opts.Provider,
					Error:    err.Error(),
				}
			}
			renderer.CompleteNode(res)
			renderer.Stop()

			if relaySpeedJSON {
				jsonOut, _ := relayspeed.RenderJSON(res)
				fmt.Fprintln(out, jsonOut)
			} else {
				if !relaySpeedNoProgress {
					fmt.Fprintln(out)
				}
				fmt.Fprint(out, relayspeed.RenderSingleCardWithChart(res, relaySpeedChart, colorEnabled))
			}
			if res.Error != "" {
				return &SilentError{Err: fmt.Errorf("relay speed test failed for '%s'", target)}
			}
			return nil
		}

		// Multiple nodes / All nodes (Queue execution)
		var targets []string
		if len(args) > 1 {
			for _, a := range args {
				found := false
				for _, co := range cfg.CustomOutbounds {
					if co.Alias == a {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("Relay '%s' not found.", a)
				}
				targets = append(targets, a)
			}
		} else {
			if len(cfg.CustomOutbounds) == 0 {
				if relaySpeedJSON {
					fmt.Fprintln(out, "[]")
					return nil
				}
				fmt.Fprintln(out, ui.Notice("No custom relay nodes configured."))
				return nil
			}
			for _, co := range cfg.CustomOutbounds {
				targets = append(targets, co.Alias)
			}
		}

		if !relaySpeedJSON {
			providerName := opts.Provider
			if providerName == "" {
				providerName = "cloudflare"
			}
			fmt.Fprintf(out, "%s Starting speed test queue (%d nodes, Provider: %s)...\n\n", ui.Cyan("▸", colorEnabled), len(targets), providerName)
		}

		renderer := relayspeed.NewProgressRenderer(out, progressTTY, disabled)
		defer renderer.Stop()

		var results []*relayspeed.SpeedResult
		for _, target := range targets {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}

			renderer.StartNode(target)
			res, err := relayspeed.RunSpeed(ctx, cfg, target, opts, renderer.ProgressCallback())
			if err != nil {
				res = &relayspeed.SpeedResult{
					Alias:    target,
					Provider: opts.Provider,
					Error:    err.Error(),
				}
			}
			renderer.CompleteNode(res)
			results = append(results, res)
		}

		if relaySpeedJSON {
			jsonOut, _ := relayspeed.RenderJSON(results)
			fmt.Fprintln(out, jsonOut)
		} else {
			if !relaySpeedNoProgress {
				fmt.Fprintln(out)
			}
			fmt.Fprint(out, relayspeed.RenderTableWithChart(results, relaySpeedChart, colorEnabled))
		}
		for _, res := range results {
			if res != nil && res.Error != "" {
				return &SilentError{Err: fmt.Errorf("relay speed test failed")}
			}
		}
		return nil
	},
}

func probeBoundProxy(proxyURL string) map[string]string {
	results := map[string]string{"IPv4": "N/A", "IPv6": "N/A"}
	transport := &http.Transport{Proxy: func(req *http.Request) (*url.URL, error) { return url.Parse(proxyURL) }}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	if wantIPv4() {
		if ip := fetchFamilyIP(client, "4"); ip != "" {
			results["IPv4"] = ip
		}
	}
	if wantIPv6() {
		if ip := fetchFamilyIP(client, "6"); ip != "" {
			results["IPv6"] = ip
		}
	}
	return results
}

func printProxyProbe(alias, proto string, results map[string]string) {
	fmt.Printf("[%s/%s] → IPv4: %s │ IPv6: %s\n", alias, proto, results["IPv4"], results["IPv6"])
}

func choosePrimaryIP(v4, v6 string) string {
	if outboundIPv6 && !outboundIPv4 && v6 != "" {
		return v6
	}
	if outboundIPv4 && !outboundIPv6 && v4 != "" {
		return v4
	}
	if v4 != "" {
		return v4
	}
	if v6 != "" {
		return v6
	}
	return "Unknown"
}

func wantIPv4() bool {
	return outboundIPv4 || !outboundIPv6
}

func wantIPv6() bool {
	return outboundIPv6 || !outboundIPv4
}

func valueOrNA(v string) string {
	if v == "" {
		return "N/A"
	}
	return v
}

func runRemoveOutbound(cmd *cobra.Command, args []string) error {
	alias := args[0]
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config: %v", err)
	}
	newOutbounds := []config.CustomOutbound{}
	found := false
	for _, co := range cfg.CustomOutbounds {
		if co.Alias == alias {
			found = true
			continue
		}
		newOutbounds = append(newOutbounds, co)
	}
	if !found {
		return fmt.Errorf("Relay '%s' not found.", alias)
	}
	cfg.CustomOutbounds = newOutbounds
	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("Failed to save staging config: %w", err)
	}
	fmt.Printf("✔ Deleted '%s' from STAGING.\n", alias)
	fmt.Println("→ Run 'apply' to commit changes.")
	return nil
}

var removeOutboundCmd = &cobra.Command{
	Use:               "remove <alias>",
	Aliases:           []string{"rm", "del", "delete"},
	Short:             "Remove a relay node from STAGING",
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE:              runRemoveOutbound,
}

func runBindInterface(cmd *cobra.Command, args []string) error {
	alias, ifaceName := args[0], args[1]
	bindAddr, _ := cmd.Flags().GetString("addr")
	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		cfg = &config.UserConfig{UUID: uuid.New().String(), Role: config.RoleServer}
	}
	if bindAddr == "" {
		iface, err := net.InterfaceByName(ifaceName)
		if err == nil {
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
					bindAddr = ipnet.IP.String()
					break
				}
			}
		}
	}
	out, err := xray.ParseInterfaceBind(ifaceName, bindAddr)
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	newCO := config.CustomOutbound{Alias: alias, Enabled: true, UserUUID: uuid.New().String(), Config: out}
	cfg.CustomOutbounds = append(cfg.CustomOutbounds, newCO)
	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("Failed to save staging config: %w", err)
	}
	fmt.Println("✔ Interface binding added to STAGING.")
	fmt.Println("→ Run 'apply' to commit changes.")
	return nil
}

var bindInterfaceCmd = &cobra.Command{
	Use:   "bind-interface <alias> <interface>",
	Short: "Create a direct relay bound to a local interface (STAGING)",
	Args:  cobra.ExactArgs(2),
	RunE:  runBindInterface,
}

func runSetDNSRelay(cmd *cobra.Command, args []string) error {
	alias := args[0]
	strategy, _ := cmd.Flags().GetString("strategy")
	servers, _ := cmd.Flags().GetStringSlice("servers")
	reset, _ := cmd.Flags().GetBool("reset")
	normalizedStrategy, normalizedServers, err := normalizeDNSFlags(strategy, servers, reset)
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	if normalizedStrategy == "" && len(normalizedServers) == 0 && !reset {
		return fmt.Errorf("You must specify --strategy, --servers, or --reset")
	}
	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}
	for i, co := range cfg.CustomOutbounds {
		if co.Alias == alias {
			applyDNSConfigUpdate(&cfg.CustomOutbounds[i], normalizedStrategy, normalizedServers, reset)
			if err := cfg.SaveEx(true); err != nil {
				return fmt.Errorf("Failed to save staging config: %w", err)
			}
			if reset {
				fmt.Printf("✔ DNS config reset for '%s'.\n", alias)
			} else {
				fmt.Printf("✔ DNS config updated for '%s'.\n", alias)
			}
			fmt.Println("→ Run 'apply' to commit changes.")
			return nil
		}
	}
	return fmt.Errorf("Relay '%s' not found.", alias)
}

var setDNSRelayCmd = &cobra.Command{
	Use:   "set-dns <alias>",
	Short: "Configure DNS strategy for a relay (STAGING)",
	Long: strings.TrimSpace(`
Override the DNS behavior of a specific relay in the staging config.

You can set a DNS query strategy, provide dedicated upstream DNS servers, or
clear the relay-specific override with --reset. After reset, the relay falls
back to the global default DNS behavior generated from the active config.
`),
	Example: strings.TrimSpace(`
  xray-proxya relay set-dns test1 --strategy UseIPv4
  xray-proxya relay set-dns test1 --servers 1.1.1.1,8.8.8.8
  xray-proxya relay set-dns test1 --strategy UseIP --servers https://dns.google/dns-query
  xray-proxya relay set-dns test1 --reset
`),
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE:              runSetDNSRelay,
}

func runSetPrivateTargetsRelay(cmd *cobra.Command, args []string) error {
	alias := args[0]
	allow, err := strconv.ParseBool(args[1])
	if err != nil {
		return fmt.Errorf("Value must be true or false.")
	}
	cfg, err := config.LoadConfigEx(true)
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	if !setRelayPrivateTargets(cfg, alias, allow) {
		return fmt.Errorf("Relay '%s' not found.", alias)
	}
	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("%w", err)
	}
	state := "blocked"
	if allow {
		state = "allowed"
	}
	fmt.Printf("✔ Private targets are %s for relay '%s' in STAGING.\n", state, alias)
	fmt.Println("→ Run 'apply' to commit changes.")
	return nil
}

var setOutboundCmd = &cobra.Command{
	Use:               "set <alias>",
	Short:             "Configure parameters for a relay node in STAGING",
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE:              runSetOutbound,
}

func runSetOutbound(cmd *cobra.Command, args []string) error {
	alias := args[0]
	hasPrivate := cmd.Flags().Changed("private")
	hasNoPrivate := cmd.Flags().Changed("no-private")

	if !hasPrivate && !hasNoPrivate {
		return fmt.Errorf("No parameter supplied")
	}
	if hasPrivate && hasNoPrivate {
		return fmt.Errorf("Conflicting flags specified")
	}

	var allow bool
	if hasPrivate {
		val, err := cmd.Flags().GetBool("private")
		if err != nil {
			return err
		}
		allow = val
	} else {
		val, err := cmd.Flags().GetBool("no-private")
		if err != nil {
			return err
		}
		allow = !val
	}

	cfg, err := config.LoadConfigEx(true)
	if err != nil {
		return fmt.Errorf("%w", err)
	}
	if !setRelayPrivateTargets(cfg, alias, allow) {
		return fmt.Errorf("Relay '%s' not found.", alias)
	}
	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("%w", err)
	}
	state := "blocked"
	if allow {
		state = "allowed"
	}
	fmt.Printf("✔ Private targets are %s for relay '%s' in STAGING.\n", state, alias)
	fmt.Println("→ Run 'apply' to commit changes.")
	return nil
}

var setPrivateTargetsRelayCmd = &cobra.Command{
	Use:    "set-private-targets <alias> <true|false>",
	Hidden: true,
	Short:  "Allow or block relay access to next-hop private addresses (STAGING)",
	Long: strings.TrimSpace(`
Each relay link authenticates as the user associated with its outbound. By
default, that user cannot forward loopback or private-address requests to the
next hop: such requests stay direct on this server.

Set this to true only when the next hop intentionally exposes a private
service through this relay, such as a remote PathLink agent on 127.0.0.1.
`),
	Example: strings.TrimSpace(`
  xray-proxya relay set-private-targets remote true
  xray-proxya relay set-private-targets remote false
`),
	Args: cobra.ExactArgs(2),
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) == 0 {
			return getRelayAliases(), cobra.ShellCompDirectiveNoFileComp
		}
		if len(args) == 1 {
			return []string{"true", "false"}, cobra.ShellCompDirectiveNoFileComp
		}
		return nil, cobra.ShellCompDirectiveNoFileComp
	},
	RunE: runSetPrivateTargetsRelay,
}

func setRelayPrivateTargets(cfg *config.UserConfig, alias string, allow bool) bool {
	for i := range cfg.CustomOutbounds {
		if cfg.CustomOutbounds[i].Alias == alias {
			cfg.CustomOutbounds[i].AllowPrivateTargets = allow
			return true
		}
	}
	return false
}

func buildDNSProbeQuery() []byte {
	return []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x06, 'g', 'o', 'o', 'g', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01,
	}
}

func init() {
	bindInterfaceCmd.Flags().StringP("addr", "a", "", "Specific IP address to bind")
	setDNSRelayCmd.Flags().StringP("strategy", "s", "", "DNS query strategy: UseIP, UseIPv4, or UseIPv6")
	setDNSRelayCmd.Flags().StringSliceP("servers", "v", []string{}, "DNS servers for this relay, e.g. https://dns.google/dns-query or 1.1.1.1")
	setDNSRelayCmd.Flags().BoolP("reset", "r", false, "Clear relay-specific DNS overrides and return to the default DNS config")
	testOutboundCmd.Flags().BoolVarP(&relayTestFull, "full", "f", false, "Run complete diagnostic mode including modern web protocols and UDP stack")
	testOutboundCmd.Flags().BoolVar(&relayTestJSON, "json", false, "Output test results in JSON format")
	testOutboundCmd.Flags().IntVar(&relayTestConcurrency, "concurrency", 4, "Number of nodes to test concurrently (multi-node queue only, 1-16)")
	testOutboundCmd.Flags().BoolVar(&relayTestNoProgress, "no-progress", false, "Disable live progress bar and terminal animations")
	testOutboundCmd.Flags().BoolVarP(&relayTestFailFast, "fail-fast", "x", false, "Cancel remaining test queue on first node failure")
	infoOutboundCmd.Flags().BoolVarP(&relayInfoFull, "full", "f", false, "Run complete profile and unlock mode including timezone and local time")
	infoOutboundCmd.Flags().BoolVar(&relayInfoJSON, "json", false, "Output info results in JSON format")
	infoOutboundCmd.Flags().IntVar(&relayInfoConcurrency, "concurrency", 4, "Number of nodes to probe concurrently (multi-node queue only, 1-16)")
	infoOutboundCmd.Flags().BoolVarP(&relayInfoIPv4, "ipv4", "4", false, "Force IPv4 stack for unlock and profile testing")
	infoOutboundCmd.Flags().BoolVarP(&relayInfoIPv6, "ipv6", "6", false, "Force IPv6 stack for unlock and profile testing")
	infoOutboundCmd.Flags().BoolVarP(&relayInfoNatural, "natural", "n", false, "Use natural dual-stack DNS resolution and domain routing")
	infoOutboundCmd.Flags().BoolVar(&relayInfoNoProgress, "no-progress", false, "Disable live progress bar and terminal animations")
	infoOutboundCmd.Flags().BoolVarP(&relayInfoFailFast, "fail-fast", "x", false, "Cancel remaining probe queue on first node failure")
	probeLocalOutboundCmd.Flags().BoolVarP(&outboundIPv4, "ipv4", "4", false, "Probe IPv4")
	probeLocalOutboundCmd.Flags().BoolVarP(&outboundIPv6, "ipv6", "6", false, "Probe IPv6")
	speedOutboundCmd.Flags().StringVarP(&relaySpeedProvider, "provider", "p", "cloudflare", "Speed test provider (cloudflare, fast, mlab, ookla, custom; aliases: cf, netflix, ndt7, speedtest)")
	speedOutboundCmd.Flags().BoolVar(&relaySpeedJSON, "json", false, "Output speed test results in JSON format")
	speedOutboundCmd.Flags().BoolVarP(&relaySpeedDownload, "download", "d", false, "Run a download speed test")
	speedOutboundCmd.Flags().BoolVarP(&relaySpeedUpload, "upload", "u", false, "Run an upload speed test")
	speedOutboundCmd.Flags().BoolVarP(&relaySpeedBoth, "both", "b", false, "Run both download and upload speed tests")
	speedOutboundCmd.Flags().BoolVarP(&relaySpeedAuto, "auto", "a", false, "Automatically detect node bandwidth and dynamically adjust test size")
	speedOutboundCmd.Flags().StringVarP(&relaySpeedSize, "size", "s", "25MB", "Maximum total transfer size (e.g. 10MB, 25MB, 50MB, 100MB)")
	speedOutboundCmd.Flags().StringVarP(&relaySpeedTime, "time", "t", "", "Speed test duration limit (e.g. 10s, 15sec, 1m, 1.5m; 0 = single pass)")
	speedOutboundCmd.Flags().IntVarP(&relaySpeedThreads, "threads", "P", 1, "Number of concurrent download streams (1-16)")
	speedOutboundCmd.Flags().StringVarP(&relaySpeedLink, "link", "l", "", "Custom speed test URL (for custom provider)")
	speedOutboundCmd.Flags().StringVar(&relaySpeedLinkDL, "link-download", "", "Custom download URL (for custom provider)")
	speedOutboundCmd.Flags().StringVar(&relaySpeedLinkUL, "link-upload", "", "Custom upload URL (for custom provider)")
	speedOutboundCmd.Flags().BoolVar(&relaySpeedNoProgress, "no-progress", false, "Disable live progress bar and terminal animations")
	speedOutboundCmd.Flags().BoolVarP(&relaySpeedChart, "chart", "c", false, "Display Unicode bandwidth waveforms and trend sparklines")
	_ = speedOutboundCmd.RegisterFlagCompletionFunc("provider", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return relayspeed.SupportedProviders(), cobra.ShellCompDirectiveNoFileComp
	})
	bindInterfaceCmd.ValidArgsFunction = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return getRelayAliases(), cobra.ShellCompDirectiveNoFileComp
		case 1:
			ifaces, err := net.Interfaces()
			if err != nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var names []string
			for _, iface := range ifaces {
				if iface.Name != "" {
					names = append(names, iface.Name)
				}
			}
			return names, cobra.ShellCompDirectiveNoFileComp
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	}
	setDNSRelayCmd.RegisterFlagCompletionFunc("strategy", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"UseIP", "UseIPv4", "UseIPv6"}, cobra.ShellCompDirectiveNoFileComp
	})
	setOutboundCmd.Flags().BoolP("private", "p", false, "Allow relay access to next-hop private addresses")
	setOutboundCmd.Flags().Bool("no-private", false, "Block relay access to next-hop private addresses")
	listOutboundCmd.Flags().BoolVar(&relayListJSON, "json", false, "Output relay list in JSON format")
	outboundCmd.AddCommand(addOutboundCmd, listOutboundCmd, testOutboundCmd, infoOutboundCmd, speedOutboundCmd, removeOutboundCmd, bindInterfaceCmd, setDNSRelayCmd, setOutboundCmd, setPrivateTargetsRelayCmd, probeLocalOutboundCmd, resolveOutboundCmd)
	rootCmd.AddCommand(outboundCmd)
}
