package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
	"xray-proxya/internal/ui"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var (
	gatewayDNSStatusJSON bool

	dnsSetListen   string
	dnsSetPort     int
	dnsSetOff      bool
	dnsSetMode      string
	dnsSetServers   []string
	dnsSetBootstrap string
	dnsSetStrategy  string
	dnsSetReset     bool
)

var gatewayDNSCmd = &cobra.Command{
	Use:   "dns",
	Short: "Manage gateway internal DNS resolution and static records (STAGING)",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		_ = cmd.Help()
	},
}

type GatewayDNSConfigJSON struct {
	Mode         string              `json:"mode"`
	Listen       string              `json:"listen"`
	Strategy     string              `json:"strategy"`
	Servers      []string            `json:"servers"`
	BootstrapDNS string              `json:"bootstrap_dns,omitempty"`
	Records      map[string][]string `json:"records"`
}

type GatewayDNSStatusJSON struct {
	Active  *GatewayDNSConfigJSON `json:"active"`
	Staging *GatewayDNSConfigJSON `json:"staging"`
}

var gatewayDNSStatusCmd = &cobra.Command{
	Use:     "show",
	Aliases: []string{"status"},
	Short:   "Show current gateway DNS configuration",
	Args:    cobra.NoArgs,
	RunE:    runGatewayDNSStatus,
}

func toGatewayDNSConfigJSON(g *config.GatewayConfig) *GatewayDNSConfigJSON {
	if g == nil {
		return nil
	}
	strategy := g.DNSStrategy
	if strategy == "" {
		strategy = "UseIP"
	}
	records := g.DNSRecords
	if records == nil {
		records = make(map[string][]string)
	}
	return &GatewayDNSConfigJSON{
		Mode:         g.EffectiveDNSMode(),
		Listen:       g.DNSListen,
		Strategy:     strategy,
		Servers:      g.DNSServers,
		BootstrapDNS: g.BootstrapDNS,
		Records:      records,
	}
}

func runGatewayDNSStatus(cmd *cobra.Command, args []string) error {
	activeCfg, _ := config.LoadConfigEx(false)
	stagingCfg, _ := config.LoadConfigEx(true)
	if activeCfg == nil && stagingCfg == nil {
		return fmt.Errorf("failed to load gateway configuration")
	}

	if gatewayDNSStatusJSON {
		var activeJSON, stagingJSON *GatewayDNSConfigJSON
		if activeCfg != nil {
			activeJSON = toGatewayDNSConfigJSON(&activeCfg.Gateway)
		}
		if stagingCfg != nil {
			stagingJSON = toGatewayDNSConfigJSON(&stagingCfg.Gateway)
		}
		out := GatewayDNSStatusJSON{
			Active:  activeJSON,
			Staging: stagingJSON,
		}
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode JSON: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	fmt.Println("\n🛰️ GATEWAY DNS CONFIGURATION")
	fmt.Println("--------------------------------------------------")
	printSection := func(label string, cfg *config.UserConfig) {
		fmt.Printf("%s:\n", label)
		if cfg == nil {
			fmt.Println("  (not configured)")
			return
		}
		mode := cfg.Gateway.EffectiveDNSMode()
		if cfg.Gateway.DNSMode == "" {
			mode = "intercept (default)"
		}
		listen := cfg.Gateway.DNSListen
		if listen == "" {
			listen = "(disabled)"
		}
		strategy := cfg.Gateway.DNSStrategy
		if strategy == "" {
			strategy = "UseIP (default)"
		}
		servers := "(default built-in)"
		if len(cfg.Gateway.DNSServers) > 0 {
			servers = strings.Join(cfg.Gateway.DNSServers, ", ")
		}
		bootstrap := "-"
		if cfg.Gateway.BootstrapDNS != "" {
			bootstrap = cfg.Gateway.BootstrapDNS
		}
		fmt.Printf("  Mode:        %s\n", mode)
		fmt.Printf("  Listen:      %s\n", listen)
		fmt.Printf("  Strategy:    %s\n", strategy)
		fmt.Printf("  Servers:     %s\n", servers)
		fmt.Printf("  Bootstrap:   %s\n", bootstrap)
		if len(cfg.Gateway.DNSRecords) == 0 {
			fmt.Println("  Records:     (none)")
		} else {
			fmt.Printf("  Records:     %d domain(s)\n", len(cfg.Gateway.DNSRecords))
			keys := make([]string, 0, len(cfg.Gateway.DNSRecords))
			for k := range cfg.Gateway.DNSRecords {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("    • %-26s -> %s\n", k, strings.Join(cfg.Gateway.DNSRecords[k], ", "))
			}
		}
	}

	printSection("ACTIVE", activeCfg)
	printSection("STAGING", stagingCfg)
	return nil
}

var gatewayDNSSetCmd = &cobra.Command{
	Use:   "set",
	Short: "Configure gateway DNS settings in STAGING",
	Args:  cobra.NoArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway dns set")
	},
	RunE:  runGatewayDNSSet,
}

func runGatewayDNSSet(cmd *cobra.Command, args []string) error {
	hasChanged := false
	cmd.Flags().Visit(func(f *pflag.Flag) {
		hasChanged = true
	})
	if !hasChanged {
		return fmt.Errorf("no flags specified. Run 'xray-proxya gateway dns set --help' for usage")
	}

	reset, _ := cmd.Flags().GetBool("reset")
	off, _ := cmd.Flags().GetBool("off")
	mode, _ := cmd.Flags().GetString("mode")
	listen, _ := cmd.Flags().GetString("listen")
	port, _ := cmd.Flags().GetInt("port")
	strategy, _ := cmd.Flags().GetString("strategy")
	servers, _ := cmd.Flags().GetStringSlice("servers")
	bootstrap, _ := cmd.Flags().GetString("bootstrap")

	if err := applyValidatedDNSSetParams(
		reset,
		off,
		cmd.Flags().Changed("mode"), mode,
		cmd.Flags().Changed("listen"), listen,
		cmd.Flags().Changed("port"), port,
		cmd.Flags().Changed("strategy"), strategy,
		cmd.Flags().Changed("servers"), servers,
		cmd.Flags().Changed("bootstrap"), bootstrap,
	); err != nil {
		return err
	}

	fmt.Println(ui.Success("Gateway DNS parameters updated in STAGING."))
	fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
	return nil
}

func applyValidatedDNSSetParams(
	reset, off bool,
	hasMode bool, mode string,
	hasListen bool, listen string,
	hasPort bool, port int,
	hasStrategy bool, strategy string,
	hasServers bool, servers []string,
	hasBootstrap bool, bootstrap string,
) error {
	var normMode string
	if hasMode {
		parsedMode, err := config.NormalizeDNSMode(mode)
		if err != nil {
			return fmt.Errorf("invalid --mode %q: must be intercept, local, or off", mode)
		}
		normMode = parsedMode
	}
	var normListen string
	if hasListen {
		_, _, parsed, err := config.ParseDNSListen(listen)
		if err != nil {
			return fmt.Errorf("invalid --listen %q: %w", listen, err)
		}
		normListen = parsed
	}
	if hasPort {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid --port %d: must be between 1 and 65535", port)
		}
	}
	var normStrategy string
	if hasStrategy {
		norm, ok := config.NormalizeDNSQueryStrategy(strategy)
		if !ok {
			return fmt.Errorf("invalid --strategy %q: must be UseIP, UseIPv4, or UseIPv6", strategy)
		}
		normStrategy = norm
	}
	var normServers []string
	if hasServers {
		for _, s := range servers {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			norm, err := config.ValidateDNSServerEntry(s)
			if err != nil {
				return fmt.Errorf("invalid --servers entry %q: %w", s, err)
			}
			normServers = append(normServers, norm)
		}
		if len(normServers) == 0 {
			return fmt.Errorf("invalid --servers: at least one valid DNS server is required (use --reset to clear)")
		}
	}
	var normBootstrap string
	clearBootstrap := false
	if hasBootstrap {
		bTrim := strings.TrimSpace(bootstrap)
		if bTrim == "" || strings.EqualFold(bTrim, "off") || strings.EqualFold(bTrim, "none") || strings.EqualFold(bTrim, "disabled") {
			clearBootstrap = true
		} else {
			if strings.Contains(bTrim, ",") || len(strings.Fields(bTrim)) > 1 {
				return fmt.Errorf("invalid --bootstrap %q: only a single DNS server entry is supported", bootstrap)
			}
			norm, err := config.ValidateDNSServerEntry(bTrim)
			if err != nil {
				return fmt.Errorf("invalid --bootstrap %q: %w", bootstrap, err)
			}
			normBootstrap = norm
		}
	}

	var curMode, curListen string
	if curCfg, err := config.LoadConfigEx(true); err == nil && curCfg != nil {
		curMode = curCfg.Gateway.EffectiveDNSMode()
		curListen = curCfg.Gateway.DNSListen
	} else if curCfg, err := config.LoadConfigEx(false); err == nil && curCfg != nil {
		curMode = curCfg.Gateway.EffectiveDNSMode()
		curListen = curCfg.Gateway.DNSListen
	}
	if curMode == "" {
		curMode = config.DNSModeIntercept
	}
	effectiveMode := curMode
	effectiveListen := curListen
	if reset {
		effectiveMode = config.DNSModeIntercept
		effectiveListen = ""
	}
	if off {
		effectiveListen = ""
	}
	if hasListen {
		effectiveListen = normListen
	}
	if hasPort {
		effectiveListen = fmt.Sprintf(":%d", port)
	}
	if hasMode {
		effectiveMode = normMode
	}
	if err := config.ValidateGatewayConfigDNS(&config.GatewayConfig{
		DNSMode:   effectiveMode,
		DNSListen: effectiveListen,
	}); err != nil {
		return err
	}

	err := gatewayconf.ModifyGatewayConf(func(content string) string {
		if reset {
			content = gatewayconf.DeleteSet(content, "dns_mode")
			content = gatewayconf.DeleteSet(content, "dns_listen")
			content = gatewayconf.DeleteSet(content, "dns_strategy")
			content = gatewayconf.DeleteSet(content, "dns_servers")
			content = gatewayconf.DeleteSet(content, "bootstrap_dns")
		}
		if off {
			content = gatewayconf.UpdateSet(content, "dns_listen", "off")
		}
		if hasMode {
			content = gatewayconf.UpdateSet(content, "dns_mode", normMode)
		}
		if hasListen {
			content = gatewayconf.UpdateSet(content, "dns_listen", normListen)
		}
		if hasPort {
			content = gatewayconf.UpdateSet(content, "dns_listen", fmt.Sprintf(":%d", port))
		}
		if hasStrategy {
			content = gatewayconf.UpdateSet(content, "dns_strategy", normStrategy)
		}
		if hasServers {
			content = gatewayconf.UpdateSet(content, "dns_servers", strings.Join(normServers, ", "))
		}
		if hasBootstrap {
			if clearBootstrap {
				content = gatewayconf.DeleteSet(content, "bootstrap_dns")
			} else {
				content = gatewayconf.UpdateSet(content, "bootstrap_dns", normBootstrap)
			}
		}
		return content
	})
	if err != nil {
		return fmt.Errorf("failed to update gateway.conf: %w", err)
	}
	return nil
}

var gatewayDNSRecordCmd = &cobra.Command{
	Use:   "record",
	Short: "Manage static A/AAAA records in STAGING",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return gatewayDNSRecordListCmd.RunE(cmd, args)
	},
}

var gatewayDNSRecordSetCmd = &cobra.Command{
	Use:               "set <domain> <ip1> [ip2...]",
	Short:             "Set static A/AAAA record(s) for a domain in STAGING",
	Args:              cobra.MinimumNArgs(2),
	ValidArgsFunction: completeDNSRecordDomains,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway dns record set")
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		domain, err := config.NormalizeDNSRecordDomain(args[0])
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		ips, err := config.ValidateDNSRecordIPs(args[1:])
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		err = gatewayconf.ModifyGatewayConf(func(content string) string {
			return gatewayconf.UpdateDNSRecord(content, domain, ips)
		})
		if err != nil {
			return fmt.Errorf("failed to update gateway.conf: %w", err)
		}
		fmt.Println(ui.Success(fmt.Sprintf("Static record %s -> %s set in STAGING.", domain, strings.Join(ips, ", "))))
		fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
		return nil
	},
}

var gatewayDNSRecordDelCmd = &cobra.Command{
	Use:               "remove <domain>",
	Aliases:           []string{"rm", "del", "delete"},
	Short:             "Remove static record for a domain in STAGING",
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeDNSRecordDomains,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway dns record remove")
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		domain, err := config.NormalizeDNSRecordDomain(args[0])
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		cfg, _ := config.LoadConfigEx(true)
		if cfg != nil {
			if _, exists := cfg.Gateway.DNSRecords[domain]; !exists {
				return fmt.Errorf("static record for domain %q not found in STAGING", domain)
			}
		}
		err = gatewayconf.ModifyGatewayConf(func(content string) string {
			return gatewayconf.DeleteDNSRecord(content, domain)
		})
		if err != nil {
			return fmt.Errorf("failed to update gateway.conf: %w", err)
		}
		fmt.Println(ui.Success(fmt.Sprintf("Static record for %s removed in STAGING.", domain)))
		fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
		return nil
	},
}

var gatewayDNSRecordListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List static A/AAAA records in STAGING",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.LoadConfigEx(true)
		if err != nil || cfg == nil {
			return fmt.Errorf("failed to load staging config: %v", err)
		}
		if len(cfg.Gateway.DNSRecords) == 0 {
			fmt.Println(ui.Notice("No static DNS records configured in STAGING."))
			return nil
		}
		fmt.Println("\n📋 STATIC DNS RECORDS (STAGING)")
		fmt.Println("--------------------------------------------------")
		keys := make([]string, 0, len(cfg.Gateway.DNSRecords))
		for k := range cfg.Gateway.DNSRecords {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  • %-30s -> %s\n", k, strings.Join(cfg.Gateway.DNSRecords[k], ", "))
		}
		return nil
	},
}

var gatewayDNSRecordClearCmd = &cobra.Command{
	Use:   "clear",
	Short: "Clear all static DNS records in STAGING",
	Args:  cobra.NoArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway dns record clear")
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		err := gatewayconf.ModifyGatewayConf(func(content string) string {
			return gatewayconf.ClearDNSRecords(content)
		})
		if err != nil {
			return fmt.Errorf("failed to update gateway.conf: %w", err)
		}
		fmt.Println(ui.Success("Cleared all static DNS records in STAGING."))
		fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
		return nil
	},
}

func completeDNSRecordDomains(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var domains []string
	for dom := range cfg.Gateway.DNSRecords {
		if strings.HasPrefix(dom, toComplete) {
			domains = append(domains, dom)
		}
	}
	sort.Strings(domains)
	return domains, cobra.ShellCompDirectiveNoFileComp
}

func init() {
	gatewayDNSStatusCmd.Flags().BoolVar(&gatewayDNSStatusJSON, "json", false, "Output in JSON format")

	gatewayDNSSetCmd.Flags().StringVar(&dnsSetMode, "mode", "", "DNS takeover mode (intercept, local, or off)")
	gatewayDNSSetCmd.Flags().StringVarP(&dnsSetListen, "listen", "l", "", "DNS listen address (e.g. 127.0.0.1:5353, :53)")
	gatewayDNSSetCmd.Flags().IntVarP(&dnsSetPort, "port", "p", 0, "DNS listen port (e.g. 5353)")
	gatewayDNSSetCmd.Flags().BoolVar(&dnsSetOff, "off", false, "Disable gateway DNS listener")
	gatewayDNSSetCmd.Flags().StringSliceVarP(&dnsSetServers, "servers", "v", nil, "Upstream DNS servers (e.g. 1.1.1.1, tcp://8.8.8.8:53, https://1.1.1.1/dns-query)")
	gatewayDNSSetCmd.Flags().StringVar(&dnsSetBootstrap, "bootstrap", "", "Single direct/encrypted bootstrap DNS server for resolving proxy hostnames (e.g. 223.5.5.5, https://223.5.5.5/dns-query, tls://223.5.5.5:853; 'off' to clear)")
	gatewayDNSSetCmd.Flags().StringVarP(&dnsSetStrategy, "strategy", "s", "", "DNS query strategy (UseIP, UseIPv4, UseIPv6)")
	gatewayDNSSetCmd.Flags().BoolVar(&dnsSetReset, "reset", false, "Reset gateway DNS mode, listen, strategy, servers, and bootstrap DNS to empty/default")

	completeDNSModeFn := func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"intercept", "local", "off"}, cobra.ShellCompDirectiveNoFileComp
	}
	completeDNSStrategyFn := func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"UseIP", "UseIPv4", "UseIPv6"}, cobra.ShellCompDirectiveNoFileComp
	}
	completeDNSServersFn := func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"1.1.1.1", "8.8.8.8", "https://1.1.1.1/dns-query", "https://dns.google/dns-query", "tls://1.1.1.1:853"}, cobra.ShellCompDirectiveNoFileComp
	}
	_ = gatewayDNSSetCmd.RegisterFlagCompletionFunc("mode", completeDNSModeFn)
	_ = gatewayDNSSetCmd.RegisterFlagCompletionFunc("strategy", completeDNSStrategyFn)
	_ = gatewayDNSSetCmd.RegisterFlagCompletionFunc("servers", completeDNSServersFn)
	_ = gatewayDNSSetCmd.RegisterFlagCompletionFunc("bootstrap", completeDNSServersFn)
	_ = gatewayDNSSetCmd.RegisterFlagCompletionFunc("listen", completeIPListenAddresses)

	gatewayDNSRecordCmd.AddCommand(
		gatewayDNSRecordSetCmd,
		gatewayDNSRecordDelCmd,
		gatewayDNSRecordListCmd,
		gatewayDNSRecordClearCmd,
	)

	gatewayDNSCmd.AddCommand(
		gatewayDNSStatusCmd,
		gatewayDNSSetCmd,
		gatewayDNSRecordCmd,
	)

	gatewayCmd.AddCommand(gatewayDNSCmd)
}
