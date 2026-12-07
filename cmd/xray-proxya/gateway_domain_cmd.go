package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
	"xray-proxya/internal/ui"

	"github.com/spf13/cobra"
)

var (
	gatewayDomainListJSON bool

	domainSetTo     string
	domainSetTarget string
)

var gatewayDomainCmd = &cobra.Command{
	Use:     "domain",
	Aliases: []string{"domains"},
	Short:   "Manage destination-domain routing rules [STAGING]",
	Long: strings.TrimSpace(`
Manage destination-domain routing rules in gateway mode.

Rules use Xray sniffing with routeOnly=true to route matching HTTP/TLS/QUIC
connections to a specific relay, direct, or block without FakeIP or GeoSite
databases. Rules are evaluated in the order listed.

Supported domain patterns:
  example.com           Suffix match (matches example.com and *.example.com)
  domain:example.com    Normalized to example.com (suffix match)
  full:api.example.com  Exact domain match
  keyword:openai        Substring match
  regexp:^cdn[0-9]+\.   Regular expression match
`),
	Example: strings.TrimSpace(`
  xray-proxya gateway domain list
  xray-proxya gateway domain set example.com --to relay-c
  xray-proxya gateway domain set full:api.example.com direct
  xray-proxya gateway domain remove example.com
  xray-proxya gateway domain clear
`),
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		_ = cmd.Help()
	},
}

type GatewayDomainRuleItemJSON struct {
	Index  int    `json:"index"`
	Domain string `json:"domain"`
	Match  string `json:"match"`
	Target string `json:"target"`
}

type GatewayDomainRulesStatusJSON struct {
	Active  []GatewayDomainRuleItemJSON `json:"active"`
	Staging []GatewayDomainRuleItemJSON `json:"staging"`
}

func domainRuleMatchType(pattern string) string {
	switch {
	case strings.HasPrefix(pattern, "full:"):
		return "exact"
	case strings.HasPrefix(pattern, "keyword:"):
		return "keyword"
	case strings.HasPrefix(pattern, "regexp:"):
		return "regexp"
	default:
		return "suffix"
	}
}

func toDomainRuleItemsJSON(rules []config.GatewayDomainRule) []GatewayDomainRuleItemJSON {
	items := make([]GatewayDomainRuleItemJSON, len(rules))
	for i, r := range rules {
		items[i] = GatewayDomainRuleItemJSON{
			Index:  i + 1,
			Domain: r.Domain,
			Match:  domainRuleMatchType(r.Domain),
			Target: r.Target,
		}
	}
	return items
}

// loadGatewayDomainRules loads domain rules for active or staging config.
// If LoadConfigEx fails (for example, because a previously referenced relay was
// removed or disabled, causing Compile with WithUserConfig to fail), it falls
// back to parsing gateway.conf without user-config target validation so users
// can still inspect, update, remove, or clear dangling domain rules.
func loadGatewayDomainRules(staging bool) ([]config.GatewayDomainRule, bool, error) {
	cfg, err := config.LoadConfigEx(staging)
	if err == nil && cfg != nil {
		return cfg.Gateway.DomainRules, true, nil
	}

	confPath := config.GetGatewayConfPathEx(staging)
	if staging && !config.GatewayConfStaged() {
		confPath = config.GetGatewayConfPathEx(false)
	}
	if data, readErr := os.ReadFile(confPath); readErr == nil {
		ast, parseErr := gatewayconf.Parse(string(data))
		if parseErr != nil {
			return nil, false, parseErr
		}
		gwCfg, compileErr := gatewayconf.Compile(ast)
		if compileErr != nil {
			return nil, false, compileErr
		}
		return gwCfg.DomainRules, true, nil
	}

	if rawCfg, rawErr := config.LoadConfigFile(config.GetConfigPathEx(staging), false); rawErr == nil && rawCfg != nil {
		return rawCfg.Gateway.DomainRules, true, nil
	}
	return nil, false, err
}

// loadUserConfigForRelayValidation loads custom outbounds without failing on
// dangling gateway.conf rules, allowing users to re-target a dangling domain rule.
func loadUserConfigForRelayValidation() *config.UserConfig {
	if cfg, err := config.LoadConfigEx(true); err == nil && cfg != nil {
		return cfg
	}
	if cfg, err := config.LoadConfigFile(config.GetConfigPathEx(true), false); err == nil && cfg != nil {
		return cfg
	}
	if cfg, err := config.LoadConfigFile(config.GetConfigPathEx(false), false); err == nil && cfg != nil {
		return cfg
	}
	return nil
}

func formatDomainTarget(target string, colorEnabled bool) string {
	switch target {
	case "block":
		return ui.Red(target, colorEnabled)
	case "direct":
		return ui.Cyan(target, colorEnabled)
	default:
		return ui.Green(target, colorEnabled)
	}
}

func printApplyNextStep(cmd *cobra.Command) {
	colorEnabled := ui.IsColorEnabled()
	fmt.Fprintf(cmd.OutOrStdout(), "%s Run %s to commit changes.\n",
		ui.Cyan("▸", colorEnabled),
		ui.Bold("'xray-proxya apply'", colorEnabled),
	)
}

func printDomainRulesSection(cmd *cobra.Command, title string, rules []config.GatewayDomainRule, initialized bool, colorEnabled bool) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "%s %s\n", ui.Cyan("▸", colorEnabled), ui.Bold(title, colorEnabled))
	if !initialized {
		fmt.Fprintf(out, "  %s\n", ui.Gray("-", colorEnabled))
		return
	}
	if len(rules) == 0 {
		fmt.Fprintf(out, "  %s\n", ui.Gray("-", colorEnabled))
		return
	}
	t := ui.NewTable("INDEX", "PATTERN", "MATCH", "TARGET")
	for i, r := range rules {
		t.AddRow(
			fmt.Sprintf("#%d", i+1),
			r.Domain,
			ui.Gray(domainRuleMatchType(r.Domain), colorEnabled),
			formatDomainTarget(r.Target, colorEnabled),
		)
	}
	fmt.Fprint(out, t.Render())
}

var gatewayDomainListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List active and staging destination-domain routing rules",
	Example: strings.TrimSpace(`
  xray-proxya gateway domain list
  xray-proxya gateway domain list --json
`),
	Args: cobra.NoArgs,
	RunE: runGatewayDomainList,
}

func runGatewayDomainList(cmd *cobra.Command, args []string) error {
	jsonOut := gatewayDomainListJSON
	defer func() {
		gatewayDomainListJSON = false
	}()

	activeRules, activeOK, activeErr := loadGatewayDomainRules(false)
	stagingRules, stagingOK, stagingErr := loadGatewayDomainRules(true)
	if !activeOK && !stagingOK {
		if stagingErr != nil {
			return fmt.Errorf("failed to load gateway configuration: %w", stagingErr)
		}
		if activeErr != nil {
			return fmt.Errorf("failed to load gateway configuration: %w", activeErr)
		}
		return fmt.Errorf("failed to load gateway configuration")
	}

	out := cmd.OutOrStdout()
	if jsonOut {
		payload := GatewayDomainRulesStatusJSON{
			Active:  toDomainRuleItemsJSON(activeRules),
			Staging: toDomainRuleItemsJSON(stagingRules),
		}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode JSON: %w", err)
		}
		fmt.Fprintln(out, string(data))
		return nil
	}

	colorEnabled := ui.IsColorEnabled()
	fmt.Fprintf(out, "\n%s\n\n", ui.BoldCyan("── GATEWAY DOMAIN RULES ──", colorEnabled))
	printDomainRulesSection(cmd, "ACTIVE", activeRules, activeOK, colorEnabled)
	fmt.Fprintln(out)
	printDomainRulesSection(cmd, "STAGING", stagingRules, stagingOK, colorEnabled)
	return nil
}

var gatewayDomainSetCmd = &cobra.Command{
	Use:     "set <pattern> [target]",
	Aliases: []string{"add"},
	Short:   "Add or update a destination-domain routing rule [STAGING] [root-only]",
	Example: strings.TrimSpace(`
  xray-proxya gateway domain set example.com --to relay-c
  xray-proxya gateway domain set full:api.example.com direct
  xray-proxya gateway domain set keyword:openai --to relay-us
  xray-proxya gateway domain set "regexp:^ads\\." block
`),
	Args:              cobra.RangeArgs(1, 2),
	ValidArgsFunction: completeDomainRuleSetArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway domain set")
	},
	RunE: runGatewayDomainSet,
}

func runGatewayDomainSet(cmd *cobra.Command, args []string) error {
	flagTarget := strings.TrimSpace(domainSetTo)
	if flagTarget == "" {
		flagTarget = strings.TrimSpace(domainSetTarget)
	}
	defer func() {
		domainSetTo = ""
		domainSetTarget = ""
	}()

	var posTarget string
	if len(args) == 2 {
		posTarget = strings.TrimSpace(args[1])
	}

	if flagTarget != "" && posTarget != "" {
		return fmt.Errorf("conflicting target arguments: specify either positional <target> or --to, not both")
	}

	target := flagTarget
	if target == "" {
		target = posTarget
	}
	if target == "" {
		return fmt.Errorf("target must be specified via positional <target> or --to / -t ('direct', 'block', or relay alias)")
	}

	normRule, err := config.ValidateGatewayDomainRule(config.GatewayDomainRule{
		Domain: args[0],
		Target: target,
	})
	if err != nil {
		return err
	}

	if normRule.Target != "direct" && normRule.Target != "block" {
		if cfg := loadUserConfigForRelayValidation(); cfg != nil {
			found := false
			enabled := false
			for _, co := range cfg.CustomOutbounds {
				if co.Alias == normRule.Target {
					found = true
					enabled = co.Enabled
					break
				}
			}
			if !found {
				return fmt.Errorf("target relay %q not found in custom outbounds (allowed: direct, block, or an enabled relay alias)", normRule.Target)
			}
			if !enabled {
				return fmt.Errorf("target relay %q is disabled; enable it first or choose an active relay", normRule.Target)
			}
		}
	}

	if err := gatewayconf.ModifyGatewayConf(func(content string) string {
		return gatewayconf.UpdateDomainRule(content, normRule)
	}); err != nil {
		return fmt.Errorf("failed to update domain rule in gateway.conf: %w", err)
	}

	fmt.Fprintln(cmd.OutOrStdout(), ui.Success(fmt.Sprintf("Updated domain rule in STAGING: %s → %s", normRule.Domain, normRule.Target)))
	printApplyNextStep(cmd)
	return nil
}

var gatewayDomainRemoveCmd = &cobra.Command{
	Use:     "remove <pattern-or-index>",
	Aliases: []string{"rm", "del", "delete"},
	Short:   "Remove a destination-domain routing rule [STAGING] [root-only]",
	Example: strings.TrimSpace(`
  xray-proxya gateway domain remove example.com
  xray-proxya gateway domain remove 1
`),
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeDomainRuleRemoveArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway domain remove")
	},
	RunE: runGatewayDomainRemove,
}

func runGatewayDomainRemove(cmd *cobra.Command, args []string) error {
	rules, ok, err := loadGatewayDomainRules(true)
	if !ok {
		return fmt.Errorf("failed to load staging gateway configuration: %v", err)
	}
	if len(rules) == 0 {
		return fmt.Errorf("no domain rules configured in STAGING")
	}

	rawArg := strings.TrimSpace(args[0])
	idxCandidate := strings.TrimPrefix(rawArg, "#")
	var deleted *config.GatewayDomainRule
	if idx, convErr := strconv.Atoi(idxCandidate); convErr == nil {
		if idx < 1 || idx > len(rules) {
			return fmt.Errorf("invalid domain rule index %q (must be between 1 and %d)", rawArg, len(rules))
		}
		r := rules[idx-1]
		deleted = &r
	} else {
		normPattern, normErr := config.NormalizeGatewayDomainPattern(rawArg)
		if normErr != nil {
			return normErr
		}
		for _, r := range rules {
			if r.Domain == normPattern {
				match := r
				deleted = &match
				break
			}
		}
		if deleted == nil {
			return fmt.Errorf("domain rule %q not found in STAGING", normPattern)
		}
	}

	if err := gatewayconf.ModifyGatewayConf(func(content string) string {
		return gatewayconf.DeleteDomainRule(content, deleted.Domain)
	}); err != nil {
		return fmt.Errorf("failed to delete domain rule from gateway.conf: %w", err)
	}

	fmt.Fprintln(cmd.OutOrStdout(), ui.Success(fmt.Sprintf("Removed domain rule from STAGING: %s → %s", deleted.Domain, deleted.Target)))
	printApplyNextStep(cmd)
	return nil
}

var gatewayDomainClearCmd = &cobra.Command{
	Use:     "clear",
	Short:   "Clear all destination-domain routing rules [STAGING] [root-only]",
	Example: "  xray-proxya gateway domain clear",
	Args:    cobra.NoArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway domain clear")
	},
	RunE: runGatewayDomainClear,
}

func runGatewayDomainClear(cmd *cobra.Command, args []string) error {
	if err := gatewayconf.ModifyGatewayConf(func(content string) string {
		return gatewayconf.ClearDomainRules(content)
	}); err != nil {
		return fmt.Errorf("failed to clear domain rules in gateway.conf: %w", err)
	}

	fmt.Fprintln(cmd.OutOrStdout(), ui.Success("All domain rules cleared from STAGING."))
	printApplyNextStep(cmd)
	return nil
}

func completeDomainRuleTargets(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	targets := []string{"direct", "block"}
	cfg := loadUserConfigForRelayValidation()
	if cfg == nil {
		return targets, cobra.ShellCompDirectiveNoFileComp
	}
	for _, co := range cfg.CustomOutbounds {
		if co.Alias != "" && co.Enabled {
			targets = append(targets, co.Alias)
		}
	}
	return targets, cobra.ShellCompDirectiveNoFileComp
}

func completeDomainRuleSetArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		rules, ok, _ := loadGatewayDomainRules(true)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var completions []string
		for _, r := range rules {
			completions = append(completions, fmt.Sprintf("%s\t→ %s", r.Domain, r.Target))
		}
		return completions, cobra.ShellCompDirectiveNoFileComp
	}
	if len(args) == 1 {
		return completeDomainRuleTargets(cmd, args, toComplete)
	}
	return nil, cobra.ShellCompDirectiveNoFileComp
}

func completeDomainRuleRemoveArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	rules, ok, _ := loadGatewayDomainRules(true)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var completions []string
	for i, r := range rules {
		completions = append(completions, fmt.Sprintf("%s\t#%d → %s", r.Domain, i+1, r.Target))
	}
	return completions, cobra.ShellCompDirectiveNoFileComp
}

func init() {
	gatewayDomainListCmd.Flags().BoolVar(&gatewayDomainListJSON, "json", false, "Output in JSON format")

	gatewayDomainSetCmd.Flags().StringVarP(&domainSetTo, "to", "t", "", "Target destination ('direct', 'block', or relay alias)")
	gatewayDomainSetCmd.Flags().StringVar(&domainSetTarget, "target", "", "Alias for --to")

	_ = gatewayDomainSetCmd.RegisterFlagCompletionFunc("to", completeDomainRuleTargets)
	_ = gatewayDomainSetCmd.RegisterFlagCompletionFunc("target", completeDomainRuleTargets)

	gatewayDomainCmd.AddCommand(
		gatewayDomainListCmd,
		gatewayDomainSetCmd,
		gatewayDomainRemoveCmd,
		gatewayDomainClearCmd,
	)

	gatewayCmd.AddCommand(gatewayDomainCmd)
}
