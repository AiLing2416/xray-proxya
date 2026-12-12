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
	gatewayDestListJSON bool

	destSetTo     string
	destSetTarget string
)

var gatewayDestCmd = &cobra.Command{
	Use:     "dest",
	Aliases: []string{"dests"},
	Short:   "Manage destination-address routing rules [STAGING]",
	Long: strings.TrimSpace(`
Manage destination-address routing rules in gateway mode.

Rules match the destination IP/CIDR (optionally a protocol and port or port
range) of traffic from every LAN client and from the gateway host itself, and
send it to a relay, direct, or block. They are evaluated in the order listed and
take precedence over per-client, zone, and default policies.

Spec format: [tcp:|udp:]<ip|cidr>[:port[-port]]
  IPv6 with a port must be bracketed: tcp:[2406:da14::1]:443

Private, loopback, link-local, CGNAT and multicast destinations are rejected
because the gateway never intercepts them. Port 53 is reserved for DNS handling.
`),
	Example: strings.TrimSpace(`
  xray-proxya gateway dest list
  xray-proxya gateway dest set udp:13.192.127.108:51820 --to relay-tky
  xray-proxya gateway dest set 203.0.113.0/24 direct
  xray-proxya gateway dest remove udp:13.192.127.108:51820
  xray-proxya gateway dest clear
`),
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		_ = cmd.Help()
	},
}

type GatewayDestRuleItemJSON struct {
	Index  int    `json:"index"`
	Spec   string `json:"spec"`
	Proto  string `json:"proto,omitempty"`
	Addr   string `json:"addr"`
	Port   string `json:"port,omitempty"`
	Target string `json:"target"`
}

type GatewayDestRulesStatusJSON struct {
	Active  []GatewayDestRuleItemJSON `json:"active"`
	Staging []GatewayDestRuleItemJSON `json:"staging"`
}

func destRulePortString(r config.GatewayDestRule) string {
	if r.PortStart == 0 {
		return ""
	}
	if r.PortEnd > r.PortStart {
		return fmt.Sprintf("%d-%d", r.PortStart, r.PortEnd)
	}
	return strconv.Itoa(r.PortStart)
}

func toDestRuleItemsJSON(rules []config.GatewayDestRule) []GatewayDestRuleItemJSON {
	items := make([]GatewayDestRuleItemJSON, len(rules))
	for i, r := range rules {
		items[i] = GatewayDestRuleItemJSON{
			Index:  i + 1,
			Spec:   r.Spec(),
			Proto:  r.Proto,
			Addr:   r.Addr,
			Port:   destRulePortString(r),
			Target: r.Target,
		}
	}
	return items
}

// loadGatewayDestRules mirrors loadGatewayDomainRules: it tolerates dangling
// relay targets so users can still inspect and clean up stale rules.
func loadGatewayDestRules(staging bool) ([]config.GatewayDestRule, bool, error) {
	cfg, err := config.LoadConfigEx(staging)
	if err == nil && cfg != nil {
		return cfg.Gateway.DestRules, true, nil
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
		return gwCfg.DestRules, true, nil
	}

	if rawCfg, rawErr := config.LoadConfigFile(config.GetConfigPathEx(staging), false); rawErr == nil && rawCfg != nil {
		return rawCfg.Gateway.DestRules, true, nil
	}
	return nil, false, err
}

func printDestRulesSection(cmd *cobra.Command, title string, rules []config.GatewayDestRule, initialized bool, colorEnabled bool) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "%s %s\n", ui.Cyan("▸", colorEnabled), ui.Bold(title, colorEnabled))
	if !initialized || len(rules) == 0 {
		fmt.Fprintf(out, "  %s\n", ui.Gray("-", colorEnabled))
		return
	}
	dash := ui.Gray("-", colorEnabled)
	orDash := func(s string) string {
		if s == "" {
			return dash
		}
		return s
	}
	t := ui.NewTable("INDEX", "PROTO", "DESTINATION", "PORT", "TARGET")
	for i, r := range rules {
		t.AddRow(
			fmt.Sprintf("#%d", i+1),
			orDash(r.Proto),
			r.Addr,
			orDash(destRulePortString(r)),
			formatDomainTarget(r.Target, colorEnabled),
		)
	}
	fmt.Fprint(out, t.Render())
}

var gatewayDestListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List active and staging destination-address routing rules",
	Example: strings.TrimSpace(`
  xray-proxya gateway dest list
  xray-proxya gateway dest list --json
`),
	Args: cobra.NoArgs,
	RunE: runGatewayDestList,
}

func runGatewayDestList(cmd *cobra.Command, args []string) error {
	jsonOut := gatewayDestListJSON
	defer func() {
		gatewayDestListJSON = false
	}()

	activeRules, activeOK, activeErr := loadGatewayDestRules(false)
	stagingRules, stagingOK, stagingErr := loadGatewayDestRules(true)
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
		payload := GatewayDestRulesStatusJSON{
			Active:  toDestRuleItemsJSON(activeRules),
			Staging: toDestRuleItemsJSON(stagingRules),
		}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode JSON: %w", err)
		}
		fmt.Fprintln(out, string(data))
		return nil
	}

	colorEnabled := ui.IsColorEnabled()
	fmt.Fprintf(out, "\n%s\n\n", ui.BoldCyan("── GATEWAY DEST RULES ──", colorEnabled))
	printDestRulesSection(cmd, "ACTIVE", activeRules, activeOK, colorEnabled)
	fmt.Fprintln(out)
	printDestRulesSection(cmd, "STAGING", stagingRules, stagingOK, colorEnabled)
	return nil
}

var gatewayDestSetCmd = &cobra.Command{
	Use:     "set <spec> [target]",
	Aliases: []string{"add"},
	Short:   "Add or update a destination-address routing rule [STAGING] [root-only]",
	Example: strings.TrimSpace(`
  xray-proxya gateway dest set udp:13.192.127.108:51820 --to relay-tky
  xray-proxya gateway dest set tcp:[2406:da14::1]:443 relay-tky
  xray-proxya gateway dest set 203.0.113.0/24 direct
  xray-proxya gateway dest set udp:198.51.100.0/24:51820-51830 block
`),
	Args:              cobra.RangeArgs(1, 2),
	ValidArgsFunction: completeDestRuleSetArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway dest set")
	},
	RunE: runGatewayDestSet,
}

func runGatewayDestSet(cmd *cobra.Command, args []string) error {
	flagTarget := strings.TrimSpace(destSetTo)
	if flagTarget == "" {
		flagTarget = strings.TrimSpace(destSetTarget)
	}
	defer func() {
		destSetTo = ""
		destSetTarget = ""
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

	normRule, err := config.NewGatewayDestRule(args[0], target)
	if err != nil {
		return err
	}

	if normRule.Target != "direct" && normRule.Target != "block" {
		if cfg := loadUserConfigForRelayValidation(); cfg != nil {
			found, enabled := false, false
			for _, co := range cfg.CustomOutbounds {
				if co.Alias == normRule.Target {
					found, enabled = true, co.Enabled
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
		return gatewayconf.UpdateDestRule(content, normRule)
	}); err != nil {
		return fmt.Errorf("failed to update dest rule in gateway.conf: %w", err)
	}

	fmt.Fprintln(cmd.OutOrStdout(), ui.Success(fmt.Sprintf("Updated dest rule in STAGING: %s → %s", normRule.Spec(), normRule.Target)))
	printApplyNextStep(cmd)
	return nil
}

var gatewayDestRemoveCmd = &cobra.Command{
	Use:     "remove <spec-or-index>",
	Aliases: []string{"rm", "del", "delete"},
	Short:   "Remove a destination-address routing rule [STAGING] [root-only]",
	Example: strings.TrimSpace(`
  xray-proxya gateway dest remove udp:13.192.127.108:51820
  xray-proxya gateway dest remove 1
`),
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeDestRuleRemoveArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway dest remove")
	},
	RunE: runGatewayDestRemove,
}

func runGatewayDestRemove(cmd *cobra.Command, args []string) error {
	rules, ok, err := loadGatewayDestRules(true)
	if !ok {
		return fmt.Errorf("failed to load staging gateway configuration: %v", err)
	}
	if len(rules) == 0 {
		return fmt.Errorf("no dest rules configured in STAGING")
	}

	rawArg := strings.TrimSpace(args[0])
	var deleted *config.GatewayDestRule
	if idx, convErr := strconv.Atoi(strings.TrimPrefix(rawArg, "#")); convErr == nil {
		if idx < 1 || idx > len(rules) {
			return fmt.Errorf("invalid dest rule index %q (must be between 1 and %d)", rawArg, len(rules))
		}
		r := rules[idx-1]
		deleted = &r
	} else {
		parsed, parseErr := config.ParseGatewayDestSpec(rawArg)
		if parseErr != nil {
			return parseErr
		}
		for _, r := range rules {
			if r.Spec() == parsed.Spec() {
				match := r
				deleted = &match
				break
			}
		}
		if deleted == nil {
			return fmt.Errorf("dest rule %q not found in STAGING", parsed.Spec())
		}
	}

	if err := gatewayconf.ModifyGatewayConf(func(content string) string {
		return gatewayconf.DeleteDestRule(content, deleted.Spec())
	}); err != nil {
		return fmt.Errorf("failed to delete dest rule from gateway.conf: %w", err)
	}

	fmt.Fprintln(cmd.OutOrStdout(), ui.Success(fmt.Sprintf("Removed dest rule from STAGING: %s → %s", deleted.Spec(), deleted.Target)))
	printApplyNextStep(cmd)
	return nil
}

var gatewayDestClearCmd = &cobra.Command{
	Use:     "clear",
	Short:   "Clear all destination-address routing rules [STAGING] [root-only]",
	Example: "  xray-proxya gateway dest clear",
	Args:    cobra.NoArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway dest clear")
	},
	RunE: runGatewayDestClear,
}

func runGatewayDestClear(cmd *cobra.Command, args []string) error {
	if err := gatewayconf.ModifyGatewayConf(gatewayconf.ClearDestRules); err != nil {
		return fmt.Errorf("failed to clear dest rules in gateway.conf: %w", err)
	}
	fmt.Fprintln(cmd.OutOrStdout(), ui.Success("All dest rules cleared from STAGING."))
	printApplyNextStep(cmd)
	return nil
}

func completeDestRuleSetArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		rules, ok, _ := loadGatewayDestRules(true)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var completions []string
		for _, r := range rules {
			completions = append(completions, fmt.Sprintf("%s\t→ %s", r.Spec(), r.Target))
		}
		return completions, cobra.ShellCompDirectiveNoFileComp
	case 1:
		return completeDomainRuleTargets(cmd, args, toComplete)
	}
	return nil, cobra.ShellCompDirectiveNoFileComp
}

func completeDestRuleRemoveArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	rules, ok, _ := loadGatewayDestRules(true)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var completions []string
	for i, r := range rules {
		completions = append(completions, fmt.Sprintf("%s\t#%d → %s", r.Spec(), i+1, r.Target))
	}
	return completions, cobra.ShellCompDirectiveNoFileComp
}

func init() {
	gatewayDestListCmd.Flags().BoolVar(&gatewayDestListJSON, "json", false, "Output in JSON format")

	gatewayDestSetCmd.Flags().StringVarP(&destSetTo, "to", "t", "", "Target destination ('direct', 'block', or relay alias)")
	gatewayDestSetCmd.Flags().StringVar(&destSetTarget, "target", "", "Alias for --to")
	_ = gatewayDestSetCmd.RegisterFlagCompletionFunc("to", completeDomainRuleTargets)
	_ = gatewayDestSetCmd.RegisterFlagCompletionFunc("target", completeDomainRuleTargets)

	gatewayDestCmd.AddCommand(
		gatewayDestListCmd,
		gatewayDestSetCmd,
		gatewayDestRemoveCmd,
		gatewayDestClearCmd,
	)
	gatewayCmd.AddCommand(gatewayDestCmd)
}
