package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
	"xray-proxya/internal/ui"
	"xray-proxya/pkg/utils"

	"github.com/spf13/cobra"
)

var (
	gatewayRuleListJSON bool

	ruleDel   bool
	ruleClear bool

	ruleSetMAC       string
	ruleSetIP        string
	ruleSetInterface string
	ruleSetTo        string
	ruleSetTarget    string
	ruleSetForce     bool

	ruleDelMAC       string
	ruleDelIP        string
	ruleDelInterface string
)

var (
	lookupInterfaceByIP = utils.GetInterfaceByIP
	lookupMACByIP       = utils.LookupMACByIP
)

var gatewayRuleCmd = &cobra.Command{
	Use:     "rule",
	Aliases: []string{"rules"},
	Short:   "Manage gateway per-MAC, per-IP/CIDR, and per-interface routing rules (STAGING)",
	Long: `Manage per-client routing rules that direct LAN clients to 'direct', 'block',
or a relay alias. Each rule can additionally override protocols with
tcp= / udp= / quic= modifiers (quic accepts udp, tcp, block, direct, or a
relay alias); these rule-level modifiers are configured by editing
gateway.conf with 'xray-proxya gateway edit'.`,
	Example: `  # List active and staging rules
  xray-proxya gateway rule list

  # Route a client MAC through a relay
  xray-proxya gateway rule set --mac 52:54:00:83:00:11 --to hk
  xray-proxya apply

  # Override protocols per rule in gateway.conf
  #   mac 52:54:00:83:00:11 -> hk tcp=us udp=direct quic=block
  xray-proxya gateway edit`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		_ = cmd.Help()
	},
}

type GatewayRuleItemJSON struct {
	Index     int    `json:"index"`
	MAC       string `json:"mac,omitempty"`
	IP        string `json:"ip,omitempty"`
	Interface string `json:"interface,omitempty"`
	Target    string `json:"target"`
}

type GatewayRulesStatusJSON struct {
	Active  []GatewayRuleItemJSON `json:"active"`
	Staging []GatewayRuleItemJSON `json:"staging"`
}

var gatewayRuleListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List active and staging gateway routing rules",
	Args:    cobra.NoArgs,
	RunE:    runGatewayRuleList,
}

func toRuleItemsJSON(rules []config.GatewayRule) []GatewayRuleItemJSON {
	items := make([]GatewayRuleItemJSON, len(rules))
	for i, r := range rules {
		items[i] = GatewayRuleItemJSON{
			Index:     i + 1,
			MAC:       r.MAC,
			IP:        r.IP,
			Interface: r.Interface,
			Target:    r.Target,
		}
	}
	return items
}

func printRulesTable(header string, rules []config.GatewayRule) {
	fmt.Printf("%s:\n", header)
	if len(rules) == 0 {
		fmt.Println("  (no rules configured)")
		return
	}
	t := ui.NewTable("INDEX", "MAC ADDRESS", "IP / SUBNET", "INTERFACE", "TARGET")
	for i, r := range rules {
		mac := r.MAC
		if mac == "" {
			mac = "(any)"
		}
		ip := r.IP
		if ip == "" {
			ip = "(any)"
		}
		iface := r.Interface
		if iface == "" {
			iface = "(any)"
		}
		t.AddRow(fmt.Sprintf("#%d", i+1), mac, ip, iface, r.Target)
	}
	fmt.Print(t.Render())
}

func runGatewayRuleList(cmd *cobra.Command, args []string) error {
	activeCfg, _ := config.LoadConfigEx(false)
	stagingCfg, _ := config.LoadConfigEx(true)
	if activeCfg == nil && stagingCfg == nil {
		return fmt.Errorf("failed to load gateway configuration")
	}

	if gatewayRuleListJSON {
		var activeRules, stagingRules []config.GatewayRule
		if activeCfg != nil {
			activeRules = activeCfg.Gateway.Rules
		}
		if stagingCfg != nil {
			stagingRules = stagingCfg.Gateway.Rules
		}
		out := GatewayRulesStatusJSON{
			Active:  toRuleItemsJSON(activeRules),
			Staging: toRuleItemsJSON(stagingRules),
		}
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode JSON: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	fmt.Println("\n🛰️ GATEWAY ROUTING RULES")
	fmt.Println("--------------------------------------------------")
	if activeCfg != nil {
		printRulesTable("ACTIVE", activeCfg.Gateway.Rules)
	} else {
		fmt.Println("ACTIVE: (not initialized)")
	}
	fmt.Println()
	if stagingCfg != nil {
		printRulesTable("STAGING", stagingCfg.Gateway.Rules)
	} else {
		fmt.Println("STAGING: (not initialized)")
	}
	return nil
}

var gatewayRuleSetCmd = &cobra.Command{
	Use:     "set",
	Aliases: []string{"add"},
	Short:   "Add or update a gateway routing rule in STAGING",
	Long: `Add or update a routing rule selecting a client by MAC, IP/CIDR or interface,
with --to setting the primary target ('direct', 'block', or a relay alias).
Per-rule tcp= / udp= / quic= protocol overrides are configured on the
resulting rule line in gateway.conf via 'xray-proxya gateway edit'.`,
	Example: `  # Bypass a subnet directly
  xray-proxya gateway rule set --ip 10.0.83.0/24 --to direct
  xray-proxya apply

  # Block an interface (lockout protection prompts unless --force)
  xray-proxya gateway rule set --interface eth2 --to block

  # Add per-protocol overrides to the rule in gateway.conf
  #   ip 10.0.83.11 -> hk tcp=us udp=direct quic=block
  xray-proxya gateway edit`,
	Args: cobra.NoArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway rule set")
	},
	RunE: runGatewayRuleSet,
}

func detectLockoutRisk(targetRule config.GatewayRule) (bool, string) {
	if !strings.EqualFold(targetRule.Target, "block") {
		return false, ""
	}

	sshConn := strings.TrimSpace(os.Getenv("SSH_CONNECTION"))
	sshClient := strings.TrimSpace(os.Getenv("SSH_CLIENT"))

	var clientIP, serverIP string
	if sshConn != "" {
		fields := strings.Fields(sshConn)
		if len(fields) >= 4 {
			clientIP = fields[0]
			serverIP = fields[2]
		}
	}
	if clientIP == "" && sshClient != "" {
		fields := strings.Fields(sshClient)
		if len(fields) >= 1 {
			clientIP = fields[0]
		}
	}

	ruleMAC := strings.TrimSpace(targetRule.MAC)
	if ruleMAC != "" {
		if norm, err := config.NormalizeMAC(ruleMAC); err == nil {
			ruleMAC = norm
		}
	}
	ruleIP := strings.TrimSpace(targetRule.IP)
	if ruleIP != "" {
		if norm, err := config.NormalizeIPOrCIDR(ruleIP); err == nil {
			ruleIP = norm
		}
	}
	ruleIface := strings.TrimSpace(targetRule.Interface)

	matchesClientIP := func(rIP, cIP string) (bool, string) {
		if rIP == "" || cIP == "" {
			return false, ""
		}
		if strings.EqualFold(rIP, cIP) {
			return true, fmt.Sprintf("Rule targets IP %q, matching your active SSH client IP (%s).", rIP, cIP)
		}
		if _, ipNet, err := net.ParseCIDR(rIP); err == nil {
			if parsedClient := net.ParseIP(cIP); parsedClient != nil && ipNet.Contains(parsedClient) {
				return true, fmt.Sprintf("Rule targets CIDR subnet %q which contains your active SSH client IP (%s).", rIP, cIP)
			}
		}
		return false, ""
	}

	// No SSH session detected
	if clientIP == "" && serverIP == "" {
		// c) Without SSH env, whole-interface block is a potential lockout risk
		if ruleIface != "" && ruleMAC == "" && ruleIP == "" {
			return true, fmt.Sprintf("Blocking entire interface %q without MAC filtering will drop all traffic on this interface, which poses a severe lockout risk.", ruleIface)
		}
		return false, ""
	}

	// SSH session detected: find inbound interface and client MAC
	var sshIface string
	if serverIP != "" {
		if iface, err := lookupInterfaceByIP(serverIP); err == nil && iface != "" {
			sshIface = iface
		}
	}
	if sshIface == "" && clientIP != "" {
		if iface, err := lookupInterfaceByIP(clientIP); err == nil && iface != "" {
			sshIface = iface
		}
	}

	var clientMAC string
	if clientIP != "" {
		if mac, err := lookupMACByIP(clientIP); err == nil && mac != "" {
			if norm, err := config.NormalizeMAC(mac); err == nil {
				clientMAC = norm
			} else {
				clientMAC = strings.ToUpper(mac)
			}
		}
	}

	// a) If targetRule.Interface matches current SSH inbound interface
	if sshIface != "" && ruleIface == sshIface {
		if ruleMAC == "" && ruleIP == "" {
			return true, fmt.Sprintf("Blocking entire interface %q matches your active SSH inbound interface (server IP: %s, client IP: %s).", ruleIface, serverIP, clientIP)
		}
		if clientMAC != "" && strings.EqualFold(ruleMAC, clientMAC) {
			return true, fmt.Sprintf("Rule targets interface %q and MAC %q, matching your active SSH connection (client IP: %s, client MAC: %s).", ruleIface, ruleMAC, clientIP, clientMAC)
		}
		if ipMatch, desc := matchesClientIP(ruleIP, clientIP); ipMatch {
			return true, fmt.Sprintf("Rule targets interface %q and %s", ruleIface, desc)
		}
		if ruleMAC != "" && clientMAC == "" {
			return true, fmt.Sprintf("Rule targets active SSH interface %q with MAC %q (client MAC could not be verified for %s).", ruleIface, ruleMAC, clientIP)
		}
	}

	// b) If targetRule.MAC matches current SSH client MAC
	if ruleMAC != "" && clientMAC != "" && strings.EqualFold(ruleMAC, clientMAC) {
		if ruleIface == "" || sshIface == "" || ruleIface == sshIface {
			return true, fmt.Sprintf("Rule targets MAC %q, matching your active SSH client MAC (client IP: %s).", ruleMAC, clientIP)
		}
	}

	// c) If targetRule.IP matches current SSH client IP
	if ipMatch, desc := matchesClientIP(ruleIP, clientIP); ipMatch {
		if ruleIface == "" || sshIface == "" || ruleIface == sshIface {
			return true, desc
		}
	}

	// d fallback: If SSH is detected but inbound interface could not be resolved,
	// blocking an entire interface might be the SSH interface
	if sshIface == "" && ruleIface != "" && ruleMAC == "" && ruleIP == "" {
		return true, fmt.Sprintf("Blocking entire interface %q without MAC filtering poses a severe lockout risk while an active SSH session is present.", ruleIface)
	}

	return false, ""
}

func runGatewayRule(cmd *cobra.Command, args []string) error {
	mac := ruleSetMAC
	if mac == "" {
		mac = ruleDelMAC
	}

	ip := ruleSetIP
	if ip == "" {
		ip = ruleDelIP
	}

	iface := ruleSetInterface
	if iface == "" {
		iface = ruleDelInterface
	}

	target := ruleSetTo
	if target == "" {
		target = ruleSetTarget
	}

	force := ruleSetForce
	defer func() {
		ruleSetForce = false
		ruleDel = false
		ruleClear = false
	}()

	// 1. Clear rules
	if ruleClear {
		err := gatewayconf.ModifyGatewayConf(func(content string) string {
			return gatewayconf.ClearRules(content)
		})
		if err != nil {
			return fmt.Errorf("failed to clear rules in gateway.conf: %w", err)
		}
		fmt.Println(ui.Success("All client rules cleared from STAGING (gateway.conf)."))
		fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
		return nil
	}

	// 2. Delete rule
	if ruleDel {
		if mac == "" && ip == "" && iface == "" {
			return fmt.Errorf("at least one selector (--mac, --ip, or --interface) must be specified for delete")
		}
		delRule := config.GatewayRule{MAC: mac, IP: ip, Interface: iface}
		err := gatewayconf.ModifyGatewayConf(func(content string) string {
			return gatewayconf.DeleteRule(content, delRule)
		})
		if err != nil {
			return fmt.Errorf("failed to delete rule from gateway.conf: %w", err)
		}
		fmt.Println(ui.Success("Rule deleted from STAGING (gateway.conf)."))
		fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
		return nil
	}

	// 3. Add or update rule (if --to / -t is specified)
	if target != "" {
		target = strings.TrimSpace(target)
		rawRule := config.GatewayRule{
			MAC:       mac,
			IP:        ip,
			Interface: iface,
			Target:    target,
		}
		normRule, err := config.ValidateGatewayRule(rawRule)
		if err != nil {
			return fmt.Errorf("%w", err)
		}

		// Validate target against CustomOutbounds if not direct/block
		cfg, _ := config.LoadConfigEx(true)
		if cfg != nil && normRule.Target != "direct" && normRule.Target != "block" {
			found := false
			for _, co := range cfg.CustomOutbounds {
				if co.Alias == normRule.Target {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("target relay %q not found in custom outbounds (allowed: direct, block, or an existing relay alias)", normRule.Target)
			}
		}

		// Lockout risk detection
		hasRisk, warningMsg := detectLockoutRisk(normRule)
		if hasRisk {
			if force {
				fmt.Fprintln(cmd.OutOrStdout(), ui.Warning(fmt.Sprintf("WARNING: High-risk block rule forced (--force specified): %s", warningMsg)))
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), ui.Warning("WARNING: High-risk block rule detected!"))
				fmt.Fprintf(cmd.OutOrStdout(), "   %s\n", warningMsg)
				fmt.Fprintf(cmd.OutOrStdout(), "   Applying this rule may immediately sever your active SSH session and cause permanent management lockout.\n")
				fmt.Fprintf(cmd.OutOrStdout(), "Are you sure you want to proceed? [N/y]: ")

				reader := bufio.NewReader(cmd.InOrStdin())
				input, err := reader.ReadString('\n')
				if err != nil && len(input) == 0 {
					return fmt.Errorf("Operation cancelled: failed to read confirmation (use --force to bypass)")
				}
				answer := strings.TrimSpace(input)
				if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
					return fmt.Errorf("Operation cancelled by user (lockout protection)")
				}
			}
		}

		err = gatewayconf.ModifyGatewayConf(func(content string) string {
			return gatewayconf.UpdateRule(content, normRule)
		})
		if err != nil {
			return fmt.Errorf("failed to update rule in gateway.conf: %w", err)
		}

		macDesc := normRule.MAC
		if macDesc == "" {
			macDesc = "(any)"
		}
		ipDesc := normRule.IP
		if ipDesc == "" {
			ipDesc = "(any)"
		}
		ifaceDesc := normRule.Interface
		if ifaceDesc == "" {
			ifaceDesc = "(any)"
		}
		fmt.Println(ui.Success(fmt.Sprintf("Updated gateway rule in STAGING (gateway.conf): MAC=%s, IP=%s, Interface=%s -> %s", macDesc, ipDesc, ifaceDesc, normRule.Target)))
		fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
		return nil
	}

	return runGatewayRuleList(cmd, args)
}

func runGatewayRuleSet(cmd *cobra.Command, args []string) error {
	target := ruleSetTo
	if target == "" {
		target = ruleSetTarget
	}
	if strings.TrimSpace(target) == "" {
		return fmt.Errorf("--to / -t must be specified when adding or updating a rule")
	}
	return runGatewayRule(cmd, args)
}

var gatewayRuleDelCmd = &cobra.Command{
	Use:               "remove [index]",
	Aliases:           []string{"rm", "del", "delete"},
	Short:             "Delete a gateway routing rule from STAGING",
	Args:              cobra.MaximumNArgs(1),
	ValidArgsFunction: completeRuleIndicesArg,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway rule remove")
	},
	RunE: runGatewayRuleDel,
}

func runGatewayRuleDel(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("failed to load staging config: %v", err)
	}

	if len(cfg.Gateway.Rules) == 0 {
		return fmt.Errorf("no gateway rules configured in STAGING")
	}

	if len(args) == 1 {
		idx, err := strconv.Atoi(strings.TrimSpace(args[0]))
		if err != nil || idx < 1 || idx > len(cfg.Gateway.Rules) {
			return fmt.Errorf("invalid rule index %q (must be between 1 and %d)", args[0], len(cfg.Gateway.Rules))
		}
		deleted := cfg.Gateway.Rules[idx-1]
		err = gatewayconf.ModifyGatewayConf(func(content string) string {
			return gatewayconf.DeleteRule(content, deleted)
		})
		if err != nil {
			return fmt.Errorf("failed to delete rule from gateway.conf: %w", err)
		}
		macDesc := deleted.MAC
		if macDesc == "" {
			macDesc = "(any)"
		}
		ipDesc := deleted.IP
		if ipDesc == "" {
			ipDesc = "(any)"
		}
		ifaceDesc := deleted.Interface
		if ifaceDesc == "" {
			ifaceDesc = "(any)"
		}
		fmt.Println(ui.Success(fmt.Sprintf("Deleted rule #%d (MAC=%s, IP=%s, Interface=%s -> %s) from STAGING.", idx, macDesc, ipDesc, ifaceDesc, deleted.Target)))
		fmt.Println("🚀 Run 'xray-proxya apply' to commit changes.")
		return nil
	}

	ruleDel = true
	return runGatewayRule(cmd, args)
}

var gatewayRuleClearCmd = &cobra.Command{
	Use:   "clear",
	Short: "Clear all gateway routing rules in STAGING",
	Args:  cobra.NoArgs,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return gatewayRequireRoot("gateway rule clear")
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		ruleClear = true
		return runGatewayRule(cmd, args)
	},
}

func completeRuleIndicesArg(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var completions []string
	for i, r := range cfg.Gateway.Rules {
		mac := r.MAC
		if mac == "" {
			mac = "(any)"
		}
		ip := r.IP
		if ip == "" {
			ip = "(any)"
		}
		iface := r.Interface
		if iface == "" {
			iface = "(any)"
		}
		desc := fmt.Sprintf("%d\tMAC=%s IP=%s Iface=%s -> %s", i+1, mac, ip, iface, r.Target)
		completions = append(completions, desc)
	}
	return completions, cobra.ShellCompDirectiveNoFileComp
}

func completeRuleTargets(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return []string{"direct", "block"}, cobra.ShellCompDirectiveNoFileComp
	}
	targets := []string{"direct", "block"}
	for _, co := range cfg.CustomOutbounds {
		if co.Alias != "" {
			targets = append(targets, co.Alias)
		}
	}
	return targets, cobra.ShellCompDirectiveNoFileComp
}

func completeInterfaceNames(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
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
}

func completeRuleMACs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var macs []string
	seen := make(map[string]bool)
	for _, r := range cfg.Gateway.Rules {
		if r.MAC != "" && !seen[r.MAC] {
			seen[r.MAC] = true
			macs = append(macs, r.MAC)
		}
	}
	return macs, cobra.ShellCompDirectiveNoFileComp
}

func completeRuleIPs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var ips []string
	seen := make(map[string]bool)
	for _, r := range cfg.Gateway.Rules {
		if r.IP != "" && !seen[r.IP] {
			seen[r.IP] = true
			ips = append(ips, r.IP)
		}
	}
	return ips, cobra.ShellCompDirectiveNoFileComp
}

func init() {
	gatewayRuleListCmd.Flags().BoolVar(&gatewayRuleListJSON, "json", false, "Output in JSON format")

	gatewayRuleSetCmd.Flags().StringVarP(&ruleSetMAC, "mac", "m", "", "Client MAC address (e.g. 52:54:00:83:00:11)")
	gatewayRuleSetCmd.Flags().StringVar(&ruleSetIP, "ip", "", "Client IP address or CIDR subnet (e.g. 192.168.1.95 or 10.0.0.0/24)")
	gatewayRuleSetCmd.Flags().StringVarP(&ruleSetInterface, "interface", "i", "", "LAN interface name (e.g. eth1)")
	gatewayRuleSetCmd.Flags().StringVarP(&ruleSetTo, "to", "t", "", "Target destination ('direct', 'block', or relay alias)")
	gatewayRuleSetCmd.Flags().StringVar(&ruleSetTarget, "target", "", "Alias for --to")
	gatewayRuleSetCmd.Flags().BoolVarP(&ruleSetForce, "force", "f", false, "Force setting the rule even if it poses a lockout risk")

	_ = gatewayRuleSetCmd.RegisterFlagCompletionFunc("to", completeRuleTargets)
	_ = gatewayRuleSetCmd.RegisterFlagCompletionFunc("target", completeRuleTargets)
	_ = gatewayRuleSetCmd.RegisterFlagCompletionFunc("interface", completeInterfaceNames)
	_ = gatewayRuleSetCmd.RegisterFlagCompletionFunc("mac", completeRuleMACs)
	_ = gatewayRuleSetCmd.RegisterFlagCompletionFunc("ip", completeRuleIPs)

	gatewayRuleDelCmd.Flags().StringVarP(&ruleDelMAC, "mac", "m", "", "Client MAC address to match")
	gatewayRuleDelCmd.Flags().StringVar(&ruleDelIP, "ip", "", "Client IP address or CIDR subnet to match")
	gatewayRuleDelCmd.Flags().StringVarP(&ruleDelInterface, "interface", "i", "", "LAN interface name to match")

	_ = gatewayRuleDelCmd.RegisterFlagCompletionFunc("interface", completeInterfaceNames)
	_ = gatewayRuleDelCmd.RegisterFlagCompletionFunc("mac", completeRuleMACs)
	_ = gatewayRuleDelCmd.RegisterFlagCompletionFunc("ip", completeRuleIPs)

	gatewayRuleCmd.AddCommand(
		gatewayRuleListCmd,
		gatewayRuleSetCmd,
		gatewayRuleDelCmd,
		gatewayRuleClearCmd,
	)

	gatewayCmd.AddCommand(gatewayRuleCmd)
}
