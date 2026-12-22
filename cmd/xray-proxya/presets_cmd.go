package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"xray-proxya/internal/buildinfo"
	"xray-proxya/internal/config"
	"xray-proxya/internal/ui"
	"xray-proxya/internal/xray"

	"github.com/spf13/cobra"
)

var (
	presetOff        bool
	presetOn         bool
	presetPort       int
	presetListen     string
	presetRegen      bool
	presetSNIAWS     bool
	presetSNIGCP     bool
	presetSNIOracle  bool
	presetSNIVendor  string
	presetSNIManual  string
	presetSNIForce   bool
	presetSNICheck   bool
	presetSNI        string
	presetDest       string
	presetMinVer     string
	presetMLDSA65    string
	presetSkin       string
	presetSkinDomain string
	presetSkinPort   int
)

var generateMLDSA65Func = xray.GenerateMLDSA65

var promptConfirmFunc = func(prompt string) bool {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	line = strings.TrimSpace(strings.ToLower(line))
	return line == "y" || line == "yes"
}

var presetsCmd = &cobra.Command{
	Use:   "presets",
	Short: "Manage preset inbound slots (STAGING)",
}

func supportsReality(m config.PresetMode) bool {
	return m == config.ModeVLESSVision || m == config.ModeVLESSReality
}

func supportsSNI(m config.PresetMode) bool {
	return m == config.ModeVLESSVision || m == config.ModeVLESSReality || m == config.ModeHysteria2
}

func supportsSkin(m config.PresetMode) bool {
	return m == config.ModeVLESSVision || m == config.ModeVLESSReality || m == config.ModeHysteria2
}

var checkTargetAvailability = func(target string) error {
	_, err := config.ValidateRealityTarget(target, 5*time.Second)
	return err
}

var checkTargetAvailabilityForMLDSA65 = func(target string) error {
	_, err := config.ValidateRealityTargetForMLDSA65(target, 5*time.Second)
	return err
}

func validateTargetAvailability(target string, requireMLDSA65 bool) error {
	if requireMLDSA65 {
		return checkTargetAvailabilityForMLDSA65(target)
	}
	return checkTargetAvailability(target)
}

func validateManualTarget(sni, target string) error {
	return validateManualTargetWithMLDSA65(sni, target, false)
}

func validateManualTargetWithMLDSA65(sni, target string, requireMLDSA65 bool) error {
	if target == "" {
		target = net.JoinHostPort(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), "."), "443")
	}
	return validateTargetAvailability(target, requireMLDSA65)
}

var presetsListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "Show all available preset slots and their status",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.LoadConfigEx(true)
		if err != nil || cfg == nil {
			return fmt.Errorf("Failed to load staging config.")
		}

		colorEnabled := ui.IsColorEnabled()
		t := ui.NewTable("ID", "TECHNICAL COMBINATION", "STATUS", "PORT", "LISTEN", "SNI", "SKIN", "MIN VER", "ML-DSA-65", "DEST / PATH")
		t.SetAlignment(0, ui.AlignRight)
		t.SetAlignment(2, ui.AlignCenter)
		t.SetAlignment(3, ui.AlignRight)
		t.SetAlignment(8, ui.AlignCenter)

		for i, mode := range cfg.Presets {
			status := ui.Gray("OFF", colorEnabled)
			if mode.Enabled {
				status = ui.Green("ON", colorEnabled)
			}
			listen := mode.EffectiveListenDisplay()
			if listen == "::" {
				listen = ui.Gray("::", colorEnabled)
			}
			sni := ui.Gray("-", colorEnabled)
			if mode.SNI != "" {
				sni = mode.SNI
			}
			skin := ui.Gray("-", colorEnabled)
			if mode.Skin != "" {
				if mode.SkinDomain != "" {
					skin = fmt.Sprintf("%s (%s)", mode.Skin, mode.SkinDomain)
				} else {
					skin = mode.Skin
				}
			}
			minVer := ui.Gray("-", colorEnabled)
			mldsa65 := ui.Gray("-", colorEnabled)
			if supportsReality(mode.Mode) {
				minVer = config.ResolveMinClientVersion(&mode)
				if mode.HasMLDSA65() {
					mldsa65 = ui.Green("ON", colorEnabled)
				} else {
					mldsa65 = ui.Gray("OFF", colorEnabled)
				}
			}
			destOrPath := ui.Gray("-", colorEnabled)
			if mode.Dest != "" {
				destOrPath = mode.Dest
			} else if mode.Path != "" {
				destOrPath = mode.Path
			}
			t.AddRow(fmt.Sprintf("%d", i+1), string(mode.Mode), status, fmt.Sprintf("%d", mode.Port), listen, sni, skin, minVer, mldsa65, destOrPath)
		}

		fmt.Println()
		fmt.Print(t.Render())
		if cfg.SkinPort > 0 {
			fmt.Printf("\nWeb Camouflage Skin Port: %d (127.0.0.1:%d)\n", cfg.SkinPort, cfg.SkinPort)
		}
		fmt.Println()
		return nil
	},
}

var presetsSkinCmd = &cobra.Command{
	Use:   "skin",
	Short: "Manage Web camouflage skins for presets",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		if buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		return cmd.Help()
	},
}

var presetsSkinListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List available Web camouflage skins and their characteristics",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		t := ui.NewTable("SKIN", "DESCRIPTION")
		t.AddRow("nextcloud", "Official Nextcloud Hub login replica with /status.php & auth rejection")
		t.AddRow("filebrowser", "Modern Vue-based File Browser login replica with /health & 403 rejection")
		t.AddRow("seafile", "Seafile Seahub login replica with /api2/ping & 200 error banner")
		t.AddRow("off / none", "Disable Web camouflage skin")

		fmt.Println("\nAVAILABLE WEB CAMOUFLAGE SKINS:")
		fmt.Print(t.Render())
		fmt.Println()
		return nil
	},
}

var presetsSetCmd = &cobra.Command{
	Use:   "set <id|id1,id2|all>",
	Short: "Configure one or more preset slots [STAGING]",
	Long: strings.TrimSpace(`
Configure or toggle features for one or more preset slots in the STAGING config.

Target slots can be specified by numeric ID, preset mode name, a comma-separated
list (e.g. 1,2,3), or 'all' to apply changes across every slot.

You can enable/disable modes, change ports, bind one or more listen interface IP
addresses, regenerate secrets/paths, select or validate REALITY destination SNI
and targets, and configure high-fidelity Web camouflage skins (Nextcloud, File
Browser, Seafile).

Listen address highlights:
  - Defaults to '::' (all IPv4/IPv6 interfaces on dual-stack Linux).
  - Accepts a single IP (e.g. 127.0.0.1, 0.0.0.0, 10.10.0.2) or comma-separated
    non-overlapping IPs (e.g. 127.0.0.1,10.10.0.2 or 10.10.0.2,fd00:82::20).
  - Pass 'default', 'reset', '-', or '::' to restore the default '::' binding.

REALITY target selection highlights:
  - REALITY requires a qualified destination site matching the advertised SNI.
  - Candidate targets must pass strict TLS 1.3, X25519, HTTP/2, certificate, and non-redirect validation.
  - Select candidate targets from safe cloud vendor pools (AWS, GCP, Oracle) via --sni-aws, etc.
  - Supports manual domain selection with mandatory online validation via --sni.
  - Supports optional post-quantum ML-DSA-65 signature verification via --mldsa65=true / --mldsa65=false.

Web camouflage skin highlights:
  - Set authentic login replicas with realistic credential rejection: --skin <type>
  - Must provide a domain with a valid certificate: --skin-domain <domain>
`),
	Example: strings.TrimSpace(`
  # Enable slot 1 and select qualified domain from AWS pool
  xray-proxya presets set 1 --on --port 443 --sni-aws

  # Bind slot 1 to multiple specific interface IPs
  xray-proxya presets set 1 -l 127.0.0.1,10.10.0.2

  # Batch-bind slots 1, 2, 3 to IPv4-only wildcard or reset all slots to default ::
  xray-proxya presets set 1,2,3 --listen 0.0.0.0
  xray-proxya presets set all -l default

  # Manually set arbitrary REALITY domain with validation
  xray-proxya presets set 1 --sni pkg.go.dev

  # Enable ML-DSA-65 post-quantum verification for REALITY
  xray-proxya presets set 1 --mldsa65 true

  # Configure Seafile login skin with managed certificate
  xray-proxya presets set 1 --skin seafile --skin-domain sea.ailing.dev

  # Disable Web skin
  xray-proxya presets set 1 --skin off
`),
	Args: cobra.ExactArgs(1),
	RunE: runPresetsSet,
}

func resolvePresetTargets(cfg *config.UserConfig, raw string) ([]int, error) {
	if cfg == nil || len(cfg.Presets) == 0 {
		return nil, fmt.Errorf("no preset slots available")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("preset target cannot be empty")
	}
	if strings.EqualFold(trimmed, "all") {
		idxs := make([]int, len(cfg.Presets))
		for i := range cfg.Presets {
			idxs[i] = i
		}
		return idxs, nil
	}

	parts := strings.Split(trimmed, ",")
	seen := make(map[int]bool, len(parts))
	idxs := make([]int, 0, len(parts))

	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, fmt.Errorf("invalid preset target list %q: contains empty entry", raw)
		}
		if strings.EqualFold(token, "all") {
			return nil, fmt.Errorf("invalid preset target list %q: cannot combine 'all' with individual targets", raw)
		}

		idx := -1
		if id, err := strconv.Atoi(token); err == nil {
			if id < 1 || id > len(cfg.Presets) {
				return nil, fmt.Errorf("Invalid ID: %d", id)
			}
			idx = id - 1
		} else {
			target := strings.ToLower(token)
			if target == string(config.LegacyModeShadowsocksTCP) {
				target = string(config.ModeShadowsocks)
			}
			for i, p := range cfg.Presets {
				if strings.ToLower(string(p.Mode)) == target {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("Invalid ID: %s", token)
			}
		}
		if !seen[idx] {
			seen[idx] = true
			idxs = append(idxs, idx)
		}
	}
	return idxs, nil
}

func runPresetsSet(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	colorEnabled := ui.IsColorEnabled()

	if cmd.Flags().Changed("on") && cmd.Flags().Changed("off") {
		return fmt.Errorf("Cannot specify both --on and --off")
	}

	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config: %v", err)
	}

	targetIdxs, err := resolvePresetTargets(cfg, args[0])
	if err != nil {
		return err
	}

	selectors := 0
	if presetSNIAWS {
		selectors++
	}
	if presetSNIGCP {
		selectors++
	}
	if presetSNIOracle {
		selectors++
	}
	if presetSNIVendor != "" {
		selectors++
	}
	if presetSNIManual != "" || presetSNI != "" {
		selectors++
	}

	if selectors > 1 {
		return fmt.Errorf("Conflicting SNI target flags specified. Please specify only one target selection option.")
	}

	listenChanged := cmd.Flags().Changed("listen") || presetListen != ""
	var normListen string
	if listenChanged {
		normListen, err = config.NormalizePresetListen(presetListen)
		if err != nil {
			return err
		}
	}

	if cmd.Flags().Changed("port") && (presetPort < 1 || presetPort > 65535) {
		return fmt.Errorf("Invalid --port %d. Must be between 1 and 65535.", presetPort)
	}

	hasRealityReq := presetSNICheck || selectors > 0 || presetDest != ""
	mldsa65Changed := cmd.Flags().Changed("mldsa65")
	skinChanged := cmd.Flags().Changed("skin") && presetSkin != ""
	skinDomainChanged := cmd.Flags().Changed("skin-domain")
	skinPortChanged := cmd.Flags().Changed("skin-port")
	minVerChanged := cmd.Flags().Changed("min-ver")

	var requestedMLDSA65 bool
	if mldsa65Changed {
		rawVal := strings.ToLower(strings.TrimSpace(presetMLDSA65))
		switch rawVal {
		case "on":
			requestedMLDSA65 = true
		case "off":
			requestedMLDSA65 = false
		default:
			parsed, parseErr := strconv.ParseBool(rawVal)
			if parseErr != nil {
				return fmt.Errorf("Invalid --mldsa65 value %q: expected true or false", presetMLDSA65)
			}
			requestedMLDSA65 = parsed
		}
	}

	var normMinVer string
	if minVerChanged {
		normMinVer, err = config.NormalizeMinClientVersion(presetMinVer)
		if err != nil {
			return fmt.Errorf("Invalid --min-ver %q: %v", presetMinVer, err)
		}
	}

	if skinPortChanged {
		if buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		if presetSkinPort < 1024 || presetSkinPort > 65535 {
			return fmt.Errorf("Invalid --skin-port %d. Must be between 1024 and 65535.", presetSkinPort)
		}
	}

	requestedSkin := ""
	skinDisable := false
	if skinChanged {
		st := strings.ToLower(strings.TrimSpace(presetSkin))
		if st == "off" || st == "none" {
			skinDisable = true
		} else {
			if buildinfo.IsSlim {
				return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
			}
			if !config.IsValidSkin(st) {
				return fmt.Errorf("Unknown skin %q. Available skins: %s", presetSkin, strings.Join(config.SupportedSkins, ", "))
			}
			requestedSkin = st
		}
	} else if skinDomainChanged {
		if buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		if strings.TrimSuffix(strings.ToLower(strings.TrimSpace(presetSkinDomain)), ".") == "" {
			return fmt.Errorf("--skin-domain cannot be empty.")
		}
	}

	// Pre-validate all target slots before mutating staging or probing targets so batch edits remain atomic.
	needMLDSA65Probe := false
	for _, idx := range targetIdxs {
		m := &cfg.Presets[idx]
		if hasRealityReq && !supportsSNI(m.Mode) {
			return fmt.Errorf("Mode [%s] does not support REALITY target/SNI configuration (requires VLESS Reality or Vision).", m.Mode)
		}
		if mldsa65Changed && !supportsReality(m.Mode) {
			return fmt.Errorf("Mode [%s] does not support REALITY ML-DSA-65 configuration (requires VLESS Reality or Vision).", m.Mode)
		}
		if minVerChanged && !supportsReality(m.Mode) {
			return fmt.Errorf("Mode [%s] does not support REALITY min-ver configuration (requires VLESS Reality or Vision).", m.Mode)
		}
		if skinChanged && !supportsSkin(m.Mode) {
			return fmt.Errorf("Mode [%s] does not support Web camouflage skin.", m.Mode)
		}
		if !skinChanged && skinDomainChanged {
			if m.Skin == "" {
				return fmt.Errorf("Cannot set --skin-domain without setting --skin.")
			}
			effDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(presetSkinDomain)), ".")
			if cfg.FindCert(effDomain) == nil && m.Mode != config.ModeHysteria2 {
				return fmt.Errorf("Domain %q has no valid certificate. Run 'xray-proxya cert add %s' first.", effDomain, effDomain)
			}
		}
		if skinChanged && !skinDisable {
			effDomain := presetSkinDomain
			if effDomain == "" {
				if m.SkinDomain != "" {
					effDomain = m.SkinDomain
				} else if m.SNI != "" {
					effDomain = m.SNI
				} else if m.Mode == config.ModeHysteria2 {
					effDomain = "www.bing.com"
				}
			}
			effDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(effDomain)), ".")
			if effDomain == "" {
				return fmt.Errorf("Setting --skin requires a valid domain. Please specify --skin-domain <domain> or run 'xray-proxya cert add <domain>' first.")
			}
			if cfg.FindCert(effDomain) == nil && m.Mode != config.ModeHysteria2 {
				return fmt.Errorf("Domain %q has no valid certificate. Run 'xray-proxya cert add %s' first.", effDomain, effDomain)
			}
		}

		effMLDSA := m.HasMLDSA65()
		if mldsa65Changed {
			effMLDSA = requestedMLDSA65
		}
		if effMLDSA && supportsReality(m.Mode) {
			needMLDSA65Probe = true
		}

		effSkin := m.Skin
		if skinChanged {
			if skinDisable {
				effSkin = ""
			} else {
				effSkin = requestedSkin
			}
		}
		if effSkin != "" && effMLDSA {
			return fmt.Errorf("Cannot enable both Web camouflage skin (%s) and REALITY ML-DSA-65 on preset [%s]: Skin's ACME ECDSA certificate chain (~1.5 KB) is too small for Xray REALITY ML-DSA-65 (~%d+ bytes required). Disable one first (e.g. '--skin off --mldsa65 true' or '--mldsa65 false --skin %s').",
				effSkin, m.Mode, config.MinMLDSA65CertChainBytes, effSkin)
		}
	}

	// Probe shared REALITY target once when specified across one or more target slots.
	var resolvedSNI, resolvedDest string
	targetValidatedForMLDSA65 := false
	if presetSNIManual != "" || presetSNI != "" {
		manualDomain := presetSNIManual
		if manualDomain == "" {
			manualDomain = presetSNI
		}
		normHost, _, _, err := config.NormalizeRealityTarget(manualDomain)
		if err != nil {
			return fmt.Errorf("Invalid domain %q: %v", manualDomain, err)
		}
		dest := presetDest
		if dest == "" {
			dest = net.JoinHostPort(normHost, "443")
		} else {
			destHost, _, normDest, err := config.NormalizeRealityTarget(dest)
			if err != nil {
				return fmt.Errorf("Invalid --dest %q: %v", dest, err)
			}
			if destHost != normHost {
				return fmt.Errorf("--dest host (%s) must match --sni host (%s)", destHost, normHost)
			}
			dest = normDest
		}

		if isRisky, reason := config.InspectRealityDomainRisk(normHost); isRisky {
			fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Target domain %q is flagged as risky: %s", normHost, reason)))
			if !presetSNIForce {
				confirmed := promptConfirmFunc(fmt.Sprintf("▲ Do you want to proceed with risky target %s? [N/y]: ", normHost))
				if !confirmed {
					return fmt.Errorf("Target configuration aborted. Use '--sni-force' to bypass this safety check.")
				}
				fmt.Fprintln(out, ui.Warning("Proceeding with risky target as confirmed by user."))
			} else {
				fmt.Fprintln(out, ui.Warning("Bypassing safety check via '--sni-force'."))
			}
		}

		fmt.Fprintf(out, "▸ Validating manual REALITY target %s (%s)...\n", normHost, dest)
		if err := validateManualTargetWithMLDSA65(normHost, dest, needMLDSA65Probe); err != nil {
			return fmt.Errorf("Target %s failed qualification: %v", dest, err)
		}
		if needMLDSA65Probe {
			targetValidatedForMLDSA65 = true
		}
		resolvedSNI = normHost
		resolvedDest = dest
		fmt.Fprintln(out, ui.Success(fmt.Sprintf("Validated manual REALITY target: %s (%s)", normHost, dest)))
	} else if selectors > 0 {
		vendor := config.VendorAWS
		if presetSNIGCP {
			vendor = config.VendorGCP
		} else if presetSNIOracle {
			vendor = config.VendorOracle
		} else if presetSNIVendor != "" {
			vendor = config.NormalizeVendor(presetSNIVendor)
		}

		if !config.IsValidCloudVendor(vendor) {
			return fmt.Errorf("Unknown cloud vendor %q", presetSNIVendor)
		}

		domains, err := config.GetCloudVendorDomains(vendor)
		if err != nil {
			return fmt.Errorf("Error obtaining [%s] domain pool: %v", vendor, err)
		}
		fmt.Fprintf(out, "▸ Probing and benchmarking [%s] candidate pool (%d domains)...\n", vendor, len(domains))
		var bestDomain string
		var rtt time.Duration
		if needMLDSA65Probe {
			bestDomain, rtt, err = config.BenchmarkDomainsForMLDSA65(domains, 5*time.Second)
		} else {
			bestDomain, rtt, err = config.BenchmarkDomains(domains, 5*time.Second)
		}
		if err != nil {
			return fmt.Errorf("Error benchmarking [%s] domains: %v", vendor, err)
		}
		if needMLDSA65Probe {
			targetValidatedForMLDSA65 = true
		}
		resolvedSNI = bestDomain
		resolvedDest = net.JoinHostPort(bestDomain, "443")
		fmt.Fprintln(out, ui.Success(fmt.Sprintf("Selected [%s] REALITY target: %s (RTT: %.1fms, TLS 1.3 OK)", vendor, bestDomain, float64(rtt.Microseconds())/1000.0)))
	}

	// Pre-validate per-slot dest/sni-check/mldsa65 probes before mutating staging.
	perSlotDest := make(map[int]string, len(targetIdxs))
	perSlotValidatedMLDSA65 := make(map[int]bool, len(targetIdxs))
	if resolvedSNI == "" {
		if presetDest != "" {
			for _, idx := range targetIdxs {
				m := &cfg.Presets[idx]
				if m.SNI == "" {
					return fmt.Errorf("Current preset [%s] has no SNI configured. Please specify --sni.", m.Mode)
				}
				destHost, _, normDest, err := config.NormalizeRealityTarget(presetDest)
				if err != nil {
					return fmt.Errorf("Invalid --dest %q: %v", presetDest, err)
				}
				if destHost != m.SNI {
					return fmt.Errorf("--dest host (%s) must match current SNI (%s)", destHost, m.SNI)
				}
				if isRisky, reason := config.InspectRealityDomainRisk(destHost); isRisky {
					fmt.Fprintln(out, ui.Warning(fmt.Sprintf("Target destination %q is flagged as risky: %s", destHost, reason)))
					if !presetSNIForce {
						confirmed := promptConfirmFunc(fmt.Sprintf("▲ Do you want to proceed with risky target %s? [N/y]: ", destHost))
						if !confirmed {
							return fmt.Errorf("Target configuration aborted. Use '--sni-force' to bypass this safety check.")
						}
						fmt.Fprintln(out, ui.Warning("Proceeding with risky target as confirmed by user."))
					} else {
						fmt.Fprintln(out, ui.Warning("Bypassing safety check via '--sni-force'."))
					}
				}
				effMLDSA := m.HasMLDSA65()
				if mldsa65Changed {
					effMLDSA = requestedMLDSA65
				}
				fmt.Fprintf(out, "▸ Validating REALITY destination %s...\n", normDest)
				if err := validateTargetAvailability(normDest, effMLDSA); err != nil {
					return fmt.Errorf("Target %s failed qualification: %v", normDest, err)
				}
				perSlotDest[idx] = normDest
				if effMLDSA {
					perSlotValidatedMLDSA65[idx] = true
				}
				fmt.Fprintln(out, ui.Success(fmt.Sprintf("Validated REALITY destination: %s", normDest)))
			}
		} else if presetSNICheck {
			for _, idx := range targetIdxs {
				m := &cfg.Presets[idx]
				if m.SNI == "" {
					return fmt.Errorf("Current preset [%s] has no SNI configured.", m.Mode)
				}
				target := m.Dest
				if target == "" {
					target = net.JoinHostPort(m.SNI, "443")
				}
				effMLDSA := m.HasMLDSA65()
				if mldsa65Changed {
					effMLDSA = requestedMLDSA65
				}
				fmt.Fprintf(out, "▸ Validating current REALITY target %s (%s)...\n", m.SNI, target)
				if err := validateTargetAvailability(target, effMLDSA); err != nil {
					return fmt.Errorf("Current REALITY target %s failed qualification: %v", target, err)
				}
				perSlotDest[idx] = target
				if effMLDSA {
					perSlotValidatedMLDSA65[idx] = true
				}
				fmt.Fprintln(out, ui.Success(fmt.Sprintf("Validated current REALITY target: %s (%s)", m.SNI, target)))
			}
		}
	}

	if mldsa65Changed && requestedMLDSA65 && !targetValidatedForMLDSA65 {
		for _, idx := range targetIdxs {
			if perSlotValidatedMLDSA65[idx] {
				continue
			}
			m := &cfg.Presets[idx]
			target := perSlotDest[idx]
			if target == "" {
				target = m.Dest
				if skinChanged && skinDisable && strings.HasPrefix(target, "127.0.0.1:") && m.SNI != "" {
					target = net.JoinHostPort(m.SNI, "443")
				}
			}
			if target == "" && m.SNI != "" {
				target = net.JoinHostPort(m.SNI, "443")
			}
			if target == "" {
				return fmt.Errorf("Current preset [%s] has no REALITY target/SNI configured. Please specify --sni before enabling --mldsa65.", m.Mode)
			}
			fmt.Fprintf(out, "▸ Validating REALITY target %s for ML-DSA-65 compatibility...\n", target)
			if err := checkTargetAvailabilityForMLDSA65(target); err != nil {
				return fmt.Errorf("Target %s is not compatible with REALITY ML-DSA-65: %v", target, err)
			}
			perSlotValidatedMLDSA65[idx] = true
		}
	}

	// Global skin-port update (once)
	if skinPortChanged {
		cfg.SkinPort = presetSkinPort
		for i := range cfg.Presets {
			if cfg.Presets[i].Skin != "" && (strings.HasPrefix(cfg.Presets[i].Dest, "127.0.0.1:") || strings.HasPrefix(cfg.Presets[i].Dest, "localhost:")) {
				cfg.Presets[i].Dest = fmt.Sprintf("127.0.0.1:%d", cfg.SkinPort)
			}
		}
		fmt.Fprintln(out, ui.Success(fmt.Sprintf("Configured Web Skin port to %d.", cfg.SkinPort)))
	}

	// Apply validated mutations to all target slots
	for _, idx := range targetIdxs {
		m := &cfg.Presets[idx]
		if presetOff {
			m.Enabled = false
		}
		if presetOn {
			m.Enabled = true
		}
		if presetPort > 0 {
			m.Port = presetPort
		}
		if listenChanged {
			m.Listen = normListen
		}
		if presetRegen {
			m.RegenFlag = true
		}

		if resolvedSNI != "" {
			m.SNI = resolvedSNI
			m.Dest = resolvedDest
			if m.Mode == config.ModeHysteria2 {
				if err := cfg.UpdateHysteria2Credentials(m, m.SNI); err != nil {
					return fmt.Errorf("Error configuring credentials for %s: %v", m.SNI, err)
				}
			}
		} else if dest, ok := perSlotDest[idx]; ok {
			m.Dest = dest
		}

		if skinChanged {
			if skinDisable {
				m.Skin = ""
				m.SkinDomain = ""
				if strings.HasPrefix(m.Dest, "127.0.0.1:") && m.SNI != "" {
					m.Dest = net.JoinHostPort(m.SNI, "443")
				}
				if m.Mode == config.ModeHysteria2 {
					_ = cfg.UpdateHysteria2Credentials(m, m.SNI)
				}
				fmt.Fprintln(out, ui.Success(fmt.Sprintf("Disabled Web Skin for preset [%s].", m.Mode)))
			} else {
				effectiveDomain := presetSkinDomain
				if effectiveDomain == "" {
					if m.SkinDomain != "" {
						effectiveDomain = m.SkinDomain
					} else if m.SNI != "" {
						effectiveDomain = m.SNI
					} else if m.Mode == config.ModeHysteria2 {
						effectiveDomain = "www.bing.com"
					}
				}
				effectiveDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(effectiveDomain)), ".")
				cert := cfg.FindCert(effectiveDomain)
				m.Skin = requestedSkin
				m.SkinDomain = effectiveDomain
				skinPort := cfg.EnsureSkinPort()
				if supportsReality(m.Mode) {
					m.SNI = effectiveDomain
					m.Dest = fmt.Sprintf("127.0.0.1:%d", skinPort)
				} else if m.Mode == config.ModeHysteria2 {
					m.SNI = effectiveDomain
					m.Dest = fmt.Sprintf("127.0.0.1:%d", skinPort)
					if err := cfg.UpdateHysteria2Credentials(m, effectiveDomain); err != nil {
						return fmt.Errorf("Error configuring credentials for %s: %v", effectiveDomain, err)
					}
				}
				if m.Mode == config.ModeHysteria2 && m.Settings.PublicKey != "" {
					pubKeyPin := m.Settings.PublicKey
					if len(pubKeyPin) > 16 {
						pubKeyPin = pubKeyPin[:16]
					}
					fmt.Fprintln(out, ui.Success(fmt.Sprintf("Configured Web Skin [%s] for Hysteria2 on 127.0.0.1:%d using self-signed certificate (SNI: %s, pinSHA256: %s...).",
						m.Skin, skinPort, m.SNI, pubKeyPin)))
				} else {
					certExpiry := ""
					if cert != nil {
						certExpiry = cert.ExpiresAt.Format("2006-01-02")
					}
					fmt.Fprintln(out, ui.Success(fmt.Sprintf("Configured Web Skin [%s] bound to domain %s on 127.0.0.1:%d (Cert valid until %s).",
						m.Skin, m.SkinDomain, skinPort, certExpiry)))
				}
			}
		} else if skinDomainChanged {
			effectiveDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(presetSkinDomain)), ".")
			cert := cfg.FindCert(effectiveDomain)
			m.SkinDomain = effectiveDomain
			if supportsReality(m.Mode) {
				m.SNI = effectiveDomain
			} else if m.Mode == config.ModeHysteria2 {
				m.SNI = effectiveDomain
				if err := cfg.UpdateHysteria2Credentials(m, effectiveDomain); err != nil {
					return fmt.Errorf("Error configuring credentials for %s: %v", effectiveDomain, err)
				}
			}
			if m.Mode == config.ModeHysteria2 && m.Settings.PublicKey != "" {
				pubKeyPin := m.Settings.PublicKey
				if len(pubKeyPin) > 16 {
					pubKeyPin = pubKeyPin[:16]
				}
				fmt.Fprintln(out, ui.Success(fmt.Sprintf("Updated Web Skin domain to %s using self-signed certificate (pinSHA256: %s...).", m.SkinDomain, pubKeyPin)))
			} else if cert != nil {
				fmt.Fprintln(out, ui.Success(fmt.Sprintf("Updated Web Skin domain to %s (Cert valid until %s).", m.SkinDomain, cert.ExpiresAt.Format("2006-01-02"))))
			} else {
				fmt.Fprintln(out, ui.Success(fmt.Sprintf("Updated Web Skin domain to %s.", m.SkinDomain)))
			}
		}

		if minVerChanged {
			m.MinClientVer = normMinVer
		}

		if mldsa65Changed {
			if requestedMLDSA65 {
				if !m.HasMLDSA65() {
					seed, verify, err := generateMLDSA65Func()
					if err != nil {
						return fmt.Errorf("Failed to generate ML-DSA-65 keypair: %v", err)
					}
					m.Settings.MLDSA65Seed = seed
					m.Settings.MLDSA65Verify = verify
				}
			} else {
				m.Settings.MLDSA65Seed = ""
				m.Settings.MLDSA65Verify = ""
			}
		}
	}

	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("Failed to save staging config: %w", err)
	}

	hasDynamicV6 := cfg.HasDynamicV6Endpoint()
	warnedDynamicV6 := false
	for _, idx := range targetIdxs {
		m := &cfg.Presets[idx]
		status := "OFF"
		if m.Enabled {
			status = "ON"
		}
		extraInfo := ""
		if supportsReality(m.Mode) {
			mldsaStatus := "OFF"
			if m.HasMLDSA65() {
				mldsaStatus = "ON"
			}
			extraInfo = fmt.Sprintf(", MinVer: %s, ML-DSA-65: %s", config.ResolveMinClientVersion(m), mldsaStatus)
		}
		skinInfo := ""
		if m.Skin != "" {
			skinInfo = fmt.Sprintf(", Skin: %s (%s)", m.Skin, m.SkinDomain)
		}
		fmt.Fprintln(out, ui.Success(fmt.Sprintf("Updated [%s] → Status: %s, Port: %d, Listen: %s, SNI: %s, Dest: %s%s%s [STAGING]",
			m.Mode, status, m.Port, m.EffectiveListenDisplay(), m.SNI, m.Dest, extraInfo, skinInfo)))
		if hasDynamicV6 && !warnedDynamicV6 && m.Enabled && !m.CoversAllIPv6() {
			warnedDynamicV6 = true
			fmt.Fprintln(out, ui.Warning("Dynamic IPv6 endpoints are configured, but one or more enabled presets do not listen on '::'; rotated IPv6 addresses will not be reachable on those presets."))
		}
	}
	fmt.Fprintf(out, "%s Run %s to commit changes.\n", ui.Cyan("▸", colorEnabled), ui.Bold("xray-proxya apply", colorEnabled))
	return nil
}

func getPresetIDs() []string {
	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		return nil
	}
	ids := make([]string, 0, len(cfg.Presets)+1)
	ids = append(ids, "all\tAll preset slots")
	for i, m := range cfg.Presets {
		desc := string(m.Mode)
		if desc != "" {
			ids = append(ids, fmt.Sprintf("%d\t%s", i+1, desc))
		} else {
			ids = append(ids, strconv.Itoa(i+1))
		}
	}
	return ids
}

func completePresetTargets(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	if !strings.Contains(toComplete, ",") {
		return getPresetIDs(), cobra.ShellCompDirectiveNoFileComp
	}
	lastComma := strings.LastIndex(toComplete, ",")
	prefix := toComplete[:lastComma+1]
	used := make(map[string]bool)
	for _, part := range strings.Split(toComplete[:lastComma], ",") {
		used[strings.ToLower(strings.TrimSpace(part))] = true
	}
	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	candidates := make([]string, 0, len(cfg.Presets))
	for i, m := range cfg.Presets {
		idStr := strconv.Itoa(i + 1)
		if used[idStr] || used[strings.ToLower(string(m.Mode))] {
			continue
		}
		candidates = append(candidates, fmt.Sprintf("%s%s\t%s", prefix, idStr, m.Mode))
	}
	return candidates, cobra.ShellCompDirectiveNoFileComp
}

func completePresetListenAddresses(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	base, _ := completeIPListenAddresses(cmd, args, "")
	if !strings.Contains(toComplete, ",") {
		out := make([]string, 0, len(base)+1)
		out = append(out, "default\tReset to default (::)")
		out = append(out, base...)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
	lastComma := strings.LastIndex(toComplete, ",")
	prefix := toComplete[:lastComma+1]
	used := make(map[string]bool)
	for _, part := range strings.Split(toComplete[:lastComma], ",") {
		used[strings.TrimSpace(part)] = true
	}
	out := make([]string, 0, len(base))
	for _, item := range base {
		addr := item
		desc := ""
		if tab := strings.IndexByte(item, '\t'); tab >= 0 {
			addr = item[:tab]
			desc = item[tab+1:]
		}
		if addr == "0.0.0.0" || addr == "::" || used[addr] {
			continue
		}
		if desc != "" {
			out = append(out, fmt.Sprintf("%s%s\t%s", prefix, addr, desc))
		} else {
			out = append(out, prefix+addr)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func init() {
	presetsSetCmd.Flags().BoolVar(&presetOff, "off", false, "Disable this mode")
	presetsSetCmd.Flags().BoolVar(&presetOn, "on", false, "Enable this mode")
	presetsSetCmd.Flags().IntVarP(&presetPort, "port", "p", 0, "Set specific port")
	presetsSetCmd.Flags().StringVarP(&presetListen, "listen", "l", "", "Set listen IP address(es), comma-separated (e.g. 127.0.0.1,10.10.0.2; use 'default' or '::' to reset)")
	presetsSetCmd.Flags().BoolVarP(&presetRegen, "regen", "r", false, "Regenerate secrets/paths for this mode on apply")

	// SNI flags (migrated from skin)
	presetsSetCmd.Flags().StringVar(&presetSNI, "sni", "", "Manually set and validate REALITY SNI domain")
	presetsSetCmd.Flags().BoolVar(&presetSNIAWS, "sni-aws", false, "Benchmark and select qualified target from AWS pool")
	presetsSetCmd.Flags().BoolVar(&presetSNIGCP, "sni-gcp", false, "Benchmark and select qualified target from GCP pool")
	presetsSetCmd.Flags().BoolVar(&presetSNIOracle, "sni-oracle", false, "Benchmark and select qualified target from Oracle Cloud pool")
	presetsSetCmd.Flags().StringVar(&presetSNIVendor, "sni-vendor", "", "Benchmark and select qualified target from a specific cloud vendor")
	presetsSetCmd.Flags().BoolVar(&presetSNIForce, "sni-force", false, "Force using a risky REALITY target without interactive confirmation")
	presetsSetCmd.Flags().BoolVar(&presetSNICheck, "sni-check", false, "Validate current REALITY target without changing SNI")

	// Backward compatibility aliases for old skin-* SNI flags
	presetsSetCmd.Flags().BoolVar(&presetSNIAWS, "skin-aws", false, "Alias for --sni-aws")
	presetsSetCmd.Flags().BoolVar(&presetSNIGCP, "skin-gcp", false, "Alias for --sni-gcp")
	presetsSetCmd.Flags().BoolVar(&presetSNIOracle, "skin-oracle", false, "Alias for --sni-oracle")
	presetsSetCmd.Flags().StringVar(&presetSNIVendor, "skin-vendor", "", "Alias for --sni-vendor")
	presetsSetCmd.Flags().StringVar(&presetSNIManual, "skin-manual", "", "Alias for --sni")
	presetsSetCmd.Flags().BoolVar(&presetSNIForce, "skin-manual-force", false, "Alias for --sni-force")
	_ = presetsSetCmd.Flags().MarkHidden("skin-aws")
	_ = presetsSetCmd.Flags().MarkHidden("skin-gcp")
	_ = presetsSetCmd.Flags().MarkHidden("skin-oracle")
	_ = presetsSetCmd.Flags().MarkHidden("skin-vendor")
	_ = presetsSetCmd.Flags().MarkHidden("skin-manual")
	_ = presetsSetCmd.Flags().MarkHidden("skin-manual-force")

	// Web camouflage skin flags
	presetsSetCmd.Flags().StringVar(&presetSkin, "skin", "", "Configure Web camouflage skin (nextcloud, filebrowser, seafile, off)")
	presetsSetCmd.Flags().StringVar(&presetSkinDomain, "skin-domain", "", "Specify domain for Web camouflage skin (must have valid cert in cert list)")
	presetsSetCmd.Flags().IntVar(&presetSkinPort, "skin-port", 0, "Specify local port for Web camouflage skin (defaults to random free port)")

	presetsSetCmd.Flags().StringVar(&presetDest, "dest", "", "Set REALITY destination host:port (host must match SNI)")
	presetsSetCmd.Flags().StringVar(&presetMinVer, "min-ver", "", "Set minimum Xray client version required for REALITY (e.g. 26.3.27, or 0.0.0 to disable)")
	presetsSetCmd.Flags().StringVar(&presetMLDSA65, "mldsa65", "", "Enable or disable ML-DSA-65 post-quantum signature verification for REALITY presets (true/false)")

	presetsSetCmd.ValidArgsFunction = completePresetTargets
	presetsSetCmd.RegisterFlagCompletionFunc("listen", completePresetListenAddresses)

	presetsSetCmd.RegisterFlagCompletionFunc("sni-vendor", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return config.GetAllCloudVendors(), cobra.ShellCompDirectiveNoFileComp
	})

	presetsSetCmd.RegisterFlagCompletionFunc("sni", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return config.GetAllRealityDomains(), cobra.ShellCompDirectiveNoFileComp
	})

	presetsSetCmd.RegisterFlagCompletionFunc("skin", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"nextcloud\tNextcloud Hub login replica with /status.php",
			"filebrowser\tFile Browser Vue SPA login replica with 403 rejection",
			"seafile\tSeafile login replica with /api2/ping",
			"off\tDisable Web camouflage skin",
		}, cobra.ShellCompDirectiveNoFileComp
	})

	presetsSetCmd.RegisterFlagCompletionFunc("skin-domain", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		cfg, _ := config.LoadConfigEx(true)
		if cfg == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		domains := make([]string, 0, len(cfg.Certs))
		for _, c := range cfg.Certs {
			domains = append(domains, c.Domain)
		}
		return domains, cobra.ShellCompDirectiveNoFileComp
	})

	presetsSetCmd.RegisterFlagCompletionFunc("min-ver", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"26.3.27\tShadowrocket latest & Xray baseline (Default)",
			"26.11.9\tLatest strict mode (All clients on latest core)",
			"0.0.0\tDisable check (Sing-Box/Clash compatible)",
			"1.8.0\tLegacy compatibility",
		}, cobra.ShellCompDirectiveNoFileComp
	})

	presetsSetCmd.RegisterFlagCompletionFunc("mldsa65", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"true\tEnable ML-DSA-65 post-quantum signature verification",
			"false\tDisable ML-DSA-65 post-quantum signature verification",
		}, cobra.ShellCompDirectiveNoFileComp
	})

	presetsSkinCmd.AddCommand(presetsSkinListCmd)
	presetsCmd.AddCommand(presetsListCmd, presetsSetCmd, presetsSkinCmd)
	rootCmd.AddCommand(presetsCmd)
}
