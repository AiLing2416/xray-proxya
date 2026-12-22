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
	presetOff         bool
	presetOn          bool
	presetPort        int
	presetRegen       bool
	presetSNIAWS      bool
	presetSNIGCP      bool
	presetSNIOracle   bool
	presetSNIVendor   string
	presetSNIManual   string
	presetSNIForce    bool
	presetSNICheck    bool
	presetSNI         string
	presetDest        string
	presetMinVer      string
	presetMLDSA65     string
	presetSkin        string
	presetSkinDomain  string
	presetSkinPort    int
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
		t := ui.NewTable("ID", "TECHNICAL COMBINATION", "STATUS", "PORT", "SNI", "SKIN", "MIN VER", "ML-DSA-65", "DEST / PATH")
		t.SetAlignment(0, ui.AlignRight)
		t.SetAlignment(2, ui.AlignCenter)
		t.SetAlignment(3, ui.AlignRight)
		t.SetAlignment(7, ui.AlignCenter)

		for i, mode := range cfg.Presets {
			status := ui.Gray("OFF", colorEnabled)
			if mode.Enabled {
				status = ui.Green("ON", colorEnabled)
			}
			sni := "-"
			if mode.SNI != "" {
				sni = mode.SNI
			}
			skin := "-"
			if mode.Skin != "" {
				if mode.SkinDomain != "" {
					skin = fmt.Sprintf("%s (%s)", mode.Skin, mode.SkinDomain)
				} else {
					skin = mode.Skin
				}
			}
			minVer := "-"
			mldsa65 := "-"
			if supportsReality(mode.Mode) {
				minVer = config.ResolveMinClientVersion(&mode)
				if mode.HasMLDSA65() {
					mldsa65 = ui.Green("ON", colorEnabled)
				} else {
					mldsa65 = ui.Gray("OFF", colorEnabled)
				}
			}
			destOrPath := "-"
			if mode.Dest != "" {
				destOrPath = mode.Dest
			} else if mode.Path != "" {
				destOrPath = mode.Path
			}
			t.AddRow(fmt.Sprintf("%d", i+1), string(mode.Mode), status, fmt.Sprintf("%d", mode.Port), sni, skin, minVer, mldsa65, destOrPath)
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
	Use:   "set <id>",
	Short: "Configure a specific preset slot (STAGING)",
	Long: strings.TrimSpace(`
Configure or toggle features for a specific preset slot in the STAGING config.

You can enable/disable modes, change ports, regenerate secrets/paths,
select or validate REALITY destination SNI and targets, and configure
high-fidelity Web camouflage skins (Nextcloud, File Browser, Seafile).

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

  # Manually set arbitrary REALITY domain with validation
  xray-proxya presets set 1 --sni pkg.go.dev

  # Enable ML-DSA-65 post-quantum verification for REALITY
  xray-proxya presets set 1 --mldsa65 true

  # Disable ML-DSA-65 post-quantum verification
  xray-proxya presets set 1 --mldsa65 false

  # Configure Seafile login skin with managed certificate
  xray-proxya presets set 1 --skin seafile --skin-domain sea.ailing.dev

  # Disable Web skin
  xray-proxya presets set 1 --skin off
`),
	Args: cobra.ExactArgs(1),
	RunE: runPresetsSet,
}

func runPresetsSet(cmd *cobra.Command, args []string) error {
	if cmd.Flags().Changed("on") && cmd.Flags().Changed("off") {
		return fmt.Errorf("Cannot specify both --on and --off")
	}

	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config: %v", err)
	}

	idx := -1
	if id, err := strconv.Atoi(args[0]); err == nil {
		if id < 1 || id > len(cfg.Presets) {
			return fmt.Errorf("Invalid ID: %d", id)
		}
		idx = id - 1
	} else {
		target := strings.ToLower(strings.TrimSpace(args[0]))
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
			return fmt.Errorf("Invalid ID: %s", args[0])
		}
	}

	m := &cfg.Presets[idx]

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

	hasRealityReq := presetSNICheck || selectors > 0 || presetDest != ""
	if hasRealityReq && !supportsSNI(m.Mode) {
		return fmt.Errorf("Mode [%s] does not support REALITY target/SNI configuration (requires VLESS Reality or Vision).", m.Mode)
	}

	// Pre-validate --mldsa65 and mutual exclusion with --skin before mutating staging or probing targets.
	mldsa65Changed := cmd.Flags().Changed("mldsa65")
	effectiveMLDSA65 := m.HasMLDSA65()
	if mldsa65Changed {
		if !supportsReality(m.Mode) {
			return fmt.Errorf("Mode [%s] does not support REALITY ML-DSA-65 configuration (requires VLESS Reality or Vision).", m.Mode)
		}
		rawVal := strings.ToLower(strings.TrimSpace(presetMLDSA65))
		switch rawVal {
		case "on":
			effectiveMLDSA65 = true
		case "off":
			effectiveMLDSA65 = false
		default:
			parsed, parseErr := strconv.ParseBool(rawVal)
			if parseErr != nil {
				return fmt.Errorf("Invalid --mldsa65 value %q: expected true or false", presetMLDSA65)
			}
			effectiveMLDSA65 = parsed
		}
	}

	effectiveSkin := m.Skin
	if cmd.Flags().Changed("skin") && presetSkin != "" {
		st := strings.ToLower(strings.TrimSpace(presetSkin))
		if st == "off" || st == "none" {
			effectiveSkin = ""
		} else {
			effectiveSkin = st
		}
	}
	if effectiveSkin != "" && effectiveMLDSA65 {
		return fmt.Errorf("Cannot enable both Web camouflage skin (%s) and REALITY ML-DSA-65 on preset [%s]: Skin's ACME ECDSA certificate chain (~1.5 KB) is too small for Xray REALITY ML-DSA-65 (~%d+ bytes required). Disable one first (e.g. '--skin off --mldsa65 true' or '--mldsa65 false --skin %s').",
			effectiveSkin, m.Mode, config.MinMLDSA65CertChainBytes, effectiveSkin)
	}
	targetValidatedForMLDSA65 := false

	if presetOff {
		m.Enabled = false
	}
	if presetOn {
		m.Enabled = true
	}
	if presetPort > 0 {
		m.Port = presetPort
	}
	if presetRegen {
		m.RegenFlag = true
	}

	// 1. Manual SNI mode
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

		// Security risk inspection
		if isRisky, reason := config.InspectRealityDomainRisk(normHost); isRisky {
			fmt.Printf("▲ WARNING: Target domain %q is flagged as risky:\n    -> %s\n", normHost, reason)
			if !presetSNIForce {
				confirmed := promptConfirmFunc(fmt.Sprintf("▲ Do you want to proceed with risky target %s? [N/y]: ", normHost))
				if !confirmed {
					return fmt.Errorf("Target configuration aborted. Use '--sni-force' to bypass this safety check.")
				}
				fmt.Println("▲ Proceeding with risky target as confirmed by user.")
			} else {
				fmt.Println("▲ Bypassing safety check via '--sni-force'.")
			}
		}

		fmt.Printf("→ Validating manual REALITY target %s (%s)...\n", normHost, dest)
		if err := validateManualTargetWithMLDSA65(normHost, dest, effectiveMLDSA65); err != nil {
			return fmt.Errorf("Target %s failed qualification: %v", dest, err)
		}
		if effectiveMLDSA65 {
			targetValidatedForMLDSA65 = true
		}
		m.SNI = normHost
		m.Dest = dest
		if m.Mode == config.ModeHysteria2 {
			if err := cfg.UpdateHysteria2Credentials(m, m.SNI); err != nil {
				return fmt.Errorf("Error configuring credentials for %s: %v", m.SNI, err)
			}
		}
		fmt.Printf("• Validated manual REALITY target: %s (%s)\n", normHost, dest)
	} else if selectors > 0 {
		// 2. Specific Cloud Vendor Pool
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
		fmt.Printf("→ Probing and benchmarking [%s] candidate pool (%d domains)...\n", vendor, len(domains))
		var bestDomain string
		var rtt time.Duration
		if effectiveMLDSA65 {
			bestDomain, rtt, err = config.BenchmarkDomainsForMLDSA65(domains, 5*time.Second)
		} else {
			bestDomain, rtt, err = config.BenchmarkDomains(domains, 5*time.Second)
		}
		if err != nil {
			return fmt.Errorf("Error benchmarking [%s] domains: %v", vendor, err)
		}
		if effectiveMLDSA65 {
			targetValidatedForMLDSA65 = true
		}
		m.SNI = bestDomain
		m.Dest = net.JoinHostPort(bestDomain, "443")
		if m.Mode == config.ModeHysteria2 {
			if err := cfg.UpdateHysteria2Credentials(m, m.SNI); err != nil {
				return fmt.Errorf("Error configuring credentials for %s: %v", m.SNI, err)
			}
		}
		fmt.Printf("• Selected [%s] REALITY target: %s (RTT: %.1fms, TLS 1.3 OK)\n", vendor, bestDomain, float64(rtt.Microseconds())/1000.0)
	} else if presetDest != "" {
		// 3. Adjust dest port only for existing SNI
		if m.SNI == "" {
			return fmt.Errorf("Current preset has no SNI configured. Please specify --sni.")
		}
		destHost, _, normDest, err := config.NormalizeRealityTarget(presetDest)
		if err != nil {
			return fmt.Errorf("Invalid --dest %q: %v", presetDest, err)
		}
		if destHost != m.SNI {
			return fmt.Errorf("--dest host (%s) must match current SNI (%s)", destHost, m.SNI)
		}

		if isRisky, reason := config.InspectRealityDomainRisk(destHost); isRisky {
			fmt.Printf("▲ WARNING: Target destination %q is flagged as risky:\n    -> %s\n", destHost, reason)
			if !presetSNIForce {
				confirmed := promptConfirmFunc(fmt.Sprintf("▲ Do you want to proceed with risky target %s? [N/y]: ", destHost))
				if !confirmed {
					return fmt.Errorf("Target configuration aborted. Use '--sni-force' to bypass this safety check.")
				}
				fmt.Println("▲ Proceeding with risky target as confirmed by user.")
			} else {
				fmt.Println("▲ Bypassing safety check via '--sni-force'.")
			}
		}

		fmt.Printf("→ Validating REALITY destination %s...\n", normDest)
		if err := validateTargetAvailability(normDest, effectiveMLDSA65); err != nil {
			return fmt.Errorf("Target %s failed qualification: %v", normDest, err)
		}
		if effectiveMLDSA65 {
			targetValidatedForMLDSA65 = true
		}
		m.Dest = normDest
		fmt.Printf("• Validated REALITY destination: %s\n", normDest)
	} else if presetSNICheck {
		// 4. Validate current SNI/Dest without changing
		if m.SNI == "" {
			return fmt.Errorf("Current preset has no SNI configured.")
		}
		target := m.Dest
		if target == "" {
			target = net.JoinHostPort(m.SNI, "443")
		}
		fmt.Printf("→ Validating current REALITY target %s (%s)...\n", m.SNI, target)
		if err := validateTargetAvailability(target, effectiveMLDSA65); err != nil {
			return fmt.Errorf("Current REALITY target %s failed qualification: %v", target, err)
		}
		if effectiveMLDSA65 {
			targetValidatedForMLDSA65 = true
		}
		m.Dest = target
		fmt.Printf("• Validated current REALITY target: %s (%s)\n", m.SNI, target)
	}

	// 4.5. Web camouflage skin port configuration
	if cmd.Flags().Changed("skin-port") {
		if buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		if presetSkinPort < 1024 || presetSkinPort > 65535 {
			return fmt.Errorf("Invalid --skin-port %d. Must be between 1024 and 65535.", presetSkinPort)
		}
		cfg.SkinPort = presetSkinPort
		for i := range cfg.Presets {
			if cfg.Presets[i].Skin != "" && (strings.HasPrefix(cfg.Presets[i].Dest, "127.0.0.1:") || strings.HasPrefix(cfg.Presets[i].Dest, "localhost:")) {
				cfg.Presets[i].Dest = fmt.Sprintf("127.0.0.1:%d", cfg.SkinPort)
			}
		}
		fmt.Printf("Configured Web Skin port to %d.\n", cfg.SkinPort)
	}

	// 5. Web camouflage skin configuration
	if cmd.Flags().Changed("skin") && presetSkin != "" {
		st := strings.ToLower(strings.TrimSpace(presetSkin))
		if st != "off" && st != "none" && buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		if !supportsSkin(m.Mode) {
			return fmt.Errorf("Mode [%s] does not support Web camouflage skin.", m.Mode)
		}
		if st == "off" || st == "none" {
			m.Skin = ""
			m.SkinDomain = ""
			if strings.HasPrefix(m.Dest, "127.0.0.1:") && m.SNI != "" {
				m.Dest = net.JoinHostPort(m.SNI, "443")
			}
			if m.Mode == config.ModeHysteria2 {
				_ = cfg.UpdateHysteria2Credentials(m, m.SNI)
			}
			fmt.Printf("Disabled Web Skin for preset [%s].\n", m.Mode)
		} else {
			if !config.IsValidSkin(st) {
				return fmt.Errorf("Unknown skin %q. Available skins: %s", presetSkin, strings.Join(config.SupportedSkins, ", "))
			}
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
			if effectiveDomain == "" {
				return fmt.Errorf("Setting --skin requires a valid domain. Please specify --skin-domain <domain> or run 'xray-proxya cert add <domain>' first.")
			}
			cert := cfg.FindCert(effectiveDomain)
			if cert == nil && m.Mode != config.ModeHysteria2 {
				return fmt.Errorf("Domain %q has no valid certificate. Run 'xray-proxya cert add %s' first.", effectiveDomain, effectiveDomain)
			}
			m.Skin = st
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
				fmt.Printf("Configured Web Skin [%s] for Hysteria2 on 127.0.0.1:%d using self-signed certificate (SNI: %s, pinSHA256: %s...).\n",
					m.Skin, skinPort, m.SNI, pubKeyPin)
			} else {
				certExpiry := ""
				if cert != nil {
					certExpiry = cert.ExpiresAt.Format("2006-01-02")
				}
				fmt.Printf("Configured Web Skin [%s] bound to domain %s on 127.0.0.1:%d (Cert valid until %s).\n",
					m.Skin, m.SkinDomain, skinPort, certExpiry)
			}
		}
	} else if cmd.Flags().Changed("skin-domain") {
		if buildinfo.IsSlim {
			return fmt.Errorf("Web camouflage skin feature is disabled in Slim build. Please use the full build for proxy servers.")
		}
		if m.Skin == "" {
			return fmt.Errorf("Cannot set --skin-domain without setting --skin.")
		}
		effectiveDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(presetSkinDomain)), ".")
		if effectiveDomain == "" {
			return fmt.Errorf("--skin-domain cannot be empty.")
		}
		cert := cfg.FindCert(effectiveDomain)
		if cert == nil && m.Mode != config.ModeHysteria2 {
			return fmt.Errorf("Domain %q has no valid certificate. Run 'xray-proxya cert add %s' first.", effectiveDomain, effectiveDomain)
		}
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
			fmt.Printf("Updated Web Skin domain to %s using self-signed certificate (pinSHA256: %s...).\n", m.SkinDomain, pubKeyPin)
		} else if cert != nil {
			fmt.Printf("Updated Web Skin domain to %s (Cert valid until %s).\n", m.SkinDomain, cert.ExpiresAt.Format("2006-01-02"))
		} else {
			fmt.Printf("Updated Web Skin domain to %s.\n", m.SkinDomain)
		}
	}

	if cmd.Flags().Changed("min-ver") {
		if !supportsReality(m.Mode) {
			return fmt.Errorf("Mode [%s] does not support REALITY min-ver configuration (requires VLESS Reality or Vision).", m.Mode)
		}
		normVer, err := config.NormalizeMinClientVersion(presetMinVer)
		if err != nil {
			return fmt.Errorf("Invalid --min-ver %q: %v", presetMinVer, err)
		}
		m.MinClientVer = normVer
	}

	if mldsa65Changed {
		if effectiveMLDSA65 {
			if !targetValidatedForMLDSA65 {
				target := m.Dest
				if target == "" && m.SNI != "" {
					target = net.JoinHostPort(m.SNI, "443")
				}
				if target == "" {
					return fmt.Errorf("Current preset has no REALITY target/SNI configured. Please specify --sni before enabling --mldsa65.")
				}
				fmt.Printf("→ Validating REALITY target %s for ML-DSA-65 compatibility...\n", target)
				if err := checkTargetAvailabilityForMLDSA65(target); err != nil {
					return fmt.Errorf("Target %s is not compatible with REALITY ML-DSA-65: %v", target, err)
				}
			}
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

	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("Failed to save staging config: %w", err)
	}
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
	fmt.Printf("✔ Updated [%s] -> Status: %s, Port: %d, SNI: %s, Dest: %s%s%s [STAGING]\n",
		m.Mode, status, m.Port, m.SNI, m.Dest, extraInfo, skinInfo)
	fmt.Println("→ Run 'apply' to commit changes.")
	return nil
}

func getPresetIDs() []string {
	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		return nil
	}
	ids := make([]string, 0, len(cfg.Presets))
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

func init() {
	presetsSetCmd.Flags().BoolVar(&presetOff, "off", false, "Disable this mode")
	presetsSetCmd.Flags().BoolVar(&presetOn, "on", false, "Enable this mode")
	presetsSetCmd.Flags().IntVarP(&presetPort, "port", "p", 0, "Set specific port")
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

	presetsSetCmd.ValidArgsFunction = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) != 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return getPresetIDs(), cobra.ShellCompDirectiveNoFileComp
	}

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
