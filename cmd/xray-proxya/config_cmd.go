package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/ui"

	"github.com/spf13/cobra"
)

var (
	configUpgradeStaging bool
	configUpgradeDryRun  bool
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Inspect and upgrade configuration files",
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func runConfigUpgrade(cmd *cobra.Command, args []string) error {
	var out io.Writer = os.Stdout
	if cmd != nil {
		out = cmd.OutOrStdout()
	}
	color := ui.IsColorEnabled()

	staging := configUpgradeStaging
	path := config.GetConfigPathEx(staging)
	gwPath := config.GetGatewayConfPathEx(staging)
	if staging {
		if !config.StagingExists() {
			return fmt.Errorf("No staging config found.")
		}
		if !fileExists(path) && !fileExists(config.GetConfigPathEx(false)) {
			return fmt.Errorf("Config file not found: %s", path)
		}
	} else {
		if !fileExists(path) {
			return fmt.Errorf("Config file not found: %s", path)
		}
	}

	cfg, err := config.LoadConfigRawEx(staging)
	if err != nil {
		return fmt.Errorf("Failed to load config: %w", err)
	}

	var changes []string
	needGatewayMigration := false
	needJSONSave := false

	if cfg.Role == config.RoleGateway && cfg.HasLegacyInlineGateway() {
		hasGatewayFile := config.GatewayConfExists()
		if staging {
			hasGatewayFile = config.GatewayConfStaged() || config.GatewayConfExists()
		}
		if !hasGatewayFile {
			needGatewayMigration = true
			changes = append(changes, fmt.Sprintf("migrate inline gateway configuration to %s", filepath.Base(gwPath)))
			if strings.EqualFold(strings.TrimSpace(cfg.Gateway.Mode), "tun") {
				changes = append(changes, "migrate legacy gateway.mode=tun to mode=tproxy with tun=true")
			}
		} else {
			changes = append(changes, fmt.Sprintf("remove migrated inline gateway section from %s", filepath.Base(path)))
		}
		needJSONSave = true
	}

	jsonChanges := cfg.BackfillJSONDefaults()
	if len(jsonChanges) > 0 {
		changes = append(changes, jsonChanges...)
		needJSONSave = true
	}

	if len(changes) == 0 {
		fmt.Fprintln(out, ui.Notice(fmt.Sprintf("No upgrade changes needed for %s.", path)))
		return nil
	}

	label := "ACTIVE"
	if staging {
		label = "STAGING"
	}

	if configUpgradeDryRun {
		fmt.Fprintf(out, "%s Dry run for %s config: %s\n", ui.Cyan("▸", color), label, path)
		fmt.Fprintln(out, "Pending changes:")
		for i, change := range changes {
			branch := "├─"
			if i == len(changes)-1 {
				branch = "└─"
			}
			fmt.Fprintf(out, "  %s %s\n", ui.Gray(branch, color), change)
		}
		fmt.Fprintln(out, ui.Notice("No files were modified."))
		return nil
	}

	ts := time.Now().Format("20060102-150405")
	var backupPaths []string
	if fileExists(path) {
		bp, err := backupConfigFileWithTimestamp(path, ts)
		if err != nil {
			return fmt.Errorf("Failed to create backup for %s: %w", filepath.Base(path), err)
		}
		backupPaths = append(backupPaths, bp)
	}
	if fileExists(gwPath) {
		bp, err := backupConfigFileWithTimestamp(gwPath, ts)
		if err != nil {
			return fmt.Errorf("Failed to create backup for %s: %w", filepath.Base(gwPath), err)
		}
		backupPaths = append(backupPaths, bp)
	}

	if needGatewayMigration {
		if _, err := config.MigrateLegacyGatewayEx(cfg, staging); err != nil {
			return fmt.Errorf("Failed to write migrated gateway config: %w", err)
		}
	}
	if needJSONSave {
		if err := cfg.SaveJSON(staging); err != nil {
			return fmt.Errorf("Failed to write upgraded config: %w", err)
		}
	}

	fmt.Fprintln(out, ui.Success(fmt.Sprintf("Upgraded %s config: %s", label, path)))
	if len(backupPaths) > 0 {
		fmt.Fprintf(out, "%s Backups:\n", ui.Cyan("▸", color))
		for i, bp := range backupPaths {
			branch := "├─"
			if i == len(backupPaths)-1 {
				branch = "└─"
			}
			fmt.Fprintf(out, "  %s %s\n", ui.Gray(branch, color), bp)
		}
	}
	fmt.Fprintf(out, "%s Applied changes:\n", ui.Cyan("▸", color))
	for i, change := range changes {
		branch := "├─"
		if i == len(changes)-1 {
			branch = "└─"
		}
		fmt.Fprintf(out, "  %s %s\n", ui.Gray(branch, color), change)
	}
	return nil
}

var configUpgradeCmd = &cobra.Command{
	Use:   "upgrade",
	Short: "Backfill missing configuration fields and rewrite the config file",
	Long: strings.TrimSpace(`
Load an existing config file, fill in fields introduced by newer versions, and
rewrite the file in normalized form.

Use --dry-run to preview the upgrade without modifying the file.
`),
	Example: strings.TrimSpace(`
  xray-proxya config upgrade
  xray-proxya config upgrade --staging
  xray-proxya config upgrade --dry-run
`),
	Args: cobra.NoArgs,
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveNoFileComp
	},
	RunE: runConfigUpgrade,
}

func backupConfigFile(path string) (string, error) {
	return backupConfigFileWithTimestamp(path, time.Now().Format("20060102-150405"))
}

func backupConfigFileWithTimestamp(path, ts string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	backupPath := fmt.Sprintf("%s.bak-%s", path, ts)
	if err := os.MkdirAll(filepath.Dir(backupPath), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(backupPath, data, 0600); err != nil {
		return "", err
	}
	return backupPath, nil
}

var (
	configPathStaging bool
	configPathActive  bool
	configPathJSON    bool
)

type ConfigPathJSON struct {
	ConfigDir     string `json:"config_dir"`
	ActivePath    string `json:"active_path"`
	ActiveExists  bool   `json:"active_exists"`
	StagingPath   string `json:"staging_path"`
	StagingExists bool   `json:"staging_exists"`
}

var configPathCmd = &cobra.Command{
	Use:   "path",
	Short: "Print filesystem paths for active and staging configuration files",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if configPathStaging && configPathActive {
			return fmt.Errorf("Cannot specify both --staging and --active")
		}

		configDir := config.GetConfigDir()
		activePath := config.GetConfigPathEx(false)
		stagingPath := config.GetConfigPathEx(true)

		_, activeErr := os.Stat(activePath)
		activeExists := (activeErr == nil)

		_, stagingErr := os.Stat(stagingPath)
		stagingExists := (stagingErr == nil)

		if configPathStaging {
			fmt.Println(stagingPath)
			return nil
		}
		if configPathActive {
			fmt.Println(activePath)
			return nil
		}
		if configPathJSON {
			out := ConfigPathJSON{
				ConfigDir:     configDir,
				ActivePath:    activePath,
				ActiveExists:  activeExists,
				StagingPath:   stagingPath,
				StagingExists: stagingExists,
			}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(data))
			return nil
		}

		fmt.Printf("Config Directory: %s\n", configDir)
		fmt.Printf("Active Config:    %s (exists: %t)\n", activePath, activeExists)
		fmt.Printf("Staging Config:   %s (exists: %t)\n", stagingPath, stagingExists)
		return nil
	},
}

var (
	configShowStaging bool
	configShowRaw     bool
	configShowFilter  string
)

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Display formatted configuration JSON",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		var targetPath string
		if configShowStaging {
			if !config.StagingExists() {
				return fmt.Errorf("No staging config found.")
			}
			targetPath = config.GetConfigPathEx(true)
		} else {
			targetPath = config.GetConfigPathEx(false)
			if _, err := os.Stat(targetPath); os.IsNotExist(err) {
				return fmt.Errorf("xray-proxya has not been initialized. Run 'init' first.")
			}
		}

		data, err := os.ReadFile(targetPath)
		if err != nil {
			return fmt.Errorf("Failed to read config file: %w", err)
		}

		if configShowFilter != "" {
			filterKey := strings.TrimSpace(configShowFilter)
			if strings.EqualFold(filterKey, "gateway") {
				if configShowRaw {
					confPath := config.GetGatewayConfPathEx(configShowStaging)
					if configShowStaging && !config.GatewayConfStaged() {
						confPath = config.GetGatewayConfPathEx(false)
					}
					gwBytes, _ := os.ReadFile(confPath)
					fmt.Println(strings.TrimRight(string(gwBytes), "\n"))
					return nil
				}
				cfg, err := config.LoadConfigEx(configShowStaging)
				if err != nil || cfg == nil {
					return fmt.Errorf("Failed to load gateway configuration: %v", err)
				}
				formatted, err := json.MarshalIndent(cfg.Gateway, "", "  ")
				if err != nil {
					return err
				}
				fmt.Println(string(formatted))
				return nil
			}

			var rawMap map[string]json.RawMessage
			if err := json.Unmarshal(data, &rawMap); err != nil {
				return fmt.Errorf("Failed to parse config JSON: %w", err)
			}
			filterKey = strings.TrimSpace(configShowFilter)
			rawVal, ok := rawMap[filterKey]
			if !ok {
				rawVal, ok = rawMap[strings.ToLower(filterKey)]
			}
			if !ok {
				return fmt.Errorf("Section '%s' not found in configuration.", filterKey)
			}
			if configShowRaw {
				fmt.Println(strings.TrimSpace(string(rawVal)))
				return nil
			}
			var parsedVal interface{}
			if err := json.Unmarshal(rawVal, &parsedVal); err != nil {
				return fmt.Errorf("Failed to parse section JSON: %w", err)
			}
			formatted, err := json.MarshalIndent(parsedVal, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(formatted))
			return nil
		}

		if configShowRaw {
			fmt.Println(strings.TrimRight(string(data), "\n"))
			return nil
		}

		var parsedVal interface{}
		if err := json.Unmarshal(data, &parsedVal); err != nil {
			return fmt.Errorf("Failed to parse config JSON: %w", err)
		}
		formatted, err := json.MarshalIndent(parsedVal, "", "  ")
		if err != nil {
			return fmt.Errorf("Failed to format JSON: %w", err)
		}
		fmt.Println(string(formatted))
		return nil
	},
}

var configDiffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Show differences between active and staging configurations",
	Long: strings.TrimSpace(`
Compare the currently active configuration with pending changes in STAGING.
If no staging changes exist, reports that the configuration is clean.
`),
	Args: cobra.NoArgs,
	RunE: runConfigDiff,
}

var diffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Show differences between active and staging configurations (alias for 'config diff')",
	Long: strings.TrimSpace(`
Compare the currently active configuration with pending changes in STAGING.
If no staging changes exist, reports that the configuration is clean.
`),
	Args: cobra.NoArgs,
	RunE: runConfigDiff,
}

func runConfigDiff(cmd *cobra.Command, args []string) error {
	if _, err := os.Stat(config.GetConfigPath()); os.IsNotExist(err) {
		return fmt.Errorf("xray-proxya has not been initialized. Run 'init' first.")
	}

	if !config.StagingExists() {
		fmt.Println("ℹ STAGING is clean (in sync with active configuration).")
		return nil
	}

	activeCfg, err := config.LoadConfigEx(false)
	if err != nil {
		activeCfg = nil
	}
	stagingCfg, err := config.LoadConfigEx(true)
	if err != nil {
		return fmt.Errorf("Failed to load staging config: %w", err)
	}

	diffs := config.DiffUserConfig(activeCfg, stagingCfg)
	if len(diffs) == 0 {
		fmt.Println("ℹ STAGING is clean (in sync with active configuration).")
		return nil
	}

	fmt.Println("→ STAGING configuration diff:")
	for _, line := range diffs {
		fmt.Println(line)
	}
	fmt.Println("\n→ Run 'apply' to commit changes, or 'undo' to discard.")
	return nil
}

func init() {
	configUpgradeCmd.Flags().BoolVar(&configUpgradeStaging, "staging", false, "Upgrade the staging config instead of the active config")
	configUpgradeCmd.Flags().BoolVar(&configUpgradeDryRun, "dry-run", false, "Preview upgrade changes without writing the config file")

	configPathCmd.Flags().BoolVarP(&configPathStaging, "staging", "s", false, "Print only the staging config path")
	configPathCmd.Flags().BoolVarP(&configPathActive, "active", "a", false, "Print only the active config path")
	configPathCmd.Flags().BoolVar(&configPathJSON, "json", false, "Output in JSON format")

	configShowCmd.Flags().BoolVarP(&configShowStaging, "staging", "s", false, "Display the staging configuration")
	configShowCmd.Flags().BoolVarP(&configShowRaw, "raw", "r", false, "Output raw unformatted file content")
	configShowCmd.Flags().StringVarP(&configShowFilter, "filter", "f", "", "Filter output by top-level section (e.g. gateway, presets, guests)")
	configShowCmd.RegisterFlagCompletionFunc("filter", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"role", "uuid", "api_inbound", "test_inbound", "presets", "custom_outbounds",
			"relay_subs", "guests", "gateway", "path", "admin_sub", "subscription_instances",
			"ipv6_rotation", "subscriptions", "endpoints", "gate_url", "mirror",
		}, cobra.ShellCompDirectiveNoFileComp
	})

	configCmd.AddCommand(configUpgradeCmd, configPathCmd, configShowCmd, configDiffCmd)
	rootCmd.AddCommand(configCmd, diffCmd)
}
