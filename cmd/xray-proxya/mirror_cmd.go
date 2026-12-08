package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/ui"

	"github.com/spf13/cobra"
)

const (
	mirrorTokenLength   = 24
	mirrorTokenAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

func generateMirrorToken(n int) string {
	b := make([]byte, n)
	max := big.NewInt(int64(len(mirrorTokenAlphabet)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		b[i] = mirrorTokenAlphabet[idx.Int64()]
	}
	return string(b)
}

var (
	mirrorShowJSON    bool
	mirrorShowStaging bool

	mirrorSetToken string
	mirrorSetUp    bool
	mirrorSetDown  bool
)

type mirrorStatusPayload struct {
	Enabled  bool     `json:"enabled"`
	Token    string   `json:"token,omitempty"`
	Domains  []string `json:"domains"`
	BaseURLs []string `json:"base_urls"`
	Staging  bool     `json:"staging"`
}

var mirrorCmd = &cobra.Command{
	Use:   "mirror",
	Short: "Manage path-authenticated HTTP/HTTPS mirror proxy on active Web skins",
	Long: strings.TrimSpace(`
Manage the built-in streaming mirror proxy mounted alongside active Web camouflage skins
on port 443 (e.g. for Linux package repositories such as APT, APK, and DNF).

Requests matching https://<skin-domain>/<token>/https://... are streamed directly to the
target origin (GET/HEAD only, with SSRF protection). All other requests fall through
seamlessly to the decoy Web skin.

Requires at least one enabled Server preset with a Web camouflage skin configured.
Changes are written to STAGING; run 'xray-proxya apply' to commit.
`),
	Args: cobra.NoArgs,
	RunE: runMirrorShow,
}

var mirrorSetCmd = &cobra.Command{
	Use:   "set",
	Short: "Enable, disable, or update the mirror proxy token in STAGING",
	Long: strings.TrimSpace(`
Configure the mirror proxy in STAGING.

Flags:
  --up                Enable the mirror proxy (requires an active Web skin preset)
  --down              Disable the mirror proxy
  -t, --token <str>   Set secret path token; pass "" to regenerate a random 24-char token
`),
	Args: cobra.NoArgs,
	RunE: runMirrorSet,
}

func requireServerMirror(cfg *config.UserConfig) error {
	if cfg == nil || cfg.Role != config.RoleServer {
		return fmt.Errorf("mirror service can only be configured on a Server role")
	}
	return nil
}

func runMirrorShow(cmd *cobra.Command, args []string) error {
	if _, err := os.Stat(config.GetConfigPath()); os.IsNotExist(err) {
		return fmt.Errorf("xray-proxya has not been initialized. Run 'init' first.")
	}

	useStaging := mirrorShowStaging
	if useStaging && !config.StagingExists() {
		return fmt.Errorf("no staging configuration found")
	}
	cfg, err := config.LoadConfigEx(useStaging)
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	if err := requireServerMirror(cfg); err != nil {
		return err
	}

	domains := config.ActiveSkinDomains(cfg)
	baseURLs := make([]string, 0, len(domains))
	if cfg.Mirror.Token != "" {
		for _, d := range domains {
			baseURLs = append(baseURLs, fmt.Sprintf("https://%s/%s/", d, cfg.Mirror.Token))
		}
	}

	if mirrorShowJSON {
		payload := mirrorStatusPayload{
			Enabled:  cfg.Mirror.Enabled,
			Token:    cfg.Mirror.Token,
			Domains:  domains,
			BaseURLs: baseURLs,
			Staging:  useStaging,
		}
		if payload.Domains == nil {
			payload.Domains = []string{}
		}
		if payload.BaseURLs == nil {
			payload.BaseURLs = []string{}
		}
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), string(b))
		return nil
	}

	out := cmd.OutOrStdout()
	color := ui.IsColorEnabled()

	title := "Mirror Proxy"
	if useStaging {
		title = "Mirror Proxy (STAGING)"
	}
	fmt.Fprintf(out, "%s %s\n", ui.Cyan("▸", color), ui.Bold(title, color))

	statusText := ui.Gray("OFF", color)
	if cfg.Mirror.Enabled {
		statusText = ui.Green("ON", color)
	}
	tokenText := ui.Gray("-", color)
	if cfg.Mirror.Token != "" {
		tokenText = cfg.Mirror.Token
	}
	domainText := ui.Gray("-", color)
	if len(domains) > 0 {
		domainText = strings.Join(domains, ", ")
	}

	fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Status  ", color), statusText)
	fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Token   ", color), tokenText)
	fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Domains ", color), domainText)

	if len(baseURLs) > 0 {
		fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Base URL", color), ui.Cyan(baseURLs[0], color))
		for _, u := range baseURLs[1:] {
			fmt.Fprintf(out, "             %s\n", ui.Cyan(u, color))
		}
		fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Example ", color), baseURLs[0]+"https://deb.debian.org/debian")
	}

	if !useStaging && config.StagingExists() {
		if stgCfg, sErr := config.LoadConfigEx(true); sErr == nil && stgCfg != nil && stgCfg.Mirror != cfg.Mirror {
			fmt.Fprintln(out)
			fmt.Fprintln(out, ui.Warning("Pending mirror changes exist in STAGING (use --staging to inspect)."))
		}
	}
	return nil
}

func runMirrorSet(cmd *cobra.Command, args []string) error {
	if _, err := os.Stat(config.GetConfigPath()); os.IsNotExist(err) {
		return fmt.Errorf("xray-proxya has not been initialized. Run 'init' first.")
	}

	tokenChanged := cmd.Flags().Changed("token")
	if mirrorSetUp && mirrorSetDown {
		return fmt.Errorf("--up and --down cannot be used together")
	}
	if !mirrorSetUp && !mirrorSetDown && !tokenChanged {
		return fmt.Errorf("no changes specified; use --up, --down, or --token/-t")
	}

	cfg, err := config.LoadConfigEx(true)
	if err != nil {
		return fmt.Errorf("failed to load STAGING configuration: %w", err)
	}
	if err := requireServerMirror(cfg); err != nil {
		return err
	}

	next := cfg.Mirror
	regenerated := false

	if mirrorSetUp {
		next.Enabled = true
	} else if mirrorSetDown {
		next.Enabled = false
	}

	if tokenChanged {
		tok := strings.TrimSpace(mirrorSetToken)
		if tok == "" {
			tok = generateMirrorToken(mirrorTokenLength)
			regenerated = true
		} else if err := config.ValidateMirrorToken(tok); err != nil {
			return err
		}
		next.Token = tok
	} else if next.Enabled && strings.TrimSpace(next.Token) == "" {
		next.Token = generateMirrorToken(mirrorTokenLength)
		regenerated = true
	}

	// Validate preconditions when enabling (or modifying an already-enabled mirror).
	if next.Enabled {
		candidate := *cfg
		candidate.Mirror = next
		if err := config.ValidateMirror(&candidate); err != nil {
			return err
		}
	}

	out := cmd.OutOrStdout()
	color := ui.IsColorEnabled()

	if next == cfg.Mirror {
		fmt.Fprintln(out, ui.Notice("Mirror configuration is unchanged."))
		return nil
	}

	cfg.Mirror = next
	if err := cfg.SaveEx(true); err != nil {
		return fmt.Errorf("failed to save STAGING configuration: %w", err)
	}

	switch {
	case mirrorSetUp:
		fmt.Fprintln(out, ui.Success("Mirror proxy enabled in STAGING."))
	case mirrorSetDown:
		fmt.Fprintln(out, ui.Success("Mirror proxy disabled in STAGING."))
	default:
		fmt.Fprintln(out, ui.Success("Mirror proxy token updated in STAGING."))
	}

	if regenerated {
		fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Token   ", color), next.Token)
	} else if tokenChanged {
		fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Token   ", color), next.Token)
		if len(next.Token) < 12 {
			fmt.Fprintln(out, ui.Warning("Token is shorter than 12 characters; consider using a longer random token."))
		}
	}

	if next.Enabled {
		domains := config.ActiveSkinDomains(cfg)
		if len(domains) > 0 {
			fmt.Fprintf(out, "  %s : %s\n", ui.Gray("Base URL", color), ui.Cyan(fmt.Sprintf("https://%s/%s/", domains[0], next.Token), color))
		}
	}

	fmt.Fprintf(out, "%s Run '%s' to commit changes.\n", ui.Cyan("▸", color), ui.Bold("xray-proxya apply", color))
	return nil
}

func init() {
	mirrorCmd.Flags().BoolVar(&mirrorShowJSON, "json", false, "Output in JSON format")
	mirrorCmd.Flags().BoolVarP(&mirrorShowStaging, "staging", "s", false, "Inspect staged mirror configuration")

	mirrorSetCmd.Flags().StringVarP(&mirrorSetToken, "token", "t", "", `Set secret path token (pass "" to regenerate a random 24-char token)`)
	mirrorSetCmd.Flags().BoolVar(&mirrorSetUp, "up", false, "Enable the mirror proxy")
	mirrorSetCmd.Flags().BoolVar(&mirrorSetDown, "down", false, "Disable the mirror proxy")

	mirrorCmd.AddCommand(mirrorSetCmd)
	rootCmd.AddCommand(mirrorCmd)
}
