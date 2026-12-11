package main

import (
	"fmt"
	"os"
	"xray-proxya/internal/config"
	"xray-proxya/internal/tui"

	"github.com/spf13/cobra"
)

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Start the interactive TUI manager",
	Long: `Start the interactive terminal manager for relays, services, gateway and
guests. On the RELAYS tab, press Enter on a relay to open its configuration
menu (local SOCKS/HTTP proxy listeners, plus PathLink on the Gateway role,
which requires root). On the SERVICES tab under the Gateway role, Pathd is
protected as a Server-only daemon: start/stop/restart/enable/disable keys are
blocked and only its properties can be viewed.`,
	Example: `  # Start the TUI
  xray-proxya tui`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := os.Stat(config.GetConfigPath()); os.IsNotExist(err) {
			return fmt.Errorf("Xray-Proxya has not been initialized. Please run 'xray-proxya init' first.")
		}
		return tui.Start()
	},
}

func init() {
	rootCmd.AddCommand(tuiCmd)
}
