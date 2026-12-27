package main

import (
	// Blank-import a.local/darkbg (< "github.com/...") so its init() calls
	// lipgloss.SetHasDarkBackground(true) before bubbletea v1.3.10's tea_init.go.
	_ "a.local/darkbg"
	"xray-proxya/internal/tui"

	"github.com/spf13/cobra"
)

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Start the interactive TUI manager",
	Long: `Start the interactive terminal manager for initial setup, relays, services,
gateway and guests. When Xray-Proxya has not been initialized yet, the TUI opens
in interactive SETUP mode to choose a role (server or gateway), initialize the
configuration, and optionally install managed service units. On the SERVICE tab,
press [I] to install, reinstall, uninstall, or configure user lingering.`,
	Example: `  # Start the TUI
  xray-proxya tui`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return tui.Start()
	},
}

func init() {
	rootCmd.AddCommand(tuiCmd)
}
