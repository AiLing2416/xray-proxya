package main

import (
	"fmt"
	"xray-proxya/internal/service"

	"github.com/spf13/cobra"
)

var doctorLingerCmd = &cobra.Command{
	Use:   "linger",
	Short: "Inspect or configure user session lingering for user-level systemd services",
	Long: `Inspect, enable, or disable systemd user session lingering for the current user.
When lingering is enabled, the systemd user manager starts at boot and persists across logouts,
allowing user-level systemd services (e.g. xray-proxya.service --user) to run continuously in the background.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		username := currentLingerUser()
		enabled, err := checkLingerStatus(username)
		if err != nil {
			return err
		}
		if enabled {
			fmt.Fprintf(cmd.OutOrStdout(), "✔ User lingering is ENABLED for %q.\n   User-level systemd services will persist across sessions and system boots.\n", username)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "▲ User lingering is DISABLED for %q.\n   User-level systemd services will terminate when you log out.\nℹ To enable lingering, run: xray-proxya doctor linger enable\n", username)
		}
		return nil
	},
}

var doctorLingerEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: "Enable user lingering for the current user",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		username := currentLingerUser()
		if err := setLinger(username, true); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "✔ User lingering ENABLED for %q.\n   User systemd services will persist across logouts.\n", username)
		return nil
	},
}

var doctorLingerDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Disable user lingering for the current user",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		username := currentLingerUser()
		if err := setLinger(username, false); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "✔ User lingering DISABLED for %q.\n", username)
		return nil
	},
}

func currentLingerUser() string                    { return service.CurrentLingerUser() }
func parseLingerOutput(output string) (bool, bool) { return service.ParseLingerOutput(output) }
func checkLingerStatus(username string) (bool, error) {
	return service.CheckLingerStatus(username)
}
func setLinger(username string, enable bool) error { return service.SetLinger(username, enable) }

func init() {
	doctorLingerCmd.AddCommand(doctorLingerEnableCmd, doctorLingerDisableCmd)
}
