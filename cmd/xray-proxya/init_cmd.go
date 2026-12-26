package main

import (
	"fmt"
	"os"
	"os/exec"
	"xray-proxya/internal/config"
	"xray-proxya/internal/initops"

	"github.com/spf13/cobra"
)

var (
	forceInit bool
	roleStr   string
)

var (
	prepareFreshInitFunc = prepareFreshInit
	lookPathFunc         = exec.LookPath
	ensureXrayBinaryFunc = func() error {
		return initops.EnsureXrayBinary(func(msg string) {
			fmt.Printf("→ %s\n", msg)
		})
	}
	realityTargetSelector = selectServerRealityTarget
)

func selectServerRealityTarget() (string, string, error) {
	return initops.SelectServerRealityTarget(func(msg string) {
		fmt.Printf("→ %s\n", msg)
	})
}

func runInit(cmd *cobra.Command, args []string) error {
	configPath := config.GetConfigPath()
	if _, err := os.Stat(configPath); err == nil && !forceInit {
		fmt.Println("▲ Configuration already exists at", configPath)
		fmt.Println("→ Use '--force' or '-f' to overwrite (this will reset ALL settings, keys, and UUIDs).")
		return fmt.Errorf("configuration already exists at %s", configPath)
	}

	targetRoleStr := roleStr
	if len(args) == 1 {
		if cmd != nil && cmd.Flags().Changed("role") && roleStr != args[0] {
			fmt.Printf("✖ Role specified in positional argument (%s) conflicts with --role flag (%s)\n", args[0], roleStr)
			return fmt.Errorf("role conflict: positional argument %q conflicts with --role flag %q", args[0], roleStr)
		}
		targetRoleStr = args[0]
	}

	var role config.AppRole
	switch targetRoleStr {
	case string(config.RoleServer):
		role = config.RoleServer
	case string(config.RoleGateway):
		role = config.RoleGateway
	default:
		fmt.Printf("✖ Invalid role: %q (allowed: server, gateway)\n", targetRoleStr)
		return fmt.Errorf("invalid role: %q", targetRoleStr)
	}

	res, err := initops.Run(initops.Options{
		Role:  role,
		Force: forceInit,
		Hooks: initops.Hooks{
			PrepareFreshInit: func() {
				prepareFreshInitFunc()
				fmt.Printf("→ Initializing Xray-Proxya as %s...\n", role)
			},
			LookPath: lookPathFunc,
			EnsureXrayBinary: func(onLog func(string)) error {
				return ensureXrayBinaryFunc()
			},
			RealityTargetSelector: func(onLog func(string)) (string, string, error) {
				return realityTargetSelector()
			},
		},
		OnProgress: func(ev initops.ProgressEvent) {
			if ev.Step == initops.StepGenerate && ev.Detail != "" {
				fmt.Printf("→ %s\n", ev.Detail)
			}
			if ev.Step == initops.StepCommit && ev.Detail != "" {
				fmt.Printf("→ %s\n", ev.Detail)
			}
		},
	})
	if err != nil {
		fmt.Printf("✖ Initialization failed: %v\n", err)
		return err
	}

	_ = res
	fmt.Println("✔ Initialization complete. Configuration is ready.")
	fmt.Println("→ Run 'xray-proxya service install' to install systemd units, then 'xray-proxya service start' to run.")
	return nil
}

var initCmd = &cobra.Command{
	Use:       "init [role]",
	Short:     "Initialize Xray-Proxya with a specific role (server or gateway)",
	Args:      cobra.MaximumNArgs(1),
	ValidArgs: []string{"server", "gateway"},
	RunE: func(cmd *cobra.Command, args []string) error {
		return runInit(cmd, args)
	},
}

func prepareFreshInit() {
	initops.PrepareFreshInit(func(warn string) {
		fmt.Printf("▲ %s\n", warn)
	})
}

func init() {
	initCmd.Flags().StringVarP(&roleStr, "role", "r", "server", "Application role: server or gateway")
	initCmd.Flags().BoolVarP(&forceInit, "force", "f", false, "Force initialization (overwrites existing config)")
	initCmd.RegisterFlagCompletionFunc("role", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"server", "gateway"}, cobra.ShellCompDirectiveNoFileComp
	})
	rootCmd.AddCommand(initCmd)
}
