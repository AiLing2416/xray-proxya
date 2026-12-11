package gateway

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"xray-proxya/internal/config"
	proxyaSELinux "xray-proxya/internal/selinux"
	"xray-proxya/internal/xray"
)

const tunWaitTimeout = 5 * time.Second

func init() {
	// Xray recreates its TUN devices during every process restart. Register the
	// gateway-owned state repair with the common restart path so service
	// restarts, crash recovery, and ordinary apply operations all converge on
	// the same kernel state.
	xray.RegisterRestartHook(func() error {
		cfg, err := config.LoadConfig()
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !WantsTunnel(cfg) || config.GatewayTunDisabled() {
			return nil
		}
		if proxyaSELinux.IsEnforcing() && !proxyaSELinux.InGatewayDomain() {
			delegated, err := ensureManagementDomainWithLock("system-restore", true)
			if err != nil {
				return err
			}
			if delegated {
				return nil
			}
		}
		return RestoreTunStateLocked(cfg)
	})
}

// WantsTunnel reports whether the desired gateway configuration needs gateway
// proxy interception. Forward-only and disabled states deliberately run without one.
func WantsTunnel(cfg *config.UserConfig) bool {
	state := ""
	if cfg != nil {
		state = cfg.Gateway.State
	}
	if state == "" {
		state = "proxy"
	}
	mode := "tproxy"
	if cfg != nil {
		mode = cfg.Gateway.EffectiveMode()
	}
	return cfg != nil &&
		cfg.Role == config.RoleGateway &&
		(mode == "tproxy" || mode == "tun") &&
		state == "proxy" &&
		(cfg.Gateway.LocalEnabled || cfg.Gateway.LANEnabled)
}

func waitForInterface(name string, present bool) error {
	deadline := time.Now().Add(tunWaitTimeout)
	for time.Now().Before(deadline) {
		_, err := net.InterfaceByName(name)
		found := err == nil
		if found && present {
			found = isTunInterface(name)
		}
		if found == present {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	if present {
		return fmt.Errorf("tun interface %s was not created in time", name)
	}
	return fmt.Errorf("tun interface %s still exists after Xray restart", name)
}

func isTunInterface(name string) bool {
	_, err := os.Stat("/sys/class/net/" + name + "/tun_flags")
	return err == nil
}

func restartWithTunDisabled(disabled bool) error {
	if err := config.SetGatewayTunDisabled(disabled); err != nil {
		return fmt.Errorf("set gateway runtime state: %w", err)
	}
	if err := xray.RestartXrayServiceWithoutHook(); err != nil {
		return fmt.Errorf("restart Xray service: %w", err)
	}
	var cfg *config.UserConfig
	if loaded, err := config.LoadConfig(); err == nil && loaded != nil {
		cfg = loaded
	}
	if !disabled {
		if cfg == nil || cfg.Gateway.EffectiveMode() == "tproxy" {
			port := config.DefaultTProxyPort
			if cfg != nil {
				port = cfg.Gateway.EffectiveTProxyPort()
			}
			if err := waitForTProxyListener(port); err != nil {
				return err
			}
			if cfg != nil {
				for _, binding := range config.GatewayTProxyBindings(cfg) {
					if binding.Port != port {
						if err := waitForTProxyListener(binding.Port); err != nil {
							return fmt.Errorf("wait for profile %s tproxy listener on port %d: %w", binding.Key, binding.Port, err)
						}
					}
				}
			}
		}
		if cfg != nil && cfg.Gateway.EffectiveTUNEnabled() {
			if err := waitForInterface(tunName, true); err != nil {
				return err
			}
		}
	}
	if disabled {
		if cfg != nil && cfg.Gateway.EffectiveTUNEnabled() {
			if err := waitForInterface(tunName, false); err != nil {
				return err
			}
		}
		return waitForInterface(pathTunName, false)
	}
	return nil
}

// convergeDownLocked is the failure-safe counterpart of gateway down. The
// marker is written before process management, then the service is restarted
// without its gateway inbound. If restarting fails, stopping it is safer than
// continuing with possibly stale rules.
func convergeDownLocked() error {
	var errs []error
	markerReady := true
	if err := config.SetGatewayTunDisabled(true); err != nil {
		markerReady = false
		errs = append(errs, fmt.Errorf("set gateway runtime state: %w", err))
	}
	if err := CleanupFirewall(); err != nil {
		errs = append(errs, err)
	}
	if markerReady {
		if err := xray.RestartXrayServiceWithoutHook(); err != nil {
			errs = append(errs, fmt.Errorf("restart Xray service without gateway: %w", err))
			if stopErr := xray.StopXrayService(); stopErr != nil {
				errs = append(errs, fmt.Errorf("stop Xray service after failed restart: %w", stopErr))
			}
		}
	} else {
		if stopErr := xray.StopXrayService(); stopErr != nil {
			errs = append(errs, fmt.Errorf("stop Xray service after failed state update: %w", stopErr))
		}
	}
	if err := waitForInterface(tunName, false); err != nil {
		errs = append(errs, err)
	}
	if err := waitForInterface(pathTunName, false); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func convergeFailClosedLocked(cfg *config.UserConfig) error {
	var errs []error
	markerReady := true
	if err := config.SetGatewayTunDisabled(true); err != nil {
		markerReady = false
		errs = append(errs, fmt.Errorf("set gateway runtime state: %w", err))
	}
	if cfg != nil && cfg.Gateway.EffectiveMode() == "tproxy" {
		lanIfaces := cfg.Gateway.EffectiveLANInterfaces()
		lanCIDRs, lanIPv6CIDRs, _ := collectLANCIDRs(lanIfaces, false)
		wanIface := resolveWANInterface(cfg)
		if err := applyFailClosedFirewall(cfg, lanIfaces, lanCIDRs, lanIPv6CIDRs, wanIface); err != nil {
			errs = append(errs, fmt.Errorf("apply fail-closed firewall: %w", err))
		}
	}
	if markerReady {
		if err := xray.RestartXrayServiceWithoutHook(); err != nil {
			errs = append(errs, fmt.Errorf("restart Xray service without gateway: %w", err))
			if stopErr := xray.StopXrayService(); stopErr != nil {
				errs = append(errs, fmt.Errorf("stop Xray service after failed restart: %w", stopErr))
			}
		}
	} else {
		if stopErr := xray.StopXrayService(); stopErr != nil {
			errs = append(errs, fmt.Errorf("stop Xray service after failed state update: %w", stopErr))
		}
	}
	return errors.Join(errs...)
}

func convergeOnErrorLocked(cfg *config.UserConfig) error {
	if cfg != nil && !cfg.Gateway.FailOpen {
		return convergeFailClosedLocked(cfg)
	}
	return convergeDownLocked()
}

// RestoreTunState reapplies all kernel state that is intentionally outside
// Xray's config: interface addresses, forwarding/rp_filter sysctls, policy
// routing, and nftables. It is a no-op when the active gateway is down.
func RestoreTunState(cfg *config.UserConfig) error {
	if !WantsTunnel(cfg) || config.GatewayTunDisabled() {
		return nil
	}
	delegated, err := ensureManagementDomain("system-restore")
	if err != nil {
		return err
	}
	if delegated {
		return nil
	}
	return config.WithLifecycleLock(func() error {
		return RestoreTunStateLocked(cfg)
	})
}

// RestoreTunStateLocked is the lock-aware implementation used by the Xray
// restart hook and other callers that already hold the lifecycle lock.
func RestoreTunStateLocked(cfg *config.UserConfig) error {
	if proxyaSELinux.IsEnforcing() && !proxyaSELinux.InGatewayDomain() {
		delegated, err := ensureManagementDomainWithLock("system-restore", true)
		if err != nil {
			return err
		}
		if delegated {
			return nil
		}
	}
	return restoreTunStateLocked(cfg)
}

func restoreTunStateLocked(cfg *config.UserConfig) error {
	if cfg == nil || !WantsTunnel(cfg) || config.GatewayTunDisabled() {
		return nil
	}
	// A gateway transition may have already repaired the freshly recreated
	// interface while the service process was waiting for this lock. Avoid a
	// second cleanup/rebuild pass, which would expose a transient window with
	// no nftables or policy rules after `gateway up` returns.
	if len(Verify(cfg)) == 0 {
		return nil
	}
	if cfg.Gateway.EffectiveTUNEnabled() {
		if err := waitForInterface(tunName, true); err != nil {
			return errors.Join(err, convergeOnErrorLocked(cfg))
		}
	}
	if pathTunnelEnabled(cfg) {
		if err := waitForInterface(pathTunName, true); err != nil {
			return errors.Join(err, convergeOnErrorLocked(cfg))
		}
	}
	if err := ApplyFirewall(cfg); err != nil {
		return errors.Join(fmt.Errorf("reapply gateway runtime state: %w", err), convergeOnErrorLocked(cfg))
	}
	if err := waitForReady(cfg); err != nil {
		return errors.Join(err, convergeOnErrorLocked(cfg))
	}
	return nil
}

func waitForReady(cfg *config.UserConfig) error {
	deadline := time.Now().Add(tunWaitTimeout)
	var problems []string
	for time.Now().Before(deadline) {
		problems = Verify(cfg)
		if len(problems) == 0 {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("gateway runtime did not become ready: %s", strings.Join(problems, "; "))
}

// Up makes the active gateway configuration operational. Xray owns the TUN
// device; firewall and policy rules are installed only after that device exists.
func Up(cfg *config.UserConfig) error {
	delegated, err := ensureManagementDomain("system-up")
	if err != nil {
		return err
	}
	if delegated {
		return nil
	}
	return config.WithLifecycleLock(func() error {
		return upLocked(cfg)
	})
}

func upLocked(cfg *config.UserConfig) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("gateway up requires root")
	}
	if !WantsTunnel(cfg) {
		return fmt.Errorf("gateway proxy is not enabled in active config; set state=proxy and enable local or LAN first")
	}
	// Keep existing firewall rules in place while Xray restarts so there is no
	// unprotected direct-traffic window; ApplyFirewall replaces rules atomically
	// once the new listeners are ready.
	if err := restartWithTunDisabled(false); err != nil {
		return errors.Join(err, convergeOnErrorLocked(cfg))
	}
	// Firewall and policy routing are owned by this explicit root operation,
	// rather than the long-running Xray service domain.
	if err := ApplyFirewall(cfg); err != nil {
		return errors.Join(fmt.Errorf("apply gateway firewall: %w", err), convergeOnErrorLocked(cfg))
	}
	if err := waitForReady(cfg); err != nil {
		return errors.Join(err, convergeOnErrorLocked(cfg))
	}
	return nil
}

// Down first removes the traffic interception rules, then restarts the single
// Xray core with no TUN inbound. It intentionally leaves active config intact.
func Down() error {
	delegated, err := ensureManagementDomain("system-down")
	if err != nil {
		return err
	}
	if delegated {
		return nil
	}
	return config.WithLifecycleLock(func() error {
		return downLocked()
	})
}

func downLocked() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("gateway down requires root")
	}
	return convergeDownLocked()
}

// SyncDesired is used by apply after committing a gateway configuration change.
func SyncDesired(cfg *config.UserConfig) error {
	delegated, err := ensureManagementDomain("system-sync")
	if err != nil {
		return err
	}
	if delegated {
		return nil
	}
	return config.WithLifecycleLock(func() error {
		return syncDesiredLocked(cfg)
	})
}

// SyncDesiredLocked synchronizes an already committed gateway config while
// the caller owns the lifecycle lock.
func SyncDesiredLocked(cfg *config.UserConfig) error {
	if proxyaSELinux.IsEnforcing() && !proxyaSELinux.InGatewayDomain() {
		delegated, err := ensureManagementDomainWithLock("system-sync", true)
		if err != nil {
			return err
		}
		if delegated {
			return nil
		}
	}
	return syncDesiredLocked(cfg)
}

func syncDesiredLocked(cfg *config.UserConfig) error {
	if cfg == nil || cfg.Role != config.RoleGateway {
		return nil
	}
	if WantsTunnel(cfg) {
		return upLocked(cfg)
	}
	if err := convergeDownLocked(); err != nil {
		return err
	}
	return ApplyFirewall(cfg)
}

// ApplyFirewallAndVerifyLocked applies nftables/policy routing rules and verifies
// runtime readiness without restarting Xray. Used after an in-process graceful
// TProxy handover where the new Xray instance is already listening.
func ApplyFirewallAndVerifyLocked(cfg *config.UserConfig) error {
	if proxyaSELinux.IsEnforcing() && !proxyaSELinux.InGatewayDomain() {
		delegated, err := ensureManagementDomainWithLock("system-apply-firewall", true)
		if err != nil {
			return err
		}
		if delegated {
			return nil
		}
	}
	if err := ApplyFirewall(cfg); err != nil {
		return fmt.Errorf("apply gateway firewall: %w", err)
	}
	if err := waitForReady(cfg); err != nil {
		return err
	}
	return nil
}

// ensureManagementDomain re-executes Gateway mutations in the short-lived
// SELinux domain. On non-SELinux hosts and from the child process it is a no-op.
func ensureManagementDomain(operation string) (bool, error) {
	return ensureManagementDomainWithLock(operation, false)
}

func ensureManagementDomainWithLock(operation string, lockHeld bool) (bool, error) {
	if !proxyaSELinux.IsEnforcing() || proxyaSELinux.InGatewayDomain() {
		return false, nil
	}
	if _, err := exec.LookPath("runcon"); err != nil {
		return false, fmt.Errorf("SELinux is enforcing but runcon is unavailable: %w", err)
	}
	bin, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("locate xray-proxya binary: %w", err)
	}
	cmd := exec.Command("runcon", "-r", "system_r", "-t", "xray_proxya_gateway_t", bin, "gateway", operation)
	// Gateway management does not accept interactive input.  Do not inherit the
	// caller's terminal or SSH pipes into the confined child: their labels are
	// deliberately outside xray_proxya_gateway_t and would otherwise make a
	// successful network operation fail on its diagnostic output path.
	cmd.Env = append(os.Environ(), proxyaSELinux.GatewayManagementEnv()+"=1")
	if lockHeld {
		cmd.Env = append(cmd.Env, proxyaSELinux.GatewayLifecycleLockHeldEnv()+"=1")
	}
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("run Gateway SELinux management domain: %w", err)
	}
	return true, nil
}
