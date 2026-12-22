package applyops

import (
	"fmt"
	"os"
	"strings"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/endpoint"
	"xray-proxya/internal/gateway"
	"xray-proxya/internal/gracefulreload"
	"xray-proxya/internal/service"
	"xray-proxya/internal/ui"
	"xray-proxya/internal/xray"
)

var (
	validateRealityTargetFunc           = config.ValidateRealityTarget
	validateRealityTargetForMLDSA65Func = config.ValidateRealityTargetForMLDSA65
	isXrayServiceActiveFn               = xray.IsServiceActive
	restartXrayWithoutHookFn            = xray.RestartXrayServiceWithoutHook
	restoreTunStateLockedFn             = gateway.RestoreTunStateLocked
	syncDesiredLockedFn                 = gateway.SyncDesiredLocked
	sendGracefulReloadFn                = gracefulreload.SendReload
	applyFirewallAndVerifyLockedFn      = gateway.ApplyFirewallAndVerifyLocked
)

func canGracefulHandover(activeCfg, stagingCfg *config.UserConfig, opts Options) bool {
	if opts.Hard || stagingCfg == nil || activeCfg == nil {
		return false
	}
	if stagingCfg.Role != config.RoleGateway || activeCfg.Role != config.RoleGateway {
		return false
	}
	if stagingCfg.Gateway.EffectiveMode() != "tproxy" || activeCfg.Gateway.EffectiveMode() != "tproxy" {
		return false
	}
	if !gateway.WantsTunnel(stagingCfg) || !gateway.WantsTunnel(activeCfg) {
		return false
	}
	if config.GatewayTunDisabled() {
		return false
	}
	return stagingCfg.Gateway.EffectiveReloadDrain() > 0
}

// StaticValidationStep validates configuration syntax, REALITY target reachability, and certificates.
type StaticValidationStep struct{}

func (s *StaticValidationStep) Name() string {
	return "Static Validation"
}

func (s *StaticValidationStep) ShouldRun(ctx *ApplyContext) bool {
	return !ctx.Options.Force && (ctx.Options.Full || ctx.Impact.XrayConfigChanged)
}

func (s *StaticValidationStep) Run(ctx *ApplyContext) error {
	testOverrides := map[string]int{"gateway-tun-disabled": 1}
	ctx.AppendLine(ui.Notice("Stage 1: Static Validation..."))

	cfg := ctx.StagingCfg
	activeCfg := ctx.ActiveCfg

	// Invariant and online validation for changed/newly-enabled REALITY presets
	hasDynamicV6 := cfg.HasDynamicV6Endpoint()
	for _, m := range cfg.Presets {
		if _, err := config.NormalizePresetListen(m.Listen); err != nil {
			return fmt.Errorf("preset %s listen configuration invalid: %w", m.Mode, err)
		}
		if !m.Enabled {
			continue
		}
		if hasDynamicV6 && !m.CoversAllIPv6() {
			ctx.AppendLine(ui.Warning(fmt.Sprintf("Preset %s listens on %s (does not include ::); dynamic-v6 rotated IPv6 endpoints will not be reachable on this preset.", m.Mode, m.EffectiveListenDisplay())))
		}
		if m.Mode == config.ModeVLESSVision || m.Mode == config.ModeVLESSReality {
			if m.Skin != "" && (m.Settings.MLDSA65Seed != "" || m.Settings.MLDSA65Verify != "") {
				return fmt.Errorf("REALITY preset %s cannot enable both Web camouflage skin (%s) and ML-DSA-65: Skin's ACME ECDSA certificate chain (~1.5 KB) is too small for Xray REALITY ML-DSA-65 (~%d+ bytes required)", m.Mode, m.Skin, config.MinMLDSA65CertChainBytes)
			}
			isLocalDest := strings.HasPrefix(m.Dest, "127.0.0.1:") || strings.HasPrefix(m.Dest, "localhost:")
			if m.Skin != "" && isLocalDest {
				cert := cfg.FindCert(m.SNI)
				if cert == nil && m.SkinDomain != "" {
					cert = cfg.FindCert(m.SkinDomain)
				}
				if cert == nil {
					return fmt.Errorf("REALITY preset %s has skin enabled for domain %s, but certificate is not registered", m.Mode, m.SNI)
				}
			} else {
				if _, _, err := config.ValidateRealitySNIAndDest(m.SNI, m.Dest); err != nil {
					return fmt.Errorf("REALITY preset %s configuration invalid: %w", m.Mode, err)
				}
				var activeM *config.ModeInfo
				if activeCfg != nil {
					for j := range activeCfg.Presets {
						if activeCfg.Presets[j].Mode == m.Mode {
							activeM = &activeCfg.Presets[j]
							break
						}
					}
				}
				needsOnlineValidation := activeM == nil || !activeM.Enabled || activeM.SNI != m.SNI || activeM.Dest != m.Dest || (m.HasMLDSA65() && !activeM.HasMLDSA65())
				if needsOnlineValidation {
					ctx.AppendLine(ui.Notice(fmt.Sprintf("Validating REALITY target for preset %s: %s (%s)...", m.Mode, m.SNI, m.Dest)))
					if m.HasMLDSA65() {
						if _, err := validateRealityTargetForMLDSA65Func(m.Dest, 5*time.Second); err != nil {
							return fmt.Errorf("REALITY target %s (%s) ML-DSA-65 validation failed during apply: %w", m.SNI, m.Dest, err)
						}
					} else {
						if _, err := validateRealityTargetFunc(m.Dest, 5*time.Second); err != nil {
							return fmt.Errorf("REALITY target %s (%s) validation failed during apply: %w", m.SNI, m.Dest, err)
						}
					}
					ctx.AppendLine(ui.Success(fmt.Sprintf("REALITY target validated for preset %s.", m.Mode)))
				}
			}
		}
	}

	jsonData, err := xray.GenerateXrayJSON(cfg, testOverrides, "")
	if err != nil {
		return fmt.Errorf("static configuration generation failed: %w", err)
	}
	if err := xray.ValidateConfig(jsonData); err != nil {
		return fmt.Errorf("static validation failed: %w", err)
	}
	ctx.AppendLine(ui.Success("Syntax OK."))
	return nil
}

// RuntimeIsolationStep starts an isolated temporary Xray instance with dynamic randomized ports.
type RuntimeIsolationStep struct{}

func (s *RuntimeIsolationStep) Name() string {
	return "Runtime Isolation"
}

func (s *RuntimeIsolationStep) ShouldRun(ctx *ApplyContext) bool {
	return !ctx.Options.Force && (ctx.Options.Full || ctx.Impact.XrayConfigChanged)
}

func (s *RuntimeIsolationStep) Run(ctx *ApplyContext) error {
	ctx.AppendLine(ui.Notice("Stage 2: Runtime Isolation Test..."))
	if err := xray.ValidateRuntime(ctx.StagingCfg); err != nil {
		return fmt.Errorf("runtime isolation test failed: %w", err)
	}
	ctx.AppendLine(ui.Success("Runtime isolation test passed (using randomized ports)."))
	return nil
}

// CommitStagingStep commits the staged configuration to active storage.
type CommitStagingStep struct{}

func (s *CommitStagingStep) Name() string {
	return "Commit Staging"
}

func (s *CommitStagingStep) ShouldRun(ctx *ApplyContext) bool {
	return true
}

func (s *CommitStagingStep) Run(ctx *ApplyContext) error {
	ctx.AppendLine(ui.Notice("Stage 3: Committing changes..."))
	if data, err := os.ReadFile(config.GetConfigPath()); err == nil {
		ctx.ActiveBackupRaw = data
	}
	if data, err := os.ReadFile(config.GetConfigPathEx(true)); err == nil {
		ctx.StagingBackupRaw = data
	}
	if data, err := os.ReadFile(config.GetGatewayConfPath()); err == nil {
		ctx.GatewayActiveBackupRaw = data
		ctx.GatewayActiveExisted = true
	}
	if data, err := os.ReadFile(config.GetGatewayConfPathEx(true)); err == nil {
		ctx.GatewayStagingBackupRaw = data
		ctx.GatewayStagingExisted = true
	}
	ctx.GatewayTunDisabledBefore = config.GatewayTunDisabled()
	ctx.GatewayTunDisabledKnown = true

	if err := config.CommitStaging(); err != nil {
		return fmt.Errorf("failed to commit: %w", err)
	}
	ctx.Committed = true

	// Clean up removed or changed dynamic-v6 endpoints from kernel and state
	if ctx.ActiveCfg != nil && ctx.ActiveCfg.Endpoints != nil {
		for name, actEp := range ctx.ActiveCfg.Endpoints {
			if actEp.Type == config.EndpointTypeDynamicV6 {
				stgEp, exists := ctx.StagingCfg.Endpoints[name]
				if !exists || stgEp.Type != config.EndpointTypeDynamicV6 || (stgEp.Interface != actEp.Interface) || (stgEp.Subnet != actEp.Subnet) {
					_ = endpoint.CleanupDynamicV6(name, actEp)
				}
			}
		}
	}
	if len(ctx.Impact.ChangedSections) > 0 {
		ctx.AppendLine(ui.Notice(fmt.Sprintf("Changed sections: %v", ctx.Impact.ChangedSections)))
	}
	if len(ctx.Impact.EndpointDiffs) > 0 {
		ctx.AppendLine(ui.Notice("Endpoint changes:"))
		for _, diff := range ctx.Impact.EndpointDiffs {
			ctx.AppendLine(fmt.Sprintf("   • %s", diff))
		}
	}
	return nil
}

// PathdSyncStep synchronizes PathLink agent configurations.
type PathdSyncStep struct{}

func (s *PathdSyncStep) Name() string {
	return "Pathd Sync"
}

func (s *PathdSyncStep) ShouldRun(ctx *ApplyContext) bool {
	return ctx.Impact.PathdConfigChanged
}

func (s *PathdSyncStep) Run(ctx *ApplyContext) error {
	pathdWasActive := IsPathdServiceActive()
	if err := syncPathdConfig(ctx.StagingCfg); err != nil {
		return fmt.Errorf("synchronize Pathd configuration: %w", err)
	}
	if pathdWasActive {
		ctx.AppendLine(ui.Success("Pathd configuration synchronized and active service restarted."))
	} else if ctx.Options.Start && os.Geteuid() == 0 && service.IsUnitInstalled(service.PathdUnit) {
		ctx.AppendLine(ui.Notice("Starting Pathd service (--start requested)..."))
		if err := service.Start(service.PathdUnit); err != nil {
			return fmt.Errorf("start Pathd service: %w", err)
		}
		ctx.AppendLine(ui.Success("Pathd service started."))
	} else {
		ctx.AppendLine(ui.Success("Pathd configuration synchronized (service is stopped; skipping restart)."))
	}
	return nil
}

// XrayGatewaySyncStep handles Xray core restarts and transparent gateway TUN synchronization.
type XrayGatewaySyncStep struct{}

func (s *XrayGatewaySyncStep) Name() string {
	return "Xray & Gateway Sync"
}

func (s *XrayGatewaySyncStep) ShouldRun(ctx *ApplyContext) bool {
	return true
}

func (s *XrayGatewaySyncStep) Run(ctx *ApplyContext) error {
	xrayActive := isXrayServiceActiveFn()
	opts := ctx.Options
	impact := ctx.Impact
	cfg := ctx.StagingCfg

	needsCoreReload := opts.Full || impact.XrayConfigChanged || ctx.GatewaySyncRequired
	if xrayActive && needsCoreReload && canGracefulHandover(ctx.ActiveCfg, cfg, opts) {
		drainSec := cfg.Gateway.EffectiveReloadDrain()
		ctx.AppendLine(ui.Notice(fmt.Sprintf("Performing graceful TProxy handover (drain up to %ds)...", drainSec)))
		resp, err := sendGracefulReloadFn(gracefulreload.ControlSocketPath(), drainSec, 30*time.Second)
		if err != nil {
			if !gracefulreload.IsDialError(err) {
				ctx.XrayRestarted = true
			}
			ctx.AppendLine(ui.Error(fmt.Sprintf("Graceful TProxy handover failed: %v", err)))
			return fmt.Errorf("graceful TProxy handover failed: %w (retry with 'xray-proxya apply --hard' to perform a standard hard restart)", err)
		}
		ctx.XrayRestarted = true
		if err := applyFirewallAndVerifyLockedFn(cfg); err != nil {
			ctx.AppendLine(ui.Error(fmt.Sprintf("Failed to apply gateway firewall after graceful handover: %v", err)))
			return fmt.Errorf("graceful TProxy handover firewall update failed: %w (retry with 'xray-proxya apply --hard' to perform a standard hard restart)", err)
		}
		ctx.AppendLine(ui.Success(fmt.Sprintf("Graceful TProxy handover complete (slot port %d; draining old PID %d up to %ds).", resp.ActiveBasePort, resp.DrainingPID, drainSec)))
		return nil
	}

	if opts.Full || impact.XrayConfigChanged {
		if !xrayActive {
			if opts.Start {
				ctx.AppendLine(ui.Notice("Starting Xray service (--start requested)..."))
				if err := service.Start(service.MainUnit); err != nil {
					ctx.AppendLine(ui.Error(fmt.Sprintf("Error starting Xray service: %v", err)))
					return fmt.Errorf("start Xray service: %w", err)
				}
				xrayActive = true
				ctx.XrayRestarted = true
			} else {
				ctx.AppendLine(ui.Notice("Xray service is currently stopped (skipping restart)."))
				ctx.AppendLine("   Hint: To start the service with new configuration, run:")
				ctx.AppendLine("      xray-proxya service start core")
			}
		} else if ctx.GatewaySyncRequired {
			ctx.AppendLine(ui.Notice("Restarting Xray and synchronizing Gateway runtime..."))
		} else {
			ctx.AppendLine(ui.Notice("Restarting Xray service..."))
			if err := restartXrayWithoutHookFn(); err != nil {
				ctx.AppendLine(ui.Error(fmt.Sprintf("Error restarting Xray service: %v", err)))
				return fmt.Errorf("restart Xray service: %w", err)
			}
			if cfg.Role == config.RoleGateway {
				if err := restoreTunStateLockedFn(cfg); err != nil {
					ctx.AppendLine(ui.Error(fmt.Sprintf("Error restoring Gateway runtime: %v", err)))
					return fmt.Errorf("failed to restore gateway runtime: %w", err)
				}
			}
			ctx.XrayRestarted = true
		}
	} else {
		ctx.AppendLine(ui.Notice("Xray restart skipped: no Xray-facing changes detected."))
	}

	if ctx.GatewaySyncRequired {
		if !xrayActive {
			ctx.AppendLine(ui.Notice("Gateway runtime synchronization skipped: Xray service is stopped."))
		} else if err := syncDesiredLockedFn(cfg); err != nil {
			ctx.AppendLine(ui.Error(fmt.Sprintf("Failed to synchronize gateway runtime: %v", err)))
			return fmt.Errorf("failed to synchronize gateway runtime: %w", err)
		} else {
			ctx.XrayRestarted = true
			ctx.AppendLine(ui.Success("Gateway runtime synchronized with active configuration."))
		}
	}
	return nil
}

// SubServiceSyncStep restarts or reloads the subscription service.
type SubServiceSyncStep struct{}

func (s *SubServiceSyncStep) Name() string {
	return "Subscription Service Sync"
}

func (s *SubServiceSyncStep) ShouldRun(ctx *ApplyContext) bool {
	return true
}

func (s *SubServiceSyncStep) Run(ctx *ApplyContext) error {
	opts := ctx.Options
	impact := ctx.Impact

	if opts.Full || impact.SubListenerChanged {
		if HasSubServiceInstalled() {
			if AnySubServiceActive() {
				ctx.AppendLine(ui.Notice("Restarting active subscription service..."))
				if err := RestartSubServiceIfInstalled(); err != nil {
					ctx.AppendLine(ui.Error(fmt.Sprintf("Error restarting subscription service: %v", err)))
					return fmt.Errorf("restart subscription service: %w", err)
				}
				ctx.SubRestarted = true
			} else {
				if opts.Start {
					ctx.AppendLine(ui.Notice("Starting subscription service (--start requested)..."))
					if err := service.Start(service.SubUnit); err != nil {
						ctx.AppendLine(ui.Error(fmt.Sprintf("Error starting subscription service: %v", err)))
						return fmt.Errorf("start subscription service: %w", err)
					}
					ctx.SubRestarted = true
				} else {
					ctx.AppendLine(ui.Notice("Subscription service is currently stopped (skipping restart)."))
					ctx.AppendLine("   Hint: To start the service with new configuration, run:")
					ctx.AppendLine("      xray-proxya service start sub")
				}
			}
		} else if impact.SubListenerChanged {
			ctx.AppendLine(ui.Notice("Subscription listener changed, but no installed subscription service was found."))
		}
	} else if impact.SubContentChanged {
		ctx.AppendLine(ui.Notice("Subscription content updated; no restart needed because the sub server reloads config on each request."))
	}
	return nil
}
