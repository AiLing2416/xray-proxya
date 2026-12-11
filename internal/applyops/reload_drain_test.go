package applyops

import (
	"errors"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gracefulreload"
)

func TestBuildImpactReloadDrain(t *testing.T) {
	base := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:        "tproxy",
			State:       "proxy",
			LANEnabled:  true,
			ReloadDrain: 0,
		},
	}
	enabled := *base
	enabled.Gateway.ReloadDrain = 300

	imp := BuildImpact(base, &enabled)
	if !imp.GatewayRuntimeChanged {
		t.Fatalf("expected GatewayRuntimeChanged=true when enabling reload_drain")
	}
	found := false
	for _, s := range imp.ChangedSections {
		if s == "gateway.reload_drain" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected gateway.reload_drain in ChangedSections, got %v", imp.ChangedSections)
	}

	// Changing 300 -> 600 marks gateway.reload_drain without forcing firewall rewrite.
	longer := enabled
	longer.Gateway.ReloadDrain = 600
	imp2 := BuildImpact(&enabled, &longer)
	if imp2.GatewayRuntimeChanged {
		t.Fatalf("expected GatewayRuntimeChanged=false when changing reload_drain 300 -> 600")
	}
}

func TestXrayGatewaySyncStep_GracefulHandoverHardFlagAndNoFallback(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)

	origActive := isXrayServiceActiveFn
	origRestart := restartXrayWithoutHookFn
	origRestore := restoreTunStateLockedFn
	origSync := syncDesiredLockedFn
	origSend := sendGracefulReloadFn
	origApplyFW := applyFirewallAndVerifyLockedFn
	defer func() {
		isXrayServiceActiveFn = origActive
		restartXrayWithoutHookFn = origRestart
		restoreTunStateLockedFn = origRestore
		syncDesiredLockedFn = origSync
		sendGracefulReloadFn = origSend
		applyFirewallAndVerifyLockedFn = origApplyFW
	}()

	isXrayServiceActiveFn = func() bool { return true }

	makeCfg := func(drain int, tunEnabled bool) *config.UserConfig {
		return &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:        "tproxy",
				State:       "proxy",
				LANEnabled:  true,
				TUNEnabled:  tunEnabled,
				ReloadDrain: drain,
				RelayAlias:  "hk",
			},
		}
	}

	t.Run("graceful_handover_with_auxiliary_tun", func(t *testing.T) {
		var gracefulCalled, fwCalled, hardSyncCalled, hardRestartCalled bool
		sendGracefulReloadFn = func(_ string, drainSec int, _ time.Duration) (*gracefulreload.ReloadResponse, error) {
			gracefulCalled = true
			if drainSec != 300 {
				t.Errorf("drainSec = %d, want 300", drainSec)
			}
			return &gracefulreload.ReloadResponse{OK: true, ActiveBasePort: 53969, DrainingPID: 1234}, nil
		}
		applyFirewallAndVerifyLockedFn = func(*config.UserConfig) error {
			fwCalled = true
			return nil
		}
		syncDesiredLockedFn = func(*config.UserConfig) error {
			hardSyncCalled = true
			return nil
		}
		restartXrayWithoutHookFn = func() error {
			hardRestartCalled = true
			return nil
		}

		actx := &ApplyContext{
			Options:             Options{},
			ActiveCfg:           makeCfg(300, true),
			StagingCfg:          makeCfg(300, true),
			Impact:              Impact{XrayConfigChanged: true, GatewayRuntimeChanged: true},
			GatewaySyncRequired: true,
		}
		if err := (&XrayGatewaySyncStep{}).Run(actx); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !gracefulCalled || !fwCalled {
			t.Fatalf("expected graceful reload and firewall apply to run (graceful=%v, fw=%v)", gracefulCalled, fwCalled)
		}
		if hardSyncCalled || hardRestartCalled {
			t.Fatalf("expected no hard restart/sync during graceful handover")
		}
		if !actx.XrayRestarted {
			t.Fatalf("expected XrayRestarted=true after graceful handover")
		}
	})

	t.Run("hard_flag_bypasses_graceful_handover", func(t *testing.T) {
		var gracefulCalled, hardSyncCalled bool
		sendGracefulReloadFn = func(string, int, time.Duration) (*gracefulreload.ReloadResponse, error) {
			gracefulCalled = true
			return nil, nil
		}
		syncDesiredLockedFn = func(*config.UserConfig) error {
			hardSyncCalled = true
			return nil
		}

		actx := &ApplyContext{
			Options:             Options{Hard: true},
			ActiveCfg:           makeCfg(300, false),
			StagingCfg:          makeCfg(300, false),
			Impact:              Impact{XrayConfigChanged: true, GatewayRuntimeChanged: true},
			GatewaySyncRequired: true,
		}
		if err := (&XrayGatewaySyncStep{}).Run(actx); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gracefulCalled {
			t.Fatalf("expected --hard to bypass graceful handover")
		}
		if !hardSyncCalled {
			t.Fatalf("expected --hard to invoke standard SyncDesiredLocked")
		}
	})

	t.Run("handover_failure_no_silent_fallback", func(t *testing.T) {
		var hardSyncCalled, hardRestartCalled bool
		sendGracefulReloadFn = func(string, int, time.Duration) (*gracefulreload.ReloadResponse, error) {
			return nil, &gracefulreload.DialError{Err: errors.New("connection refused")}
		}
		syncDesiredLockedFn = func(*config.UserConfig) error {
			hardSyncCalled = true
			return nil
		}
		restartXrayWithoutHookFn = func() error {
			hardRestartCalled = true
			return nil
		}

		actx := &ApplyContext{
			Options:             Options{},
			ActiveCfg:           makeCfg(300, false),
			StagingCfg:          makeCfg(300, false),
			Impact:              Impact{XrayConfigChanged: true, GatewayRuntimeChanged: true},
			GatewaySyncRequired: true,
		}
		err := (&XrayGatewaySyncStep{}).Run(actx)
		if err == nil {
			t.Fatalf("expected error on graceful handover failure, got nil")
		}
		if !strings.Contains(err.Error(), "apply --hard") {
			t.Fatalf("expected error message to instruct retrying with 'apply --hard', got: %v", err)
		}
		if hardSyncCalled || hardRestartCalled {
			t.Fatalf("MUST NOT silently fall back to hard restart when graceful handover fails")
		}
	})

	t.Run("firewall_failure_after_handover_triggers_pipeline_rollback", func(t *testing.T) {
		origRollback := rollbackRuntimeFn
		defer func() { rollbackRuntimeFn = origRollback }()

		var rollbackCalled bool
		var rollbackSawRestarted bool
		rollbackRuntimeFn = func(actx *ApplyContext) {
			rollbackCalled = true
			rollbackSawRestarted = actx.XrayRestarted
		}
		sendGracefulReloadFn = func(string, int, time.Duration) (*gracefulreload.ReloadResponse, error) {
			return &gracefulreload.ReloadResponse{OK: true, ActiveBasePort: 53969, DrainingPID: 1234}, nil
		}
		applyFirewallAndVerifyLockedFn = func(*config.UserConfig) error {
			return errors.New("nft apply failed")
		}

		actx := &ApplyContext{
			Options:             Options{},
			ActiveCfg:           makeCfg(300, false),
			StagingCfg:          makeCfg(300, false),
			Impact:              Impact{XrayConfigChanged: true, GatewayRuntimeChanged: true},
			GatewaySyncRequired: true,
			Committed:           true,
			ActiveBackupRaw:     []byte(`{"role":"gateway"}`),
		}
		pipe := &ApplyPipeline{steps: []ApplyStep{&XrayGatewaySyncStep{}}}
		err := pipe.Execute(actx)
		if err == nil || !strings.Contains(err.Error(), "apply --hard") {
			t.Fatalf("expected firewall failure error with --hard hint, got: %v", err)
		}
		if !rollbackCalled || !rollbackSawRestarted {
			t.Fatalf("expected pipeline rollback to run with XrayRestarted=true (called=%v, restarted=%v)", rollbackCalled, rollbackSawRestarted)
		}
	})
}
