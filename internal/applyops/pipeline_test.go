package applyops

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/config"
)

type mockStep struct {
	name      string
	shouldRun bool
	runErr    error
	executed  *bool
}

func (m *mockStep) Name() string {
	return m.name
}

func (m *mockStep) ShouldRun(ctx *ApplyContext) bool {
	return m.shouldRun
}

func (m *mockStep) Run(ctx *ApplyContext) error {
	if m.executed != nil {
		*m.executed = true
	}
	ctx.AppendLine("executed: " + m.name)
	return m.runErr
}

func TestPipelineExecutionOrder(t *testing.T) {
	var step1Run, step2Run bool
	pipeline := &ApplyPipeline{
		steps: []ApplyStep{
			&mockStep{name: "step-1", shouldRun: true, executed: &step1Run},
			&mockStep{name: "step-2", shouldRun: true, executed: &step2Run},
		},
	}

	actx := &ApplyContext{
		StagingCfg: &config.UserConfig{},
	}

	if err := pipeline.Execute(actx); err != nil {
		t.Fatalf("unexpected pipeline execution error: %v", err)
	}

	if !step1Run || !step2Run {
		t.Fatalf("expected both steps to run, got step1=%v step2=%v", step1Run, step2Run)
	}

	if len(actx.Lines) != 2 || actx.Lines[0] != "executed: step-1" || actx.Lines[1] != "executed: step-2" {
		t.Fatalf("unexpected lines: %#v", actx.Lines)
	}
}

func TestPipelineStepSkipping(t *testing.T) {
	var step1Run, step2Run bool
	pipeline := &ApplyPipeline{
		steps: []ApplyStep{
			&mockStep{name: "step-1", shouldRun: false, executed: &step1Run},
			&mockStep{name: "step-2", shouldRun: true, executed: &step2Run},
		},
	}

	actx := &ApplyContext{
		StagingCfg: &config.UserConfig{},
	}

	if err := pipeline.Execute(actx); err != nil {
		t.Fatalf("unexpected pipeline error: %v", err)
	}

	if step1Run {
		t.Fatal("step-1 should have been skipped")
	}
	if !step2Run {
		t.Fatal("step-2 should have executed")
	}
}

func TestPipelineStepErrorHalts(t *testing.T) {
	expectedErr := errors.New("simulated step error")
	var step2Run bool
	pipeline := &ApplyPipeline{
		steps: []ApplyStep{
			&mockStep{name: "step-1", shouldRun: true, runErr: expectedErr},
			&mockStep{name: "step-2", shouldRun: true, executed: &step2Run},
		},
	}

	actx := &ApplyContext{
		StagingCfg: &config.UserConfig{},
	}

	err := pipeline.Execute(actx)
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected %v, got %v", expectedErr, err)
	}

	if step2Run {
		t.Fatal("step-2 should not have run after step-1 error")
	}
}

func TestDefaultPipelineStepsCount(t *testing.T) {
	p := NewApplyPipeline()
	if len(p.steps) != 6 {
		t.Fatalf("expected 6 default apply steps, got %d", len(p.steps))
	}
}

func TestPipelineRollbackOnFailureAfterCommit(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	activePath := config.GetConfigPath()
	stagingPath := config.GetConfigPathEx(true)

	origActive := []byte(`{"role":"server","uuid":"orig-active"}`)
	origStaging := []byte(`{"role":"server","uuid":"orig-staging"}`)

	if err := os.WriteFile(activePath, []byte(`{"role":"server","uuid":"overwritten-by-commit"}`), 0600); err != nil {
		t.Fatal(err)
	}

	pipeline := &ApplyPipeline{
		steps: []ApplyStep{
			&mockStep{name: "step-fail", shouldRun: true, runErr: errors.New("post-commit sync failed")},
		},
	}

	actx := &ApplyContext{
		Committed:        true,
		ActiveBackupRaw:  origActive,
		StagingBackupRaw: origStaging,
	}

	err := pipeline.Execute(actx)
	if err == nil {
		t.Fatal("expected pipeline error, got nil")
	}

	restoredActive, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatalf("read active after rollback: %v", err)
	}
	if string(restoredActive) != string(origActive) {
		t.Fatalf("active config not rolled back: got %s, want %s", string(restoredActive), string(origActive))
	}

	restoredStaging, err := os.ReadFile(stagingPath)
	if err != nil {
		t.Fatalf("read staging after rollback: %v", err)
	}
	if string(restoredStaging) != string(origStaging) {
		t.Fatalf("staging config not rolled back: got %s, want %s", string(restoredStaging), string(origStaging))
	}
}

func TestPipelineRollbackRestoresGatewayStagingAndTunMarker(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	activePath := config.GetConfigPath()
	stagingPath := config.GetConfigPathEx(true)
	gwActivePath := config.GetGatewayConfPath()
	gwStagingPath := config.GetGatewayConfPathEx(true)

	origActive := []byte(`{"role":"gateway","uuid":"orig-active"}`)
	origStaging := []byte(`{"role":"gateway","uuid":"orig-staging"}`)
	origGwActive := []byte("set relay r1\n")
	origGwStaging := []byte("set relay r2\n")

	if err := os.WriteFile(activePath, []byte(`{"role":"gateway","uuid":"committed"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagingPath, []byte(`{"role":"gateway","uuid":"stale"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gwActivePath, []byte("set relay r2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = config.SetGatewayTunDisabled(true)

	runtimeRolledBack := false
	origRollback := rollbackRuntimeFn
	rollbackRuntimeFn = func(actx *ApplyContext) {
		runtimeRolledBack = true
	}
	defer func() { rollbackRuntimeFn = origRollback }()

	pipeline := &ApplyPipeline{
		steps: []ApplyStep{
			&mockStep{name: "step-fail", shouldRun: true, runErr: errors.New("sync failed")},
		},
	}

	actx := &ApplyContext{
		Committed:                true,
		ActiveBackupRaw:          origActive,
		StagingBackupRaw:         origStaging,
		GatewayActiveBackupRaw:   origGwActive,
		GatewayActiveExisted:     true,
		GatewayStagingBackupRaw:  origGwStaging,
		GatewayStagingExisted:    true,
		GatewayTunDisabledBefore: false,
		GatewayTunDisabledKnown:  true,
	}

	if err := pipeline.Execute(actx); err == nil {
		t.Fatal("expected pipeline error, got nil")
	}
	if !runtimeRolledBack {
		t.Fatal("expected rollbackRuntimeFn to be invoked")
	}

	gotGwActive, err := os.ReadFile(gwActivePath)
	if err != nil || string(gotGwActive) != string(origGwActive) {
		t.Fatalf("gateway.conf not rolled back: err=%v, got=%q", err, string(gotGwActive))
	}
	if info, err := os.Stat(gwActivePath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("gateway.conf mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}
	gotGwStaging, err := os.ReadFile(gwStagingPath)
	if err != nil || string(gotGwStaging) != string(origGwStaging) {
		t.Fatalf("gateway.conf.staging not rolled back: err=%v, got=%q", err, string(gotGwStaging))
	}
	if info, err := os.Stat(gwStagingPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("gateway.conf.staging mode = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}
	if config.GatewayTunDisabled() {
		t.Fatal("expected gateway.tun.disabled marker to be restored to false")
	}
}

func TestStaticValidationStep_MLDSA65Guards(t *testing.T) {
	step := &StaticValidationStep{}

	// 1. Rejects Skin + ML-DSA-65 combination during apply
	skinCtx := &ApplyContext{
		StagingCfg: &config.UserConfig{
			Role: config.RoleServer,
			UUID: "11111111-2222-3333-4444-555555555555",
			Presets: []config.ModeInfo{
				{
					Mode:       config.ModeVLESSVision,
					Enabled:    true,
					Port:       443,
					SNI:        "skin.example.com",
					Dest:       "127.0.0.1:9443",
					Skin:       "seafile",
					SkinDomain: "skin.example.com",
					Settings: config.Settings{
						MLDSA65Seed:   "seed",
						MLDSA65Verify: "verify",
					},
				},
			},
		},
	}
	if err := step.Run(skinCtx); err == nil || !strings.Contains(err.Error(), "cannot enable both Web camouflage skin") {
		t.Fatalf("expected Skin+ML-DSA-65 rejection during apply, got: %v", err)
	}

	// 2. Enforces ML-DSA-65 cert chain size validator when m.HasMLDSA65() is enabled
	origNormal := validateRealityTargetFunc
	origMLDSA := validateRealityTargetForMLDSA65Func
	t.Cleanup(func() {
		validateRealityTargetFunc = origNormal
		validateRealityTargetForMLDSA65Func = origMLDSA
	})

	mldsaCalled := false
	validateRealityTargetFunc = func(target string, timeout time.Duration) (time.Duration, error) {
		t.Errorf("unexpected call to normal validateRealityTargetFunc when ML-DSA-65 is enabled")
		return 0, nil
	}
	validateRealityTargetForMLDSA65Func = func(target string, timeout time.Duration) (time.Duration, error) {
		mldsaCalled = true
		return 0, errors.New("target www.cloudflare.com TLS certificate chain is 1200 bytes (minimum 3500 bytes required for REALITY ML-DSA-65)")
	}

	smallCertCtx := &ApplyContext{
		ActiveCfg: &config.UserConfig{
			Role: config.RoleServer,
			Presets: []config.ModeInfo{
				{
					Mode:    config.ModeVLESSVision,
					Enabled: true,
					Port:    443,
					SNI:     "www.cloudflare.com",
					Dest:    "www.cloudflare.com:443",
				},
			},
		},
		StagingCfg: &config.UserConfig{
			Role: config.RoleServer,
			UUID: "11111111-2222-3333-4444-555555555555",
			Presets: []config.ModeInfo{
				{
					Mode:    config.ModeVLESSVision,
					Enabled: true,
					Port:    443,
					SNI:     "www.cloudflare.com",
					Dest:    "www.cloudflare.com:443",
					Settings: config.Settings{
						PrivateKey:    "priv",
						PublicKey:     "pub",
						ShortID:       "1234abcd",
						MLDSA65Seed:   "seed",
						MLDSA65Verify: "verify",
					},
				},
			},
		},
	}
	err := step.Run(smallCertCtx)
	if !mldsaCalled {
		t.Fatalf("expected validateRealityTargetForMLDSA65Func to be called when ML-DSA-65 is newly enabled")
	}
	if err == nil || !strings.Contains(err.Error(), "minimum 3500 bytes required") {
		t.Fatalf("expected small cert chain error during apply, got: %v", err)
	}
}

