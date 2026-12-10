package applyops

import (
	"os"
	"slices"
	"testing"

	"xray-proxya/internal/config"
)

func TestBuildImpactGatewayFailover(t *testing.T) {
	base := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			RelayAlias:   "p1",
		},
	}

	// Equivalent default ("passive" / DefaultFailoverProbeURL) must not trigger impact.
	sameDefault := *base
	sameDefault.Gateway.FailoverMode = config.FailoverModePassive
	sameDefault.Gateway.FailoverProbeURL = config.DefaultFailoverProbeURL
	impact := BuildImpact(base, &sameDefault)
	if impact.XrayConfigChanged || impact.GatewayRuntimeChanged || len(impact.ChangedSections) != 0 {
		t.Fatalf("equivalent default failover should have zero impact, got %#v", impact)
	}

	// Changing failover mode to off must mark XrayConfigChanged and gateway.failover (no nftables sync needed).
	offCfg := *base
	offCfg.Gateway.FailoverMode = config.FailoverModeOff
	impact = BuildImpact(base, &offCfg)
	if !impact.XrayConfigChanged || impact.GatewayRuntimeChanged || !slices.Contains(impact.ChangedSections, "gateway.failover") {
		t.Fatalf("failover mode change impact = %#v, want XrayConfigChanged=true GatewayRuntimeChanged=false section=gateway.failover", impact)
	}

	// Changing probe URL must also mark XrayConfigChanged and gateway.failover.
	probeCfg := *base
	probeCfg.Gateway.FailoverProbeURL = "http://10.0.82.1:18080/ip/plain"
	impact = BuildImpact(base, &probeCfg)
	if !impact.XrayConfigChanged || impact.GatewayRuntimeChanged || !slices.Contains(impact.ChangedSections, "gateway.failover") {
		t.Fatalf("probe URL change impact = %#v, want XrayConfigChanged=true GatewayRuntimeChanged=false section=gateway.failover", impact)
	}
}

func TestApplyPendingFailoverValidationAndCommit(t *testing.T) {
	t.Run("rejects_invalid_gateway_conf", func(t *testing.T) {
		tempDir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

		active := &config.UserConfig{Role: config.RoleGateway}
		if err := active.SaveEx(false); err != nil {
			t.Fatalf("save active: %v", err)
		}

		confPath := config.GetGatewayConfPathEx(true)
		if err := os.WriteFile(confPath, []byte("set failover bogus\n"), 0600); err != nil {
			t.Fatalf("write gateway.conf.staging: %v", err)
		}
		if _, err := ApplyPending(Options{DryRun: true}); err == nil {
			t.Fatalf("expected ApplyPending to reject invalid set failover in gateway.conf.staging")
		}

		if err := os.WriteFile(confPath, []byte("set failover_probe_url ftp://invalid.example/204\n"), 0600); err != nil {
			t.Fatalf("write gateway.conf.staging: %v", err)
		}
		if _, err := ApplyPending(Options{DryRun: true}); err == nil {
			t.Fatalf("expected ApplyPending to reject invalid set failover_probe_url in gateway.conf.staging")
		}
	})

	t.Run("commits_valid_failover_and_resets_default", func(t *testing.T) {
		tempDir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

		active := &config.UserConfig{Role: config.RoleGateway}
		if err := active.SaveEx(false); err != nil {
			t.Fatalf("save active: %v", err)
		}

		confText := "set failover off\nset failover_probe_url http://10.0.82.1:18080/ip/plain\n"
		if err := os.WriteFile(config.GetGatewayConfPathEx(true), []byte(confText), 0600); err != nil {
			t.Fatalf("write gateway.conf.staging: %v", err)
		}
		if _, err := ApplyPending(Options{Force: true}); err != nil {
			t.Fatalf("ApplyPending valid failover failed: %v", err)
		}
		loaded, err := config.LoadConfigEx(false)
		if err != nil {
			t.Fatalf("LoadConfigEx: %v", err)
		}
		if loaded.Gateway.EffectiveFailoverMode() != config.FailoverModeOff {
			t.Errorf("committed EffectiveFailoverMode = %q, want off", loaded.Gateway.EffectiveFailoverMode())
		}
		if loaded.Gateway.EffectiveFailoverProbeURL() != "http://10.0.82.1:18080/ip/plain" {
			t.Errorf("committed EffectiveFailoverProbeURL = %q, want http://10.0.82.1:18080/ip/plain", loaded.Gateway.EffectiveFailoverProbeURL())
		}

		// Now reset back to passive + default probe URL.
		resetText := "set failover passive\nset failover_probe_url off\n"
		if err := os.WriteFile(config.GetGatewayConfPathEx(true), []byte(resetText), 0600); err != nil {
			t.Fatalf("write reset gateway.conf.staging: %v", err)
		}
		if _, err := ApplyPending(Options{Force: true}); err != nil {
			t.Fatalf("ApplyPending reset failover failed: %v", err)
		}
		loaded, err = config.LoadConfigEx(false)
		if err != nil {
			t.Fatalf("LoadConfigEx after reset: %v", err)
		}
		if loaded.Gateway.EffectiveFailoverMode() != config.FailoverModePassive {
			t.Errorf("reset EffectiveFailoverMode = %q, want passive", loaded.Gateway.EffectiveFailoverMode())
		}
		if loaded.Gateway.EffectiveFailoverProbeURL() != config.DefaultFailoverProbeURL {
			t.Errorf("reset EffectiveFailoverProbeURL = %q, want %q", loaded.Gateway.EffectiveFailoverProbeURL(), config.DefaultFailoverProbeURL)
		}
	})
}
