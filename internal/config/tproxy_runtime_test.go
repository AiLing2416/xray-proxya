package config

import (
	"os"
	"strings"
	"testing"
)

func TestValidateGatewayReloadDrain(t *testing.T) {
	valid := []int{0, 1, 60, 300, MaxReloadDrainSeconds}
	for _, v := range valid {
		cfg := &UserConfig{Role: RoleGateway, Gateway: GatewayConfig{ReloadDrain: v}}
		if err := ValidateGatewayReloadDrain(cfg); err != nil {
			t.Errorf("ValidateGatewayReloadDrain(%d) unexpected error: %v", v, err)
		}
	}

	invalid := []int{-1, -100, MaxReloadDrainSeconds + 1, 999999}
	for _, v := range invalid {
		cfg := &UserConfig{Role: RoleGateway, Gateway: GatewayConfig{ReloadDrain: v}}
		if err := ValidateGatewayReloadDrain(cfg); err == nil {
			t.Errorf("ValidateGatewayReloadDrain(%d) expected error, got nil", v)
		}
	}
}

func TestDiffUserConfigReloadDrain(t *testing.T) {
	a := &UserConfig{Role: RoleGateway, Gateway: GatewayConfig{ReloadDrain: 0}}
	b := &UserConfig{Role: RoleGateway, Gateway: GatewayConfig{ReloadDrain: 300}}
	diffs := strings.Join(DiffUserConfig(a, b), "\n")
	if !strings.Contains(diffs, "Reload Drain: off -> 300s") {
		t.Fatalf("expected Reload Drain diff, got:\n%s", diffs)
	}

	c := &UserConfig{Role: RoleGateway, Gateway: GatewayConfig{ReloadDrain: 0}}
	diffsBack := strings.Join(DiffUserConfig(b, c), "\n")
	if !strings.Contains(diffsBack, "Reload Drain: 300s -> off") {
		t.Fatalf("expected Reload Drain off diff, got:\n%s", diffsBack)
	}
}

func TestGatewayTProxyBindingsWithBase(t *testing.T) {
	cfg := &UserConfig{
		Role: RoleGateway,
		CustomOutbounds: []CustomOutbound{
			{Alias: "hk", Enabled: true},
			{Alias: "jp", Enabled: true},
		},
		Gateway: GatewayConfig{
			Mode:       "tproxy",
			TProxyPort: 53905,
			RelayAlias: "hk",
			LANEnabled: true,
			Rules: []GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "jp"},
			},
		},
	}

	slotA := GatewayTProxyBindingsWithBase(cfg, 53905)
	if len(slotA) != 2 || slotA[0].Port != 53905 || slotA[1].Port != 53906 {
		t.Fatalf("unexpected Slot A bindings: %+v", slotA)
	}
	slotB := GatewayTProxyBindingsWithBase(cfg, 53969)
	if len(slotB) != 2 || slotB[0].Port != 53969 || slotB[1].Port != 53970 {
		t.Fatalf("unexpected Slot B bindings: %+v", slotB)
	}
}

func TestTProxyRuntimeStateRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)

	if _, err := LoadTProxyRuntimeState(); !os.IsNotExist(err) {
		t.Fatalf("expected os.ErrNotExist before save, got %v", err)
	}

	want := &TProxyRuntimeState{
		ActiveBasePort:   53969,
		ActivePorts:      []int{53969, 53970},
		DrainingBasePort: 53905,
		DrainingPorts:    []int{53905, 53906},
		DrainingPID:      4242,
	}
	if err := SaveTProxyRuntimeState(want); err != nil {
		t.Fatalf("SaveTProxyRuntimeState: %v", err)
	}
	got, err := LoadTProxyRuntimeState()
	if err != nil {
		t.Fatalf("LoadTProxyRuntimeState: %v", err)
	}
	if got.ActiveBasePort != want.ActiveBasePort || got.DrainingPID != want.DrainingPID || len(got.DrainingPorts) != 2 {
		t.Fatalf("loaded state mismatch: got %+v, want %+v", got, want)
	}
	if err := ClearTProxyRuntimeState(); err != nil {
		t.Fatalf("ClearTProxyRuntimeState: %v", err)
	}
	if _, err := LoadTProxyRuntimeState(); !os.IsNotExist(err) {
		t.Fatalf("expected os.ErrNotExist after clear, got %v", err)
	}
}

func TestAllocateNextTProxyBasePort(t *testing.T) {
	origFree := tproxyDualProtoPortFreeFn
	defer func() { tproxyDualProtoPortFreeFn = origFree }()

	busy := map[int]bool{}
	tproxyDualProtoPortFreeFn = func(port int) bool {
		return !busy[port]
	}

	cfg := &UserConfig{
		Role:       RoleGateway,
		APIInbound: 53969, // collide with +64 candidate
		Gateway: GatewayConfig{
			TProxyPort: 53905,
		},
	}

	// 1. When Slot A is not excluded, prefers Slot A (53905).
	p, err := AllocateNextTProxyBasePort(cfg, nil, 2)
	if err != nil || p != 53905 {
		t.Fatalf("expected Slot A 53905, got %d (err=%v)", p, err)
	}

	// 2. When Slot A is excluded and +64 collides with APIInbound, picks +128 (54033).
	p2, err := AllocateNextTProxyBasePort(cfg, map[int]bool{53905: true, 53906: true}, 2)
	if err != nil || p2 != 53905+128 {
		t.Fatalf("expected Slot B %d, got %d (err=%v)", 53905+128, p2, err)
	}

	// 3. When Slot B is excluded and Slot A is free again, returns to Slot A (53905).
	p3, err := AllocateNextTProxyBasePort(cfg, map[int]bool{p2: true, p2 + 1: true}, 2)
	if err != nil || p3 != 53905 {
		t.Fatalf("expected return to Slot A 53905, got %d (err=%v)", p3, err)
	}

	// 4. When no ports are free, returns error.
	tproxyDualProtoPortFreeFn = func(int) bool { return false }
	if _, err := AllocateNextTProxyBasePort(cfg, nil, 2); err == nil {
		t.Fatalf("expected error when no ports are free")
	}
}
