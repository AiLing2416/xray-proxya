package gracefulreload

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"xray-proxya/internal/config"
)

func TestControlSocketServerAndClient(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "reload.sock")

	// Dialing missing socket returns DialError.
	if _, err := SendReload(sockPath, 60, time.Second); !IsDialError(err) {
		t.Fatalf("expected DialError for missing socket, got %v", err)
	}

	srv, err := StartControlServer(sockPath, func(req ReloadRequest) ReloadResponse {
		if req.Action != ActionReload || req.DrainSeconds != 120 {
			return ReloadResponse{OK: false, Error: "unexpected request"}
		}
		return ReloadResponse{
			OK:               true,
			ActiveBasePort:   53969,
			ActivePorts:      []int{53969},
			ActivePID:        2002,
			DrainingBasePort: 53905,
			DrainingPorts:    []int{53905},
			DrainingPID:      1001,
		}
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	defer srv.Close()

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("socket mode = %04o, want 0600", perm)
	}

	resp, err := SendReload(sockPath, 120, 5*time.Second)
	if err != nil {
		t.Fatalf("SendReload: %v", err)
	}
	if !resp.OK || resp.ActiveBasePort != 53969 || resp.DrainingPID != 1001 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestCountActiveTCPConnectionsWithMockProc(t *testing.T) {
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "1234")
	fdDir := filepath.Join(pidDir, "fd")
	netDir := filepath.Join(pidDir, "net")
	if err := os.MkdirAll(fdDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(netDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Create symlinks for socket inodes 1001 (LISTEN), 1002 (ESTABLISHED), 1003 (TIME_WAIT), 1004 (IPv6 ESTABLISHED), 1005 (CLOSE_WAIT).
	for fd, target := range map[string]string{
		"3": "socket:[1001]",
		"4": "socket:[1002]",
		"5": "socket:[1003]",
		"6": "socket:[1004]",
		"7": "socket:[1005]",
		"8": "/dev/null",
	} {
		if err := os.Symlink(target, filepath.Join(fdDir, fd)); err != nil {
			t.Fatal(err)
		}
	}

	tcpContent := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:D291 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 00000000
   1: 0100007F:D291 0B53000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 1002 1 00000000
   2: 0100007F:D291 0B53000A:C351 06 00000000:00000000 00:00000000 00000000     0        0 1003 1 00000000
   3: 0100007F:D291 0B53000A:C352 08 00000000:00000000 00:00000000 00000000     0        0 1005 1 00000000
   4: 0100007F:0016 0B53000A:C353 01 00000000:00000000 00:00000000 00000000     0        0 9999 1 00000000
`
	tcp6Content := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000001:D291 00000000000000000000000000000001:C354 01 00000000:00000000 00:00000000 00000000     0        0 1004 1 00000000
`
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "tcp6"), []byte(tcp6Content), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := countActiveTCPConnectionsWithProc(procRoot, 1234)
	if err != nil {
		t.Fatalf("countActiveTCPConnectionsWithProc: %v", err)
	}
	// Expected: 1002 (ESTABLISHED), 1005 (CLOSE_WAIT), 1004 (IPv6 ESTABLISHED) = 3.
	// Excluded: 1001 (LISTEN), 1003 (TIME_WAIT), 9999 (different process).
	if got != 3 {
		t.Fatalf("got %d active TCP connections, want 3", got)
	}
}

func TestIsProcTCPPortListening(t *testing.T) {
	procRoot := t.TempDir()
	netDir := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(netDir, 0755); err != nil {
		t.Fatal(err)
	}
	// 12345 = 0x3039 (LISTEN 0A in tcp6), 12409 = 0x3079 (ESTABLISHED 01 only in tcp)
	tcpContent := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:3079 0B53000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 1002 1 00000000
`
	tcp6Content := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:3039 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 00000000
`
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "tcp6"), []byte(tcp6Content), 0644); err != nil {
		t.Fatal(err)
	}

	if !isProcTCPPortListening(procRoot, 12345) {
		t.Fatalf("expected port 12345 (0x3039, state 0A in tcp6) to be detected as listening")
	}
	if isProcTCPPortListening(procRoot, 12409) {
		t.Fatalf("expected port 12409 (state 01 only) NOT to be detected as listening")
	}
	if isProcTCPPortListening(procRoot, 53905) {
		t.Fatalf("expected absent port 53905 NOT to be detected as listening")
	}
}

func TestRemoveNonTProxyInboundsOrderAndErrors(t *testing.T) {
	xrayJSON := []byte(`{
		"inbounds": [
			{"tag": "api", "protocol": "dokodemo-door"},
			{"tag": "test-socks", "protocol": "socks"},
			{"tag": "dns-in", "protocol": "dokodemo-door"},
			{"tag": "tun-in", "protocol": "tun"},
			{"tag": "tproxy-in", "protocol": "dokodemo-door"},
			{"tag": "tproxy-in-jp", "protocol": "dokodemo-door"}
		]
	}`)

	origRemove := runXrayAPIRemoveFn
	origWaitIface := waitInterfaceAbsentFn
	origWaitPort := waitPortFreeFn
	defer func() {
		runXrayAPIRemoveFn = origRemove
		waitInterfaceAbsentFn = origWaitIface
		waitPortFreeFn = origWaitPort
	}()

	var calls [][]string
	tunWaited := false
	portWaited := 0
	runXrayAPIRemoveFn = func(_ context.Context, _ int, tags []string) error {
		calls = append(calls, append([]string(nil), tags...))
		return nil
	}
	waitInterfaceAbsentFn = func(name string, _ time.Duration) error {
		if name == "proxya-tun" {
			tunWaited = true
		}
		return nil
	}
	waitPortFreeFn = func(port int, _ time.Duration) error {
		portWaited = port
		return nil
	}

	if err := RemoveNonTProxyInbounds(context.Background(), 10085, xrayJSON); err != nil {
		t.Fatalf("RemoveNonTProxyInbounds: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 rmi calls (non-API then API), got %v", calls)
	}
	wantFirst := []string{"test-socks", "dns-in", "tun-in"}
	if !reflect.DeepEqual(calls[0], wantFirst) {
		t.Fatalf("first rmi call = %v, want %v", calls[0], wantFirst)
	}
	if !reflect.DeepEqual(calls[1], []string{"api"}) {
		t.Fatalf("second rmi call = %v, want [api]", calls[1])
	}
	if !tunWaited {
		t.Fatalf("expected wait for proxya-tun removal")
	}
	if portWaited != 10085 {
		t.Fatalf("expected wait for api port 10085 free, got %d", portWaited)
	}

	// Failure in rmi must propagate immediately without silent fallback.
	runXrayAPIRemoveFn = func(_ context.Context, _ int, tags []string) error {
		return errors.New("rpc unavailable")
	}
	if err := RemoveNonTProxyInbounds(context.Background(), 10085, xrayJSON); err == nil {
		t.Fatalf("expected error when rmi fails")
	}
}

func makeFakeManagedXray(pid, basePort int, ports []int, stopped *atomic.Int32) *ManagedXray {
	waitCh := make(chan error, 1)
	return &ManagedXray{
		PID:      pid,
		WaitCh:   waitCh,
		BasePort: basePort,
		Ports:    ports,
		APIPort:  10085,
		XrayJSON: []byte(`{"inbounds":[{"tag":"api"},{"tag":"tproxy-in"}]}`),
		StopFn: func() {
			if stopped != nil {
				stopped.Add(1)
			}
			select {
			case waitCh <- nil:
			default:
			}
		},
	}
}

func TestSupervisorLifecycle_MaxOneDrainingAndEarlyExit(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway: config.GatewayConfig{
			Mode:        "tproxy",
			State:       "proxy",
			LANEnabled:  true,
			TProxyPort:  53905,
			ReloadDrain: 30,
		},
	}

	var mu sync.Mutex
	nextPID := 100
	stoppedByPID := map[int]*atomic.Int32{}
	var tcpConnCount atomic.Int32
	tcpConnCount.Store(2) // keep draining alive initially

	sup := NewSupervisor(SupervisorConfig{
		ConfigDir:         dir,
		DrainPollInterval: 30 * time.Millisecond,
		Logf:              func(string, ...interface{}) {},
		LoadConfigFn:      func() (*config.UserConfig, error) { return cfg, nil },
		GenerateXrayJSONFn: func(_ *config.UserConfig, _ map[string]int, _ string) ([]byte, error) {
			return []byte(`{"inbounds":[{"tag":"api"},{"tag":"tproxy-in"}]}`), nil
		},
		AllocateBasePortFn: func(_ *config.UserConfig, exclude map[int]bool, _ int) (int, error) {
			if !exclude[53905] {
				return 53905, nil
			}
			return 53969, nil
		},
		StartXrayFn: func(_ *config.UserConfig, _ string, basePort int, ports []int, _ []byte) (*ManagedXray, error) {
			mu.Lock()
			pid := nextPID
			nextPID++
			st := &atomic.Int32{}
			stoppedByPID[pid] = st
			mu.Unlock()
			return makeFakeManagedXray(pid, basePort, ports, st), nil
		},
		RemoveInboundsFn: func(context.Context, int, []byte) error { return nil },
		WaitReadyFn:      func(*config.UserConfig, int, []int, <-chan struct{}) error { return nil },
		CountActiveTCPFn: func(int) (int, error) { return int(tcpConnCount.Load()), nil },
		SaveRuntimeStateFn: func(*config.TProxyRuntimeState) error { return nil },
		ClearRuntimeStateFn: func() error { return nil },
	})
	defer sup.StopAll()

	if err := sup.StartInitial(cfg); err != nil {
		t.Fatalf("StartInitial: %v", err)
	}
	aPID, aPort, dPID, _ := sup.Snapshot()
	if aPID != 100 || aPort != 53905 || dPID != 0 {
		t.Fatalf("unexpected initial snapshot: active=%d/%d draining=%d", aPID, aPort, dPID)
	}

	// Reload 1: Slot A (100) -> draining, Slot B (101) -> active.
	resp1 := sup.GracefulReload(10)
	if !resp1.OK || resp1.ActivePID != 101 || resp1.ActiveBasePort != 53969 || resp1.DrainingPID != 100 {
		t.Fatalf("unexpected reload 1 resp: %+v", resp1)
	}

	// Reload 2 while PID 100 is still draining: PID 100 MUST be terminated immediately (max 1 draining)!
	resp2 := sup.GracefulReload(10)
	if !resp2.OK || resp2.ActivePID != 102 || resp2.ActiveBasePort != 53905 || resp2.DrainingPID != 101 {
		t.Fatalf("unexpected reload 2 resp: %+v", resp2)
	}
	if stoppedByPID[100].Load() != 1 {
		t.Fatalf("expected oldest draining PID 100 to be stopped immediately, stops=%d", stoppedByPID[100].Load())
	}

	// Drop active TCP connections to 0 -> PID 101 should be reaped early on next poll tick!
	tcpConnCount.Store(0)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, _, curDrain, _ := sup.Snapshot()
		if curDrain == 0 && stoppedByPID[101].Load() == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_, _, curDrain, _ := sup.Snapshot()
	if curDrain != 0 || stoppedByPID[101].Load() != 1 {
		t.Fatalf("expected draining PID 101 to exit early at 0 connections (curDrain=%d, stops=%d)", curDrain, stoppedByPID[101].Load())
	}

	// Draining exit must NOT trigger ActiveExitCh.
	select {
	case err := <-sup.ActiveExitCh():
		t.Fatalf("draining exit unexpectedly fired ActiveExitCh: %v", err)
	default:
	}
}

func TestSupervisorDrainTimeoutWhenShortWindow(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway:    config.GatewayConfig{Mode: "tproxy", State: "proxy", LANEnabled: true, TProxyPort: 53905},
	}

	var mu sync.Mutex
	nextPID := 200
	stoppedByPID := map[int]*atomic.Int32{}

	sup := NewSupervisor(SupervisorConfig{
		ConfigDir:         dir,
		DrainPollInterval: 20 * time.Second, // longer than drainSeconds=1
		Logf:              func(string, ...interface{}) {},
		LoadConfigFn:      func() (*config.UserConfig, error) { return cfg, nil },
		GenerateXrayJSONFn: func(*config.UserConfig, map[string]int, string) ([]byte, error) {
			return []byte(`{"inbounds":[{"tag":"api"},{"tag":"tproxy-in"}]}`), nil
		},
		AllocateBasePortFn: func(_ *config.UserConfig, exclude map[int]bool, _ int) (int, error) {
			if !exclude[53905] {
				return 53905, nil
			}
			return 53969, nil
		},
		StartXrayFn: func(_ *config.UserConfig, _ string, basePort int, ports []int, _ []byte) (*ManagedXray, error) {
			mu.Lock()
			pid := nextPID
			nextPID++
			st := &atomic.Int32{}
			stoppedByPID[pid] = st
			mu.Unlock()
			return makeFakeManagedXray(pid, basePort, ports, st), nil
		},
		RemoveInboundsFn:    func(context.Context, int, []byte) error { return nil },
		WaitReadyFn:         func(*config.UserConfig, int, []int, <-chan struct{}) error { return nil },
		CountActiveTCPFn:    func(int) (int, error) { return 5, nil },
		SaveRuntimeStateFn:  func(*config.TProxyRuntimeState) error { return nil },
		ClearRuntimeStateFn: func() error { return nil },
	})
	defer sup.StopAll()

	if err := sup.StartInitial(cfg); err != nil {
		t.Fatal(err)
	}
	resp := sup.GracefulReload(1) // 1s timeout < 20s poll interval
	if !resp.OK {
		t.Fatalf("GracefulReload failed: %+v", resp)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, _, curDrain, _ := sup.Snapshot()
		if curDrain == 0 && stoppedByPID[200].Load() == 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected draining PID 200 to be force-killed after 1s timeout")
}

func TestSupervisorGracefulReloadErrorRecoversCleanActive(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.UserConfig{
		Role:       config.RoleGateway,
		APIInbound: 10085,
		Gateway:    config.GatewayConfig{Mode: "tproxy", State: "proxy", LANEnabled: true, TProxyPort: 53905},
	}

	var mu sync.Mutex
	nextPID := 300
	stoppedByPID := map[int]*atomic.Int32{}
	startCall := 0

	sup := NewSupervisor(SupervisorConfig{
		ConfigDir:    dir,
		Logf:         func(string, ...interface{}) {},
		LoadConfigFn: func() (*config.UserConfig, error) { return cfg, nil },
		GenerateXrayJSONFn: func(*config.UserConfig, map[string]int, string) ([]byte, error) {
			return []byte(`{"inbounds":[{"tag":"api"},{"tag":"tproxy-in"}]}`), nil
		},
		AllocateBasePortFn: func(*config.UserConfig, map[int]bool, int) (int, error) { return 53969, nil },
		StartXrayFn: func(_ *config.UserConfig, confPath string, basePort int, ports []int, _ []byte) (*ManagedXray, error) {
			if info, err := os.Stat(confPath); err == nil && info.Mode().Perm() != 0600 {
				t.Errorf("slot config %s mode = %04o, want 0600", confPath, info.Mode().Perm())
			}
			mu.Lock()
			startCall++
			pid := nextPID
			nextPID++
			st := &atomic.Int32{}
			stoppedByPID[pid] = st
			mu.Unlock()
			m := makeFakeManagedXray(pid, basePort, ports, st)
			m.ConfigPath = confPath
			return m, nil
		},
		RemoveInboundsFn: func(context.Context, int, []byte) error { return nil },
		WaitReadyFn: func(_ *config.UserConfig, basePort int, _ []int, _ <-chan struct{}) error {
			// Simulate incoming Slot B failing readiness after RemoveInbounds already ran.
			if basePort == 53969 {
				return errors.New("listener timeout")
			}
			return nil
		},
		SaveRuntimeStateFn:  func(*config.TProxyRuntimeState) error { return nil },
		ClearRuntimeStateFn: func() error { return nil },
	})
	defer sup.StopAll()

	if err := sup.StartInitial(cfg); err != nil {
		t.Fatal(err)
	}
	resp := sup.GracefulReload(60)
	if resp.OK {
		t.Fatalf("expected GracefulReload failure when incoming readiness fails")
	}

	// Verify:
	// - Incoming failed Xray (PID 301) was stopped (no orphan)
	// - Stripped old Xray (PID 300) was stopped and replaced by clean recovered Xray (PID 302) on Slot A (53905)
	// - No draining process left behind
	if stoppedByPID[301].Load() != 1 {
		t.Fatalf("expected failed incoming PID 301 to be stopped, stops=%d", stoppedByPID[301].Load())
	}
	if stoppedByPID[300].Load() != 1 {
		t.Fatalf("expected stripped old PID 300 to be stopped during recovery, stops=%d", stoppedByPID[300].Load())
	}
	aPID, aPort, dPID, _ := sup.Snapshot()
	if aPID != 302 || aPort != 53905 || dPID != 0 {
		t.Fatalf("expected clean recovered active PID 302 on Slot A 53905 with no draining, got active=%d/%d draining=%d", aPID, aPort, dPID)
	}
}
