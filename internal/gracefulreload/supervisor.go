package gracefulreload

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"syscall"
	"sync"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayfailover"
	"xray-proxya/internal/xray"
)

const (
	// DefaultDrainPollInterval is the interval at which active TCP connections
	// on a draining Xray child are polled for early termination.
	DefaultDrainPollInterval = 20 * time.Second
)

// ManagedXray represents a supervised Xray child process (either active or draining).
type ManagedXray struct {
	PID          int
	Cmd          *exec.Cmd
	WaitCh       chan error
	BasePort     int
	Ports        []int
	APIPort      int
	ConfigPath   string
	XrayJSON     []byte
	FailoverCtrl *gatewayfailover.Controller

	// StopFn overrides process termination in unit tests.
	StopFn func()

	doneOnce sync.Once
	doneCh   chan struct{}
	exitErr  error
}

// initDone ensures doneCh is closed exactly once when WaitCh delivers an exit result.
func (m *ManagedXray) initDone() <-chan struct{} {
	m.doneOnce.Do(func() {
		m.doneCh = make(chan struct{})
		if m.WaitCh == nil {
			close(m.doneCh)
			return
		}
		go func() {
			m.exitErr = <-m.WaitCh
			close(m.doneCh)
		}()
	})
	return m.doneCh
}

// Done returns a channel that is closed once the process has exited.
func (m *ManagedXray) Done() <-chan struct{} {
	return m.initDone()
}

// ExitErr returns the process exit error after Done() is closed.
func (m *ManagedXray) ExitErr() error {
	return m.exitErr
}

// Stop terminates the managed Xray process (SIGTERM -> 5s -> SIGKILL) and waits for exit.
func (m *ManagedXray) Stop() {
	if m == nil {
		return
	}
	if m.FailoverCtrl != nil {
		m.FailoverCtrl.Stop()
		m.FailoverCtrl = nil
	}
	if m.StopFn != nil {
		m.StopFn()
		return
	}
	if m.Cmd == nil || m.Cmd.Process == nil {
		return
	}
	done := m.Done()
	select {
	case <-done:
		return
	default:
	}
	_ = m.Cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = m.Cmd.Process.Kill()
		<-done
	}
}

// SupervisorConfig configures the in-process dual-Xray supervisor.
type SupervisorConfig struct {
	ConfigDir           string
	BaseOverrides       map[string]int
	DrainPollInterval   time.Duration
	Logf                func(format string, args ...interface{})
	LoadConfigFn        func() (*config.UserConfig, error)
	GenerateXrayJSONFn  func(cfg *config.UserConfig, overrides map[string]int, testTarget string) ([]byte, error)
	AllocateBasePortFn  func(cfg *config.UserConfig, exclude map[int]bool, count int) (int, error)
	StartXrayFn         func(cfg *config.UserConfig, confPath string, basePort int, ports []int, xrayJSON []byte) (*ManagedXray, error)
	RemoveInboundsFn    func(ctx context.Context, apiPort int, xrayJSON []byte) error
	WaitReadyFn         func(cfg *config.UserConfig, basePort int, ports []int, doneCh <-chan struct{}) error
	CountActiveTCPFn    func(pid int) (int, error)
	SaveRuntimeStateFn  func(st *config.TProxyRuntimeState) error
	ClearRuntimeStateFn func() error
}

// Supervisor manages at most 1 Active + 1 Draining Xray child process inside `xray-proxya run`.
type Supervisor struct {
	cfg          SupervisorConfig
	mu           sync.Mutex
	active       *ManagedXray
	activeCfg    *config.UserConfig
	draining     *ManagedXray
	drainCancel  context.CancelFunc
	stopping     bool
	activeExitCh chan error
}

// NewSupervisor creates a Supervisor with production defaults for unset hooks.
func NewSupervisor(sc SupervisorConfig) *Supervisor {
	if sc.ConfigDir == "" {
		sc.ConfigDir = config.GetConfigDir()
	}
	if sc.DrainPollInterval <= 0 {
		sc.DrainPollInterval = DefaultDrainPollInterval
	}
	if sc.Logf == nil {
		sc.Logf = func(format string, args ...interface{}) {
			fmt.Printf(format+"\n", args...)
		}
	}
	if sc.LoadConfigFn == nil {
		sc.LoadConfigFn = config.LoadConfig
	}
	if sc.GenerateXrayJSONFn == nil {
		sc.GenerateXrayJSONFn = xray.GenerateXrayJSON
	}
	if sc.AllocateBasePortFn == nil {
		sc.AllocateBasePortFn = config.AllocateNextTProxyBasePort
	}
	if sc.StartXrayFn == nil {
		sc.StartXrayFn = defaultStartManagedXray
	}
	if sc.RemoveInboundsFn == nil {
		sc.RemoveInboundsFn = RemoveNonTProxyInbounds
	}
	if sc.WaitReadyFn == nil {
		sc.WaitReadyFn = defaultWaitManagedXrayReady
	}
	if sc.CountActiveTCPFn == nil {
		sc.CountActiveTCPFn = CountActiveTCPConnections
	}
	if sc.SaveRuntimeStateFn == nil {
		sc.SaveRuntimeStateFn = config.SaveTProxyRuntimeState
	}
	if sc.ClearRuntimeStateFn == nil {
		sc.ClearRuntimeStateFn = config.ClearTProxyRuntimeState
	}
	return &Supervisor{
		cfg:          sc,
		activeExitCh: make(chan error, 1),
	}
}

// ActiveExitCh emits an error (or nil) only when the *current* active Xray
// process exits unexpectedly (not when a draining Xray exits or during StopAll).
func (s *Supervisor) ActiveExitCh() <-chan error {
	return s.activeExitCh
}

// Snapshot returns the current active and draining PIDs and base ports (for testing/diagnostics).
func (s *Supervisor) Snapshot() (activePID, activeBasePort, drainingPID, drainingBasePort int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil {
		activePID = s.active.PID
		activeBasePort = s.active.BasePort
	}
	if s.draining != nil {
		drainingPID = s.draining.PID
		drainingBasePort = s.draining.BasePort
	}
	return
}

// StartInitial starts the initial active Xray child process on Slot A.
func (s *Supervisor) StartInitial(userCfg *config.UserConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active != nil {
		return fmt.Errorf("active Xray process already running")
	}

	basePort := userCfg.Gateway.EffectiveTProxyPort()
	ports := collectTProxyPorts(userCfg, basePort)
	overrides := copyOverrides(s.cfg.BaseOverrides)
	if userCfg.Role == config.RoleGateway && userCfg.Gateway.EffectiveMode() == "tproxy" {
		overrides["tproxy-base"] = basePort
	}

	s.cfg.Logf("→ Generating configuration...")
	jsonData, err := s.cfg.GenerateXrayJSONFn(userCfg, overrides, "")
	if err != nil {
		return err
	}
	confPath := filepath.Join(s.cfg.ConfigDir, "config.active.json")
	if err := os.WriteFile(confPath, jsonData, 0600); err != nil {
		return err
	}

	s.cfg.Logf("→ Starting Xray core in foreground...")
	proc, err := s.cfg.StartXrayFn(userCfg, confPath, basePort, ports, jsonData)
	if err != nil {
		return err
	}
	s.active = proc
	s.activeCfg = userCfg
	if proc.FailoverCtrl != nil {
		proc.FailoverCtrl.Start(context.Background())
		s.cfg.Logf("→ Passive failover monitoring active (%d balancer(s))", len(proc.FailoverCtrl.Snapshot().Balancers))
	}

	if userCfg.Role == config.RoleGateway && userCfg.Gateway.EffectiveMode() == "tproxy" && !config.GatewayTunDisabled() {
		_ = s.cfg.SaveRuntimeStateFn(&config.TProxyRuntimeState{
			ActiveBasePort: basePort,
			ActivePorts:    ports,
		})
	} else {
		_ = s.cfg.ClearRuntimeStateFn()
	}

	s.watchActiveExit(proc)
	return nil
}

// HardRestart stops the active (and any draining) Xray process and starts a fresh
// active Xray process with userCfg. Used for non-handover internal reloads (e.g. guest quota).
func (s *Supervisor) HardRestart(userCfg *config.UserConfig) error {
	s.mu.Lock()
	s.killDrainingLocked("hard restart")
	old := s.active
	s.active = nil
	s.mu.Unlock()

	if old != nil {
		old.Stop()
		_ = gatewayfailover.ClearStateFile("")
	}
	return s.StartInitial(userCfg)
}

// HandleRequest dispatches a control socket ReloadRequest.
func (s *Supervisor) HandleRequest(req ReloadRequest) ReloadResponse {
	switch req.Action {
	case ActionReload:
		return s.GracefulReload(req.DrainSeconds)
	case ActionStatus:
		s.mu.Lock()
		defer s.mu.Unlock()
		resp := ReloadResponse{OK: true}
		if s.active != nil {
			resp.ActiveBasePort = s.active.BasePort
			resp.ActivePorts = append([]int(nil), s.active.Ports...)
			resp.ActivePID = s.active.PID
		}
		if s.draining != nil {
			resp.DrainingBasePort = s.draining.BasePort
			resp.DrainingPorts = append([]int(nil), s.draining.Ports...)
			resp.DrainingPID = s.draining.PID
		}
		return resp
	default:
		return ReloadResponse{OK: false, Error: fmt.Sprintf("unknown reload action %q", req.Action)}
	}
}

// GracefulReload performs an in-process TProxy A/B handover:
//  1. Terminates any previously draining Xray (max 1 active + 1 draining).
//  2. Allocates a conflict-free alternate TProxy port block (A/B slot).
//  3. Releases conflicting non-TProxy inbounds on the active Xray via gRPC RemoveInbound.
//  4. Starts the new Xray instance and verifies its listeners are ready.
//  5. Promotes the new Xray to active, switches failover monitoring, persists TProxyRuntimeState,
//     and starts the 20s-poll + timeout reaper for the old draining Xray.
//
// On any failure, returns OK=false without silent fallback to hard restart.
func (s *Supervisor) GracefulReload(drainSeconds int) ReloadResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopping {
		return ReloadResponse{OK: false, Error: "supervisor is shutting down"}
	}
	if s.active == nil {
		return ReloadResponse{OK: false, Error: "no active Xray process is running"}
	}
	if drainSeconds <= 0 {
		return ReloadResponse{OK: false, Error: fmt.Sprintf("invalid drain_seconds %d", drainSeconds)}
	}

	// 1. Load newly committed active configuration before mutating any running process.
	newCfg, err := s.cfg.LoadConfigFn()
	if err != nil {
		return ReloadResponse{OK: false, Error: fmt.Sprintf("load active config: %v", err)}
	}

	// 2. Allocate conflict-free A/B TProxy port slot.
	bindingsCount := len(config.GatewayTProxyBindings(newCfg))
	if bindingsCount < 1 {
		bindingsCount = 1
	}
	exclude := make(map[int]bool, len(s.active.Ports)+1)
	for _, p := range s.active.Ports {
		exclude[p] = true
	}
	if s.cfg.BaseOverrides["pathd-socks"] > 0 {
		exclude[s.cfg.BaseOverrides["pathd-socks"]] = true
	}
	newBasePort, err := s.cfg.AllocateBasePortFn(newCfg, exclude, bindingsCount)
	if err != nil {
		return ReloadResponse{OK: false, Error: fmt.Sprintf("allocate TProxy slot: %v", err)}
	}
	newPorts := collectTProxyPorts(newCfg, newBasePort)

	// 3. Generate incoming Xray configuration into a slot-specific 0600 file so the
	// old Xray's config file is not overwritten in-place.
	overrides := copyOverrides(s.cfg.BaseOverrides)
	overrides["tproxy-base"] = newBasePort
	newJSON, err := s.cfg.GenerateXrayJSONFn(newCfg, overrides, "")
	if err != nil {
		return ReloadResponse{OK: false, Error: fmt.Sprintf("generate new Xray config: %v", err)}
	}
	newConfPath := filepath.Join(s.cfg.ConfigDir, fmt.Sprintf("config.active.slot-%d.json", newBasePort))
	if err := os.WriteFile(newConfPath, newJSON, 0600); err != nil {
		return ReloadResponse{OK: false, Error: fmt.Sprintf("write new Xray config: %v", err)}
	}

	// 4. Enforce max 1 active + 1 draining Xray process now that config & slot are ready.
	if s.draining != nil {
		s.killDrainingLocked("superseded by new graceful reload")
	}

	// 5. Stop failover controller on old Xray before releasing its API inbound.
	if s.active.FailoverCtrl != nil {
		s.active.FailoverCtrl.Stop()
		s.active.FailoverCtrl = nil
		_ = gatewayfailover.ClearStateFile("")
	}

	// 6. Release conflicting non-TProxy inbounds on the old Xray instance.
	rmCtx, rmCancel := context.WithTimeout(context.Background(), 15*time.Second)
	rmErr := s.cfg.RemoveInboundsFn(rmCtx, s.active.APIPort, s.active.XrayJSON)
	rmCancel()
	if rmErr != nil {
		_ = os.Remove(newConfPath)
		s.recoverDegradedActiveLocked("RemoveInbound failed")
		return ReloadResponse{OK: false, Error: fmt.Sprintf("release old Xray inbounds: %v", rmErr)}
	}

	// 7. Start new Xray instance and verify all listeners are bound.
	next, err := s.cfg.StartXrayFn(newCfg, newConfPath, newBasePort, newPorts, newJSON)
	if err != nil {
		_ = os.Remove(newConfPath)
		s.recoverDegradedActiveLocked("incoming Xray start failed")
		return ReloadResponse{OK: false, Error: fmt.Sprintf("start incoming Xray: %v", err)}
	}
	if err := s.cfg.WaitReadyFn(newCfg, newBasePort, newPorts, next.Done()); err != nil {
		next.Stop()
		_ = os.Remove(newConfPath)
		s.recoverDegradedActiveLocked("incoming Xray readiness failed")
		return ReloadResponse{OK: false, Error: fmt.Sprintf("incoming Xray failed readiness check: %v", err)}
	}

	// 8. Promote new Xray to active and demote old Xray to draining.
	old := s.active
	s.active = next
	s.activeCfg = newCfg
	s.draining = old

	if next.FailoverCtrl != nil {
		next.FailoverCtrl.Start(context.Background())
		s.cfg.Logf("→ Passive failover monitoring switched to new Xray (%d balancer(s))", len(next.FailoverCtrl.Snapshot().Balancers))
	}

	// Persist runtime state so gateway.ApplyFirewall and gateway.Verify know
	// both the active slot and draining ports.
	if err := s.cfg.SaveRuntimeStateFn(&config.TProxyRuntimeState{
		ActiveBasePort:   next.BasePort,
		ActivePorts:      append([]int(nil), next.Ports...),
		DrainingBasePort: old.BasePort,
		DrainingPorts:    append([]int(nil), old.Ports...),
		DrainingPID:      old.PID,
	}); err != nil {
		s.cfg.Logf("▲ Failed to save TProxy runtime state: %v", err)
	}

	s.watchActiveExit(next)
	s.startDrainWatcherLocked(old, time.Duration(drainSeconds)*time.Second)

	s.cfg.Logf("→ Graceful TProxy handover ready: active slot %d (PID %d), draining slot %d (PID %d, max %ds)",
		next.BasePort, next.PID, old.BasePort, old.PID, drainSeconds)

	return ReloadResponse{
		OK:               true,
		ActiveBasePort:   next.BasePort,
		ActivePorts:      append([]int(nil), next.Ports...),
		ActivePID:        next.PID,
		DrainingBasePort: old.BasePort,
		DrainingPorts:    append([]int(nil), old.Ports...),
		DrainingPID:      old.PID,
	}
}

// StopAll stops both draining and active Xray child processes cleanly.
func (s *Supervisor) StopAll() {
	s.mu.Lock()
	s.stopping = true
	if s.drainCancel != nil {
		s.drainCancel()
		s.drainCancel = nil
	}
	draining := s.draining
	s.draining = nil
	active := s.active
	s.active = nil
	s.mu.Unlock()

	if draining != nil {
		draining.Stop()
		cleanupSlotConfig(draining.ConfigPath)
	}
	if active != nil {
		active.Stop()
		cleanupSlotConfig(active.ConfigPath)
	}
	_ = gatewayfailover.ClearStateFile("")
	_ = s.cfg.ClearRuntimeStateFn()
}

func (s *Supervisor) watchActiveExit(proc *ManagedXray) {
	if proc == nil || proc.WaitCh == nil {
		return
	}
	done := proc.Done()
	go func() {
		<-done
		waitErr := proc.ExitErr()
		s.mu.Lock()
		isActive := s.active == proc && !s.stopping
		s.mu.Unlock()
		if isActive {
			select {
			case s.activeExitCh <- waitErr:
			default:
			}
		}
	}()
}

func (s *Supervisor) startDrainWatcherLocked(old *ManagedXray, maxDuration time.Duration) {
	if s.drainCancel != nil {
		s.drainCancel()
		s.drainCancel = nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.drainCancel = cancel

	pollInterval := s.cfg.DrainPollInterval
	go func() {
		defer cancel()
		timeoutTimer := time.NewTimer(maxDuration)
		defer timeoutTimer.Stop()

		var ticker *time.Ticker
		var tickCh <-chan time.Time
		if pollInterval > 0 && pollInterval < maxDuration {
			ticker = time.NewTicker(pollInterval)
			defer ticker.Stop()
			tickCh = ticker.C
		}

		for {
			select {
			case <-ctx.Done():
				return
			case <-old.Done():
				s.reapDraining(old, "draining Xray exited on its own")
				return
			case <-timeoutTimer.C:
				s.reapDraining(old, fmt.Sprintf("drain timeout (%s) reached", maxDuration))
				return
			case <-tickCh:
				count, err := s.cfg.CountActiveTCPFn(old.PID)
				if err == nil && count == 0 {
					s.reapDraining(old, "0 active TCP connections remaining")
					return
				}
			}
		}
	}()
}

func (s *Supervisor) reapDraining(target *ManagedXray, reason string) {
	s.mu.Lock()
	if s.draining != target {
		s.mu.Unlock()
		return
	}
	s.draining = nil
	active := s.active
	s.mu.Unlock()

	s.cfg.Logf("→ Reaping draining Xray (PID %d, slot %d): %s", target.PID, target.BasePort, reason)
	target.Stop()
	cleanupSlotConfig(target.ConfigPath)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return
	}
	if active != nil && s.active == active {
		_ = s.cfg.SaveRuntimeStateFn(&config.TProxyRuntimeState{
			ActiveBasePort: active.BasePort,
			ActivePorts:    append([]int(nil), active.Ports...),
		})
	}
}

// recoverDegradedActiveLocked restarts the active Xray cleanly with the previously
// active configuration when a handover fails after step 5 (when non-TProxy inbounds
// or failover on the old active Xray may already have been stripped).
// It never promotes the failed incoming configuration.
func (s *Supervisor) recoverDegradedActiveLocked(reason string) {
	old := s.active
	prevCfg := s.activeCfg
	if old == nil || prevCfg == nil {
		return
	}
	s.cfg.Logf("▲ Recovering active Xray on previous slot %d after handover failure (%s)...", old.BasePort, reason)
	basePort := old.BasePort
	if basePort <= 0 {
		basePort = prevCfg.Gateway.EffectiveTProxyPort()
	}
	ports := collectTProxyPorts(prevCfg, basePort)
	confPath := old.ConfigPath
	if confPath == "" {
		confPath = filepath.Join(s.cfg.ConfigDir, "config.active.json")
	}
	jsonData := old.XrayJSON
	if len(jsonData) == 0 {
		overrides := copyOverrides(s.cfg.BaseOverrides)
		overrides["tproxy-base"] = basePort
		if generated, err := s.cfg.GenerateXrayJSONFn(prevCfg, overrides, ""); err == nil {
			jsonData = generated
		}
	}
	// Stop the stripped old process before restarting on its same ports.
	s.active = nil
	old.Stop()

	if len(jsonData) > 0 {
		_ = os.WriteFile(confPath, jsonData, 0600)
	}
	recovered, err := s.cfg.StartXrayFn(prevCfg, confPath, basePort, ports, jsonData)
	if err != nil {
		s.cfg.Logf("✖ Failed to recover active Xray after handover failure: %v", err)
		return
	}
	s.active = recovered
	if recovered.FailoverCtrl != nil {
		recovered.FailoverCtrl.Start(context.Background())
	}
	_ = s.cfg.SaveRuntimeStateFn(&config.TProxyRuntimeState{
		ActiveBasePort: recovered.BasePort,
		ActivePorts:    append([]int(nil), recovered.Ports...),
	})
	s.watchActiveExit(recovered)
}

func (s *Supervisor) killDrainingLocked(reason string) {
	if s.drainCancel != nil {
		s.drainCancel()
		s.drainCancel = nil
	}
	old := s.draining
	s.draining = nil
	if old == nil {
		return
	}
	s.cfg.Logf("→ Terminating previous draining Xray (PID %d, slot %d): %s", old.PID, old.BasePort, reason)
	old.Stop()
	cleanupSlotConfig(old.ConfigPath)
}

func cleanupSlotConfig(path string) {
	if path == "" {
		return
	}
	base := filepath.Base(path)
	if base != "config.active.json" {
		_ = os.Remove(path)
	}
}

func copyOverrides(src map[string]int) map[string]int {
	dst := make(map[string]int, len(src)+1)
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func collectTProxyPorts(cfg *config.UserConfig, basePort int) []int {
	seen := map[int]bool{basePort: true}
	ports := []int{basePort}
	for _, b := range config.GatewayTProxyBindingsWithBase(cfg, basePort) {
		if !seen[b.Port] {
			seen[b.Port] = true
			ports = append(ports, b.Port)
		}
	}
	sort.Ints(ports)
	return ports
}

func defaultStartManagedXray(cfg *config.UserConfig, confPath string, basePort int, ports []int, xrayJSON []byte) (*ManagedXray, error) {
	nextFailover := gatewayfailover.NewRuntimeController(cfg, cfg.APIInbound, func(msg string) {
		fmt.Println(msg)
	})
	var process *exec.Cmd
	var stdoutTap, stderrTap *gatewayfailover.LogTapWriter
	var err error
	if nextFailover != nil {
		stdoutTap = gatewayfailover.NewLogTapWriter(os.Stdout, true, nextFailover.ObserveLogLine)
		stderrTap = gatewayfailover.NewLogTapWriter(os.Stderr, true, nextFailover.ObserveLogLine)
		process, err = startXrayWithWriters(confPath, stdoutTap, stderrTap)
	} else {
		process, err = xray.StartXray(confPath)
	}
	if err != nil {
		return nil, err
	}
	waitCh := make(chan error, 1)
	go func() {
		waitErr := process.Wait()
		if stdoutTap != nil {
			stdoutTap.Flush()
		}
		if stderrTap != nil {
			stderrTap.Flush()
		}
		waitCh <- waitErr
	}()
	pid := 0
	if process.Process != nil {
		pid = process.Process.Pid
	}
	return &ManagedXray{
		PID:          pid,
		Cmd:          process,
		WaitCh:       waitCh,
		BasePort:     basePort,
		Ports:        ports,
		APIPort:      cfg.APIInbound,
		ConfigPath:   confPath,
		XrayJSON:     xrayJSON,
		FailoverCtrl: nextFailover,
	}, nil
}

func startXrayWithWriters(configPath string, stdout, stderr io.Writer) (*exec.Cmd, error) {
	bin := xray.GetXrayBinaryPath()
	cmd := exec.Command(bin, "run", "-c", configPath)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+xray.GetXrayAssetPath())
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func defaultWaitManagedXrayReady(cfg *config.UserConfig, basePort int, ports []int, doneCh <-chan struct{}) error {
	deadline := time.Now().Add(5 * time.Second)
	var dnsPort int
	if cfg.Gateway.EffectiveDNSMode() == config.DNSModeIntercept && cfg.Gateway.DNSListen != "" {
		if _, p, _, err := config.ParseDNSListen(cfg.Gateway.DNSListen); err == nil && p > 0 {
			dnsPort = p
		}
	}
	needTUN := cfg.Gateway.EffectiveTUNEnabled()

	for time.Now().Before(deadline) {
		select {
		case <-doneCh:
			return fmt.Errorf("incoming Xray exited prematurely")
		default:
		}

		allReady := true
		for _, p := range ports {
			if !isLocalTCPPortListening(p) {
				allReady = false
				break
			}
		}
		if allReady && dnsPort > 0 && !isLocalTCPPortListening(dnsPort) {
			allReady = false
		}
		if allReady && cfg.APIInbound > 0 && !isLocalTCPPortListening(cfg.APIInbound) {
			allReady = false
		}
		if allReady && needTUN {
			if _, err := net.InterfaceByName(tunInterfaceName); err != nil {
				allReady = false
			}
		}
		if allReady {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for incoming Xray listeners (base port %d)", basePort)
}
