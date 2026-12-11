package config

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// TProxyRuntimeState tracks the active and optional draining TProxy port slots
// managed by `xray-proxya run` during graceful TProxy handover.
type TProxyRuntimeState struct {
	ActiveBasePort   int   `json:"active_base_port"`
	ActivePorts      []int `json:"active_ports,omitempty"`
	DrainingBasePort int   `json:"draining_base_port,omitempty"`
	DrainingPorts    []int `json:"draining_ports,omitempty"`
	DrainingPID      int   `json:"draining_pid,omitempty"`
	UpdatedAt        int64 `json:"updated_at,omitempty"`
}

// GetTProxyRuntimeStatePath returns the path to the persisted TProxy runtime slot state file.
func GetTProxyRuntimeStatePath() string {
	return filepath.Join(GetConfigDir(), "tproxy_runtime.json")
}

// LoadTProxyRuntimeState loads the persisted TProxy runtime slot state.
// Returns (nil, os.ErrNotExist) when no state file is present.
func LoadTProxyRuntimeState() (*TProxyRuntimeState, error) {
	data, err := os.ReadFile(GetTProxyRuntimeStatePath())
	if err != nil {
		return nil, err
	}
	var st TProxyRuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// SaveTProxyRuntimeState atomically writes the TProxy runtime slot state.
func SaveTProxyRuntimeState(st *TProxyRuntimeState) error {
	if st == nil {
		return ClearTProxyRuntimeState()
	}
	if err := os.MkdirAll(GetConfigDir(), 0700); err != nil {
		return err
	}
	cp := *st
	cp.UpdatedAt = time.Now().Unix()
	data, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil {
		return err
	}
	path := GetTProxyRuntimeStatePath()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tproxy_runtime.json-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// ClearTProxyRuntimeState removes the TProxy runtime slot state file if present.
func ClearTProxyRuntimeState() error {
	err := os.Remove(GetTProxyRuntimeStatePath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// tproxyDualProtoPortFreeFn checks whether a port is free on both TCP and UDP.
// Overridable in unit tests.
var tproxyDualProtoPortFreeFn = defaultTProxyDualProtoPortFree

func defaultTProxyDualProtoPortFree(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	addr := ":" + strconv.Itoa(port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}

func tproxyRangeAvailable(base, count int, exclude map[int]bool) bool {
	if base < 1024 || count < 1 || base+count-1 > 65535 {
		return false
	}
	for i := 0; i < count; i++ {
		p := base + i
		if exclude[p] {
			return false
		}
		if !tproxyDualProtoPortFreeFn(p) {
			return false
		}
	}
	return true
}

// CollectNonTProxyConfiguredPorts returns a set of ports configured for non-TProxy
// listeners (API, Test, DNS, custom outbound internal proxies, presets, port forwards)
// so A/B TProxy slot allocation never collides with them.
func CollectNonTProxyConfiguredPorts(cfg *UserConfig) map[int]bool {
	used := make(map[int]bool)
	if cfg == nil {
		return used
	}
	add := func(p int) {
		if p > 0 {
			used[p] = true
		}
	}
	add(cfg.APIInbound)
	add(cfg.TestInbound)
	add(cfg.SkinPort)
	add(cfg.SubPort)
	add(cfg.GuestSubPort)
	add(cfg.AdminSub.Port)
	for _, co := range cfg.CustomOutbounds {
		if co.InternalProxyPort > 0 {
			add(co.InternalProxyPort)
			if co.InternalHttpPort > 0 {
				add(co.InternalHttpPort)
			} else {
				add(co.InternalProxyPort + 1)
			}
		}
	}
	for _, m := range cfg.Presets {
		if m.Enabled {
			add(m.Port)
		}
	}
	if cfg.Gateway.EffectiveDNSMode() == DNSModeIntercept && cfg.Gateway.DNSListen != "" {
		if _, dnsPort, _, err := ParseDNSListen(cfg.Gateway.DNSListen); err == nil && dnsPort > 0 {
			add(dnsPort)
		}
	}
	for _, pf := range cfg.Gateway.PortForwards {
		add(pf.WANPort)
	}
	return used
}

// AllocateNextTProxyBasePort selects a free contiguous block of `count` ports for
// the incoming Xray instance during TProxy graceful handover.
// It prefers the configured Slot A (`cfg.Gateway.EffectiveTProxyPort()`) whenever
// it does not overlap `excludePorts` and is free, otherwise selects a deterministic
// Slot B offset (+64, +128, +256, -64) or a random free high port block.
func AllocateNextTProxyBasePort(cfg *UserConfig, excludePorts map[int]bool, count int) (int, error) {
	if count < 1 {
		count = 1
	}
	exclude := CollectNonTProxyConfiguredPorts(cfg)
	for p := range excludePorts {
		exclude[p] = true
	}

	preferred := DefaultTProxyPort
	if cfg != nil {
		preferred = cfg.Gateway.EffectiveTProxyPort()
	}

	candidates := []int{
		preferred,
		preferred + 64,
		preferred + 128,
		preferred + 256,
		preferred - 64,
		preferred - 128,
	}
	for _, cand := range candidates {
		if tproxyRangeAvailable(cand, count, exclude) {
			return cand, nil
		}
	}

	// Fallback: probe random high ports in [40000, 64000 - count].
	const minPort = 40000
	maxBase := 64000 - count
	if maxBase > minPort {
		span := big.NewInt(int64(maxBase - minPort + 1))
		for i := 0; i < 64; i++ {
			n, err := rand.Int(rand.Reader, span)
			if err != nil {
				break
			}
			cand := minPort + int(n.Int64())
			if tproxyRangeAvailable(cand, count, exclude) {
				return cand, nil
			}
		}
	}
	return 0, fmt.Errorf("failed to allocate %d contiguous free TProxy port(s) for graceful handover", count)
}
