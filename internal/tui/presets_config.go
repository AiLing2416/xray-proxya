package tui

import (
	"fmt"
	"strconv"
	"strings"

	"xray-proxya/internal/config"
	"xray-proxya/pkg/utils"
)

func presetTransportProtos(mode config.PresetMode) (tcp bool, udp bool) {
	switch mode {
	case config.ModeHysteria2:
		return false, true
	case config.ModeShadowsocks:
		return true, true
	default:
		return true, false
	}
}

func listenListsOverlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if utils.ListenAddressesOverlap(x, y) {
				return true
			}
		}
	}
	return false
}

// loadPresetProperties builds the ordered list of editable properties for the
// selected preset slot.
func loadPresetProperties(cfg *config.UserConfig, idx int) []ServiceProperty {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return nil
	}
	p := cfg.Presets[idx]
	return []ServiceProperty{
		{
			Key:   "Port",
			Label: "Port",
			Value: strconv.Itoa(p.Port),
			Type:  PropInput,
		},
		{
			Key:   "Listen",
			Label: "Listen",
			Value: p.EffectiveListenDisplay(),
			Type:  PropInput,
		},
	}
}

// checkPresetPortListenConflict validates that a preset's candidate (port, listenAddrs)
// does not collide with another enabled preset of overlapping transport/address or
// with internal/local proxy TCP listeners.
func checkPresetPortListenConflict(cfg *config.UserConfig, idx int, port int, listenAddrs []string) error {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return fmt.Errorf("preset not found")
	}
	cur := cfg.Presets[idx]
	curTCP, curUDP := presetTransportProtos(cur.Mode)

	// Check against other enabled presets when the target preset is enabled
	// (or always check when another enabled preset already occupies the tuple).
	if cur.Enabled {
		for i, other := range cfg.Presets {
			if i == idx || !other.Enabled || other.Port != port {
				continue
			}
			otherTCP, otherUDP := presetTransportProtos(other.Mode)
			if !(curTCP && otherTCP) && !(curUDP && otherUDP) {
				continue
			}
			if listenListsOverlap(listenAddrs, other.EffectiveListenAddrs()) {
				return fmt.Errorf("port %d conflicts with preset %s (%s)", port, other.Mode, other.EffectiveListenDisplay())
			}
		}
	}

	// TCP presets must not collide with internal loopback services or relay local proxies.
	if curTCP {
		for _, addr := range listenAddrs {
			if cfg.APIInbound > 0 && port == cfg.APIInbound && utils.ListenAddressesOverlap(addr, "127.0.0.1") {
				return fmt.Errorf("port %d conflicts with API inbound (127.0.0.1)", port)
			}
			if cfg.TestInbound > 0 && port == cfg.TestInbound && utils.ListenAddressesOverlap(addr, "127.0.0.1") {
				return fmt.Errorf("port %d conflicts with test inbound (127.0.0.1)", port)
			}
			if cfg.SkinPort > 0 && port == cfg.SkinPort && utils.ListenAddressesOverlap(addr, "127.0.0.1") {
				return fmt.Errorf("port %d conflicts with skin server (127.0.0.1)", port)
			}
			for _, co := range cfg.CustomOutbounds {
				if !co.HasLocalProxy() {
					continue
				}
				coListen := co.EffectiveListenAddr()
				if !utils.ListenAddressesOverlap(addr, coListen) {
					continue
				}
				if co.InternalProxyPort > 0 && port == co.InternalProxyPort {
					return fmt.Errorf("port %d conflicts with relay %s SOCKS (%s)", port, co.Alias, coListen)
				}
				if co.InternalHttpPort > 0 && port == co.InternalHttpPort {
					return fmt.Errorf("port %d conflicts with relay %s HTTP (%s)", port, co.Alias, coListen)
				}
			}
		}
	}

	return nil
}

func validateAndApplyPresetPort(cfg *config.UserConfig, idx int, raw string) error {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return fmt.Errorf("no staging configuration loaded")
	}
	v := strings.TrimSpace(raw)
	port, err := strconv.Atoi(v)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("port must be 1-65535")
	}
	if err := checkPresetPortListenConflict(cfg, idx, port, cfg.Presets[idx].EffectiveListenAddrs()); err != nil {
		return err
	}
	cfg.Presets[idx].Port = port
	return nil
}

func validateAndApplyPresetListen(cfg *config.UserConfig, idx int, raw string) (string, error) {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return "", fmt.Errorf("no staging configuration loaded")
	}
	norm, err := config.NormalizePresetListen(raw)
	if err != nil {
		return "", err
	}
	candidate := config.ModeInfo{Listen: norm}
	if err := checkPresetPortListenConflict(cfg, idx, cfg.Presets[idx].Port, candidate.EffectiveListenAddrs()); err != nil {
		return "", err
	}
	cfg.Presets[idx].Listen = norm

	warning := ""
	if cfg.HasDynamicV6Endpoint() && cfg.Presets[idx].Enabled && !cfg.Presets[idx].CoversAllIPv6() {
		warning = "dynamic-v6 active: non-:: listen may miss rotated IPv6"
	}
	return warning, nil
}
