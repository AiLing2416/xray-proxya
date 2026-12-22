package tui

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"xray-proxya/internal/buildinfo"
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"
)

// Overridable probe/keygen hooks for deterministic unit testing.
var (
	validateRealityTargetFn          = config.ValidateRealityTarget
	validateRealityTargetForMLDSA65Fn = config.ValidateRealityTargetForMLDSA65
	generateMLDSA65Fn                = xray.GenerateMLDSA65
	presetProbeTimeout               = 5 * time.Second
)

type presetProbeKind int

const (
	presetProbeNone presetProbeKind = iota
	presetProbeSNI
	presetProbeDest
	presetProbeMLDSA65
)

type presetProbeResultMsg struct {
	seq      int
	slotIdx  int
	kind     presetProbeKind
	sni      string
	dest     string
	risky    bool
	riskNote string
	rtt      time.Duration
	seed     string
	verify   string
	err      error
}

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

func presetSkinChoices() []string {
	choices := make([]string, 0, len(config.SupportedSkins)+1)
	choices = append(choices, "OFF")
	choices = append(choices, config.SupportedSkins...)
	return choices
}

// loadPresetProperties builds the ordered list of editable properties for the
// selected preset slot:
//
//	Port -> Skin -> SNI -> Dest -> Listen -> ML-DSA-65
//
// Properties unsupported by the preset mode (or disabled in Slim build) are omitted.
func loadPresetProperties(cfg *config.UserConfig, idx int) []ServiceProperty {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return nil
	}
	p := cfg.Presets[idx]
	props := make([]ServiceProperty, 0, 6)

	// 1. Port (all presets)
	props = append(props, ServiceProperty{
		Key:   "Port",
		Label: "Port",
		Value: strconv.Itoa(p.Port),
		Type:  PropInput,
	})

	// 2. Skin (Vision / Reality / Hysteria2, non-Slim only)
	if presetSupportsSkin(p.Mode) && !buildinfo.IsSlim {
		skinVal := "OFF"
		if p.Skin != "" {
			skinVal = formatPresetSkinCell(p, true)
		}
		props = append(props, ServiceProperty{
			Key:     "Skin",
			Label:   "Skin",
			Value:   skinVal,
			Type:    PropChoice,
			Choices: presetSkinChoices(),
		})
	}

	// 3. SNI & 4. Dest (Vision / Reality / Hysteria2)
	if presetSupportsSNI(p.Mode) {
		sniVal := p.SNI
		if sniVal == "" {
			sniVal = "-"
		}
		destVal := p.Dest
		if destVal == "" {
			destVal = "-"
		}
		props = append(props, ServiceProperty{
			Key:   "SNI",
			Label: "SNI",
			Value: sniVal,
			Type:  PropInput,
		})
		props = append(props, ServiceProperty{
			Key:   "Dest",
			Label: "Dest",
			Value: destVal,
			Type:  PropInput,
		})
	}

	// 5. Listen (all presets)
	props = append(props, ServiceProperty{
		Key:   "Listen",
		Label: "Listen",
		Value: p.EffectiveListenDisplay(),
		Type:  PropInput,
	})

	// 6. ML-DSA-65 (Vision / Reality)
	if presetSupportsReality(p.Mode) {
		pqVal := "OFF"
		if p.HasMLDSA65() {
			pqVal = "ON"
		}
		props = append(props, ServiceProperty{
			Key:     "MLDSA65",
			Label:   "ML-DSA-65",
			Value:   pqVal,
			Type:    PropBool,
			BoolVal: p.HasMLDSA65(),
		})
	}

	return props
}

func presetPropsHaveBool(props []ServiceProperty) bool {
	for _, p := range props {
		if p.Type == PropBool {
			return true
		}
	}
	return false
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

// validatePresetSkinChoice checks Step 1 of the two-step Skin flow before prompting
// for the paired Skin Domain.
func validatePresetSkinChoice(cfg *config.UserConfig, idx int, skin string) error {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return fmt.Errorf("no staging configuration loaded")
	}
	if buildinfo.IsSlim {
		return fmt.Errorf("Web skin is disabled in Slim build")
	}
	p := cfg.Presets[idx]
	if !presetSupportsSkin(p.Mode) {
		return fmt.Errorf("mode %s does not support Web skin", p.Mode)
	}
	if !config.IsValidSkin(skin) {
		return fmt.Errorf("unknown skin %q", skin)
	}
	if p.HasMLDSA65() {
		return fmt.Errorf("disable ML-DSA-65 before enabling Skin")
	}
	return nil
}

func defaultPresetSkinDomain(p config.ModeInfo) string {
	if p.SkinDomain != "" {
		return p.SkinDomain
	}
	if p.SNI != "" {
		return p.SNI
	}
	if p.Mode == config.ModeHysteria2 {
		return "www.bing.com"
	}
	return ""
}

func applyPresetSkinOff(cfg *config.UserConfig, idx int) error {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return fmt.Errorf("no staging configuration loaded")
	}
	p := &cfg.Presets[idx]
	p.Skin = ""
	p.SkinDomain = ""
	if (strings.HasPrefix(p.Dest, "127.0.0.1:") || strings.HasPrefix(p.Dest, "localhost:")) && p.SNI != "" {
		p.Dest = net.JoinHostPort(p.SNI, "443")
	}
	if p.Mode == config.ModeHysteria2 && p.SNI != "" {
		_ = cfg.UpdateHysteria2Credentials(p, p.SNI)
	}
	return nil
}

// validateAndApplyPresetSkin completes Step 2 of the two-step Skin flow and
// atomically binds template + domain + local fallback destination.
func validateAndApplyPresetSkin(cfg *config.UserConfig, idx int, skin string, rawDomain string) error {
	if err := validatePresetSkinChoice(cfg, idx, skin); err != nil {
		return err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDomain)), ".")
	if domain == "" {
		return fmt.Errorf("skin domain cannot be empty")
	}
	p := &cfg.Presets[idx]
	if p.Mode != config.ModeHysteria2 && cfg.FindCert(domain) == nil {
		return fmt.Errorf("no cert for %s (run 'xray-proxya cert add %s')", domain, domain)
	}
	skinPort := cfg.EnsureSkinPort()
	p.Skin = skin
	p.SkinDomain = domain
	p.SNI = domain
	p.Dest = fmt.Sprintf("127.0.0.1:%d", skinPort)
	if p.Mode == config.ModeHysteria2 {
		if err := cfg.UpdateHysteria2Credentials(p, domain); err != nil {
			return fmt.Errorf("credential update failed: %v", err)
		}
	}
	return nil
}

func startPresetSNIProbe(cfg *config.UserConfig, idx int, seq int, raw string) (string, tea.Cmd, error) {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return "", nil, fmt.Errorf("no staging configuration loaded")
	}
	p := cfg.Presets[idx]
	if !presetSupportsSNI(p.Mode) {
		return "", nil, fmt.Errorf("mode %s does not support SNI", p.Mode)
	}
	if p.Skin != "" {
		return "", nil, fmt.Errorf("disable Skin before changing SNI")
	}
	normHost, _, normDest, err := config.NormalizeRealityTarget(raw)
	if err != nil {
		return "", nil, err
	}
	risky, riskNote := config.InspectRealityDomainRisk(normHost)
	needPQ := presetSupportsReality(p.Mode) && p.HasMLDSA65()

	label := fmt.Sprintf("Validating SNI %s...", normDest)
	cmd := func() tea.Msg {
		var rtt time.Duration
		var probeErr error
		if needPQ {
			rtt, probeErr = validateRealityTargetForMLDSA65Fn(normDest, presetProbeTimeout)
		} else {
			rtt, probeErr = validateRealityTargetFn(normDest, presetProbeTimeout)
		}
		return presetProbeResultMsg{
			seq:      seq,
			slotIdx:  idx,
			kind:     presetProbeSNI,
			sni:      normHost,
			dest:     normDest,
			risky:    risky,
			riskNote: riskNote,
			rtt:      rtt,
			err:      probeErr,
		}
	}
	return label, cmd, nil
}

func startPresetDestProbe(cfg *config.UserConfig, idx int, seq int, raw string) (string, tea.Cmd, error) {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return "", nil, fmt.Errorf("no staging configuration loaded")
	}
	p := cfg.Presets[idx]
	if !presetSupportsSNI(p.Mode) {
		return "", nil, fmt.Errorf("mode %s does not support Dest", p.Mode)
	}
	if p.Skin != "" {
		return "", nil, fmt.Errorf("disable Skin before changing Dest")
	}
	if p.SNI == "" {
		return "", nil, fmt.Errorf("set SNI before configuring Dest")
	}
	destHost, _, normDest, err := config.NormalizeRealityTarget(raw)
	if err != nil {
		return "", nil, err
	}
	if destHost != p.SNI {
		return "", nil, fmt.Errorf("dest host (%s) must match SNI (%s)", destHost, p.SNI)
	}
	risky, riskNote := config.InspectRealityDomainRisk(destHost)
	needPQ := presetSupportsReality(p.Mode) && p.HasMLDSA65()

	label := fmt.Sprintf("Validating Dest %s...", normDest)
	cmd := func() tea.Msg {
		var rtt time.Duration
		var probeErr error
		if needPQ {
			rtt, probeErr = validateRealityTargetForMLDSA65Fn(normDest, presetProbeTimeout)
		} else {
			rtt, probeErr = validateRealityTargetFn(normDest, presetProbeTimeout)
		}
		return presetProbeResultMsg{
			seq:      seq,
			slotIdx:  idx,
			kind:     presetProbeDest,
			sni:      p.SNI,
			dest:     normDest,
			risky:    risky,
			riskNote: riskNote,
			rtt:      rtt,
			err:      probeErr,
		}
	}
	return label, cmd, nil
}

func disablePresetMLDSA65(cfg *config.UserConfig, idx int) error {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return fmt.Errorf("no staging configuration loaded")
	}
	p := &cfg.Presets[idx]
	if !presetSupportsReality(p.Mode) {
		return fmt.Errorf("mode %s does not support ML-DSA-65", p.Mode)
	}
	p.Settings.MLDSA65Seed = ""
	p.Settings.MLDSA65Verify = ""
	return nil
}

func startPresetMLDSA65Enable(cfg *config.UserConfig, idx int, seq int) (string, tea.Cmd, error) {
	if cfg == nil || idx < 0 || idx >= len(cfg.Presets) {
		return "", nil, fmt.Errorf("no staging configuration loaded")
	}
	p := cfg.Presets[idx]
	if !presetSupportsReality(p.Mode) {
		return "", nil, fmt.Errorf("mode %s does not support ML-DSA-65", p.Mode)
	}
	if p.Skin != "" {
		return "", nil, fmt.Errorf("disable Skin before enabling ML-DSA-65")
	}
	target := p.Dest
	if target == "" && p.SNI != "" {
		target = net.JoinHostPort(p.SNI, "443")
	}
	if target == "" {
		return "", nil, fmt.Errorf("set SNI before enabling ML-DSA-65")
	}

	label := fmt.Sprintf("Validating ML-DSA-65 target %s...", target)
	cmd := func() tea.Msg {
		rtt, probeErr := validateRealityTargetForMLDSA65Fn(target, presetProbeTimeout)
		if probeErr != nil {
			return presetProbeResultMsg{
				seq:     seq,
				slotIdx: idx,
				kind:    presetProbeMLDSA65,
				dest:    target,
				err:     probeErr,
			}
		}
		seed, verify, keyErr := generateMLDSA65Fn()
		if keyErr != nil {
			return presetProbeResultMsg{
				seq:     seq,
				slotIdx: idx,
				kind:    presetProbeMLDSA65,
				dest:    target,
				err:     fmt.Errorf("keygen failed: %v", keyErr),
			}
		}
		return presetProbeResultMsg{
			seq:     seq,
			slotIdx: idx,
			kind:    presetProbeMLDSA65,
			dest:    target,
			rtt:     rtt,
			seed:    seed,
			verify:  verify,
		}
	}
	return label, cmd, nil
}

func applyPresetProbeResult(cfg *config.UserConfig, res presetProbeResultMsg) (string, error) {
	if cfg == nil || res.slotIdx < 0 || res.slotIdx >= len(cfg.Presets) {
		return "", fmt.Errorf("preset not found")
	}
	if res.err != nil {
		return "", res.err
	}
	p := &cfg.Presets[res.slotIdx]
	rttMs := float64(res.rtt.Microseconds()) / 1000.0

	switch res.kind {
	case presetProbeSNI:
		p.SNI = res.sni
		p.Dest = res.dest
		if p.Mode == config.ModeHysteria2 {
			if err := cfg.UpdateHysteria2Credentials(p, p.SNI); err != nil {
				return "", fmt.Errorf("credential update failed: %v", err)
			}
		}
		if res.risky {
			return fmt.Sprintf("SNI → %s (%.1fms · risky domain)", res.sni, rttMs), nil
		}
		return fmt.Sprintf("SNI → %s (%.1fms)", res.sni, rttMs), nil

	case presetProbeDest:
		p.Dest = res.dest
		if res.risky {
			return fmt.Sprintf("Dest → %s (%.1fms · risky domain)", res.dest, rttMs), nil
		}
		return fmt.Sprintf("Dest → %s (%.1fms)", res.dest, rttMs), nil

	case presetProbeMLDSA65:
		if p.Skin != "" {
			return "", fmt.Errorf("disable Skin before enabling ML-DSA-65")
		}
		p.Settings.MLDSA65Seed = res.seed
		p.Settings.MLDSA65Verify = res.verify
		return fmt.Sprintf("ML-DSA-65 → ON (%.1fms)", rttMs), nil
	}

	return "", nil
}

func (m Model) togglePresetMLDSA65() (tea.Model, tea.Cmd) {
	if m.staging == nil || m.presetConfigIdx < 0 || m.presetConfigIdx >= len(m.staging.Presets) {
		return m, nil
	}
	p := m.staging.Presets[m.presetConfigIdx]
	if p.HasMLDSA65() {
		if err := disablePresetMLDSA65(m.staging, m.presetConfigIdx); err != nil {
			m.presetValidationError = err.Error()
			return m, nil
		}
		_ = m.staging.SaveEx(true)
		m.presetValidationError = ""
		m.presetProps = loadPresetProperties(m.staging, m.presetConfigIdx)
		return m, m.setNotice("ML-DSA-65 → OFF")
	}

	m.presetProbeSeq++
	label, cmd, err := startPresetMLDSA65Enable(m.staging, m.presetConfigIdx, m.presetProbeSeq)
	if err != nil {
		m.presetValidationError = err.Error()
		return m, nil
	}
	m.presetProbing = true
	m.presetProbeLabel = label
	m.presetValidationError = ""
	return m, cmd
}
