package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"
)

const systemctlShowProperties = "Id,LoadState,ActiveState,SubState,UnitFileState,MainPID"

// SystemdProvider implements Provider for systemd init and service manager.
type SystemdProvider struct {
	lookPath     func(string) (string, error)
	runSystemctl func(args ...string) ([]byte, error)
}

type systemctlUnitProps struct {
	id            string
	loadState     string
	activeState   string
	subState      string
	unitFileState string
	mainPID       string
}

// NewSystemdProvider creates a new SystemdProvider.
func NewSystemdProvider() *SystemdProvider {
	return &SystemdProvider{}
}

func (p *SystemdProvider) Type() InitType {
	return InitSystemd
}

func (p *SystemdProvider) Detect() bool {
	if fi, err := os.Stat("/run/systemd/system"); err == nil && fi.IsDir() {
		return true
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

func (p *SystemdProvider) UnitDirectory() string {
	if os.Geteuid() == 0 {
		return "/etc/systemd/system"
	}
	return filepath.Join(config.GetHomeDir(), ".config", "systemd", "user")
}

func (p *SystemdProvider) UnitPath(unit string) string {
	norm, err := NormalizeUnitName(unit)
	if err != nil {
		norm = unit
	}
	return filepath.Join(p.UnitDirectory(), norm)
}

func (p *SystemdProvider) Install(cfg *config.UserConfig) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemd is required for service installation: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := DirectRootServiceError(); err != nil {
			return err
		}
	}
	if cfg == nil {
		var err error
		cfg, err = config.LoadConfig()
		if err != nil {
			return fmt.Errorf("load configuration: %w", err)
		}
	}
	system := os.Geteuid() == 0
	if system {
		if err := DirectRootServiceError(); err != nil {
			return err
		}
	} else if cfg.Role == config.RoleGateway {
		return fmt.Errorf("gateway role requires a direct-root system service; user services are non-privileged")
	}

	binPath := xray.GetXrayProxyaPath()
	var err error
	if system {
		if binPath, err = ValidateRootManagerBinary(); err != nil {
			return err
		}
	} else if binPath, err = filepath.Abs(binPath); err != nil {
		return fmt.Errorf("resolve manager binary: %w", err)
	}

	workDir := filepath.Join(config.GetHomeDir(), ".local", "share", "xray-proxya")
	assetDir := filepath.Join(workDir, "bin")
	configDir := config.GetConfigDir()
	if err := os.MkdirAll(assetDir, 0700); err != nil {
		return fmt.Errorf("create asset directory: %w", err)
	}

	var pathdContent string
	if shouldInstallSystemdPathdUnit(cfg, system) {
		_, _ = EnsurePathdSymlink()
		if _, err := ValidateRootOwnedExecutable(PathdBinaryPath()); err != nil {
			return fmt.Errorf("pathd binary is unavailable: %w", err)
		}
		if cfg.Path.Token != "" {
			if err := WritePathdConfig(cfg); err != nil {
				return fmt.Errorf("write pathd configuration: %w", err)
			}
		}
		pathdContent = BuildPathdServiceContent(PathdBinaryPath(), PathdConfigPath())
	}

	if err := os.MkdirAll(p.UnitDirectory(), 0700); err != nil {
		return fmt.Errorf("create systemd unit directory: %w", err)
	}

	privateDevices := cfg.Role != config.RoleGateway
	mainContent := BuildSystemdServiceContent(binPath, workDir, assetDir, configDir, MainUnitCapabilities(cfg), system, privateDevices)
	if err := os.WriteFile(p.UnitPath(MainUnit), []byte(mainContent), 0644); err != nil {
		return fmt.Errorf("write %s: %w", MainUnit, err)
	}

	subContent := BuildSubServiceContent(binPath, workDir, configDir, assetDir, system)
	if err := os.WriteFile(p.UnitPath(SubUnit), []byte(subContent), 0644); err != nil {
		return fmt.Errorf("write %s: %w", SubUnit, err)
	}

	if system {
		restoreContent := BuildGatewayRestoreServiceContent(binPath)
		if err := os.WriteFile(p.UnitPath(GatewayRestoreUnit), []byte(restoreContent), 0644); err != nil {
			return fmt.Errorf("write %s: %w", GatewayRestoreUnit, err)
		}
		_ = xray.ManageSystemdUnit("enable", GatewayRestoreUnit)
		_ = configureNetworkManagerUnmanaged()
	}

	// Clean up obsolete legacy ipv6-rotate service unit if present
	_ = os.Remove(p.UnitPath("xray-proxya-ipv6-rotate.service"))

	if pathdContent != "" {
		if err := os.WriteFile(p.UnitPath(PathdUnit), []byte(pathdContent), 0644); err != nil {
			return fmt.Errorf("write %s: %w", PathdUnit, err)
		}
	} else if system {
		_ = removeStalePathdUnitIfSafe(
			p.UnitPath(PathdUnit),
			func() bool { return p.IsActive(PathdUnit) },
			func() error { return xray.ManageSystemdUnit("disable", PathdUnit) },
		)
	}

	return xray.ReloadSystemdDaemon()
}

func shouldInstallSystemdPathdUnit(cfg *config.UserConfig, system bool) bool {
	return system && cfg != nil && cfg.Role == config.RoleServer
}

func removeStalePathdUnitIfSafe(unitPath string, isActive func() bool, disable func() error) error {
	if _, err := os.Stat(unitPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if isActive != nil && isActive() {
		return nil
	}
	if disable != nil {
		_ = disable()
	}
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (p *SystemdProvider) Uninstall() error {
	if os.Geteuid() == 0 {
		if err := DirectRootServiceError(); err != nil {
			return err
		}
	}
	active, err := ActiveManagedUnits()
	if err != nil {
		return err
	}
	if len(active) > 0 {
		return fmt.Errorf("stop all managed services before uninstalling: %s", strings.Join(active, ", "))
	}
	managedUnits := []string{MainUnit, PathdUnit, SubUnit, SubTemplateUnit, GatewayRestoreUnit, "xray-proxya-ipv6-rotate.service"}
	for _, unit := range managedUnits {
		if _, err := os.Stat(p.UnitPath(unit)); err == nil {
			_ = xray.ManageSystemdUnit("disable", unit)
		}
	}
	for _, unit := range managedUnits {
		if err := os.Remove(p.UnitPath(unit)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", unit, err)
		}
	}
	removeNetworkManagerUnmanaged()
	return xray.ReloadSystemdDaemon()
}

func (p *SystemdProvider) Start(unit string) error {
	return p.action("start", unit, false)
}

func (p *SystemdProvider) Stop(unit string) error {
	return p.action("stop", unit, false)
}

func (p *SystemdProvider) Restart(unit string) error {
	return p.action("restart", unit, false)
}

func (p *SystemdProvider) Enable(unit string, now bool) error {
	return p.action("enable", unit, now)
}

func (p *SystemdProvider) Disable(unit string, now bool) error {
	return p.action("disable", unit, now)
}

func (p *SystemdProvider) action(action, unit string, now bool) error {
	norm, err := NormalizeUnitName(unit)
	if err != nil {
		return err
	}
	return runSystemctlAction(action, norm, now)
}

func (p *SystemdProvider) GetStatus(unit string) (Status, error) {
	norm, err := NormalizeUnitName(unit)
	if err != nil {
		return Status{}, err
	}
	statuses, err := p.getStatuses([]string{norm})
	if err != nil {
		return Status{}, err
	}
	return statuses[0], nil
}

func (p *SystemdProvider) newBaseStatus(norm string) Status {
	st := Status{
		UnitName:    norm,
		DisplayName: UnitDisplayName(norm),
		State:       "Stopped",
	}
	switch norm {
	case MainUnit:
		st.Description = "Main Xray-Core proxy service"
	case GatewayRestoreUnit:
		st.Description = "Gateway runtime state restore"
	case PathdUnit:
		st.Description = "PathLink ICMP latency & health daemon"
	case SubUnit:
		st.Description = "Subscription server"
	default:
		st.Description = "Managed systemd service"
	}
	st.UnitPath = p.findUnitFile(norm)
	st.Installed = st.UnitPath != ""
	return st
}

func (p *SystemdProvider) hasSystemctl() bool {
	look := exec.LookPath
	if p != nil && p.lookPath != nil {
		look = p.lookPath
	}
	_, err := look("systemctl")
	return err == nil
}

func (p *SystemdProvider) systemctlShow(units ...string) ([]byte, error) {
	scope := xray.SystemdScopeArgs()
	args := make([]string, 0, len(scope)+2+len(units))
	args = append(args, scope...)
	args = append(args, "show", "--property="+systemctlShowProperties)
	args = append(args, units...)
	if p != nil && p.runSystemctl != nil {
		return p.runSystemctl(args...)
	}
	return exec.Command("systemctl", args...).Output()
}

func parseSystemctlShowBlocks(output string) []systemctlUnitProps {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var blocks []systemctlUnitProps
	var current systemctlUnitProps
	hasCurrent := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if hasCurrent {
				blocks = append(blocks, current)
				current = systemctlUnitProps{}
				hasCurrent = false
			}
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		hasCurrent = true
		switch key {
		case "Id":
			current.id = val
		case "LoadState":
			current.loadState = val
		case "ActiveState":
			current.activeState = val
		case "SubState":
			current.subState = val
		case "UnitFileState":
			current.unitFileState = val
		case "MainPID":
			current.mainPID = val
		}
	}
	if hasCurrent {
		blocks = append(blocks, current)
	}
	return blocks
}

func applySystemctlShowProps(st *Status, props systemctlUnitProps) {
	active := props.activeState == "active" || props.activeState == "reloading"
	if active {
		st.Active = true
		st.State = "Running"
		if pid, err := strconv.Atoi(strings.TrimSpace(props.mainPID)); err == nil && pid > 0 {
			st.PID = pid
		}
	} else {
		st.Active = false
		st.PID = 0
		if props.loadState == "not-found" {
			st.State = "Not Installed"
			st.Installed = false
		} else if props.activeState == "failed" {
			st.State = "Failed"
		} else {
			st.State = "Stopped"
		}
	}
	st.Enabled = props.unitFileState == "enabled" || props.unitFileState == "enabled-runtime"
}

func (p *SystemdProvider) getStatuses(units []string) ([]Status, error) {
	if len(units) == 0 {
		return []Status{}, nil
	}

	norms := make([]string, len(units))
	statuses := make([]Status, len(units))
	for i, unit := range units {
		norm, err := NormalizeUnitName(unit)
		if err != nil {
			return nil, err
		}
		norms[i] = norm
		statuses[i] = p.newBaseStatus(norm)
	}

	if !p.hasSystemctl() {
		for i := range statuses {
			statuses[i].State = "Unavailable (systemctl missing)"
		}
		return statuses, nil
	}

	out, err := p.systemctlShow(norms...)
	blocks := parseSystemctlShowBlocks(string(out))
	if err != nil && len(blocks) == 0 {
		return statuses, nil
	}

	byID := make(map[string]systemctlUnitProps, len(blocks))
	for _, b := range blocks {
		if b.id != "" {
			byID[b.id] = b
		}
	}

	for i, norm := range norms {
		if props, ok := byID[norm]; ok {
			applySystemctlShowProps(&statuses[i], props)
			continue
		}
		if i < len(blocks) && blocks[i].id == "" {
			applySystemctlShowProps(&statuses[i], blocks[i])
			continue
		}
		if err != nil && len(norms) > 1 {
			if single, singleErr := p.GetStatus(norm); singleErr == nil {
				statuses[i] = single
			}
		}
	}

	return statuses, nil
}

func (p *SystemdProvider) findUnitFile(unit string) string {
	if os.Geteuid() != 0 {
		path := filepath.Join(p.UnitDirectory(), unit)
		if _, err := os.Stat(path); err == nil {
			return path
		}
		return ""
	}
	for _, dir := range []string{"/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"} {
		path := filepath.Join(dir, unit)
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func (p *SystemdProvider) ListManaged(cfg *config.UserConfig) ([]Status, error) {
	return p.getStatuses([]string{MainUnit, PathdUnit, SubUnit})
}

func (p *SystemdProvider) IsActive(unit string) bool {
	norm, err := NormalizeUnitName(unit)
	if err != nil {
		norm = unit
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	args := append(xray.SystemdScopeArgs(), "is-active", "--quiet", norm)
	return exec.Command("systemctl", args...).Run() == nil
}

func (p *SystemdProvider) IsEnabled(unit string) bool {
	norm, err := NormalizeUnitName(unit)
	if err != nil {
		norm = unit
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	args := append(xray.SystemdScopeArgs(), "is-enabled", "--quiet", norm)
	return exec.Command("systemctl", args...).Run() == nil
}

func (p *SystemdProvider) IsInstalled(unit string) bool {
	norm, err := NormalizeUnitName(unit)
	if err != nil {
		norm = unit
	}
	return p.findUnitFile(norm) != ""
}
