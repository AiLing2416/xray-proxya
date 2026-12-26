package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"
)

// InstallPlan describes the preflight status and target unit plan for `service install` / `uninstall`.
type InstallPlan struct {
	InitType       InitType
	IsRoot         bool
	UnitDir        string
	BinaryPath     string
	BinaryValid    bool
	BinaryErr      string
	Units          []string
	AnyInstalled   bool
	CoreInstalled  bool
	ActiveUnits    []string
	StagedPending  bool
	CanInstall     bool
	BlockReason    string
	LingerEligible bool
	LingerEnabled  bool
	LingerUser     string
}

// FormatScopeLabel returns a concise human-readable scope string such as "systemd · Root".
func (p InstallPlan) FormatScopeLabel() string {
	initName := string(p.InitType)
	if initName == "" {
		initName = string(InitUnknown)
	}
	scope := "User"
	if p.IsRoot {
		scope = "Root"
	}
	return fmt.Sprintf("%s · %s", initName, scope)
}

// InspectInstallPlan inspects the current host environment and active configuration without mutating disk.
func InspectInstallPlan(cfg *config.UserConfig) InstallPlan {
	p := CurrentProvider()
	initType := p.Type()
	isRoot := os.Geteuid() == 0

	plan := InstallPlan{
		InitType:      initType,
		IsRoot:        isRoot,
		UnitDir:       p.UnitDirectory(),
		StagedPending: config.StagingExists(),
		CanInstall:    true,
	}

	// Check current installation & active status of managed units.
	plan.CoreInstalled = p.IsInstalled(MainUnit)
	for _, u := range []string{MainUnit, SubUnit, PathdUnit} {
		if p.IsInstalled(u) {
			plan.AnyInstalled = true
		}
		if p.IsActive(u) {
			plan.ActiveUnits = append(plan.ActiveUnits, UnitDisplayName(u))
		}
	}

	// Non-root systemd linger inspection.
	if !isRoot && initType == InitSystemd {
		plan.LingerEligible = true
		plan.LingerUser = CurrentLingerUser()
		if enabled, err := CheckLingerStatus(plan.LingerUser); err == nil {
			plan.LingerEnabled = enabled
		}
	}

	// Build planned unit labels.
	plan.Units = []string{"Core", "Sub"}
	if isRoot {
		if cfg == nil || cfg.Role == config.RoleServer {
			plan.Units = append(plan.Units, "Pathd")
		}
		if initType == InitSystemd {
			plan.Units = append(plan.Units, "GatewayRestore")
		}
	}

	// Resolve binary path & security validation.
	rawBin := xray.GetXrayProxyaPath()
	if isRoot {
		if resolved, err := ValidateRootManagerBinary(); err != nil {
			plan.BinaryPath = rawBin
			plan.BinaryValid = false
			plan.BinaryErr = err.Error()
		} else {
			plan.BinaryPath = resolved
			plan.BinaryValid = true
		}
	} else {
		if abs, err := filepath.Abs(rawBin); err == nil {
			plan.BinaryPath = abs
			plan.BinaryValid = true
		} else {
			plan.BinaryPath = rawBin
			plan.BinaryValid = false
			plan.BinaryErr = err.Error()
		}
	}

	// Evaluate blocking preflight conditions in priority order.
	switch {
	case initType == InitUnknown:
		plan.CanInstall = false
		plan.BlockReason = "unsupported init system (systemd, openrc, or procd required)"
	case initType == InitSystemd && !hasExecutable("systemctl"):
		plan.CanInstall = false
		plan.BlockReason = "systemctl is required for systemd service installation"
	case initType == InitOpenRC && !hasExecutable("rc-service"):
		plan.CanInstall = false
		plan.BlockReason = "rc-service not found for OpenRC installation"
	case isRoot && DirectRootServiceError() != nil:
		plan.CanInstall = false
		plan.BlockReason = DirectRootServiceError().Error()
	case !isRoot && (initType == InitOpenRC || initType == InitProcd):
		plan.CanInstall = false
		plan.BlockReason = fmt.Sprintf("%s requires direct root execution; user services are not supported", initType)
	case !isRoot && cfg != nil && cfg.Role == config.RoleGateway:
		plan.CanInstall = false
		plan.BlockReason = "gateway role requires a direct-root system service; user services are non-privileged"
	case !plan.BinaryValid:
		plan.CanInstall = false
		plan.BlockReason = strings.TrimSpace(plan.BinaryErr)
	}

	return plan
}

func hasExecutable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
