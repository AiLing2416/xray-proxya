package service

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"
)

// UserSystemdUnitDir returns the systemd user unit directory for the current user.
func UserSystemdUnitDir() string {
	return filepath.Join(config.GetHomeDir(), ".config", "systemd", "user")
}

// UnitDirectory returns the destination directory for service units according to the active provider and effective UID.
func UnitDirectory() string {
	return CurrentProvider().UnitDirectory()
}

// ManagedUnitPath returns the expected file path for a managed unit.
func ManagedUnitPath(unit string) string {
	return CurrentProvider().UnitPath(unit)
}

// FindUnitFile looks for the unit file for the active provider.
func FindUnitFile(unit string) string {
	p := CurrentProvider()
	if sp, ok := p.(*SystemdProvider); ok {
		return sp.findUnitFile(unit)
	}
	path := p.UnitPath(unit)
	if _, err := os.Stat(path); err == nil {
		return path
	}
	return ""
}

// DirectRootServiceError validates that privileged root service commands are invoked
// from a direct root shell rather than unapproved sudo invocations.
func DirectRootServiceError() error {
	return DirectRootServiceErrorFor(os.Geteuid(), os.Getenv("SUDO_USER"), os.Getenv("SUDO_UID"), os.Getenv("SUDO_COMMAND"))
}

// DirectRootServiceErrorFor performs the root shell check for the provided parameters.
func DirectRootServiceErrorFor(euid int, sudoUser, sudoUID, sudoCommand string) error {
	return utils.RequireRootShellFor(euid, sudoUser, sudoUID, sudoCommand, "system service")
}

// ValidateRootManagerBinary ensures the root manager binary matches an allowed canonical path and permissions.
func ValidateRootManagerBinary() (string, error) {
	return validateRootManagerBinary(xray.GetXrayProxyaPath(), filepath.EvalSymlinks, ValidateRootOwnedExecutable)
}

func validateRootManagerBinary(rawPath string, evalSymlinks func(string) (string, error), validateExec func(string) (string, error)) (string, error) {
	path, err := evalSymlinks(rawPath)
	if err != nil {
		return "", fmt.Errorf("resolve manager binary: %w", err)
	}
	path = filepath.Clean(path)
	if !isAllowedRootManagerBinary(path) {
		return "", fmt.Errorf("root service binary must be %s or %s, got %s", RootManagerBinary, PackagedManagerBinary, path)
	}
	return validateExec(path)
}

func isAllowedRootManagerBinary(path string) bool {
	return path == RootManagerBinary || path == PackagedManagerBinary
}

// ValidateRootOwnedExecutable verifies that an executable and its parent directories
// are owned by root, with the executable not group- or world-writable and parent
// directories not world-writable or group-writable by a non-root group.
func ValidateRootOwnedExecutable(path string) (string, error) {
	return validateRootOwnedExecutable(path, filepath.EvalSymlinks, os.Stat)
}

func validateRootOwnedExecutable(
	path string,
	evalSymlinks func(string) (string, error),
	statFn func(string) (os.FileInfo, error),
) (string, error) {
	resolved, err := evalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve executable: %w", err)
	}
	resolved = filepath.Clean(resolved)
	if err := validateRootOwnedChain(resolved, statFn); err != nil {
		return "", err
	}
	info, err := statFn(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s must be a regular executable file", resolved)
	}
	if info.Mode().Perm()&0111 == 0 {
		return "", fmt.Errorf("%s is not executable", resolved)
	}

	cleanPath := filepath.Clean(path)
	if cleanPath != resolved {
		if err := validateRootOwnedChain(filepath.Dir(cleanPath), statFn); err != nil {
			return "", err
		}
	}

	return resolved, nil
}

func validateRootOwnedChain(start string, statFn func(string) (os.FileInfo, error)) error {
	for current := start; current != "/"; {
		info, err := statFn(current)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", current, err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s must be owned by root", current)
		}
		if err := validateRootOwnedPathMeta(current, info.Mode(), stat.Uid, stat.Gid); err != nil {
			return err
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return nil
}

func validateRootOwnedPathMeta(path string, mode os.FileMode, uid, gid uint32) error {
	if uid != 0 {
		return fmt.Errorf("%s must be owned by root", path)
	}
	perm := mode.Perm()
	if !mode.IsDir() {
		if perm&0022 != 0 {
			return fmt.Errorf("%s must not be group- or world-writable", path)
		}
		return nil
	}
	if perm&0002 != 0 {
		return fmt.Errorf("%s must not be world-writable", path)
	}
	if perm&0020 != 0 && gid != 0 {
		return fmt.Errorf("%s must not be group-writable by non-root group", path)
	}
	return nil
}
