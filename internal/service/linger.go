package service

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// CurrentLingerUser resolves the current username for systemd user lingering checks.
func CurrentLingerUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	if name := os.Getenv("LOGNAME"); name != "" {
		return name
	}
	return "unknown"
}

// ParseLingerOutput parses `loginctl show-user -p Linger` output.
func ParseLingerOutput(output string) (enabled bool, ok bool) {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "Linger=yes" {
			return true, true
		}
		if trimmed == "Linger=no" {
			return false, true
		}
	}
	return false, false
}

// CheckLingerStatus reports whether systemd user session lingering is enabled for username.
func CheckLingerStatus(username string) (bool, error) {
	if loginctl, err := exec.LookPath("loginctl"); err == nil {
		out, err := exec.Command(loginctl, "show-user", username, "-p", "Linger").CombinedOutput()
		if err == nil {
			if enabled, ok := ParseLingerOutput(string(out)); ok {
				return enabled, nil
			}
		}
	}
	// Fallback to checking /var/lib/systemd/linger/<username>
	if _, err := os.Stat(filepath.Join("/var/lib/systemd/linger", username)); err == nil {
		return true, nil
	}
	return false, nil
}

// SetLinger enables or disables systemd user session lingering for username.
func SetLinger(username string, enable bool) error {
	loginctl, err := exec.LookPath("loginctl")
	if err != nil {
		return fmt.Errorf("loginctl is required for managing user lingering: %w", err)
	}
	action := "enable-linger"
	if !enable {
		action = "disable-linger"
	}
	out, err := exec.Command(loginctl, action, username).CombinedOutput()
	if err != nil {
		// Fallback without explicit username arg (loginctl enable-linger defaults to current user)
		if _, err2 := exec.Command(loginctl, action).CombinedOutput(); err2 == nil {
			return nil
		}
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" {
			return fmt.Errorf("failed to %s for %s: %s (try 'sudo loginctl %s %s')", action, username, trimmed, action, username)
		}
		return fmt.Errorf("failed to %s for %s: %w (try 'sudo loginctl %s %s')", action, username, err, action, username)
	}
	return nil
}

// ShouldPromptLinger reports whether the current environment is a non-root systemd user
// whose session lingering is disabled (so user services would terminate on logout).
func ShouldPromptLinger() (needed bool, username string) {
	if os.Geteuid() == 0 || CurrentProvider().Type() != InitSystemd {
		return false, ""
	}
	username = CurrentLingerUser()
	enabled, err := CheckLingerStatus(username)
	if err != nil || enabled {
		return false, username
	}
	return true, username
}
