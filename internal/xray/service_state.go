package xray

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"xray-proxya/internal/config"
)

const serviceUnitName = "xray-proxya"

type ServiceState struct {
	IsRoot        bool
	InitSystem    string
	ControlMode   string
	UnitInstalled bool
	Active        bool
	PID           int
	Uptime        string
	LogPath       string
	ConfigPath    string
	ServiceFile   string
	Status        string
	Hint          string
	XrayPath      string
	XrayPresent   bool
	XrayVersion   string
	GeoIPPath     string
	GeoIPPresent  bool
	GeoIPFeature  string
}

func GetServiceState() ServiceState {
	state := ServiceState{
		IsRoot:     os.Geteuid() == 0,
		InitSystem: "none",
		LogPath:    "systemd journal",
		ConfigPath: config.GetConfigPath(),
		Uptime:     "-",
		Status:     "stopped",
		XrayPath:   GetXrayBinaryPath(),
		GeoIPPath:  filepath.Join(GetXrayAssetPath(), "geoip.dat"),
	}

	b := getServiceBridge()
	if b != nil && b.GetServiceInfo != nil {
		info := b.GetServiceInfo()
		state.InitSystem = info.InitType
		state.UnitInstalled = info.Installed
		state.ServiceFile = info.UnitPath
		state.Active = info.Active
		state.PID = info.PID
		if info.Active {
			state.Status = "running"
			state.ControlMode = info.InitType
		}
		switch info.InitType {
		case "openrc":
			state.LogPath = "/var/log/xray-proxya.log"
		case "procd":
			state.LogPath = "logread (syslog)"
		case "systemd":
			state.LogPath = "systemd journal"
		}
	} else if _, err := exec.LookPath("systemctl"); err == nil {
		state.InitSystem = "systemd"
		if path := findSystemdServiceFile(serviceUnitName + ".service"); path != "" {
			state.UnitInstalled = true
			state.ServiceFile = path
			state.ControlMode = "systemd"
		}
		if active, pid := getSystemdState(serviceUnitName); active {
			state.Active = true
			state.PID = pid
			state.Status = "running"
			state.ControlMode = "systemd"
		}
	}

	if state.ControlMode == "" {
		if state.UnitInstalled {
			state.ControlMode = state.InitSystem
		} else {
			state.ControlMode = "unmanaged"
		}
	}
	state.XrayPresent, state.XrayVersion = inspectXrayBinary(state.XrayPath)
	state.GeoIPPresent, state.GeoIPFeature = inspectGeoIPDat(state.GeoIPPath)
	state.Hint = buildServiceHint(state)
	return state
}

func ReadLogTail(lines int) (string, error) {
	return JournalTail(MainServiceUnit, lines)
}

// IsServiceActive reports whether the main xray-proxya service is active/running.
func IsServiceActive() bool {
	if b := getServiceBridge(); b != nil && b.IsUnitActive != nil {
		return b.IsUnitActive(serviceUnitName)
	}
	active, _ := getSystemdState(serviceUnitName)
	return active
}

// IsUnitActive reports whether the specified service unit is active/running.
func IsUnitActive(name string) bool {
	if b := getServiceBridge(); b != nil && b.IsUnitActive != nil {
		return b.IsUnitActive(name)
	}
	active, _ := getSystemdState(name)
	return active
}

func findSystemdServiceFile(unit string) string {
	if os.Geteuid() != 0 {
		path := filepath.Join(config.GetHomeDir(), ".config", "systemd", "user", unit)
		if _, err := os.Stat(path); err == nil {
			return path
		}
		return ""
	}
	for _, path := range []string{
		filepath.Join("/etc/systemd/system", unit),
		filepath.Join("/lib/systemd/system", unit),
		filepath.Join("/usr/lib/systemd/system", unit),
	} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func getSystemdState(name string) (bool, int) {
	args := append(SystemdScopeArgs(), "is-active", name)
	cmd := exec.Command("systemctl", args...)
	if err := cmd.Run(); err != nil {
		return false, 0
	}
	showArgs := append(SystemdScopeArgs(), "show", "-p", "MainPID", "--value", name)
	out, err := exec.Command("systemctl", showArgs...).Output()
	if err != nil {
		return true, 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return true, pid
}

func buildServiceHint(state ServiceState) string {
	initName := state.InitSystem
	if initName == "" || initName == "none" {
		initName = "systemd"
	}
	switch {
	case state.Active && state.ControlMode != "":
		return fmt.Sprintf("Managed by %s.", state.ControlMode)
	case state.Active:
		return fmt.Sprintf("Managed by %s.", initName)
	case state.IsRoot && state.UnitInstalled:
		return fmt.Sprintf("Managed unit installed via %s, currently stopped.", initName)
	case state.IsRoot:
		return fmt.Sprintf("No managed %s unit found. Run service install first.", initName)
	default:
		return fmt.Sprintf("No user %s unit found. Run service install first.", initName)
	}
}

func tailLogContent(content string, lines int) string {
	if lines <= 0 || content == "" {
		return ""
	}
	hasTrailingNewline := strings.HasSuffix(content, "\n")
	parts := strings.Split(content, "\n")
	if hasTrailingNewline && len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return ""
	}
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	out := strings.Join(parts, "\n")
	if hasTrailingNewline {
		out += "\n"
	}
	return out
}

type xrayBinaryCacheKey struct {
	path        string
	modTimeNano int64
	size        int64
}

type xrayBinaryCacheEntry struct {
	key     xrayBinaryCacheKey
	present bool
	version string
}

var (
	xrayBinaryCacheMu sync.RWMutex
	xrayBinaryCache   = make(map[string]xrayBinaryCacheEntry)
	runXrayVersionFn  = execXrayVersion
)

func execXrayVersion(path string) ([]byte, error) {
	cmd := exec.Command(path, "version")
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+GetXrayAssetPath())
	return cmd.CombinedOutput()
}

func inspectXrayBinary(path string) (bool, string) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		xrayBinaryCacheMu.Lock()
		delete(xrayBinaryCache, path)
		xrayBinaryCacheMu.Unlock()
		return false, "missing"
	}

	key := xrayBinaryCacheKey{
		path:        path,
		modTimeNano: info.ModTime().UnixNano(),
		size:        info.Size(),
	}

	xrayBinaryCacheMu.RLock()
	if cached, ok := xrayBinaryCache[path]; ok && cached.key == key {
		xrayBinaryCacheMu.RUnlock()
		return cached.present, cached.version
	}
	xrayBinaryCacheMu.RUnlock()

	xrayBinaryCacheMu.Lock()
	defer xrayBinaryCacheMu.Unlock()

	if cached, ok := xrayBinaryCache[path]; ok && cached.key == key {
		return cached.present, cached.version
	}

	present, version := probeXrayBinaryVersion(path)
	xrayBinaryCache[path] = xrayBinaryCacheEntry{
		key:     key,
		present: present,
		version: version,
	}
	return present, version
}

func probeXrayBinaryVersion(path string) (bool, string) {
	out, err := runXrayVersionFn(path)
	if err != nil {
		trimmed := strings.TrimSpace(string(out))
		if trimmed == "" {
			trimmed = err.Error()
		}
		return true, trimmed
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return true, "present"
	}
	return true, strings.TrimSpace(lines[0])
}

func inspectGeoIPDat(path string) (bool, string) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false, "missing"
	}
	f, err := os.Open(path)
	if err != nil {
		return true, "present but unreadable"
	}
	defer f.Close()

	head := make([]byte, 12)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.ErrUnexpectedEOF {
		return true, fmt.Sprintf("present, size=%d, read error", info.Size())
	}
	head = head[:n]
	return true, fmt.Sprintf("size=%d, head=%s", info.Size(), hex.EncodeToString(head))
}
