package gatewayfailover

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"xray-proxya/internal/config"
)

const StateFileName = "failover.runtime.json"

// DefaultStatePath returns the runtime snapshot file path inside the active config directory.
func DefaultStatePath() string {
	return filepath.Join(config.GetConfigDir(), StateFileName)
}

// WriteSnapshot atomically writes a runtime Snapshot JSON file with 0600 permissions.
func WriteSnapshot(path string, snap Snapshot) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".failover.runtime-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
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
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

// ReadSnapshot reads and unmarshals the runtime failover snapshot file.
func ReadSnapshot(path string) (*Snapshot, error) {
	if path == "" {
		path = DefaultStatePath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

// ReadLiveSnapshot reads the runtime failover snapshot and verifies that its owner process is alive
// when PID > 0. If the file does not exist or belongs to a dead process, it returns (nil, false).
func ReadLiveSnapshot(path string) (*Snapshot, bool) {
	snap, err := ReadSnapshot(path)
	if err != nil || snap == nil {
		return nil, false
	}
	if snap.PID > 0 && !isProcessAlive(snap.PID) {
		return nil, false
	}
	return snap, true
}

// ClearStateFile deletes the persisted runtime snapshot file if present.
func ClearStateFile(path string) error {
	if path == "" {
		path = DefaultStatePath()
	}
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
