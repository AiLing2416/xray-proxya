package tune

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"xray-proxya/internal/config"
)

var (
	validProfileNameRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	customProfilesPathFn = func() string {
		return filepath.Join(config.GetConfigDir(), "tune.profiles.json")
	}
)

// IsBuiltinProfile reports whether name matches one of the built-in profiles.
func IsBuiltinProfile(name string) bool {
	for _, p := range profiles {
		if p.Name == name {
			return true
		}
	}
	return false
}

// LoadCustomProfiles loads user-saved tuning profiles from disk.
// If the store file does not exist yet, it returns (nil, nil).
func LoadCustomProfiles() ([]Profile, error) {
	data, err := os.ReadFile(customProfilesPathFn())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	var list []Profile
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	for i := range list {
		list[i].Custom = true
	}
	return list, nil
}

// SaveCustomProfile validates and persists a custom tuning profile atomically (0600).
// Overwriting built-in profiles is forbidden.
func SaveCustomProfile(p Profile) error {
	if !validProfileNameRe.MatchString(p.Name) {
		return fmt.Errorf("invalid profile name %q: must match [a-zA-Z0-9._-]+", p.Name)
	}
	if IsBuiltinProfile(p.Name) {
		return fmt.Errorf("cannot overwrite built-in profile %q", p.Name)
	}
	if len(p.Settings) == 0 {
		return errors.New("profile must contain at least one setting")
	}

	p.Custom = true

	existing, err := LoadCustomProfiles()
	if err != nil {
		return err
	}

	replaced := false
	for i := range existing {
		if existing[i].Name == p.Name {
			existing[i] = p
			replaced = true
			break
		}
	}
	if !replaced {
		existing = append(existing, p)
	}

	return writeCustomProfilesAtomic(existing)
}

// DeleteCustomProfile removes a custom profile by name.
func DeleteCustomProfile(name string) error {
	if IsBuiltinProfile(name) {
		return fmt.Errorf("cannot delete built-in profile %q", name)
	}
	existing, err := LoadCustomProfiles()
	if err != nil {
		return err
	}

	filtered := make([]Profile, 0, len(existing))
	found := false
	for _, p := range existing {
		if p.Name == name {
			found = true
			continue
		}
		filtered = append(filtered, p)
	}
	if !found {
		return fmt.Errorf("custom profile %q not found", name)
	}

	return writeCustomProfilesAtomic(filtered)
}

func writeCustomProfilesAtomic(list []Profile) error {
	path := customProfilesPathFn()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".tune.profiles.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
