package presets

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"xray-proxya/internal/config"
)

func TestRegenerateMarkedModesPreservesRealitySNIAndDest(t *testing.T) {
	origSNIVision := "vision.example.com"
	origDestVision := "vision.example.com:443"
	origSNIReality := "reality.example.org"
	origDestReality := "reality.example.org:8443"

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:      config.ModeVLESSVision,
				Enabled:   true,
				SNI:       origSNIVision,
				Dest:      origDestVision,
				RegenFlag: true,
				Settings: config.Settings{
					PrivateKey: "old-priv",
					PublicKey:  "old-pub",
					ShortID:    "old-id",
				},
			},
			{
				Mode:      config.ModeVLESSReality,
				Enabled:   true,
				SNI:       origSNIReality,
				Dest:      origDestReality,
				Path:      "/old-path",
				RegenFlag: true,
				Settings: config.Settings{
					PrivateKey: "old-priv2",
					PublicKey:  "old-pub2",
					ShortID:    "old-id2",
				},
			},
		},
	}

	if err := RegenerateMarkedModes(cfg); err != nil {
		t.Fatalf("RegenerateMarkedModes failed: %v", err)
	}

	// Vision checks
	v := cfg.Presets[0]
	if v.RegenFlag {
		t.Errorf("Vision RegenFlag was not cleared")
	}
	if v.SNI != origSNIVision {
		t.Errorf("Vision SNI = %q, want %q", v.SNI, origSNIVision)
	}
	if v.Dest != origDestVision {
		t.Errorf("Vision Dest = %q, want %q", v.Dest, origDestVision)
	}
	if v.Settings.PrivateKey == "old-priv" || v.Settings.PrivateKey == "" {
		t.Errorf("Vision PrivateKey was not regenerated")
	}
	if v.Settings.ShortID == "old-id" || v.Settings.ShortID == "" {
		t.Errorf("Vision ShortID was not regenerated")
	}
	if !config.IsAllowedRealityFingerprint(v.Fingerprint) {
		t.Errorf("Vision Fingerprint %q not in allowlist", v.Fingerprint)
	}

	// Reality checks
	r := cfg.Presets[1]
	if r.RegenFlag {
		t.Errorf("Reality RegenFlag was not cleared")
	}
	if r.SNI != origSNIReality {
		t.Errorf("Reality SNI = %q, want %q", r.SNI, origSNIReality)
	}
	if r.Dest != origDestReality {
		t.Errorf("Reality Dest = %q, want %q", r.Dest, origDestReality)
	}
	if r.Path == "/old-path" || r.Path == "" {
		t.Errorf("Reality Path was not regenerated")
	}
	if r.Settings.PrivateKey == "old-priv2" || r.Settings.PrivateKey == "" {
		t.Errorf("Reality PrivateKey was not regenerated")
	}
	if !config.IsAllowedRealityFingerprint(r.Fingerprint) {
		t.Errorf("Reality Fingerprint %q not in allowlist", r.Fingerprint)
	}
}

func TestRegenerateMarkedModesHysteria2(t *testing.T) {
	origSNI := "hy2.example.com"
	origDest := "hy2.example.com:443"

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:      config.ModeHysteria2,
				Enabled:   true,
				SNI:       origSNI,
				Dest:      origDest,
				RegenFlag: true,
				Settings: config.Settings{
					CertPEM:    "old-cert",
					PrivateKey: "old-priv",
					PublicKey:  "old-pub",
					Password:   "old-pass",
				},
			},
		},
	}

	if err := RegenerateMarkedModes(cfg); err != nil {
		t.Fatalf("RegenerateMarkedModes failed: %v", err)
	}

	h := cfg.Presets[0]
	if h.RegenFlag {
		t.Errorf("RegenFlag was not cleared")
	}
	if h.SNI != origSNI {
		t.Errorf("SNI = %q, want %q", h.SNI, origSNI)
	}
	if h.Dest != origDest {
		t.Errorf("Dest = %q, want %q", h.Dest, origDest)
	}
	if h.Settings.Password == "old-pass" || len(h.Settings.Password) != 32 {
		t.Errorf("Password was not rotated properly: %q", h.Settings.Password)
	}
	if h.Settings.CertPEM == "old-cert" || h.Settings.CertPEM == "" {
		t.Errorf("CertPEM was not rotated")
	}
	if h.Settings.PrivateKey == "old-priv" || h.Settings.PrivateKey == "" {
		t.Errorf("PrivateKey was not rotated")
	}
	if h.Settings.PublicKey == "old-pub" || len(h.Settings.PublicKey) != 64 {
		t.Errorf("PublicKey was not rotated properly: %q", h.Settings.PublicKey)
	}

	// Verify PublicKey matches the SHA-256 fingerprint of CertPEM DER bytes
	block, _ := pem.Decode([]byte(h.Settings.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("invalid CertPEM block: %v", block)
	}
	sum := sha256.Sum256(block.Bytes)
	expectedHex := hex.EncodeToString(sum[:])
	if h.Settings.PublicKey != expectedHex {
		t.Errorf("PublicKey = %q, want %q", h.Settings.PublicKey, expectedHex)
	}
}

func TestRegenerateMarkedModesHysteria2EmptySNIDefaultsToBing(t *testing.T) {
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:      config.ModeHysteria2,
				Enabled:   true,
				SNI:       "",
				Dest:      "127.0.0.1:443",
				RegenFlag: true,
			},
		},
	}

	if err := RegenerateMarkedModes(cfg); err != nil {
		t.Fatalf("RegenerateMarkedModes failed: %v", err)
	}

	h := cfg.Presets[0]
	if h.RegenFlag {
		t.Errorf("RegenFlag was not cleared")
	}
	if h.Settings.CertPEM == "" || h.Settings.PrivateKey == "" || len(h.Settings.PublicKey) != 64 {
		t.Fatalf("Credentials were not generated: %+v", h.Settings)
	}
}

func TestRegenerateMarkedModesHysteria2WithManagedCert(t *testing.T) {
	tempDir := t.TempDir()
	certFile := filepath.Join(tempDir, "cert.pem")
	keyFile := filepath.Join(tempDir, "key.pem")
	if err := os.WriteFile(certFile, []byte("disk-cert-pem"), 0600); err != nil {
		t.Fatalf("failed to write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, []byte("disk-key-pem"), 0600); err != nil {
		t.Fatalf("failed to write key: %v", err)
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Certs: []config.ManagedCert{
			{Domain: "managed.example.com", CertPath: certFile, KeyPath: keyFile},
		},
		Presets: []config.ModeInfo{
			{
				Mode:       config.ModeHysteria2,
				Enabled:    true,
				SNI:        "managed.example.com",
				Skin:       "seafile",
				SkinDomain: "managed.example.com",
				Dest:       "127.0.0.1:9443",
				RegenFlag:  true,
				Settings: config.Settings{
					CertPEM:    "old-cert",
					PrivateKey: "old-key",
					Password:   "old-password",
				},
			},
		},
	}

	if err := RegenerateMarkedModes(cfg); err != nil {
		t.Fatalf("RegenerateMarkedModes failed: %v", err)
	}

	h := cfg.Presets[0]
	if h.RegenFlag {
		t.Errorf("RegenFlag was not cleared")
	}
	if h.Settings.CertPEM != "disk-cert-pem" {
		t.Errorf("CertPEM = %q, want disk-cert-pem", h.Settings.CertPEM)
	}
	if h.Settings.PrivateKey != "disk-key-pem" {
		t.Errorf("PrivateKey = %q, want disk-key-pem", h.Settings.PrivateKey)
	}
	if h.Settings.PublicKey != "" {
		t.Errorf("PublicKey = %q, want empty for managed cert", h.Settings.PublicKey)
	}
	if h.Settings.Password == "old-password" || len(h.Settings.Password) != 32 {
		t.Errorf("Password was not rotated: %q", h.Settings.Password)
	}
}

func TestRegenerateMarkedModesRotatesMLDSA65WhenEnabled(t *testing.T) {
	origGen := generateMLDSA65Func
	t.Cleanup(func() { generateMLDSA65Func = origGen })

	calls := 0
	generateMLDSA65Func = func() (string, string, error) {
		calls++
		if calls == 1 {
			return "new-vision-seed", "new-vision-verify", nil
		}
		return "new-reality-seed", "new-reality-verify", nil
	}

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:      config.ModeVLESSVision,
				Enabled:   true,
				SNI:       "vision.example.com",
				Dest:      "vision.example.com:443",
				RegenFlag: true,
				Settings: config.Settings{
					PrivateKey:    "old-priv",
					PublicKey:     "old-pub",
					ShortID:       "old-id",
					MLDSA65Seed:   "old-vision-seed",
					MLDSA65Verify: "old-vision-verify",
				},
			},
			{
				Mode:      config.ModeVLESSReality,
				Enabled:   true,
				SNI:       "reality.example.com",
				Dest:      "reality.example.com:443",
				Path:      "/old",
				RegenFlag: true,
				Settings: config.Settings{
					PrivateKey: "old-priv2",
					PublicKey:  "old-pub2",
					ShortID:    "old-id2",
				},
			},
		},
	}

	if err := RegenerateMarkedModes(cfg); err != nil {
		t.Fatalf("RegenerateMarkedModes failed: %v", err)
	}

	if calls != 1 {
		t.Fatalf("expected generateMLDSA65Func called once (only for enabled preset), got %d", calls)
	}
	if cfg.Presets[0].Settings.MLDSA65Seed != "new-vision-seed" || cfg.Presets[0].Settings.MLDSA65Verify != "new-vision-verify" {
		t.Errorf("Vision ML-DSA-65 keys were not rotated: %+v", cfg.Presets[0].Settings)
	}
	if cfg.Presets[1].Settings.MLDSA65Seed != "" || cfg.Presets[1].Settings.MLDSA65Verify != "" {
		t.Errorf("Reality without ML-DSA-65 should remain empty, got: %+v", cfg.Presets[1].Settings)
	}
}
