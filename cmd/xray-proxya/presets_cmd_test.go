package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/buildinfo"
	"xray-proxya/internal/certmanager"
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"

	"github.com/spf13/pflag"
)

func TestValidateManualTargetUsesSNIAndDefaultHTTPSPort(t *testing.T) {
	originalChecker := checkTargetAvailability
	t.Cleanup(func() { checkTargetAvailability = originalChecker })

	calledTarget := ""
	checkTargetAvailability = func(target string) error {
		calledTarget = target
		return nil
	}
	if err := validateManualTarget("WWW.Intel.COM.", ""); err != nil {
		t.Fatalf("validateManualTarget() error = %v", err)
	}
	if calledTarget != "www.intel.com:443" {
		t.Fatalf("target = %q, want www.intel.com:443", calledTarget)
	}
}

func TestValidateManualTargetReturnsAvailabilityFailure(t *testing.T) {
	originalChecker := checkTargetAvailability
	t.Cleanup(func() { checkTargetAvailability = originalChecker })

	want := errors.New("unreachable")
	checkTargetAvailability = func(string) error { return want }
	if err := validateManualTarget("www.intel.com", "www.intel.com:443"); !errors.Is(err, want) {
		t.Fatalf("validateManualTarget() error = %v, want %v", err, want)
	}
}

func TestSupportsRealityAndSkin(t *testing.T) {
	if !supportsReality(config.ModeVLESSVision) {
		t.Errorf("expected ModeVLESSVision to support reality")
	}
	if !supportsReality(config.ModeVLESSReality) {
		t.Errorf("expected ModeVLESSReality to support reality")
	}
	if supportsReality(config.ModeVLESSXHTTP) {
		t.Errorf("expected ModeVLESSXHTTP not to support reality")
	}
	if supportsReality(config.ModeVMessWS) {
		t.Errorf("expected ModeVMessWS not to support reality")
	}
	if supportsReality(config.ModeShadowsocks) {
		t.Errorf("expected ModeShadowsocks not to support reality")
	}
	if supportsReality(config.ModeHysteria2) {
		t.Errorf("expected ModeHysteria2 not to support reality")
	}

	if !supportsSNI(config.ModeVLESSVision) {
		t.Errorf("expected ModeVLESSVision to support SNI")
	}
	if !supportsSNI(config.ModeVLESSReality) {
		t.Errorf("expected ModeVLESSReality to support SNI")
	}
	if !supportsSNI(config.ModeHysteria2) {
		t.Errorf("expected ModeHysteria2 to support SNI")
	}
	if supportsSNI(config.ModeVLESSXHTTP) {
		t.Errorf("expected ModeVLESSXHTTP not to support SNI")
	}

	if !supportsSkin(config.ModeVLESSVision) {
		t.Errorf("expected ModeVLESSVision to support skin")
	}
	if !supportsSkin(config.ModeVLESSReality) {
		t.Errorf("expected ModeVLESSReality to support skin")
	}
	if !supportsSkin(config.ModeHysteria2) {
		t.Errorf("expected ModeHysteria2 to support skin")
	}
	if supportsSkin(config.ModeVLESSXHTTP) {
		t.Errorf("expected ModeVLESSXHTTP not to support skin")
	}
	if supportsSkin(config.ModeVMessWS) {
		t.Errorf("expected ModeVMessWS not to support skin")
	}
	if supportsSkin(config.ModeShadowsocks) {
		t.Errorf("expected ModeShadowsocks not to support skin")
	}
}

func TestPresetsSetRiskyTargetInteractiveReject(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
		},
	}
	_ = cfg.SaveEx(true)

	origPrompt := promptConfirmFunc
	origChecker := checkTargetAvailability
	t.Cleanup(func() {
		promptConfirmFunc = origPrompt
		checkTargetAvailability = origChecker
		presetSNIManual = ""
		presetSNI = ""
		presetDest = ""
		presetSNIForce = false
	})

	promptCalls := 0
	promptConfirmFunc = func(prompt string) bool {
		promptCalls++
		return false // reject
	}
	checkTargetAvailability = func(string) error { return nil }

	presetSNIManual = "cdn.jsdelivr.net"
	presetSNIForce = false

	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	if promptCalls != 1 {
		t.Errorf("promptCalls = %d, want 1", promptCalls)
	}

	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].SNI != "pkg.go.dev" {
		t.Errorf("SNI = %q, want pkg.go.dev (unchanged)", loaded.Presets[0].SNI)
	}
}

func TestPresetsSetRiskyTargetInteractiveConfirm(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
		},
	}
	_ = cfg.SaveEx(true)

	origPrompt := promptConfirmFunc
	origChecker := checkTargetAvailability
	t.Cleanup(func() {
		promptConfirmFunc = origPrompt
		checkTargetAvailability = origChecker
		presetSNIManual = ""
		presetSNI = ""
		presetDest = ""
		presetSNIForce = false
	})

	promptCalls := 0
	promptConfirmFunc = func(prompt string) bool {
		promptCalls++
		return true // confirm
	}
	checkTargetAvailability = func(string) error { return nil }

	presetSNIManual = "cdn.jsdelivr.net"
	presetSNIForce = false

	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	if promptCalls != 1 {
		t.Errorf("promptCalls = %d, want 1", promptCalls)
	}

	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].SNI != "cdn.jsdelivr.net" {
		t.Errorf("SNI = %q, want cdn.jsdelivr.net", loaded.Presets[0].SNI)
	}
}

func TestPresetsSetRiskyTargetWithForceFlag(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
		},
	}
	_ = cfg.SaveEx(true)

	origPrompt := promptConfirmFunc
	origChecker := checkTargetAvailability
	t.Cleanup(func() {
		promptConfirmFunc = origPrompt
		checkTargetAvailability = origChecker
		presetSNIManual = ""
		presetSNI = ""
		presetDest = ""
		presetSNIForce = false
	})

	promptCalls := 0
	promptConfirmFunc = func(prompt string) bool {
		promptCalls++
		return false
	}
	checkTargetAvailability = func(string) error { return nil }

	presetSNIManual = "cdn.jsdelivr.net"
	presetSNIForce = true

	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	if promptCalls != 0 {
		t.Errorf("promptCalls = %d, want 0 when forced", promptCalls)
	}

	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].SNI != "cdn.jsdelivr.net" {
		t.Errorf("SNI = %q, want cdn.jsdelivr.net", loaded.Presets[0].SNI)
	}
}

func TestPresetsSetSkinRequiresDomainAndCert(t *testing.T) {
	if buildinfo.IsSlim {
		t.Skip("Skin configuration is disabled in slim build")
	}
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
		},
		Certs: []config.ManagedCert{
			{
				Domain:    "sea.ailing.dev",
				IssuedAt:  time.Now().Add(-10 * 24 * time.Hour),
				ExpiresAt: time.Now().Add(80 * 24 * time.Hour),
				Issuer:    "Let's Encrypt",
			},
		},
	}
	_ = cfg.SaveEx(true)

	t.Cleanup(func() {
		presetSkin = ""
		presetSkinDomain = ""
		_ = presetsSetCmd.Flags().Set("skin", "")
		_ = presetsSetCmd.Flags().Set("skin-domain", "")
		if f := presetsSetCmd.Flags().Lookup("skin"); f != nil {
			f.Changed = false
		}
		if f := presetsSetCmd.Flags().Lookup("skin-domain"); f != nil {
			f.Changed = false
		}
	})

	// 1. Setting --skin seafile without domain -> should be rejected
	if err := presetsSetCmd.ParseFlags([]string{"--skin", "seafile"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].Skin != "" {
		t.Errorf("Skin should not be set without domain")
	}

	// 2. Setting --skin seafile with uncertified domain -> should be rejected
	if err := presetsSetCmd.ParseFlags([]string{"--skin", "seafile", "--skin-domain", "uncerted.com"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].Skin != "" {
		t.Errorf("Skin should not be set with uncertified domain")
	}

	// 3. Setting --skin seafile with registered domain sea.ailing.dev -> succeeds!
	if err := presetsSetCmd.ParseFlags([]string{"--skin", "seafile", "--skin-domain", "sea.ailing.dev"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].Skin != "seafile" {
		t.Errorf("Skin = %q, want seafile", loaded.Presets[0].Skin)
	}
	if loaded.Presets[0].SkinDomain != "sea.ailing.dev" {
		t.Errorf("SkinDomain = %q, want sea.ailing.dev", loaded.Presets[0].SkinDomain)
	}
	if loaded.Presets[0].SNI != "sea.ailing.dev" {
		t.Errorf("SNI = %q, want sea.ailing.dev", loaded.Presets[0].SNI)
	}
	if loaded.SkinPort <= 0 {
		t.Errorf("SkinPort = %d, want > 0", loaded.SkinPort)
	}
	expectedDest := fmt.Sprintf("127.0.0.1:%d", loaded.SkinPort)
	if loaded.Presets[0].Dest != expectedDest {
		t.Errorf("Dest = %q, want %s", loaded.Presets[0].Dest, expectedDest)
	}

	// 3b. Setting custom --skin-port
	if err := presetsSetCmd.ParseFlags([]string{"--skin-port", "19443"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ = config.LoadConfigEx(true)
	if loaded.SkinPort != 19443 {
		t.Errorf("SkinPort = %d, want 19443", loaded.SkinPort)
	}
	if loaded.Presets[0].Dest != "127.0.0.1:19443" {
		t.Errorf("Dest = %q, want 127.0.0.1:19443", loaded.Presets[0].Dest)
	}

	// 4. Setting --skin off -> disables skin
	if err := presetsSetCmd.ParseFlags([]string{"--skin", "off"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].Skin != "" {
		t.Errorf("Skin should be cleared on --skin off")
	}
}

func TestPresetsSetMinVer(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
			{Mode: config.ModeVMessWS, Enabled: true, Port: 8080, Path: "/vmess"},
		},
	}
	_ = cfg.SaveEx(true)

	t.Cleanup(func() {
		presetMinVer = ""
		_ = presetsSetCmd.Flags().Set("min-ver", "")
	})

	// 1. Valid min-ver for VLESSVision
	if err := presetsSetCmd.ParseFlags([]string{"--min-ver", "26.3.27"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].MinClientVer != "26.3.27" {
		t.Errorf("MinClientVer = %q, want 26.3.27", loaded.Presets[0].MinClientVer)
	}

	// 2. Set min-ver to 0.0.0 (compatible mode)
	if err := presetsSetCmd.ParseFlags([]string{"--min-ver", "0.0.0"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].MinClientVer != "0.0.0" {
		t.Errorf("MinClientVer = %q, want 0.0.0", loaded.Presets[0].MinClientVer)
	}

	// 3. Invalid min-ver format - should reject and keep previous
	if err := presetsSetCmd.ParseFlags([]string{"--min-ver", "invalid.version"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})

	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].MinClientVer != "0.0.0" {
		t.Errorf("MinClientVer mutated on invalid input: got %q, want 0.0.0", loaded.Presets[0].MinClientVer)
	}

	// 4. Unsupported mode (VMessWS is slot 4)
	if err := presetsSetCmd.ParseFlags([]string{"--min-ver", "26.3.27"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	_ = presetsSetCmd.RunE(presetsSetCmd, []string{"4"})

	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[3].MinClientVer != "" {
		t.Errorf("unsupported mode got MinClientVer = %q, want empty", loaded.Presets[3].MinClientVer)
	}
}

func TestPresetsSetOnOffConflict(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSReality, Enabled: true, Port: 443},
		},
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx error: %v", err)
	}

	t.Cleanup(func() {
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		presetOn = false
		presetOff = false
	})

	presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	presetOn = false
	presetOff = false

	if err := presetsSetCmd.ParseFlags([]string{"--on", "--off"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}

	err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"})
	if err == nil || !strings.Contains(err.Error(), "Cannot specify both --on and --off") {
		t.Fatalf("expected conflict error, got %v", err)
	}
}

func TestPresetsSetHysteria2ManualSNI(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeHysteria2, Enabled: true, Port: 443, SNI: "old.example.com", Dest: "old.example.com:443"},
		},
	}
	_ = cfg.SaveEx(true)

	origPrompt := promptConfirmFunc
	origChecker := checkTargetAvailability
	t.Cleanup(func() {
		promptConfirmFunc = origPrompt
		checkTargetAvailability = origChecker
		presetSNIManual = ""
		presetSNI = ""
		presetDest = ""
		presetSNIForce = false
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		presetOn = false
		presetOff = false
	})

	presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	presetOn = false
	presetOff = false

	checkTargetAvailability = func(string) error { return nil }

	if err := presetsSetCmd.ParseFlags([]string{"--sni", "myh2.test.com"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"6"}); err != nil {
		t.Fatalf("runPresetsSet failed: %v", err)
	}

	loaded, _ := config.LoadConfigEx(true)
	h2 := loaded.Presets[5]
	if h2.SNI != "myh2.test.com" {
		t.Errorf("SNI = %q, want myh2.test.com", h2.SNI)
	}
	if h2.Dest != "myh2.test.com:443" {
		t.Errorf("Dest = %q, want myh2.test.com:443", h2.Dest)
	}
	if h2.Settings.CertPEM == "" || h2.Settings.PrivateKey == "" {
		t.Errorf("CertPEM or PrivateKey empty after updating SNI")
	}
	if len(h2.Settings.PublicKey) != 64 {
		t.Errorf("PublicKey len = %d, want 64", len(h2.Settings.PublicKey))
	}
}

func TestPresetsSetHysteria2SkinWithSelfSigned(t *testing.T) {
	if buildinfo.IsSlim {
		t.Skip("Skin configuration is disabled in slim build")
	}
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeHysteria2, Enabled: true, Port: 443, SNI: "www.bing.com", Dest: "www.bing.com:443"},
		},
	}
	_ = cfg.SaveEx(true)

	t.Cleanup(func() {
		presetSkin = ""
		presetSkinDomain = ""
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		presetOn = false
		presetOff = false
	})

	presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	presetOn = false
	presetOff = false

	// 1. Configure skin on Hysteria2 without pre-existing cert in cfg.Certs -> succeeds!
	if err := presetsSetCmd.ParseFlags([]string{"--skin", "seafile"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"6"}); err != nil {
		t.Fatalf("runPresetsSet failed: %v", err)
	}

	loaded, _ := config.LoadConfigEx(true)
	h2 := loaded.Presets[5]
	if h2.Skin != "seafile" {
		t.Errorf("Skin = %q, want seafile", h2.Skin)
	}
	if h2.SkinDomain != "www.bing.com" {
		t.Errorf("SkinDomain = %q, want www.bing.com", h2.SkinDomain)
	}
	if h2.SNI != "www.bing.com" {
		t.Errorf("SNI = %q, want www.bing.com", h2.SNI)
	}
	expectedDest := fmt.Sprintf("127.0.0.1:%d", loaded.SkinPort)
	if h2.Dest != expectedDest {
		t.Errorf("Dest = %q, want %s", h2.Dest, expectedDest)
	}
	if h2.Settings.CertPEM == "" || len(h2.Settings.PublicKey) != 64 {
		t.Errorf("missing self-signed cert on Hysteria2 skin configuration")
	}

	// 2. Update skin-domain to another domain without cert -> succeeds and rotates self-signed cert
	presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	presetSkin = ""
	presetSkinDomain = ""
	presetOn = false
	presetOff = false

	if err := presetsSetCmd.ParseFlags([]string{"--skin-domain", "custom.selfsigned.domain"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"6"}); err != nil {
		t.Fatalf("runPresetsSet failed: %v", err)
	}

	loaded, _ = config.LoadConfigEx(true)
	h2 = loaded.Presets[5]
	if h2.SkinDomain != "custom.selfsigned.domain" {
		t.Errorf("SkinDomain = %q, want custom.selfsigned.domain", h2.SkinDomain)
	}
	if h2.SNI != "custom.selfsigned.domain" {
		t.Errorf("SNI = %q, want custom.selfsigned.domain", h2.SNI)
	}
	if h2.Settings.CertPEM == "" || len(h2.Settings.PublicKey) != 64 {
		t.Errorf("missing self-signed cert after skin-domain update")
	}

	// 3. Configure skin on Hysteria2 with managed cert in cfg.Certs -> uses managed cert & removes pinSHA256
	certDir := filepath.Join(t.TempDir(), "certs")
	_ = os.MkdirAll(certDir, 0700)
	cFile := filepath.Join(certDir, "fullchain.pem")
	kFile := filepath.Join(certDir, "privkey.pem")
	_ = os.WriteFile(cFile, []byte("-----BEGIN CERTIFICATE-----\nMANAGED_CERT_DATA\n-----END CERTIFICATE-----\n"), 0600)
	_ = os.WriteFile(kFile, []byte("-----BEGIN EC PRIVATE KEY-----\nMANAGED_KEY_DATA\n-----END EC PRIVATE KEY-----\n"), 0600)

	loaded.AddCert(config.ManagedCert{
		Domain:    "sea.ailing.dev",
		CertPath:  cFile,
		KeyPath:   kFile,
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
		Issuer:    "Let's Encrypt",
		AutoRenew: true,
	})
	_ = loaded.SaveEx(true)

	presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	presetSkin = ""
	presetSkinDomain = ""
	presetOn = false
	presetOff = false

	if err := presetsSetCmd.ParseFlags([]string{"--skin", "seafile", "--skin-domain", "sea.ailing.dev"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"6"}); err != nil {
		t.Fatalf("runPresetsSet failed: %v", err)
	}

	loaded, _ = config.LoadConfigEx(true)
	h2 = loaded.Presets[5]
	if h2.Skin != "seafile" {
		t.Errorf("Skin = %q, want seafile", h2.Skin)
	}
	if h2.SkinDomain != "sea.ailing.dev" || h2.SNI != "sea.ailing.dev" {
		t.Errorf("Domain mismatch: SkinDomain=%q, SNI=%q", h2.SkinDomain, h2.SNI)
	}
	if !strings.Contains(h2.Settings.CertPEM, "MANAGED_CERT_DATA") {
		t.Errorf("CertPEM did not load managed cert: %q", h2.Settings.CertPEM)
	}
	if h2.Settings.PublicKey != "" {
		t.Errorf("PublicKey = %q, want empty (pinSHA256 must be removed for managed cert)", h2.Settings.PublicKey)
	}

	// Verify share link does not have pinSHA256
	links := xray.GenerateLinks(loaded, "1.2.3.4")
	var h2Link string
	for _, l := range links {
		if strings.HasPrefix(l, "hysteria2://") {
			h2Link = l
			break
		}
	}
	if h2Link == "" {
		t.Fatalf("No hysteria2 link generated: %v", links)
	}
	if strings.Contains(h2Link, "pinSHA256=") {
		t.Errorf("hysteria2 link with managed cert unexpectedly contains pinSHA256: %s", h2Link)
	}

	// 4. Disable skin on Hysteria2 -> reverts dest; since sea.ailing.dev is still in cfg.Certs, managed cert is retained
	presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	presetSkin = ""
	presetSkinDomain = ""
	presetOn = false
	presetOff = false

	if err := presetsSetCmd.ParseFlags([]string{"--skin", "off"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"6"}); err != nil {
		t.Fatalf("runPresetsSet failed: %v", err)
	}

	loaded, _ = config.LoadConfigEx(true)
	h2 = loaded.Presets[5]
	if h2.Skin != "" || h2.SkinDomain != "" {
		t.Errorf("Skin not disabled: Skin=%q, SkinDomain=%q", h2.Skin, h2.SkinDomain)
	}
	if h2.Dest != "sea.ailing.dev:443" {
		t.Errorf("Dest = %q, want sea.ailing.dev:443", h2.Dest)
	}

	// 5. Remove the certificate from cfg.Certs -> restores self-signed credentials and pinSHA256
	disabled, err := certmanager.RemoveCertificate(loaded, "sea.ailing.dev")
	if err != nil {
		t.Fatalf("RemoveCertificate failed: %v", err)
	}
	if len(disabled) != 1 || disabled[0] != 6 {
		t.Errorf("disabled = %v, want [6]", disabled)
	}
	_ = loaded.SaveEx(true)

	loaded, _ = config.LoadConfigEx(true)
	h2 = loaded.Presets[5]
	if h2.SNI != "www.bing.com" {
		t.Errorf("SNI = %q, want www.bing.com", h2.SNI)
	}
	if h2.Dest != "www.bing.com:443" {
		t.Errorf("Dest = %q, want www.bing.com:443", h2.Dest)
	}
	if len(h2.Settings.PublicKey) != 64 {
		t.Errorf("PublicKey = %q, want 64-char sha256 pin restored", h2.Settings.PublicKey)
	}

	// Re-enable preset 6 and verify generated link now includes pinSHA256 and bing SNI
	loaded.Presets[5].Enabled = true
	_ = loaded.SaveEx(true)

	h2Link = ""
	links = xray.GenerateLinks(loaded, "1.2.3.4")
	for _, l := range links {
		if strings.HasPrefix(l, "hysteria2://") {
			h2Link = l
			break
		}
	}
	if h2Link == "" {
		t.Fatalf("no hysteria2 link generated after re-enabling")
	}
	if !strings.Contains(h2Link, "sni=www.bing.com") {
		t.Errorf("hysteria2 link SNI = %q, want sni=www.bing.com", h2Link)
	}
	if !strings.Contains(h2Link, "pinSHA256=") {
		t.Errorf("hysteria2 link without managed cert missing pinSHA256: %s", h2Link)
	}
}

func TestPresetsSkinInSlimBuild(t *testing.T) {
	if !buildinfo.IsSlim {
		t.Skip("Only tested in slim build")
	}

	// 1. presets skin command should fail
	err := presetsSkinCmd.PersistentPreRunE(presetsSkinCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "Web camouflage skin feature is disabled in Slim build") {
		t.Fatalf("expected slim error from presets skin, got: %v", err)
	}

	// 2. presets skin list should fail
	err = presetsSkinListCmd.RunE(presetsSkinListCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "Web camouflage skin feature is disabled in Slim build") {
		t.Fatalf("expected slim error from presets skin list, got: %v", err)
	}

	// 3. presets set --skin <name> should fail
	setupTestConfigDir(t)
	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
		},
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx failed: %v", err)
	}

	t.Cleanup(func() {
		presetSkin = ""
		presetSkinDomain = ""
		presetSkinPort = 0
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	})

	if err := presetsSetCmd.ParseFlags([]string{"--skin", "seafile"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	err = presetsSetCmd.RunE(presetsSetCmd, []string{"1"})
	if err == nil || !strings.Contains(err.Error(), "Web camouflage skin feature is disabled in Slim build") {
		t.Fatalf("expected slim error from presets set --skin, got: %v", err)
	}
}

func TestPresetsSetMLDSA65(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
			{Mode: config.ModeVLESSReality, Enabled: false, Port: 8443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
			{Mode: config.ModeVLESSXHTTP, Enabled: false, Port: 2053},
			{Mode: config.ModeVMessWS, Enabled: false, Port: 8080},
			{Mode: config.ModeShadowsocks, Enabled: false, Port: 8388},
			{Mode: config.ModeHysteria2, Enabled: false, Port: 443},
		},
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx failed: %v", err)
	}

	origGen := generateMLDSA65Func
	origMLDSACheck := checkTargetAvailabilityForMLDSA65
	t.Cleanup(func() {
		generateMLDSA65Func = origGen
		checkTargetAvailabilityForMLDSA65 = origMLDSACheck
		presetMLDSA65 = ""
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	})

	checkTargetAvailabilityForMLDSA65 = func(target string) error { return nil }

	genCalls := 0
	mockVerify := strings.Repeat("Q", 2603)
	generateMLDSA65Func = func() (string, string, error) {
		genCalls++
		return fmt.Sprintf("mock-seed-%d", genCalls), mockVerify, nil
	}

	resetFlags := func() {
		presetMLDSA65 = ""
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}

	// 1. Enable on REALITY Vision preset via space-separated "--mldsa65 true" -> generates keypair
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--mldsa65", "true"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err != nil {
		t.Fatalf("presets set 1 --mldsa65 true failed: %v", err)
	}
	if genCalls != 1 {
		t.Fatalf("expected 1 key generation call, got %d", genCalls)
	}
	loaded, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx failed: %v", err)
	}
	if loaded.Presets[0].Settings.MLDSA65Seed != "mock-seed-1" || loaded.Presets[0].Settings.MLDSA65Verify != mockVerify {
		t.Fatalf("expected ML-DSA-65 keys saved on slot 1, got seed=%q verifyLen=%d",
			loaded.Presets[0].Settings.MLDSA65Seed, len(loaded.Presets[0].Settings.MLDSA65Verify))
	}

	// 2. Re-enabling keeps existing keypair (no extra generation)
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--mldsa65=true"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err != nil {
		t.Fatalf("second presets set 1 --mldsa65=true failed: %v", err)
	}
	if genCalls != 1 {
		t.Fatalf("expected existing keypair preserved without regenerating, got genCalls=%d", genCalls)
	}

	// 3. presets list shows ML-DSA-65 status without dumping the 2603-char verify key
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	os.Stdout = w
	listErr := presetsListCmd.RunE(presetsListCmd, nil)
	_ = w.Close()
	os.Stdout = origStdout
	if listErr != nil {
		t.Fatalf("presets list failed: %v", listErr)
	}
	buf := make([]byte, 16384)
	n, _ := r.Read(buf)
	_ = r.Close()
	listOut := string(buf[:n])
	if !strings.Contains(listOut, "ML-DSA-65") {
		t.Errorf("expected presets list to contain ML-DSA-65 column, got:\n%s", listOut)
	}
	if strings.Contains(listOut, mockVerify) {
		t.Errorf("presets list must not dump the 2603-char verify key")
	}

	// 4. Disable on REALITY Vision preset via mode name & "--mldsa65 false" -> clears both fields
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--mldsa65", "false"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"vless-vision-reality-tcp"}); err != nil {
		t.Fatalf("presets set vless-vision-reality-tcp --mldsa65 false failed: %v", err)
	}
	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].Settings.MLDSA65Seed != "" || loaded.Presets[0].Settings.MLDSA65Verify != "" {
		t.Fatalf("expected ML-DSA-65 keys cleared on slot 1, got %+v", loaded.Presets[0].Settings)
	}

	// 5. Reject non-REALITY presets (by slot ID and by mode name) and verify staging is unchanged
	genCallsBeforeReject := genCalls
	for _, target := range []string{"3", "4", "5", "6", "hysteria2"} {
		resetFlags()
		if err := presetsSetCmd.ParseFlags([]string{"--mldsa65", "true"}); err != nil {
			t.Fatalf("ParseFlags error: %v", err)
		}
		if err := presetsSetCmd.RunE(presetsSetCmd, []string{target}); err == nil || !strings.Contains(err.Error(), "does not support REALITY ML-DSA-65") {
			t.Errorf("target %s: expected unsupported ML-DSA-65 error, got: %v", target, err)
		}
	}
	if genCalls != genCallsBeforeReject {
		t.Errorf("expected no keypair generation on rejected non-REALITY presets, got genCalls=%d (was %d)", genCalls, genCallsBeforeReject)
	}
	loadedAfterReject, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx after reject failed: %v", err)
	}
	for i := 2; i < len(loadedAfterReject.Presets); i++ {
		if loadedAfterReject.Presets[i].Settings.MLDSA65Seed != "" || loadedAfterReject.Presets[i].Settings.MLDSA65Verify != "" {
			t.Errorf("non-REALITY slot %d (%s) was unexpectedly modified in staging", i+1, loadedAfterReject.Presets[i].Mode)
		}
	}

	// 6. Reject invalid --mldsa65 value
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--mldsa65", "maybe"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err == nil || !strings.Contains(err.Error(), "Invalid --mldsa65 value") {
		t.Errorf("expected invalid --mldsa65 value error, got: %v", err)
	}
}

func TestPresetsSetMLDSA65SkinMutualExclusion(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Certs: []config.ManagedCert{
			{Domain: "sea.example.com", CertPath: "/tmp/c.pem", KeyPath: "/tmp/k.pem", ExpiresAt: time.Now().Add(24 * time.Hour)},
		},
		Presets: []config.ModeInfo{
			{
				Mode:       config.ModeVLESSVision,
				Enabled:    true,
				Port:       443,
				SNI:        "sea.example.com",
				Dest:       "127.0.0.1:9443",
				Skin:       "seafile",
				SkinDomain: "sea.example.com",
			},
		},
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx failed: %v", err)
	}

	origGen := generateMLDSA65Func
	origMLDSACheck := checkTargetAvailabilityForMLDSA65
	t.Cleanup(func() {
		generateMLDSA65Func = origGen
		checkTargetAvailabilityForMLDSA65 = origMLDSACheck
		presetMLDSA65 = ""
		presetSkin = ""
		presetSkinDomain = ""
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	})

	genCalls := 0
	generateMLDSA65Func = func() (string, string, error) {
		genCalls++
		return "mock-seed", strings.Repeat("V", 2603), nil
	}
	checkedTarget := ""
	checkTargetAvailabilityForMLDSA65 = func(target string) error {
		checkedTarget = target
		return nil
	}

	resetFlags := func() {
		presetMLDSA65 = ""
		presetSkin = ""
		presetSkinDomain = ""
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}

	// 1. Preset has Skin enabled -> enabling --mldsa65 true is rejected
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--mldsa65", "true"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err == nil || !strings.Contains(err.Error(), "Cannot enable both Web camouflage skin") {
		t.Fatalf("expected Skin+ML-DSA-65 rejection, got: %v", err)
	}
	if genCalls != 0 {
		t.Fatalf("expected no keygen on rejected Skin+ML-DSA-65, got %d", genCalls)
	}

	// 2. Simultaneous switch: --skin off --mldsa65 true -> allowed
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--skin", "off", "--mldsa65", "true"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err != nil {
		t.Fatalf("expected --skin off --mldsa65 true to succeed, got: %v", err)
	}
	if checkedTarget != "sea.example.com:443" {
		t.Errorf("expected ML-DSA-65 validation on restored dest sea.example.com:443, got %q", checkedTarget)
	}
	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].Skin != "" || !loaded.Presets[0].HasMLDSA65() {
		t.Fatalf("expected skin cleared and ML-DSA-65 enabled, got skin=%q hasMLDSA65=%v", loaded.Presets[0].Skin, loaded.Presets[0].HasMLDSA65())
	}

	// 3. Preset now has ML-DSA-65 enabled -> enabling --skin seafile is rejected
	// (in Slim build, --skin is rejected earlier as disabled in Slim)
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--skin", "seafile", "--skin-domain", "sea.example.com"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"})
	if buildinfo.IsSlim {
		if err == nil || !strings.Contains(err.Error(), "Web camouflage skin feature is disabled in Slim build") {
			t.Fatalf("expected slim error for --skin seafile, got: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "Cannot enable both Web camouflage skin") {
		t.Fatalf("expected ML-DSA-65+Skin rejection, got: %v", err)
	}

	// 4. Simultaneous switch: --mldsa65 false --skin seafile --skin-domain sea.example.com -> allowed
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--mldsa65", "false", "--skin", "seafile", "--skin-domain", "sea.example.com"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err != nil {
		t.Fatalf("expected --mldsa65 false --skin seafile to succeed, got: %v", err)
	}
	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].Skin != "seafile" || loaded.Presets[0].HasMLDSA65() {
		t.Fatalf("expected skin=seafile and ML-DSA-65 disabled, got skin=%q hasMLDSA65=%v", loaded.Presets[0].Skin, loaded.Presets[0].HasMLDSA65())
	}
}

func TestPresetsSetMLDSA65TargetCertSizeGuard(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSVision,
				Enabled: true,
				Port:    443,
				SNI:     "small.example.com",
				Dest:    "small.example.com:443",
			},
		},
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx failed: %v", err)
	}

	origGen := generateMLDSA65Func
	origMLDSACheck := checkTargetAvailabilityForMLDSA65
	t.Cleanup(func() {
		generateMLDSA65Func = origGen
		checkTargetAvailabilityForMLDSA65 = origMLDSACheck
		presetMLDSA65 = ""
		presetSNI = ""
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	})

	genCalls := 0
	generateMLDSA65Func = func() (string, string, error) {
		genCalls++
		return "mock-seed", strings.Repeat("V", 2603), nil
	}
	checkTargetAvailabilityForMLDSA65 = func(target string) error {
		if strings.HasPrefix(target, "small.example.com") {
			return fmt.Errorf("target small.example.com TLS certificate chain is 1200 bytes (minimum 3500 bytes required for REALITY ML-DSA-65)")
		}
		return nil
	}

	resetFlags := func() {
		presetMLDSA65 = ""
		presetSNI = ""
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}

	// 1. Small-cert target rejected when enabling --mldsa65 true
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--mldsa65", "true"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err == nil || !strings.Contains(err.Error(), "minimum 3500 bytes required") {
		t.Fatalf("expected small-cert rejection, got: %v", err)
	}
	if genCalls != 0 {
		t.Fatalf("expected no keygen on failed cert size check, got %d", genCalls)
	}

	// 2. Large-cert target accepted with --sni large.example.com --mldsa65 true
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--sni", "large.example.com", "--mldsa65", "true"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err != nil {
		t.Fatalf("expected large-cert target to succeed, got: %v", err)
	}
	if genCalls != 1 {
		t.Fatalf("expected 1 keygen call, got %d", genCalls)
	}

	// 3. Changing --sni to a small-cert target while ML-DSA-65 is already enabled is rejected
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--sni", "small.example.com"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err == nil || !strings.Contains(err.Error(), "minimum 3500 bytes required") {
		t.Fatalf("expected small-cert rejection when changing SNI with ML-DSA-65 enabled, got: %v", err)
	}
	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].SNI != "large.example.com" {
		t.Errorf("expected SNI unchanged (large.example.com), got %q", loaded.Presets[0].SNI)
	}
}

func TestPresetsSetLegacyShadowsocksAlias(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeShadowsocks, Enabled: false, Port: 8082},
		},
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx failed: %v", err)
	}

	t.Cleanup(func() {
		presetOn = false
		presetOff = false
		presetPort = 0
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	})

	if err := presetsSetCmd.ParseFlags([]string{"--on", "--port", "8388"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"shadowsocks-tcp"}); err != nil {
		t.Fatalf("expected legacy alias 'shadowsocks-tcp' to match ModeShadowsocks, got: %v", err)
	}

	loaded, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx failed: %v", err)
	}
	var ss *config.ModeInfo
	for i := range loaded.Presets {
		if loaded.Presets[i].Mode == config.ModeShadowsocks {
			ss = &loaded.Presets[i]
			break
		}
	}
	if ss == nil {
		t.Fatalf("shadowsocks preset not found in %+v", loaded.Presets)
	}
	if !ss.Enabled || ss.Port != 8388 {
		t.Fatalf("expected shadowsocks preset enabled on 8388, got %+v", *ss)
	}
}

func TestPresetsSetListenAndBatchTargets(t *testing.T) {
	setupTestConfigDir(t)

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: 443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
			{Mode: config.ModeVLESSReality, Enabled: false, Port: 8443, SNI: "pkg.go.dev", Dest: "pkg.go.dev:443"},
			{Mode: config.ModeVLESSXHTTP, Enabled: false, Port: 8080},
			{Mode: config.ModeVMessWS, Enabled: false, Port: 8081},
			{Mode: config.ModeShadowsocks, Enabled: false, Port: 8082},
			{Mode: config.ModeHysteria2, Enabled: false, Port: 443},
		},
	}
	if err := cfg.SaveEx(true); err != nil {
		t.Fatalf("SaveEx failed: %v", err)
	}

	resetFlags := func() {
		presetOn = false
		presetOff = false
		presetPort = 0
		presetListen = ""
		presetRegen = false
		presetSNI = ""
		presetSNIManual = ""
		presetDest = ""
		presetMinVer = ""
		presetMLDSA65 = ""
		presetSkin = ""
		presetSkinDomain = ""
		presetSkinPort = 0
		presetsSetCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}
	t.Cleanup(resetFlags)

	// 1. Single preset multi-listen via short flag -l
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"-l", "127.0.0.1,10.10.0.2"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err != nil {
		t.Fatalf("presets set 1 -l failed: %v", err)
	}
	loaded, _ := config.LoadConfigEx(true)
	if loaded.Presets[0].Listen != "127.0.0.1,10.10.0.2" {
		t.Fatalf("slot 1 Listen = %q, want 127.0.0.1,10.10.0.2", loaded.Presets[0].Listen)
	}
	if loaded.Presets[1].Listen != "" {
		t.Fatalf("slot 2 Listen = %q, want empty", loaded.Presets[1].Listen)
	}

	// 2. Comma-separated batch targets: 1,2,3
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--listen", "0.0.0.0"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1,2,3"}); err != nil {
		t.Fatalf("presets set 1,2,3 --listen failed: %v", err)
	}
	loaded, _ = config.LoadConfigEx(true)
	for i := 0; i < 3; i++ {
		if loaded.Presets[i].Listen != "0.0.0.0" {
			t.Fatalf("slot %d Listen = %q, want 0.0.0.0", i+1, loaded.Presets[i].Listen)
		}
	}
	if loaded.Presets[3].Listen != "" {
		t.Fatalf("slot 4 Listen = %q, want unchanged empty", loaded.Presets[3].Listen)
	}

	// 3. Batch target 'all' with multi-listen and reset via 'default'
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"-l", "10.10.0.2,fd00:82::20"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"all"}); err != nil {
		t.Fatalf("presets set all -l failed: %v", err)
	}
	loaded, _ = config.LoadConfigEx(true)
	for i, p := range loaded.Presets {
		if p.Listen != "10.10.0.2,fd00:82::20" {
			t.Fatalf("slot %d Listen = %q, want 10.10.0.2,fd00:82::20", i+1, p.Listen)
		}
	}

	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"-l", "default"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"all"}); err != nil {
		t.Fatalf("presets set all -l default failed: %v", err)
	}
	loaded, _ = config.LoadConfigEx(true)
	for i, p := range loaded.Presets {
		if p.Listen != "" {
			t.Fatalf("slot %d Listen = %q, want cleared empty", i+1, p.Listen)
		}
	}

	// 4. Overlapping listen addresses rejected without mutating staging
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"-l", "0.0.0.0,127.0.0.1"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1,2"}); err == nil {
		t.Fatalf("expected overlapping listen addresses to be rejected")
	}

	// 5. Batch atomicity: incompatible flag on one slot rejects entire batch cleanly
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"--min-ver", "26.3.27", "-l", "127.0.0.1"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1,4"}); err == nil {
		t.Fatalf("expected batch with incompatible --min-ver on slot 4 to fail")
	}
	loaded, _ = config.LoadConfigEx(true)
	if loaded.Presets[0].Listen != "" || loaded.Presets[0].MinClientVer != "" {
		t.Fatalf("expected slot 1 to remain untouched after atomic batch rejection, got Listen=%q MinVer=%q", loaded.Presets[0].Listen, loaded.Presets[0].MinClientVer)
	}

	// 6. presets list renders LISTEN column and custom listen value
	resetFlags()
	if err := presetsSetCmd.ParseFlags([]string{"-l", "127.0.0.1,10.10.0.2"}); err != nil {
		t.Fatalf("ParseFlags error: %v", err)
	}
	if err := presetsSetCmd.RunE(presetsSetCmd, []string{"1"}); err != nil {
		t.Fatalf("presets set 1 -l failed: %v", err)
	}
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	os.Stdout = w
	listErr := presetsListCmd.RunE(presetsListCmd, nil)
	_ = w.Close()
	os.Stdout = origStdout
	if listErr != nil {
		t.Fatalf("presets list failed: %v", listErr)
	}
	buf := make([]byte, 16384)
	n, _ := r.Read(buf)
	_ = r.Close()
	listOut := string(buf[:n])
	if !strings.Contains(listOut, "LISTEN") || !strings.Contains(listOut, "127.0.0.1,10.10.0.2") {
		t.Fatalf("expected presets list to display LISTEN column and 127.0.0.1,10.10.0.2, got:\n%s", listOut)
	}

	// 7. Comma-aware completion helpers
	targetComps, _ := completePresetTargets(presetsSetCmd, nil, "1,")
	hasSlot2 := false
	hasSlot1 := false
	for _, c := range targetComps {
		if strings.HasPrefix(c, "1,2\t") {
			hasSlot2 = true
		}
		if strings.HasPrefix(c, "1,1\t") {
			hasSlot1 = true
		}
	}
	if !hasSlot2 || hasSlot1 {
		t.Fatalf("unexpected comma target completions: %v", targetComps)
	}

	listenComps, _ := completePresetListenAddresses(presetsSetCmd, nil, "127.0.0.1,")
	for _, c := range listenComps {
		val := strings.SplitN(c, "\t", 2)[0]
		if val == "127.0.0.1,0.0.0.0" || val == "127.0.0.1,::" || val == "127.0.0.1,127.0.0.1" {
			t.Fatalf("comma listen completion should exclude wildcards and duplicates, got: %q", c)
		}
	}
}
