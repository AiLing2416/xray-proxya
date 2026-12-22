package xray

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/config"

	"golang.org/x/crypto/curve25519"
)

func TestXrayDownloadURLIsPinned(t *testing.T) {
	url := xrayDownloadURL("64")
	if !strings.Contains(url, "/releases/download/"+PinnedXrayVersion+"/") {
		t.Fatalf("download URL is not pinned: %s", url)
	}
	if strings.Contains(url, "/releases/latest/") {
		t.Fatalf("download URL still uses latest release: %s", url)
	}
}

func TestExtractSHA256SupportsOfficialSHA2Format(t *testing.T) {
	const expected = "23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae"

	actual, err := extractSHA256("SHA2-256= " + expected + "\n")
	if err != nil {
		t.Fatalf("extractSHA256 returned an error: %v", err)
	}
	if actual != expected {
		t.Fatalf("extractSHA256 returned %q, want %q", actual, expected)
	}
}

func TestValidateRuntimeNilConfig(t *testing.T) {
	err := ValidateRuntime(nil)
	if err == nil {
		t.Fatalf("expected error when validating nil config")
	}
}

func TestGetFreePortReturnsValidPort(t *testing.T) {
	port, err := GetFreePort()
	if err != nil {
		t.Fatalf("GetFreePort failed: %v", err)
	}
	if port <= 0 || port > 65535 {
		t.Fatalf("invalid port returned: %d", port)
	}
}

func TestGetFreeUDPPortReturnsValidPort(t *testing.T) {
	port, err := GetFreeUDPPort()
	if err != nil {
		t.Fatalf("GetFreeUDPPort failed: %v", err)
	}
	if port <= 0 || port > 65535 {
		t.Fatalf("invalid port returned: %d", port)
	}
}

func TestStartXrayTempWithOutput(t *testing.T) {
	var stderr bytes.Buffer
	cmd, cleanup, err := StartXrayTempWithOutput([]byte("{}"), &stderr)
	if err != nil {
		t.Fatalf("StartXrayTempWithOutput failed: %v", err)
	}
	defer cleanup()

	if cmd.Stderr != &stderr {
		t.Errorf("expected cmd.Stderr to be assigned, got %v", cmd.Stderr)
	}
}

func TestGenerateX25519Clamped(t *testing.T) {
	for i := 0; i < 20; i++ {
		privB64, pubB64, err := GenerateX25519()
		if err != nil {
			t.Fatalf("GenerateX25519 failed: %v", err)
		}
		priv, err := base64.RawURLEncoding.DecodeString(privB64)
		if err != nil {
			t.Fatalf("failed to decode priv: %v", err)
		}
		if len(priv) != 32 {
			t.Fatalf("expected 32 bytes, got %d", len(priv))
		}
		// Verify RFC 7748 Curve25519 clamping
		if priv[0]&7 != 0 {
			t.Errorf("byte 0 lowest 3 bits not cleared: %d", priv[0])
		}
		if priv[31]&128 != 0 {
			t.Errorf("byte 31 highest bit not cleared: %d", priv[31])
		}
		if priv[31]&64 == 0 {
			t.Errorf("byte 31 second highest bit not set: %d", priv[31])
		}

		pub, err := base64.RawURLEncoding.DecodeString(pubB64)
		if err != nil {
			t.Fatalf("failed to decode pub: %v", err)
		}
		var expectedPub [32]byte
		var privArr [32]byte
		copy(privArr[:], priv)
		curve25519.ScalarBaseMult(&expectedPub, &privArr)
		if !bytes.Equal(pub, expectedPub[:]) {
			t.Errorf("pub key mismatch")
		}
	}
}

func TestParseMLDSA65Output(t *testing.T) {
	raw := "Seed: test-seed-43-chars\nVerify: test-verify-2603-chars\n"
	seed, verify, err := parseMLDSA65Output(raw)
	if err != nil {
		t.Fatalf("parseMLDSA65Output failed: %v", err)
	}
	if seed != "test-seed-43-chars" {
		t.Errorf("seed = %q, want test-seed-43-chars", seed)
	}
	if verify != "test-verify-2603-chars" {
		t.Errorf("verify = %q, want test-verify-2603-chars", verify)
	}

	if _, _, err := parseMLDSA65Output("Seed: only-seed\n"); err == nil {
		t.Fatalf("expected error when Verify line is missing")
	}
	if _, _, err := parseMLDSA65Output("garbage output"); err == nil {
		t.Fatalf("expected error on invalid output")
	}
}

func TestValidateRuntimeDetectsEarlyExitAndAcceptsStarted(t *testing.T) {
	origBinFn := runtimeXrayBinaryPathFn
	origTimeout := validateRuntimeTimeout
	t.Cleanup(func() {
		runtimeXrayBinaryPathFn = origBinFn
		validateRuntimeTimeout = origTimeout
	})
	validateRuntimeTimeout = 2 * time.Second

	cfg := &config.UserConfig{
		Role:        config.RoleServer,
		UUID:        "11111111-1111-1111-1111-111111111111",
		APIInbound:  10085,
		TestInbound: 10086,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVMessWS, Enabled: true, Port: 8081, Listen: "198.51.100.254", Path: "/ws"},
		},
	}

	// 1. Simulate Xray failing quickly on bind (previously missed because zombie process passed Signal(0))
	failScript := filepath.Join(t.TempDir(), "fake-xray-fail.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'Failed to start: bind: cannot assign requested address' >&2\nexit 255\n"), 0755); err != nil {
		t.Fatalf("write fail script: %v", err)
	}
	runtimeXrayBinaryPathFn = func() string { return failScript }

	err := ValidateRuntime(cfg)
	if err == nil {
		t.Fatalf("expected ValidateRuntime to fail when temporary xray exits prematurely")
	}
	if !strings.Contains(err.Error(), "cannot assign requested address") {
		t.Fatalf("expected stderr reason in error, got: %v", err)
	}

	// 2. Simulate Xray printing started banner and staying alive
	okScript := filepath.Join(t.TempDir(), "fake-xray-ok.sh")
	if err := os.WriteFile(okScript, []byte("#!/bin/sh\necho 'Xray 26.11.9 started'\nexec sleep 5\n"), 0755); err != nil {
		t.Fatalf("write ok script: %v", err)
	}
	runtimeXrayBinaryPathFn = func() string { return okScript }

	if err := ValidateRuntime(cfg); err != nil {
		t.Fatalf("expected ValidateRuntime to pass when xray prints started, got: %v", err)
	}
}
