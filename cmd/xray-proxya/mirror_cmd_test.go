package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"xray-proxya/internal/config"
)

func resetMirrorFlags() {
	mirrorShowJSON = false
	mirrorShowStaging = false
	mirrorSetToken = ""
	mirrorSetUp = false
	mirrorSetDown = false
	if f := mirrorSetCmd.Flags().Lookup("token"); f != nil {
		f.Changed = false
		_ = f.Value.Set("")
	}
	if f := mirrorSetCmd.Flags().Lookup("up"); f != nil {
		f.Changed = false
		_ = f.Value.Set("false")
	}
	if f := mirrorSetCmd.Flags().Lookup("down"); f != nil {
		f.Changed = false
		_ = f.Value.Set("false")
	}
}

func setupMirrorTestEnv(t *testing.T, withSkin bool) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")

	cfg := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "11111111-1111-1111-1111-111111111111",
		Presets: []config.ModeInfo{
			{
				Mode:    config.ModeVLESSReality,
				Enabled: true,
				Port:    443,
				SNI:     "mirror.example.com",
			},
		},
	}
	if withSkin {
		cfg.Presets[0].Skin = config.SkinSeafile
		cfg.Presets[0].SkinDomain = "mirror.example.com"
	}
	if err := cfg.SaveEx(false); err != nil {
		t.Fatalf("SaveEx(false) failed: %v", err)
	}
}

func TestMirrorSetRejectsWithoutSkin(t *testing.T) {
	setupMirrorTestEnv(t, false)
	resetMirrorFlags()

	mirrorSetUp = true
	var buf bytes.Buffer
	mirrorSetCmd.SetOut(&buf)
	err := runMirrorSet(mirrorSetCmd, nil)
	if err == nil {
		t.Fatalf("expected error when enabling mirror without an active skin")
	}
	if !strings.Contains(err.Error(), "skin") {
		t.Fatalf("expected skin-related error, got: %v", err)
	}
}

func TestMirrorSetUpRegenerateTokenAndDown(t *testing.T) {
	setupMirrorTestEnv(t, true)
	resetMirrorFlags()

	// 1. Enable without token -> auto-generate 24-char alphanumeric token.
	mirrorSetUp = true
	var buf bytes.Buffer
	mirrorSetCmd.SetOut(&buf)
	if err := runMirrorSet(mirrorSetCmd, nil); err != nil {
		t.Fatalf("mirror set --up failed: %v", err)
	}

	stg, err := config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx(true) failed: %v", err)
	}
	if !stg.Mirror.Enabled {
		t.Fatalf("expected mirror enabled in staging")
	}
	firstToken := stg.Mirror.Token
	if len(firstToken) != mirrorTokenLength {
		t.Fatalf("auto-generated token length = %d, want %d", len(firstToken), mirrorTokenLength)
	}

	// 2. Pass --token "" -> regenerate a new 24-char token.
	resetMirrorFlags()
	_ = mirrorSetCmd.Flags().Set("token", "")
	buf.Reset()
	if err := runMirrorSet(mirrorSetCmd, nil); err != nil {
		t.Fatalf("mirror set --token '' failed: %v", err)
	}
	stg, err = config.LoadConfigEx(true)
	if err != nil {
		t.Fatalf("LoadConfigEx(true) failed: %v", err)
	}
	if len(stg.Mirror.Token) != mirrorTokenLength || stg.Mirror.Token == firstToken {
		t.Fatalf("expected regenerated 24-char token distinct from %q, got %q", firstToken, stg.Mirror.Token)
	}

	// 3. Pass custom token.
	resetMirrorFlags()
	_ = mirrorSetCmd.Flags().Set("token", "Custom_Token-12345")
	buf.Reset()
	if err := runMirrorSet(mirrorSetCmd, nil); err != nil {
		t.Fatalf("mirror set --token custom failed: %v", err)
	}
	stg, _ = config.LoadConfigEx(true)
	if stg.Mirror.Token != "Custom_Token-12345" {
		t.Fatalf("token = %q, want Custom_Token-12345", stg.Mirror.Token)
	}

	// 4. Inspect staging status via --staging --json.
	resetMirrorFlags()
	mirrorShowStaging = true
	mirrorShowJSON = true
	buf.Reset()
	mirrorCmd.SetOut(&buf)
	if err := runMirrorShow(mirrorCmd, nil); err != nil {
		t.Fatalf("mirror --staging --json failed: %v", err)
	}
	var payload mirrorStatusPayload
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON output: %v\nraw: %s", err, buf.String())
	}
	if !payload.Enabled || payload.Token != "Custom_Token-12345" || len(payload.BaseURLs) != 1 {
		t.Fatalf("unexpected JSON payload: %+v", payload)
	}
	if payload.BaseURLs[0] != "https://mirror.example.com/Custom_Token-12345/" {
		t.Fatalf("base URL = %q", payload.BaseURLs[0])
	}

	// 5. Disable via --down.
	resetMirrorFlags()
	mirrorSetDown = true
	buf.Reset()
	if err := runMirrorSet(mirrorSetCmd, nil); err != nil {
		t.Fatalf("mirror set --down failed: %v", err)
	}
	stg, _ = config.LoadConfigEx(true)
	if stg.Mirror.Enabled {
		t.Fatalf("expected mirror disabled in staging")
	}
}

func TestMirrorSetRejectsInvalidToken(t *testing.T) {
	setupMirrorTestEnv(t, true)
	resetMirrorFlags()

	_ = mirrorSetCmd.Flags().Set("token", "bad/token")
	mirrorSetCmd.SetOut(&bytes.Buffer{})
	if err := runMirrorSet(mirrorSetCmd, nil); err == nil {
		t.Fatalf("expected error for token containing slash")
	}
}
