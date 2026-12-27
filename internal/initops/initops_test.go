package initops

import (
	"context"
	"errors"
	"os"
	"testing"

	"xray-proxya/internal/config"
)

func TestInitopsRun_ContextCancellation(t *testing.T) {
	t.Run("pre-canceled context aborts before prepare or writing config", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		prepareCalled := false
		_, err := Run(Options{
			Context: ctx,
			Role:    config.RoleServer,
			Hooks: Hooks{
				PrepareFreshInit: func() { prepareCalled = true },
				EnsureXrayBinary: func(func(string)) error {
					t.Fatal("EnsureXrayBinary should not be called when canceled")
					return nil
				},
				RealityTargetSelector: func(func(string)) (string, string, error) {
					t.Fatal("RealityTargetSelector should not be called when canceled")
					return "", "", nil
				},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if prepareCalled {
			t.Fatal("PrepareFreshInit must not run when context is canceled")
		}
		if _, statErr := os.Stat(config.GetConfigPath()); !os.IsNotExist(statErr) {
			t.Fatalf("config.json must not exist after canceled init, stat err=%v", statErr)
		}
		if _, statErr := os.Stat(config.GetConfigPathEx(true)); !os.IsNotExist(statErr) {
			t.Fatalf("staging config must not exist after canceled init, stat err=%v", statErr)
		}
	})

	t.Run("canceled during reality step aborts before prepare and commit", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

		ctx, cancel := context.WithCancel(context.Background())
		prepareCalled := false

		_, err := Run(Options{
			Context: ctx,
			Role:    config.RoleServer,
			Hooks: Hooks{
				PrepareFreshInit: func() { prepareCalled = true },
				RealityTargetSelector: func(func(string)) (string, string, error) {
					cancel()
					return "example.com", "example.com:443", nil
				},
				EnsureXrayBinary: func(func(string)) error {
					t.Fatal("EnsureXrayBinary should not run after cancellation")
					return nil
				},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if prepareCalled {
			t.Fatal("PrepareFreshInit must not run after cancellation during REALITY step")
		}
		if _, statErr := os.Stat(config.GetConfigPath()); !os.IsNotExist(statErr) {
			t.Fatalf("config.json must not be created after canceled init, stat err=%v", statErr)
		}
	})

	t.Run("SelectServerRealityTargetContext respects pre-canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, _, err := SelectServerRealityTargetContext(ctx, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}
