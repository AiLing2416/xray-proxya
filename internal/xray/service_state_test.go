package xray

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInspectXrayBinaryCache(t *testing.T) {
	origRun := runXrayVersionFn
	t.Cleanup(func() {
		runXrayVersionFn = origRun
	})

	binPath := filepath.Join(t.TempDir(), "xray")

	var calls atomic.Int32
	var currentOut atomic.Value
	currentOut.Store("Xray 26.11.9 (Xray, Penetrates Everything.)\nGo version")

	runXrayVersionFn = func(path string) ([]byte, error) {
		calls.Add(1)
		return []byte(currentOut.Load().(string)), nil
	}

	// 1. Missing binary returns false, "missing" without spawning process.
	present, version := inspectXrayBinary(binPath)
	if present || version != "missing" {
		t.Fatalf("missing binary = (%t, %q), want (false, %q)", present, version, "missing")
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 version invocations for missing binary, got %d", calls.Load())
	}

	// 2. First observation probes once and caches result.
	if err := os.WriteFile(binPath, []byte("v1"), 0755); err != nil {
		t.Fatal(err)
	}
	present, version = inspectXrayBinary(binPath)
	if !present || version != "Xray 26.11.9 (Xray, Penetrates Everything.)" {
		t.Fatalf("first probe = (%t, %q)", present, version)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 invocation after first probe, got %d", calls.Load())
	}

	// 3. Repeated and concurrent calls hit cache without executing command again.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, v := inspectXrayBinary(binPath)
			if !p || v != "Xray 26.11.9 (Xray, Penetrates Everything.)" {
				t.Errorf("concurrent cache hit = (%t, %q)", p, v)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("expected cache hits to keep call count at 1, got %d", calls.Load())
	}

	// 4. Changing file size invalidates cache and re-probes.
	currentOut.Store("Xray 26.12.1 (Xray, Penetrates Everything.)\n")
	if err := os.WriteFile(binPath, []byte("v2-larger"), 0755); err != nil {
		t.Fatal(err)
	}
	present, version = inspectXrayBinary(binPath)
	if !present || version != "Xray 26.12.1 (Xray, Penetrates Everything.)" {
		t.Fatalf("size-changed probe = (%t, %q)", present, version)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected call count 2 after size change, got %d", calls.Load())
	}

	// 5. Changing only mtime (same size) invalidates cache and re-probes.
	currentOut.Store("Xray 26.12.2 (Xray, Penetrates Everything.)\n")
	newTime := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(binPath, newTime, newTime); err != nil {
		t.Fatal(err)
	}
	present, version = inspectXrayBinary(binPath)
	if !present || version != "Xray 26.12.2 (Xray, Penetrates Everything.)" {
		t.Fatalf("mtime-changed probe = (%t, %q)", present, version)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected call count 3 after mtime change, got %d", calls.Load())
	}

	// 6. Deleting binary clears cache and returns missing without spawning process.
	if err := os.Remove(binPath); err != nil {
		t.Fatal(err)
	}
	present, version = inspectXrayBinary(binPath)
	if present || version != "missing" {
		t.Fatalf("after delete = (%t, %q), want (false, %q)", present, version, "missing")
	}
	if calls.Load() != 3 {
		t.Fatalf("expected call count 3 after delete, got %d", calls.Load())
	}
}
