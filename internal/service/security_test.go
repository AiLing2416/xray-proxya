package service

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type fakeRootFileInfo struct {
	name string
	mode os.FileMode
	uid  uint32
	gid  uint32
}

func (f fakeRootFileInfo) Name() string       { return f.name }
func (f fakeRootFileInfo) Size() int64        { return 0 }
func (f fakeRootFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeRootFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeRootFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeRootFileInfo) Sys() any {
	return &syscall.Stat_t{Uid: f.uid, Gid: f.gid}
}

func TestValidateRootOwnedPathMeta(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		mode    os.FileMode
		uid     uint32
		gid     uint32
		wantErr string
	}{
		{
			name: "root dir 0755 root:root",
			path: "/usr",
			mode: os.ModeDir | 0755,
			uid:  0,
			gid:  0,
		},
		{
			name: "root dir 0755 root:non-root",
			path: "/usr",
			mode: os.ModeDir | 0755,
			uid:  0,
			gid:  1000,
		},
		{
			name: "openwrt root dir 0775 root:root",
			path: "/usr",
			mode: os.ModeDir | 0775,
			uid:  0,
			gid:  0,
		},
		{
			name:    "root dir 0775 root:non-root rejected",
			path:    "/usr",
			mode:    os.ModeDir | 0775,
			uid:     0,
			gid:     1000,
			wantErr: "group-writable by non-root group",
		},
		{
			name:    "root dir 0777 root:root rejected",
			path:    "/usr",
			mode:    os.ModeDir | 0777,
			uid:     0,
			gid:     0,
			wantErr: "world-writable",
		},
		{
			name:    "root dir 0757 root:root rejected",
			path:    "/usr",
			mode:    os.ModeDir | 0757,
			uid:     0,
			gid:     0,
			wantErr: "world-writable",
		},
		{
			name:    "non-root dir 0755 rejected",
			path:    "/usr",
			mode:    os.ModeDir | 0755,
			uid:     1000,
			gid:     0,
			wantErr: "must be owned by root",
		},
		{
			name: "root executable file 0755 root:root",
			path: "/usr/bin/xray-proxya",
			mode: 0755,
			uid:  0,
			gid:  0,
		},
		{
			name:    "root executable file 0775 root:root rejected",
			path:    "/usr/bin/xray-proxya",
			mode:    0775,
			uid:     0,
			gid:     0,
			wantErr: "group- or world-writable",
		},
		{
			name:    "root executable file 0757 root:root rejected",
			path:    "/usr/bin/xray-proxya",
			mode:    0757,
			uid:     0,
			gid:     0,
			wantErr: "group- or world-writable",
		},
		{
			name:    "non-root executable file 0755 rejected",
			path:    "/usr/bin/xray-proxya",
			mode:    0755,
			uid:     1000,
			gid:     0,
			wantErr: "must be owned by root",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateRootOwnedPathMeta(tc.path, tc.mode, tc.uid, tc.gid)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestValidateRootOwnedExecutable(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		resolved string
		entries  map[string]fakeRootFileInfo
		wantErr  string
	}{
		{
			name:     "openwrt packaged binary with /usr 0775 root:root",
			input:    "/usr/bin/xray-proxya",
			resolved: "/usr/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/usr":                 {name: "usr", mode: os.ModeDir | 0775, uid: 0, gid: 0},
				"/usr/bin":             {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/usr/bin/xray-proxya": {name: "xray-proxya", mode: 0755, uid: 0, gid: 0},
			},
		},
		{
			name:     "resolved parent dir 0775 non-root group rejected",
			input:    "/usr/bin/xray-proxya",
			resolved: "/usr/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/usr":                 {name: "usr", mode: os.ModeDir | 0775, uid: 0, gid: 100},
				"/usr/bin":             {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/usr/bin/xray-proxya": {name: "xray-proxya", mode: 0755, uid: 0, gid: 0},
			},
			wantErr: "group-writable by non-root group",
		},
		{
			name:     "resolved parent dir world-writable rejected",
			input:    "/usr/bin/xray-proxya",
			resolved: "/usr/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/usr":                 {name: "usr", mode: os.ModeDir | 0777, uid: 0, gid: 0},
				"/usr/bin":             {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/usr/bin/xray-proxya": {name: "xray-proxya", mode: 0755, uid: 0, gid: 0},
			},
			wantErr: "world-writable",
		},
		{
			name:     "executable file itself 0775 root:root still rejected",
			input:    "/usr/bin/xray-proxya",
			resolved: "/usr/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/usr":                 {name: "usr", mode: os.ModeDir | 0775, uid: 0, gid: 0},
				"/usr/bin":             {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/usr/bin/xray-proxya": {name: "xray-proxya", mode: 0775, uid: 0, gid: 0},
			},
			wantErr: "group- or world-writable",
		},
		{
			name:     "symlink chain allows 0775 root:root parent dir",
			input:    "/usr/bin/xray-proxya-pathd",
			resolved: "/root/.local/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/root":                      {name: "root", mode: os.ModeDir | 0700, uid: 0, gid: 0},
				"/root/.local":               {name: ".local", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/root/.local/bin":           {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/root/.local/bin/xray-proxya": {name: "xray-proxya", mode: 0755, uid: 0, gid: 0},
				"/usr":                       {name: "usr", mode: os.ModeDir | 0775, uid: 0, gid: 0},
				"/usr/bin":                   {name: "bin", mode: os.ModeDir | 0775, uid: 0, gid: 0},
			},
		},
		{
			name:     "symlink chain rejects 0775 non-root group parent dir",
			input:    "/usr/bin/xray-proxya-pathd",
			resolved: "/root/.local/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/root":                        {name: "root", mode: os.ModeDir | 0700, uid: 0, gid: 0},
				"/root/.local":                 {name: ".local", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/root/.local/bin":             {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/root/.local/bin/xray-proxya": {name: "xray-proxya", mode: 0755, uid: 0, gid: 0},
				"/usr":                         {name: "usr", mode: os.ModeDir | 0775, uid: 0, gid: 42},
				"/usr/bin":                     {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
			},
			wantErr: "group-writable by non-root group",
		},
		{
			name:     "symlink chain rejects world-writable parent dir",
			input:    "/usr/bin/xray-proxya-pathd",
			resolved: "/root/.local/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/root":                        {name: "root", mode: os.ModeDir | 0700, uid: 0, gid: 0},
				"/root/.local":                 {name: ".local", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/root/.local/bin":             {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/root/.local/bin/xray-proxya": {name: "xray-proxya", mode: 0755, uid: 0, gid: 0},
				"/usr":                         {name: "usr", mode: os.ModeDir | 0777, uid: 0, gid: 0},
				"/usr/bin":                     {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
			},
			wantErr: "world-writable",
		},
		{
			name:     "non-executable regular file rejected",
			input:    "/usr/bin/xray-proxya",
			resolved: "/usr/bin/xray-proxya",
			entries: map[string]fakeRootFileInfo{
				"/usr":                 {name: "usr", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/usr/bin":             {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/usr/bin/xray-proxya": {name: "xray-proxya", mode: 0644, uid: 0, gid: 0},
			},
			wantErr: "is not executable",
		},
		{
			name:     "directory target rejected as non-regular",
			input:    "/usr/bin",
			resolved: "/usr/bin",
			entries: map[string]fakeRootFileInfo{
				"/usr":     {name: "usr", mode: os.ModeDir | 0755, uid: 0, gid: 0},
				"/usr/bin": {name: "bin", mode: os.ModeDir | 0755, uid: 0, gid: 0},
			},
			wantErr: "must be a regular executable file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateRootOwnedExecutable(
				tc.input,
				func(string) (string, error) { return tc.resolved, nil },
				func(p string) (os.FileInfo, error) {
					info, ok := tc.entries[p]
					if !ok {
						return nil, os.ErrNotExist
					}
					return info, nil
				},
			)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tc.resolved {
					t.Fatalf("got %q, want %q", got, tc.resolved)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestValidateRootOwnedExecutableTempDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("non-root ownership check requires non-root euid")
	}

	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(binDir, "xray-proxya")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}

	if _, err := ValidateRootOwnedExecutable(exe); err == nil || !strings.Contains(err.Error(), "must be owned by root") {
		t.Fatalf("expected non-root ownership error, got %v", err)
	}
}
