package service

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"xray-proxya/internal/xray"
)

func TestSystemdProviderGetStatus_SingleCallAndStates(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	if os.Geteuid() != 0 {
		userDir := filepath.Join(tempHome, ".config", "systemd", "user")
		if err := os.MkdirAll(userDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(userDir, MainUnit), []byte("[Unit]\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("running unit with MainPID and single systemctl show call", func(t *testing.T) {
		var calls [][]string
		p := &SystemdProvider{
			lookPath: func(name string) (string, error) {
				if name != "systemctl" {
					return "", errors.New("unexpected binary")
				}
				return "/usr/bin/systemctl", nil
			},
			runSystemctl: func(args ...string) ([]byte, error) {
				calls = append(calls, append([]string(nil), args...))
				return []byte(
					"Id=xray-proxya.service\n" +
						"LoadState=loaded\n" +
						"ActiveState=active\n" +
						"SubState=running\n" +
						"UnitFileState=enabled\n" +
						"MainPID=4242\n",
				), nil
			},
		}

		st, err := p.GetStatus(MainUnit)
		if err != nil {
			t.Fatalf("GetStatus failed: %v", err)
		}
		if len(calls) != 1 {
			t.Fatalf("expected 1 systemctl call, got %d: %v", len(calls), calls)
		}
		wantArgs := append(xray.SystemdScopeArgs(), "show", "--property="+systemctlShowProperties, MainUnit)
		if !reflect.DeepEqual(calls[0], wantArgs) {
			t.Fatalf("systemctl args = %v, want %v", calls[0], wantArgs)
		}
		if !st.Active || st.State != "Running" || st.PID != 4242 || !st.Enabled {
			t.Fatalf("unexpected running status: %+v", st)
		}
		if os.Geteuid() != 0 && !st.Installed {
			t.Fatalf("expected Installed=true when unit file exists, got %+v", st)
		}
	})

	t.Run("not-found unit clears Installed and sets Not Installed", func(t *testing.T) {
		p := &SystemdProvider{
			lookPath: func(string) (string, error) { return "/usr/bin/systemctl", nil },
			runSystemctl: func(args ...string) ([]byte, error) {
				return []byte(
					"Id=xray-proxya-pathd.service\n" +
						"LoadState=not-found\n" +
						"ActiveState=inactive\n" +
						"SubState=dead\n" +
						"UnitFileState=\n" +
						"MainPID=0\n",
				), nil
			},
		}

		st, err := p.GetStatus(PathdUnit)
		if err != nil {
			t.Fatalf("GetStatus failed: %v", err)
		}
		if st.Active || st.Installed || st.Enabled || st.PID != 0 || st.State != "Not Installed" {
			t.Fatalf("unexpected not-found status: %+v", st)
		}
	})

	t.Run("UnitFileState and ActiveState boundaries", func(t *testing.T) {
		cases := []struct {
			name          string
			activeState   string
			unitFileState string
			wantState     string
			wantActive    bool
			wantEnabled   bool
		}{
			{"enabled stopped", "inactive", "enabled", "Stopped", false, true},
			{"enabled-runtime running", "active", "enabled-runtime", "Running", true, true},
			{"static running", "active", "static", "Running", true, false},
			{"indirect stopped", "inactive", "indirect", "Stopped", false, false},
			{"disabled failed", "failed", "disabled", "Failed", false, false},
			{"masked stopped", "inactive", "masked", "Stopped", false, false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := &SystemdProvider{
					lookPath: func(string) (string, error) { return "/usr/bin/systemctl", nil },
					runSystemctl: func(args ...string) ([]byte, error) {
						return []byte(
							"Id=xray-proxya-sub.service\n" +
								"LoadState=loaded\n" +
								"ActiveState=" + tc.activeState + "\n" +
								"SubState=dead\n" +
								"UnitFileState=" + tc.unitFileState + "\n" +
								"MainPID=123\n",
						), nil
					},
				}

				st, err := p.GetStatus(SubUnit)
				if err != nil {
					t.Fatalf("GetStatus failed: %v", err)
				}
				if st.State != tc.wantState || st.Active != tc.wantActive || st.Enabled != tc.wantEnabled {
					t.Fatalf("got (State=%q, Active=%t, Enabled=%t), want (State=%q, Active=%t, Enabled=%t)",
						st.State, st.Active, st.Enabled, tc.wantState, tc.wantActive, tc.wantEnabled)
				}
				if !tc.wantActive && st.PID != 0 {
					t.Fatalf("inactive unit must report PID=0, got %d", st.PID)
				}
			})
		}
	})

	t.Run("systemctl missing returns Unavailable without running command", func(t *testing.T) {
		ran := false
		p := &SystemdProvider{
			lookPath: func(string) (string, error) { return "", errors.New("not found") },
			runSystemctl: func(args ...string) ([]byte, error) {
				ran = true
				return nil, nil
			},
		}
		st, err := p.GetStatus(MainUnit)
		if err != nil {
			t.Fatalf("GetStatus failed: %v", err)
		}
		if ran {
			t.Fatal("systemctl should not be invoked when LookPath fails")
		}
		if !strings.Contains(st.State, "Unavailable") {
			t.Fatalf("unexpected State %q", st.State)
		}
	})
}

func TestSystemdProviderListManaged_SingleBatchAndAlignment(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	var calls [][]string
	p := &SystemdProvider{
		lookPath: func(string) (string, error) { return "/usr/bin/systemctl", nil },
		runSystemctl: func(args ...string) ([]byte, error) {
			calls = append(calls, append([]string(nil), args...))
			// Deliberately return blocks out of request order with CRLF to test Id-based alignment.
			return []byte(strings.Join([]string{
				"Id=xray-proxya-sub.service\r",
				"LoadState=loaded\r",
				"ActiveState=inactive\r",
				"SubState=dead\r",
				"UnitFileState=disabled\r",
				"MainPID=0\r",
				"\r",
				"Id=xray-proxya.service\r",
				"LoadState=loaded\r",
				"ActiveState=active\r",
				"SubState=running\r",
				"UnitFileState=enabled\r",
				"MainPID=9001\r",
				"\r",
				"Id=xray-proxya-pathd.service\r",
				"LoadState=not-found\r",
				"ActiveState=inactive\r",
				"SubState=dead\r",
				"UnitFileState=\r",
				"MainPID=0\r",
			}, "\n")), nil
		},
	}

	statuses, err := p.ListManaged(nil)
	if err != nil {
		t.Fatalf("ListManaged failed: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected exactly 1 batch systemctl call, got %d: %v", len(calls), calls)
	}
	wantArgs := append(xray.SystemdScopeArgs(), "show", "--property="+systemctlShowProperties, MainUnit, PathdUnit, SubUnit)
	if !reflect.DeepEqual(calls[0], wantArgs) {
		t.Fatalf("batch systemctl args = %v, want %v", calls[0], wantArgs)
	}
	if len(statuses) != 3 {
		t.Fatalf("expected 3 statuses, got %d", len(statuses))
	}

	// Order must match MainUnit, PathdUnit, SubUnit
	if statuses[0].UnitName != MainUnit || !statuses[0].Active || statuses[0].State != "Running" || statuses[0].PID != 9001 || !statuses[0].Enabled {
		t.Fatalf("unexpected MainUnit status: %+v", statuses[0])
	}
	if statuses[1].UnitName != PathdUnit || statuses[1].Active || statuses[1].State != "Not Installed" || statuses[1].Installed || statuses[1].Enabled {
		t.Fatalf("unexpected PathdUnit status: %+v", statuses[1])
	}
	if statuses[2].UnitName != SubUnit || statuses[2].Active || statuses[2].State != "Stopped" || statuses[2].Enabled || statuses[2].PID != 0 {
		t.Fatalf("unexpected SubUnit status: %+v", statuses[2])
	}

	// Empty unit list guard must not invoke systemctl
	emptyStatuses, err := p.getStatuses(nil)
	if err != nil {
		t.Fatalf("getStatuses(nil) failed: %v", err)
	}
	if len(emptyStatuses) != 0 {
		t.Fatalf("expected 0 statuses for empty input, got %d", len(emptyStatuses))
	}
	if len(calls) != 1 {
		t.Fatalf("expected no extra systemctl call for empty unit list, got %d", len(calls))
	}
}
