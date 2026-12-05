package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xray-proxya/internal/config"
)

func TestBuildSystemdServiceContentUsesJournaldAndSandbox(t *testing.T) {
	content := BuildSystemdServiceContent(RootManagerBinary, "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin", "/root/.config/xray-proxya", "CAP_NET_BIND_SERVICE", true, true)
	for _, required := range []string{
		"User=root", "ExecStart=/root/.local/bin/xray-proxya run",
		"Type=exec",
		"NoNewPrivileges=yes", "ProtectSystem=strict",
		"ReadWritePaths=/root/.config/xray-proxya /root/.local/share/xray-proxya",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
	} {
		if !strings.Contains(content, required) {
			t.Fatalf("unit missing %q:\n%s", required, content)
		}
	}
	if strings.Contains(content, "StandardOutput=") || strings.Contains(content, "StandardError=") {
		t.Fatalf("unit must send logs to journald:\n%s", content)
	}
}

func TestBuildSystemdServiceContentDecoupledFromTunnel(t *testing.T) {
	content := BuildSystemdServiceContent(RootManagerBinary, "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin", "/root/.config/xray-proxya", "CAP_NET_BIND_SERVICE", true, true)
	if !strings.Contains(content, "After=network-online.target he-tunnel.service he-tunnel-he-ipv6.service") {
		t.Fatalf("expected soft After ordering for he-tunnel, got:\n%s", content)
	}
	for _, forbidden := range []string{"Requires=he-tunnel", "Wants=he-tunnel", "PartOf=he-tunnel"} {
		if strings.Contains(content, forbidden) {
			t.Fatalf("forbidden strong dependency %q found in unit:\n%s", forbidden, content)
		}
	}
}

func TestBuildSubServiceContent(t *testing.T) {
	content := BuildSubServiceContent(RootManagerBinary, "/root/.local/share/xray-proxya", "/root/.config/xray-proxya", "/root/.local/share/xray-proxya/bin", true)
	for _, required := range []string{
		"ExecStartPre=/root/.local/bin/xray-proxya sub validate",
		"ExecStart=/root/.local/bin/xray-proxya sub run",
		"NoNewPrivileges=yes", "ProtectSystem=strict",
	} {
		if !strings.Contains(content, required) {
			t.Fatalf("template missing %q:\n%s", required, content)
		}
	}
}

func TestUserUnitDoesNotRequestCapabilities(t *testing.T) {
	content := BuildSystemdServiceContent("/home/ailing/.local/bin/xray-proxya", "/home/ailing/.local/share/xray-proxya", "/home/ailing/.local/share/xray-proxya/bin", "/home/ailing/.config/xray-proxya", "", false, true)
	if strings.Contains(content, "CapabilityBoundingSet=") || strings.Contains(content, "AmbientCapabilities=") || strings.Contains(content, "User=root") {
		t.Fatalf("user service must not request root capabilities:\n%s", content)
	}
}

func TestGatewayUnitExposesTUNDeviceOnlyForGateway(t *testing.T) {
	content := BuildSystemdServiceContent(RootManagerBinary, "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin", "/root/.config/xray-proxya", "CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW", true, false)
	if !strings.Contains(content, "PrivateDevices=no") {
		t.Fatalf("gateway unit must expose /dev/net/tun:\n%s", content)
	}
}

func TestBuildPathdServiceContent(t *testing.T) {
	content := BuildPathdServiceContent("/root/.local/share/xray-proxya/bin/pathd", "/root/.config/xray-proxya/pathd.json")
	for _, required := range []string{
		"Description=Xray-Proxya PathLink Agent",
		"ConditionPathExists=/root/.config/xray-proxya/pathd.json",
		"StartLimitIntervalSec=60s",
		"StartLimitBurst=5",
		"User=root",
		"SELinuxContext=-system_u:system_r:xray_proxya_pathd_t:s0",
		"ExecStart=/root/.local/share/xray-proxya/bin/pathd serve --config /root/.config/xray-proxya/pathd.json",
		"CapabilityBoundingSet=CAP_NET_RAW",
		"AmbientCapabilities=CAP_NET_RAW",
	} {
		if !strings.Contains(content, required) {
			t.Fatalf("pathd service missing %q:\n%s", required, content)
		}
	}

	unitIdx := strings.Index(content, "[Unit]")
	svcIdx := strings.Index(content, "[Service]")
	if unitIdx < 0 || svcIdx <= unitIdx {
		t.Fatalf("unexpected section layout:\n%s", content)
	}
	unitSection := content[unitIdx:svcIdx]
	for _, inUnit := range []string{
		"ConditionPathExists=/root/.config/xray-proxya/pathd.json",
		"StartLimitIntervalSec=60s",
		"StartLimitBurst=5",
	} {
		if !strings.Contains(unitSection, inUnit) {
			t.Fatalf("[Unit] section missing %q:\n%s", inUnit, unitSection)
		}
	}
	serviceSection := content[svcIdx:]
	if !strings.Contains(serviceSection, "SELinuxContext=-system_u:system_r:xray_proxya_pathd_t:s0") {
		t.Fatalf("[Service] section missing SELinuxContext:\n%s", serviceSection)
	}
}

func TestShouldInstallSystemdPathdUnit(t *testing.T) {
	cases := []struct {
		name   string
		cfg    *config.UserConfig
		system bool
		want   bool
	}{
		{"system server", &config.UserConfig{Role: config.RoleServer}, true, true},
		{"user server", &config.UserConfig{Role: config.RoleServer}, false, false},
		{"system gateway", &config.UserConfig{Role: config.RoleGateway}, true, false},
		{"system empty role", &config.UserConfig{}, true, false},
		{"system nil config", nil, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldInstallSystemdPathdUnit(tc.cfg, tc.system); got != tc.want {
				t.Fatalf("shouldInstallSystemdPathdUnit(%+v, %t) = %t, want %t", tc.cfg, tc.system, got, tc.want)
			}
		})
	}
}

func TestRemoveStalePathdUnitIfSafe(t *testing.T) {
	t.Run("missing unit is no-op", func(t *testing.T) {
		unitPath := filepath.Join(t.TempDir(), PathdUnit)
		disableCalled := false
		err := removeStalePathdUnitIfSafe(
			unitPath,
			func() bool { t.Fatal("isActive should not be called for missing unit"); return false },
			func() error { disableCalled = true; return nil },
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if disableCalled {
			t.Fatal("disable should not be called for missing unit")
		}
	})

	t.Run("active unit is preserved", func(t *testing.T) {
		unitPath := filepath.Join(t.TempDir(), PathdUnit)
		if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0644); err != nil {
			t.Fatal(err)
		}
		disableCalled := false
		err := removeStalePathdUnitIfSafe(
			unitPath,
			func() bool { return true },
			func() error { disableCalled = true; return nil },
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if disableCalled {
			t.Fatal("disable should not be called for active unit")
		}
		if _, err := os.Stat(unitPath); err != nil {
			t.Fatalf("active unit should remain on disk: %v", err)
		}
	})

	t.Run("inactive stale unit is disabled and removed", func(t *testing.T) {
		unitPath := filepath.Join(t.TempDir(), PathdUnit)
		if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0644); err != nil {
			t.Fatal(err)
		}
		disableCalled := false
		err := removeStalePathdUnitIfSafe(
			unitPath,
			func() bool { return false },
			func() error { disableCalled = true; return nil },
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !disableCalled {
			t.Fatal("expected disable to be called before removing stale unit")
		}
		if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
			t.Fatalf("expected stale unit to be removed, stat err = %v", err)
		}
	})
}

func TestBuildGatewayRestoreServiceContent(t *testing.T) {
	content := BuildGatewayRestoreServiceContent(RootManagerBinary)
	for _, required := range []string{
		"Description=Xray-Proxya Gateway Runtime Restore",
		"After=xray-proxya.service",
		"BindsTo=xray-proxya.service",
		"PartOf=xray-proxya.service",
		"Type=oneshot",
		"User=root",
		"SELinuxContext=-system_u:system_r:xray_proxya_gateway_t:s0",
		"ExecStart=/root/.local/bin/xray-proxya gateway system-restore",
		"RemainAfterExit=no",
	} {
		if !strings.Contains(content, required) {
			t.Fatalf("gateway restore service missing %q:\n%s", required, content)
		}
	}
}

func TestNormalizeUnitName(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"", MainUnit, false},
		{"xray-proxya", MainUnit, false},
		{"core", MainUnit, false},
		{MainUnit, MainUnit, false},
		{"xray-proxya-gateway-restore", GatewayRestoreUnit, false},
		{"gateway-restore", GatewayRestoreUnit, false},
		{GatewayRestoreUnit, GatewayRestoreUnit, false},
		{"xray-proxya-pathd", PathdUnit, false},
		{"pathd", PathdUnit, false},
		{PathdUnit, PathdUnit, false},
		{"xray-proxya-sub", SubUnit, false},
		{"sub", SubUnit, false},
		{SubUnit, SubUnit, false},
		{"xray-proxya-sub@default.service", SubUnit, false},
		{"ssh.service", "", true},
		{"unknown", "", true},
	}

	for _, tt := range tests {
		got, err := NormalizeUnitName(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("NormalizeUnitName(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("NormalizeUnitName(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestDirectRootServiceAllowsSudoLoginShellButRejectsDirectSudo(t *testing.T) {
	for _, test := range []struct {
		euid                           int
		sudoUser, sudoUID, sudoCommand string
		wantError                      bool
	}{
		{euid: 0},
		{euid: 1000, wantError: true},
		{euid: 0, sudoUser: "ailing", sudoUID: "1000", sudoCommand: "/bin/bash"},
		{euid: 0, sudoUser: "ailing", sudoUID: "1000", sudoCommand: "/bin/zsh"},
		{euid: 0, sudoUser: "ailing", sudoUID: "1000", sudoCommand: "/bin/su"},
		{euid: 0, sudoUser: "ailing", sudoUID: "1000", sudoCommand: "/usr/bin/su -"},
		{euid: 0, sudoUser: "ailing", sudoUID: "1000", sudoCommand: "/root/.local/bin/xray-proxya service install", wantError: true},
		{euid: 0, sudoUser: "ailing", sudoUID: "1000", wantError: true},
	} {
		if err := DirectRootServiceErrorFor(test.euid, test.sudoUser, test.sudoUID, test.sudoCommand); (err != nil) != test.wantError {
			t.Fatalf("DirectRootServiceErrorFor(%d, %q, %q, %q) = %v, want error %t", test.euid, test.sudoUser, test.sudoUID, test.sudoCommand, err, test.wantError)
		}
	}
}

func TestMainUnitCapabilities(t *testing.T) {
	gwCfg := &config.UserConfig{Role: config.RoleGateway}
	if caps := MainUnitCapabilities(gwCfg); !strings.Contains(caps, "CAP_NET_ADMIN") {
		t.Fatalf("gateway capabilities missing CAP_NET_ADMIN: %s", caps)
	}

	serverCfg := &config.UserConfig{Role: config.RoleServer}
	if caps := MainUnitCapabilities(serverCfg); strings.Contains(caps, "CAP_NET_ADMIN") {
		t.Fatalf("server capabilities should not include CAP_NET_ADMIN: %s", caps)
	}

	serverDynCfg := &config.UserConfig{
		Role: config.RoleServer,
		Endpoints: map[string]config.EndpointConfig{
			"he-pool": {Type: config.EndpointTypeDynamicV6},
		},
	}
	if caps := MainUnitCapabilities(serverDynCfg); !strings.Contains(caps, "CAP_NET_ADMIN") {
		t.Fatalf("server with dynamic-v6 capabilities missing CAP_NET_ADMIN: %s", caps)
	}
}

func TestParseUnitShowState(t *testing.T) {
	tests := []struct {
		name          string
		output        string
		wantState     string
		wantInstalled bool
	}{
		{
			name: "not found first",
			output: `LoadState=not-found
ActiveState=inactive`,
			wantState:     "Not Installed",
			wantInstalled: false,
		},
		{
			name: "active first, not found second",
			output: `ActiveState=inactive
LoadState=not-found`,
			wantState:     "Not Installed",
			wantInstalled: false,
		},
		{
			name: "failed service",
			output: `LoadState=loaded
ActiveState=failed`,
			wantState:     "Failed",
			wantInstalled: true,
		},
		{
			name: "stopped service",
			output: `LoadState=loaded
ActiveState=inactive`,
			wantState:     "Stopped",
			wantInstalled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotState, gotInstalled := parseUnitShowState(tt.output)
			if gotState != tt.wantState || gotInstalled != tt.wantInstalled {
				t.Fatalf("parseUnitShowState() = (%q, %t), want (%q, %t)", gotState, gotInstalled, tt.wantState, tt.wantInstalled)
			}
		})
	}
}

func TestValidateServiceStartGatewayRejectsNonRoot(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)
	cfg := &config.UserConfig{
		Role: config.RoleGateway,
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("save config: %v", err)
	}

	if os.Geteuid() != 0 {
		if err := ValidateServiceStart(MainUnit); err == nil {
			t.Fatal("expected ValidateServiceStart to reject gateway role for non-root")
		}
		manager := NewManager()
		if err := manager.ExecuteAction("start", MainUnit, false); err == nil {
			t.Fatal("expected ExecuteAction to reject gateway role start for non-root")
		}
	}
}

func TestBaseServiceName(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"xray-proxya.service", "xray-proxya"},
		{"xray-proxya", "xray-proxya"},
		{"core", "xray-proxya"},
		{"xray-proxya-sub.service", "xray-proxya-sub"},
		{"sub", "xray-proxya-sub"},
		{"xray-proxya-pathd.service", "xray-proxya-pathd"},
		{"pathd", "xray-proxya-pathd"},
	}
	for _, c := range cases {
		got := BaseServiceName(c.input)
		if got != c.expected {
			t.Errorf("BaseServiceName(%q) = %q; want %q", c.input, got, c.expected)
		}
	}
}

func TestInitProvidersInterface(t *testing.T) {
	systemd := GetProvider(InitSystemd)
	if systemd.Type() != InitSystemd {
		t.Errorf("expected InitSystemd, got %v", systemd.Type())
	}

	openrc := GetProvider(InitOpenRC)
	if openrc.Type() != InitOpenRC {
		t.Errorf("expected InitOpenRC, got %v", openrc.Type())
	}
	if openrc.UnitDirectory() != "/etc/init.d" {
		t.Errorf("expected /etc/init.d, got %s", openrc.UnitDirectory())
	}
	if openrc.UnitPath(MainUnit) != "/etc/init.d/xray-proxya" {
		t.Errorf("expected /etc/init.d/xray-proxya, got %s", openrc.UnitPath(MainUnit))
	}

	procd := GetProvider(InitProcd)
	if procd.Type() != InitProcd {
		t.Errorf("expected InitProcd, got %v", procd.Type())
	}
	if procd.UnitDirectory() != "/etc/init.d" {
		t.Errorf("expected /etc/init.d, got %s", procd.UnitDirectory())
	}
	if procd.UnitPath(MainUnit) != "/etc/init.d/xray-proxya" {
		t.Errorf("expected /etc/init.d/xray-proxya, got %s", procd.UnitPath(MainUnit))
	}
}

func TestDetectInitSystemReturnsValid(t *testing.T) {
	detected := DetectInitSystem()
	if detected == InitUnknown {
		t.Logf("Notice: host detected as InitUnknown")
	} else {
		t.Logf("Host detected init system: %s", detected)
	}
}

func TestOpenRCAndProcdRejectNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping non-root check when running as root")
	}

	openrc := NewOpenRCProvider()
	if err := openrc.Start(MainUnit); err == nil {
		t.Error("expected OpenRC Start to reject non-root execution")
	}
	if err := openrc.Install(nil); err == nil {
		t.Error("expected OpenRC Install to reject non-root execution")
	}

	procd := NewProcdProvider()
	if err := procd.Start(MainUnit); err == nil {
		t.Error("expected Procd Start to reject non-root execution")
	}
	if err := procd.Install(nil); err == nil {
		t.Error("expected Procd Install to reject non-root execution")
	}
}

func TestBuildOpenRCServiceContent(t *testing.T) {
	content := BuildOpenRCServiceContent("/root/.local/bin/xray-proxya", "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin")
	for _, expected := range []string{
		"#!/sbin/openrc-run",
		"umask=0077",
		`command="/root/.local/bin/xray-proxya"`,
		`command_args="run"`,
		`supervisor="supervise-daemon"`,
		`respawn_delay=2`,
		`respawn_max=5`,
		`respawn_period=60`,
		`retry="TERM/15/KILL/5"`,
		`checkpath -f -m 0600 -o root:root "$output_log" "$error_log"`,
		`output_log="/var/log/${RC_SVCNAME}.log"`,
		`export XRAY_LOCATION_ASSET="/root/.local/share/xray-proxya/bin"`,
		`stop_post()`,
		`"$command" gateway system-down`,
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("expected OpenRC content to contain %q, but did not:\n%s", expected, content)
		}
	}
}

func TestBuildOpenRCPathdServiceContent(t *testing.T) {
	content := BuildOpenRCPathdServiceContent("/root/.local/share/xray-proxya/bin/pathd", "/root/.config/xray-proxya/pathd.json")
	for _, expected := range []string{
		"#!/sbin/openrc-run",
		"umask=0077",
		`no_new_privs="yes"`,
		`command="/root/.local/share/xray-proxya/bin/pathd"`,
		`command_args="serve --config /root/.config/xray-proxya/pathd.json"`,
		`checkpath -f -m 0600 -o root:root "$output_log" "$error_log"`,
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("expected OpenRC pathd content to contain %q, but did not:\n%s", expected, content)
		}
	}
}

func TestBuildProcdServiceContent(t *testing.T) {
	content := BuildProcdServiceContent("/root/.local/bin/xray-proxya", "/root/.local/share/xray-proxya", "/usr/share/xray")
	for _, expected := range []string{
		"#!/bin/sh /etc/rc.common",
		"USE_PROCD=1",
		"START=95",
		`PROG="/root/.local/bin/xray-proxya"`,
		`ASSETDIR="/usr/share/xray"`,
		`procd_set_param command "$PROG" run`,
		`procd_set_param env XRAY_LOCATION_ASSET="$ASSETDIR"`,
		`procd_set_param respawn 3600 2 5`,
		`procd_set_param term_timeout 15`,
		`"$PROG" gateway system-down`,
		"PROXYA_PROCD_RESTARTING=1",
		"PROXYA_SKIP_STOP_DOWN",
		"service_triggers()",
		`procd_add_reload_trigger "network" "firewall"`,
		"reload_service()",
		`"$PROG" gateway system-sync >/dev/null 2>&1 || restart`,
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("expected Procd content to contain %q, but did not:\n%s", expected, content)
		}
	}
	if strings.Contains(content, `chmod 0700 "$WORKDIR" "$ASSETDIR"`) {
		t.Errorf("procd script must not chmod 0700 ASSETDIR:\n%s", content)
	}
}

func TestBuildProcdPathdServiceContent(t *testing.T) {
	content := BuildProcdPathdServiceContent("/root/.local/share/xray-proxya/bin/pathd", "/root/.config/xray-proxya/pathd.json")
	for _, expected := range []string{
		"#!/bin/sh /etc/rc.common",
		"USE_PROCD=1",
		`PROG="/root/.local/share/xray-proxya/bin/pathd"`,
		`CONF="/root/.config/xray-proxya/pathd.json"`,
		"procd_set_param no_new_privs 1",
		"procd_set_param term_timeout 15",
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("expected Procd pathd content to contain %q, but did not:\n%s", expected, content)
		}
	}
}

func TestResolveOpenRCPid(t *testing.T) {
	tempDir := t.TempDir()
	pidFile := filepath.Join(tempDir, "xray-proxya.pid")
	procDir := filepath.Join(tempDir, "proc")

	// Case 1: PID file does not exist
	if pid := resolveOpenRCPid(pidFile, procDir); pid != 0 {
		t.Fatalf("expected 0 for missing pidfile, got %d", pid)
	}

	// Case 2: PID file exists, but no proc children (fallback to supervisor PID)
	if err := os.WriteFile(pidFile, []byte("1234\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if pid := resolveOpenRCPid(pidFile, procDir); pid != 1234 {
		t.Fatalf("expected 1234 for missing proc children, got %d", pid)
	}

	// Case 3: Proc children file exists and has child PID
	childPath := filepath.Join(procDir, "1234", "task", "1234")
	if err := os.MkdirAll(childPath, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(childPath, "children"), []byte("5678 9999\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if pid := resolveOpenRCPid(pidFile, procDir); pid != 5678 {
		t.Fatalf("expected 5678 for resolved child PID, got %d", pid)
	}
}

type mockInitProvider struct {
	initType      InitType
	restartCalled bool
}

func (m *mockInitProvider) Install(cfg *config.UserConfig) error { return nil }
func (m *mockInitProvider) Uninstall() error                     { return nil }
func (m *mockInitProvider) Start(unit string) error              { return nil }
func (m *mockInitProvider) Stop(unit string) error               { return nil }
func (m *mockInitProvider) Restart(unit string) error {
	m.restartCalled = true
	return nil
}
func (m *mockInitProvider) Enable(unit string, now bool) error                   { return nil }
func (m *mockInitProvider) Disable(unit string, now bool) error                  { return nil }
func (m *mockInitProvider) GetStatus(unit string) (Status, error)                { return Status{}, nil }
func (m *mockInitProvider) ListManaged(cfg *config.UserConfig) ([]Status, error) { return nil, nil }
func (m *mockInitProvider) IsActive(unit string) bool                            { return true }
func (m *mockInitProvider) IsEnabled(unit string) bool                           { return true }
func (m *mockInitProvider) IsInstalled(unit string) bool                         { return true }
func (m *mockInitProvider) Type() InitType                                       { return m.initType }
func (m *mockInitProvider) Detect() bool                                         { return true }
func (m *mockInitProvider) UnitPath(unit string) string                          { return "/test/" + unit }
func (m *mockInitProvider) UnitDirectory() string                                { return "/test" }

func TestManagerRestartMainUnitNonSystemdDoesNotDeadlock(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	for _, initType := range []InitType{InitOpenRC, InitProcd} {
		t.Run(string(initType), func(t *testing.T) {
			mock := &mockInitProvider{initType: initType}
			mgr := NewManagerWithProvider(mock)

			done := make(chan error, 1)
			go func() {
				done <- mgr.ExecuteAction("restart", MainUnit, false)
			}()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("unexpected restart error: %v", err)
				}
				if !mock.restartCalled {
					t.Fatalf("expected restart to be called on provider")
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("ExecuteAction deadlock detected for %s", initType)
			}
		})
	}
}

func TestValidateRootManagerBinary(t *testing.T) {
	t.Run("accepts canonical root manager binary", func(t *testing.T) {
		validated := ""
		got, err := validateRootManagerBinary(
			RootManagerBinary,
			func(p string) (string, error) { return p, nil },
			func(p string) (string, error) { validated = p; return p, nil },
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != RootManagerBinary || validated != RootManagerBinary {
			t.Fatalf("got (%q, validated=%q), want %q", got, validated, RootManagerBinary)
		}
	})

	t.Run("accepts packaged binary path", func(t *testing.T) {
		validated := ""
		got, err := validateRootManagerBinary(
			PackagedManagerBinary,
			func(p string) (string, error) { return p, nil },
			func(p string) (string, error) { validated = p; return p, nil },
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != PackagedManagerBinary || validated != PackagedManagerBinary {
			t.Fatalf("got (%q, validated=%q), want %q", got, validated, PackagedManagerBinary)
		}
	})

	t.Run("accepts symlink resolving to packaged binary", func(t *testing.T) {
		got, err := validateRootManagerBinary(
			"/usr/bin/pathd",
			func(p string) (string, error) { return PackagedManagerBinary, nil },
			func(p string) (string, error) { return p, nil },
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != PackagedManagerBinary {
			t.Fatalf("got %q, want %q", got, PackagedManagerBinary)
		}
	})

	t.Run("rejects arbitrary paths", func(t *testing.T) {
		for _, bad := range []string{
			"/tmp/xray-proxya",
			"/usr/local/bin/xray-proxya",
			"/home/ailing/.local/bin/xray-proxya",
			"/usr/bin/other-binary",
		} {
			validateCalled := false
			_, err := validateRootManagerBinary(
				bad,
				func(p string) (string, error) { return p, nil },
				func(p string) (string, error) { validateCalled = true; return p, nil },
			)
			if err == nil {
				t.Fatalf("expected error for arbitrary path %q", bad)
			}
			if validateCalled {
				t.Fatalf("validateExec should not be called for rejected path %q", bad)
			}
		}
	})

	t.Run("propagates symlink and executable validation errors", func(t *testing.T) {
		if _, err := validateRootManagerBinary(
			PackagedManagerBinary,
			func(p string) (string, error) { return "", os.ErrNotExist },
			func(p string) (string, error) { return p, nil },
		); err == nil {
			t.Fatal("expected symlink resolution error")
		}

		if _, err := validateRootManagerBinary(
			PackagedManagerBinary,
			func(p string) (string, error) { return p, nil },
			func(p string) (string, error) { return "", os.ErrPermission },
		); err == nil {
			t.Fatal("expected executable validation error")
		}
	})
}

func TestOpenRCAndProcdTemplatesUseAcceptedBinaryPath(t *testing.T) {
	procdMain := BuildProcdServiceContent(PackagedManagerBinary, "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin")
	if !strings.Contains(procdMain, `PROG="/usr/bin/xray-proxya"`) {
		t.Fatalf("procd main unit did not embed %q:\n%s", PackagedManagerBinary, procdMain)
	}
	if strings.Contains(procdMain, RootManagerBinary) {
		t.Fatalf("procd main unit unexpectedly referenced %q:\n%s", RootManagerBinary, procdMain)
	}

	procdSub := BuildProcdSubServiceContent(PackagedManagerBinary, "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin")
	if !strings.Contains(procdSub, `PROG="/usr/bin/xray-proxya"`) {
		t.Fatalf("procd sub unit did not embed %q:\n%s", PackagedManagerBinary, procdSub)
	}
	if strings.Contains(procdSub, RootManagerBinary) {
		t.Fatalf("procd sub unit unexpectedly referenced %q:\n%s", RootManagerBinary, procdSub)
	}

	openrcMain := BuildOpenRCServiceContent(PackagedManagerBinary, "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin")
	if !strings.Contains(openrcMain, `command="/usr/bin/xray-proxya"`) {
		t.Fatalf("openrc main unit did not embed %q:\n%s", PackagedManagerBinary, openrcMain)
	}
	if strings.Contains(openrcMain, RootManagerBinary) {
		t.Fatalf("openrc main unit unexpectedly referenced %q:\n%s", RootManagerBinary, openrcMain)
	}

	openrcSub := BuildOpenRCSubServiceContent(PackagedManagerBinary, "/root/.local/share/xray-proxya", "/root/.local/share/xray-proxya/bin")
	for _, want := range []string{`command="/usr/bin/xray-proxya"`, `"/usr/bin/xray-proxya" sub validate`} {
		if !strings.Contains(openrcSub, want) {
			t.Fatalf("openrc sub unit missing %q:\n%s", want, openrcSub)
		}
	}
	if strings.Contains(openrcSub, RootManagerBinary) {
		t.Fatalf("openrc sub unit unexpectedly referenced %q:\n%s", RootManagerBinary, openrcSub)
	}
}



