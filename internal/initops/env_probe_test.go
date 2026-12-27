package initops

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gatewayconf"
)

type fakeFileInfo struct {
	name string
	dir  bool
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0755 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.dir }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeDirEntry struct {
	name string
	dir  bool
}

func (d fakeDirEntry) Name() string               { return d.name }
func (d fakeDirEntry) IsDir() bool                { return d.dir }
func (d fakeDirEntry) Type() fs.FileMode          { return 0 }
func (d fakeDirEntry) Info() (fs.FileInfo, error) { return fakeFileInfo{name: d.name, dir: d.dir}, nil }

func emptyEnvProbe() *GatewayEnvProbe {
	return &GatewayEnvProbe{
		LookPath:        func(string) (string, error) { return "", errors.New("not found") },
		Stat:            func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		ReadDir:         func(string) ([]os.DirEntry, error) { return nil, os.ErrNotExist },
		ReadFile:        func(string) ([]byte, error) { return nil, os.ErrNotExist },
		DetectDefaultIF: func() (string, error) { return "eth0", nil },
		ListInterfaces: func() ([]EnvInterface, error) {
			return []EnvInterface{
				{Name: "lo", Flags: net.FlagLoopback | net.FlagUp, Addrs: []net.IP{net.ParseIP("127.0.0.1")}},
				{Name: "eth0", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("203.0.113.10")}},
			}, nil
		},
	}
}

func TestDetectGatewayEnvDefaults_DnsmasqProbes(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		got := DetectGatewayEnvDefaults(nil, emptyEnvProbe())
		if got.HasDnsmasq || got.DNSMode != "" {
			t.Fatalf("expected no dnsmasq, got %+v", got)
		}
	})

	t.Run("via LookPath", func(t *testing.T) {
		p := emptyEnvProbe()
		p.LookPath = func(bin string) (string, error) {
			if bin == "dnsmasq" {
				return "/usr/sbin/dnsmasq", nil
			}
			return "", errors.New("not found")
		}
		got := DetectGatewayEnvDefaults(nil, p)
		if !got.HasDnsmasq || got.DNSMode != config.DNSModeLocal {
			t.Fatalf("expected dnsmasq local mode via LookPath, got %+v", got)
		}
	})

	t.Run("via standard path stat", func(t *testing.T) {
		p := emptyEnvProbe()
		p.Stat = func(path string) (os.FileInfo, error) {
			if path == "/usr/sbin/dnsmasq" {
				return fakeFileInfo{name: "dnsmasq"}, nil
			}
			return nil, os.ErrNotExist
		}
		got := DetectGatewayEnvDefaults(nil, p)
		if !got.HasDnsmasq || got.DNSMode != config.DNSModeLocal {
			t.Fatalf("expected dnsmasq local mode via /usr/sbin/dnsmasq stat, got %+v", got)
		}
	})

	t.Run("via init script stat", func(t *testing.T) {
		p := emptyEnvProbe()
		p.Stat = func(path string) (os.FileInfo, error) {
			if path == "/etc/init.d/dnsmasq" {
				return fakeFileInfo{name: "dnsmasq"}, nil
			}
			return nil, os.ErrNotExist
		}
		got := DetectGatewayEnvDefaults(nil, p)
		if !got.HasDnsmasq || got.DNSMode != config.DNSModeLocal {
			t.Fatalf("expected dnsmasq local mode via init script, got %+v", got)
		}
	})

	t.Run("via proc comm fallback", func(t *testing.T) {
		p := emptyEnvProbe()
		p.ReadDir = func(dir string) ([]os.DirEntry, error) {
			if dir == "/proc" {
				return []os.DirEntry{
					fakeDirEntry{name: "self", dir: true},
					fakeDirEntry{name: "101", dir: true},
					fakeDirEntry{name: "202", dir: true},
				}, nil
			}
			return nil, os.ErrNotExist
		}
		p.ReadFile = func(path string) ([]byte, error) {
			if path == "/proc/202/comm" {
				return []byte("dnsmasq\n"), nil
			}
			return []byte("sshd\n"), nil
		}
		got := DetectGatewayEnvDefaults(nil, p)
		if !got.HasDnsmasq || got.DNSMode != config.DNSModeLocal {
			t.Fatalf("expected dnsmasq local mode via /proc comm, got %+v", got)
		}
	})
}

func TestDetectGatewayEnvDefaults_LANIPAndNAT(t *testing.T) {
	t.Run("OpenWrt router eth0 WAN + br-lan with IPv4", func(t *testing.T) {
		p := emptyEnvProbe()
		p.ListInterfaces = func() ([]EnvInterface, error) {
			return []EnvInterface{
				{Name: "lo", Flags: net.FlagLoopback | net.FlagUp, Addrs: []net.IP{net.ParseIP("127.0.0.1")}},
				{Name: "eth0", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("198.51.100.2")}},
				{Name: "eth1", Flags: net.FlagUp, Addrs: nil},
				{Name: "br-lan", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("192.168.1.1")}},
			}, nil
		}
		got := DetectGatewayEnvDefaults(nil, p)
		if !got.LANHasIP || !got.NATDisabled {
			t.Fatalf("expected LANHasIP=true and NATDisabled=true for br-lan with IP, got %+v", got)
		}
		if len(got.ScannedLANs) == 0 || got.ScannedLANs[0] != "br-lan" {
			t.Fatalf("expected br-lan prioritized first in ScannedLANs, got %+v", got.ScannedLANs)
		}
	})

	t.Run("OpenWrt side-router br-lan is default route with IP", func(t *testing.T) {
		p := emptyEnvProbe()
		p.DetectDefaultIF = func() (string, error) { return "br-lan", nil }
		p.ListInterfaces = func() ([]EnvInterface, error) {
			return []EnvInterface{
				{Name: "lo", Flags: net.FlagLoopback | net.FlagUp, Addrs: []net.IP{net.ParseIP("127.0.0.1")}},
				{Name: "br-lan", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("192.168.1.2")}},
			}, nil
		}
		got := DetectGatewayEnvDefaults(nil, p)
		if !got.LANHasIP || !got.NATDisabled {
			t.Fatalf("expected br-lan with IP to disable NAT even when default route, got %+v", got)
		}
	})

	t.Run("single-NIC WAN only keeps NAT enabled", func(t *testing.T) {
		got := DetectGatewayEnvDefaults(nil, emptyEnvProbe())
		if got.LANHasIP || got.NATDisabled {
			t.Fatalf("expected single-NIC WAN-only host to keep NAT enabled, got %+v", got)
		}
	})

	t.Run("unnumbered LAN or link-local only keeps NAT enabled", func(t *testing.T) {
		p := emptyEnvProbe()
		p.ListInterfaces = func() ([]EnvInterface, error) {
			return []EnvInterface{
				{Name: "lo", Flags: net.FlagLoopback | net.FlagUp, Addrs: []net.IP{net.ParseIP("127.0.0.1")}},
				{Name: "eth0", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("203.0.113.10")}},
				{Name: "eth1", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("fe80::1")}},
				{Name: "docker0", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("172.17.0.1")}},
				{Name: "proxya-tun", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("198.18.0.1")}},
			}, nil
		}
		got := DetectGatewayEnvDefaults(nil, p)
		if got.LANHasIP || got.NATDisabled {
			t.Fatalf("link-local-only eth1 + excluded docker0/proxya-tun must not disable NAT, got %+v", got)
		}
	})

	t.Run("explicit defined LAN with ULA IPv6 disables NAT", func(t *testing.T) {
		p := emptyEnvProbe()
		p.ListInterfaces = func() ([]EnvInterface, error) {
			return []EnvInterface{
				{Name: "eth0", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("203.0.113.10")}},
				{Name: "eth2", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("fd00:82::1")}},
			}, nil
		}
		got := DetectGatewayEnvDefaults([]string{"eth2"}, p)
		if !got.LANHasIP || !got.NATDisabled {
			t.Fatalf("expected defined LAN with ULA IPv6 to set NATDisabled=true, got %+v", got)
		}
	})

	t.Run("explicit defined LAN without IP keeps NAT enabled even if other iface has IP", func(t *testing.T) {
		p := emptyEnvProbe()
		p.ListInterfaces = func() ([]EnvInterface, error) {
			return []EnvInterface{
				{Name: "eth0", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("203.0.113.10")}},
				{Name: "eth1", Flags: net.FlagUp, Addrs: nil},
				{Name: "br-lan", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("192.168.1.1")}},
			}, nil
		}
		got := DetectGatewayEnvDefaults([]string{"eth1"}, p)
		if got.LANHasIP || got.NATDisabled {
			t.Fatalf("expected explicit unnumbered LAN to keep NAT enabled, got %+v", got)
		}
	})
}

func TestInitopsRun_FreshGatewayEnvAwareDefaultsAndAutoConfig(t *testing.T) {
	t.Run("OpenWrt environment sets dns_mode local and nat false in AUTO-CONFIG", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

		probe := emptyEnvProbe()
		probe.LookPath = func(bin string) (string, error) {
			if bin == "dnsmasq" {
				return "/usr/sbin/dnsmasq", nil
			}
			return "", errors.New("not found")
		}
		probe.ListInterfaces = func() ([]EnvInterface, error) {
			return []EnvInterface{
				{Name: "lo", Flags: net.FlagLoopback | net.FlagUp, Addrs: []net.IP{net.ParseIP("127.0.0.1")}},
				{Name: "eth0", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("198.51.100.2")}},
				{Name: "br-lan", Flags: net.FlagUp, Addrs: []net.IP{net.ParseIP("192.168.1.1")}},
			}, nil
		}

		res, err := Run(Options{
			Role: config.RoleGateway,
			Hooks: Hooks{
				PrepareFreshInit: func() {},
				LookPath:         func(bin string) (string, error) { return "/usr/sbin/" + bin, nil },
				EnsureXrayBinary: func(func(string)) error { return nil },
				GatewayEnvProbe:  probe,
			},
		})
		if err != nil {
			t.Fatalf("initops.Run failed: %v", err)
		}
		if res.Config.Gateway.DNSMode != config.DNSModeLocal {
			t.Fatalf("DNSMode = %q, want %q", res.Config.Gateway.DNSMode, config.DNSModeLocal)
		}
		if !res.Config.Gateway.NATDisabled {
			t.Fatalf("NATDisabled = false, want true")
		}
		if res.Config.Gateway.LANInterface != "br-lan" {
			t.Fatalf("LANInterface = %q, want br-lan", res.Config.Gateway.LANInterface)
		}

		raw, err := os.ReadFile(res.GatewayConfPath)
		if err != nil {
			t.Fatalf("read gateway.conf: %v", err)
		}
		text := string(raw)
		for _, want := range []string{
			"# Xray-Proxya Gateway Configuration (gateway.conf)",
			"def zone lan br-lan",
			"# >>> AUTO-CONFIG",
			"set dns_mode local",
			"set nat false",
			"# <<< AUTO-CONFIG",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("fresh gateway.conf missing %q:\n%s", want, text)
			}
		}
		if outside := gatewayconf.OutsideSetKeys(text); len(outside) != 0 {
			t.Errorf("fresh gateway.conf should have zero set keys outside AUTO-CONFIG, got %v\n%s", outside, text)
		}
		if conflicts := gatewayconf.DetectConflicts(text); len(conflicts) != 0 {
			t.Errorf("fresh gateway.conf should have zero conflicts, got %v", conflicts)
		}
	})

	t.Run("clean host without dnsmasq or LAN IP keeps default dns_mode and nat", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

		res, err := Run(Options{
			Role: config.RoleGateway,
			Hooks: Hooks{
				PrepareFreshInit: func() {},
				LookPath:         func(bin string) (string, error) { return "/usr/sbin/" + bin, nil },
				EnsureXrayBinary: func(func(string)) error { return nil },
				GatewayEnvProbe:  emptyEnvProbe(),
			},
		})
		if err != nil {
			t.Fatalf("initops.Run failed: %v", err)
		}
		if res.Config.Gateway.DNSMode != "" {
			t.Fatalf("DNSMode = %q, want empty default", res.Config.Gateway.DNSMode)
		}
		if res.Config.Gateway.NATDisabled {
			t.Fatalf("NATDisabled = true, want false")
		}
		raw, err := os.ReadFile(res.GatewayConfPath)
		if err != nil {
			t.Fatalf("read gateway.conf: %v", err)
		}
		text := string(raw)
		if strings.Contains(text, "set dns_mode local") || strings.Contains(text, "set nat false") {
			t.Fatalf("clean host should not emit dns_mode local or nat false:\n%s", text)
		}
	})
}

func TestInitopsRun_ExistingConfigGuardNeverRunsEnvProbe(t *testing.T) {
	t.Run("existing config.json blocks init without invoking probe", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

		origCfg := `{"role":"gateway","uuid":"keep-me","gateway":{"mode":"tproxy","dns_mode":"intercept","nat_disabled":false}}`
		origGW := "def zone lan eth1\nset state proxy\nset dns_mode intercept\nset nat true\n"
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(origCfg), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "gateway.conf"), []byte(origGW), 0600); err != nil {
			t.Fatal(err)
		}

		probeCalled := false
		probe := emptyEnvProbe()
		probe.LookPath = func(string) (string, error) {
			probeCalled = true
			return "/usr/sbin/dnsmasq", nil
		}

		_, err := Run(Options{
			Role:  config.RoleGateway,
			Force: false,
			Hooks: Hooks{
				PrepareFreshInit: func() {},
				LookPath:         func(bin string) (string, error) { return "/usr/sbin/" + bin, nil },
				EnsureXrayBinary: func(func(string)) error { return nil },
				GatewayEnvProbe:  probe,
			},
		})
		if err == nil {
			t.Fatal("expected error when config.json already exists")
		}
		if probeCalled {
			t.Fatal("env probe must NOT run when config.json already exists")
		}
		gotGW, _ := os.ReadFile(filepath.Join(dir, "gateway.conf"))
		if string(gotGW) != origGW {
			t.Fatalf("existing gateway.conf was mutated:\n%s", string(gotGW))
		}
	})

	t.Run("existing gateway.conf preserved without env probe when Force is false", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("XRAY_PROXYA_CONFIG_DIR", dir)

		origGW := "def zone lan eth1\nset state proxy\nset dns_mode intercept\nset nat true\n"
		if err := os.WriteFile(filepath.Join(dir, "gateway.conf"), []byte(origGW), 0600); err != nil {
			t.Fatal(err)
		}

		probeCalled := false
		probe := emptyEnvProbe()
		probe.LookPath = func(string) (string, error) {
			probeCalled = true
			return "/usr/sbin/dnsmasq", nil
		}

		_, err := Run(Options{
			Role:  config.RoleGateway,
			Force: false,
			Hooks: Hooks{
				PrepareFreshInit: func() {},
				LookPath:         func(bin string) (string, error) { return "/usr/sbin/" + bin, nil },
				EnsureXrayBinary: func(func(string)) error { return nil },
				GatewayEnvProbe:  probe,
			},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if probeCalled {
			t.Fatal("env probe must NOT run when gateway.conf already exists")
		}
		gotGW, _ := os.ReadFile(filepath.Join(dir, "gateway.conf"))
		if string(gotGW) != origGW {
			t.Fatalf("existing gateway.conf was mutated:\n%s", string(gotGW))
		}
	})

	t.Run("BackfillDefaults never applies environment probes", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:        "tproxy",
				DNSMode:     "",
				NATDisabled: false,
			},
		}
		cfg.BackfillDefaults()
		if cfg.Gateway.DNSMode == config.DNSModeLocal || cfg.Gateway.NATDisabled {
			t.Fatalf("BackfillDefaults must never inject env-probed dns_mode=local or nat_disabled=true: %+v", cfg.Gateway)
		}
	})
}
