package initops

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gateway"
)

// EnvInterface describes a host network interface inspected during fresh gateway initialization.
type EnvInterface struct {
	Name  string
	Flags net.Flags
	Addrs []net.IP
}

// GatewayEnvProbe provides injectable OS probes for deterministic unit testing.
// Any nil field falls back to the real host implementation.
type GatewayEnvProbe struct {
	LookPath        func(string) (string, error)
	Stat            func(string) (os.FileInfo, error)
	ReadDir         func(string) ([]os.DirEntry, error)
	ReadFile        func(string) ([]byte, error)
	DetectDefaultIF func() (string, error)
	ListInterfaces  func() ([]EnvInterface, error)
}

// GatewayEnvDefaults summarizes environment-detected defaults for brand-new gateway creation.
// This helper MUST ONLY be invoked when generating a fresh default gateway configuration
// (never on existing configs, BackfillDefaults, config upgrade, LoadConfig*, or run).
type GatewayEnvDefaults struct {
	HasDnsmasq   bool
	DNSMode      string
	WANInterface string
	ScannedLANs  []string
	LANHasIP     bool
	NATDisabled  bool
}

var dnsmasqStandardPaths = []string{
	"/usr/sbin/dnsmasq",
	"/usr/bin/dnsmasq",
	"/sbin/dnsmasq",
	"/usr/local/sbin/dnsmasq",
	"/etc/init.d/dnsmasq",
}

func (p *GatewayEnvProbe) resolved() GatewayEnvProbe {
	var r GatewayEnvProbe
	if p != nil {
		r = *p
	}
	if r.LookPath == nil {
		r.LookPath = exec.LookPath
	}
	if r.Stat == nil {
		r.Stat = os.Stat
	}
	if r.ReadDir == nil {
		r.ReadDir = os.ReadDir
	}
	if r.ReadFile == nil {
		r.ReadFile = os.ReadFile
	}
	if r.DetectDefaultIF == nil {
		r.DetectDefaultIF = gateway.DetectDefaultInterface
	}
	if r.ListInterfaces == nil {
		r.ListInterfaces = listEnvInterfaces
	}
	return r
}

func listEnvInterfaces() ([]EnvInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]EnvInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		var ips []net.IP
		if addrs, err := iface.Addrs(); err == nil {
			for _, addr := range addrs {
				switch v := addr.(type) {
				case *net.IPNet:
					if v.IP != nil {
						ips = append(ips, v.IP)
					}
				case *net.IPAddr:
					if v.IP != nil {
						ips = append(ips, v.IP)
					}
				}
			}
		}
		out = append(out, EnvInterface{
			Name:  iface.Name,
			Flags: iface.Flags,
			Addrs: ips,
		})
	}
	return out, nil
}

func detectDnsmasq(p GatewayEnvProbe) bool {
	if path, err := p.LookPath("dnsmasq"); err == nil && strings.TrimSpace(path) != "" {
		return true
	}
	for _, candidate := range dnsmasqStandardPaths {
		if info, err := p.Stat(candidate); err == nil && (info == nil || !info.IsDir()) {
			return true
		}
	}
	entries, err := p.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		data, err := p.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		if err != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(data)), "dnsmasq") {
			return true
		}
	}
	return false
}

func isUsableLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	return true
}

func envInterfaceHasUsableIP(iface EnvInterface) bool {
	for _, ip := range iface.Addrs {
		if isUsableLANIP(ip) {
			return true
		}
	}
	return false
}

func isExcludedScannedLAN(name string, flags net.Flags) bool {
	if flags&net.FlagLoopback != 0 {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "lo" {
		return true
	}
	switch low {
	case "proxya-tun", "path-tun", "sit0", "ip6tnl0", "gre0", "gretap0", "erspan0", "tunl0":
		return true
	}
	for _, prefix := range []string{"veth", "docker", "podman", "cni", "flannel", "kube", "virbr"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

// DetectGatewayEnvDefaults probes the local host environment for fresh gateway defaults:
//   - If dnsmasq is detected -> DNSMode = "local"
//   - If any defined LAN interface (when definedLANs is non-empty) OR any scanned
//     LAN interface (e.g. OpenWrt br-lan, or non-loopback/non-WAN interfaces) has
//     an assigned IP address -> LANHasIP = true and NATDisabled = true.
func DetectGatewayEnvDefaults(definedLANs []string, probe *GatewayEnvProbe) GatewayEnvDefaults {
	p := probe.resolved()
	var res GatewayEnvDefaults

	if detectDnsmasq(p) {
		res.HasDnsmasq = true
		res.DNSMode = config.DNSModeLocal
	}

	if wan, err := p.DetectDefaultIF(); err == nil {
		res.WANInterface = strings.TrimSpace(wan)
	}

	ifaces, err := p.ListInterfaces()
	if err != nil {
		return res
	}

	ifaceByName := make(map[string]EnvInterface, len(ifaces))
	for _, iface := range ifaces {
		ifaceByName[iface.Name] = iface
	}

	var cleanedDefined []string
	for _, name := range definedLANs {
		name = strings.TrimSpace(name)
		if name != "" {
			cleanedDefined = append(cleanedDefined, name)
		}
	}

	if len(cleanedDefined) > 0 {
		for _, name := range cleanedDefined {
			if iface, ok := ifaceByName[name]; ok && envInterfaceHasUsableIP(iface) {
				res.LANHasIP = true
				res.NATDisabled = true
				break
			}
		}
		return res
	}

	var candidates []EnvInterface
	for _, iface := range ifaces {
		if isExcludedScannedLAN(iface.Name, iface.Flags) {
			continue
		}
		// Exclude the WAN default-route interface unless it is explicitly the
		// canonical OpenWrt LAN bridge (br-lan), which may also hold the default
		// route on side-router setups.
		if res.WANInterface != "" && iface.Name == res.WANInterface && !strings.EqualFold(iface.Name, "br-lan") {
			continue
		}
		candidates = append(candidates, iface)
	}

	sort.Slice(candidates, func(i, j int) bool {
		iBrLan := strings.EqualFold(candidates[i].Name, "br-lan")
		jBrLan := strings.EqualFold(candidates[j].Name, "br-lan")
		if iBrLan != jBrLan {
			return iBrLan
		}
		iHasIP := envInterfaceHasUsableIP(candidates[i])
		jHasIP := envInterfaceHasUsableIP(candidates[j])
		if iHasIP != jHasIP {
			return iHasIP
		}
		return candidates[i].Name < candidates[j].Name
	})

	for _, c := range candidates {
		res.ScannedLANs = append(res.ScannedLANs, c.Name)
		if envInterfaceHasUsableIP(c) {
			res.LANHasIP = true
			res.NATDisabled = true
		}
	}
	return res
}

// ApplyGatewayEnvDefaults applies environment-detected defaults onto a brand-new
// GatewayConfig. Callers MUST ensure no existing gateway configuration exists
// (or fresh initialization was explicitly requested with --force).
func ApplyGatewayEnvDefaults(gw *config.GatewayConfig, probe *GatewayEnvProbe) GatewayEnvDefaults {
	if gw == nil {
		return GatewayEnvDefaults{}
	}
	env := DetectGatewayEnvDefaults(gw.EffectiveLANInterfaces(), probe)
	if gw.DNSMode == "" && env.DNSMode != "" {
		gw.DNSMode = env.DNSMode
	}
	if len(gw.EffectiveLANInterfaces()) == 0 {
		if len(env.ScannedLANs) > 0 {
			gw.LANInterface = env.ScannedLANs[0]
		} else if env.WANInterface != "" {
			gw.LANInterface = env.WANInterface
		}
	}
	if !gw.NATDisabled && env.NATDisabled {
		gw.NATDisabled = true
	}
	return env
}
