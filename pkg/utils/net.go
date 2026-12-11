package utils

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"xray-proxya/pkg/units"
)

// --- Port & Basic Network ---

func IsPortFree(port int) bool {
	return IsPortFreeOn("", port)
}

// IsPortFreeOn checks if a TCP port is available for listening on the given listen IP.
// If listenIP is empty or a wildcard IP, it checks the corresponding wildcard bind.
// If listenIP is not currently assigned to any local interface (EADDRNOTAVAIL),
// it returns true rather than reporting a false port conflict.
func IsPortFreeOn(listenIP string, port int) bool {
	network, addr := buildListenTarget("tcp", listenIP, port)
	ln, err := net.Listen(network, addr)
	if err != nil {
		if errors.Is(err, syscall.EADDRNOTAVAIL) {
			return true
		}
		return false
	}
	ln.Close()
	return true
}

// IsUDPPortFree checks if a UDP port is available for listening on all interfaces.
func IsUDPPortFree(port int) bool {
	return IsUDPPortFreeOn("", port)
}

// IsUDPPortFreeOn checks if a UDP port is available for listening on the given listen IP.
// If listenIP is not currently assigned to any local interface (EADDRNOTAVAIL),
// it returns true rather than reporting a false port conflict.
func IsUDPPortFreeOn(listenIP string, port int) bool {
	network, addr := buildListenTarget("udp", listenIP, port)
	conn, err := net.ListenPacket(network, addr)
	if err != nil {
		if errors.Is(err, syscall.EADDRNOTAVAIL) {
			return true
		}
		return false
	}
	conn.Close()
	return true
}

func buildListenTarget(proto, listenIP string, port int) (string, string) {
	trimmed := strings.TrimSpace(listenIP)
	portStr := strconv.Itoa(port)
	if trimmed == "" || trimmed == "*" || trimmed == "::" || trimmed == "[::]" {
		return proto, ":" + portStr
	}
	if trimmed == "0.0.0.0" {
		return proto + "4", net.JoinHostPort("0.0.0.0", portStr)
	}
	return proto, net.JoinHostPort(trimmed, portStr)
}

// IsWildcardIP reports whether the IP address string represents a wildcard / all-interfaces bind
// (such as "", "0.0.0.0", "::", "[::]", "*").
func IsWildcardIP(ip string) bool {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" || trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "[::]" || trimmed == "*" {
		return true
	}
	parsed := net.ParseIP(trimmed)
	return parsed != nil && parsed.IsUnspecified()
}

// ListenAddressesOverlap reports whether two listen addresses can bind-conflict on the same host.
func ListenAddressesOverlap(addr1, addr2 string) bool {
	a1 := strings.TrimSpace(addr1)
	a2 := strings.TrimSpace(addr2)
	if a1 == a2 {
		return true
	}
	if IsWildcardIP(a1) || IsWildcardIP(a2) {
		return true
	}
	ip1 := net.ParseIP(a1)
	ip2 := net.ParseIP(a2)
	if ip1 != nil && ip2 != nil && ip1.Equal(ip2) {
		return true
	}
	return false
}

// GetFreePorts allocates 'count' distinct, collision-free TCP and UDP ports by keeping all listeners
// open simultaneously until the full batch has been assigned.
func GetFreePorts(count int) ([]int, error) {
	if count <= 0 {
		return nil, nil
	}
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tcpListeners := make([]*net.TCPListener, 0, count)
	udpListeners := make([]*net.UDPConn, 0, count)
	defer func() {
		for _, l := range tcpListeners {
			_ = l.Close()
		}
		for _, u := range udpListeners {
			_ = u.Close()
		}
	}()

	ports := make([]int, 0, count)
	for len(ports) < count {
		l, err := net.ListenTCP("tcp", addr)
		if err != nil {
			return nil, err
		}
		port := l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
		if err != nil {
			_ = l.Close()
			continue
		}
		tcpListeners = append(tcpListeners, l)
		udpListeners = append(udpListeners, u)
		ports = append(ports, port)
	}
	return ports, nil
}

func GetFreePort() (int, error) {
	ports, err := GetFreePorts(1)
	if err != nil {
		return 0, err
	}
	return ports[0], nil
}

// GetFreeUDPPorts allocates 'count' distinct, collision-free UDP ports by keeping all listeners
// open simultaneously until the full batch has been assigned.
func GetFreeUDPPorts(count int) ([]int, error) {
	if count <= 0 {
		return nil, nil
	}
	udpListeners := make([]*net.UDPConn, 0, count)
	defer func() {
		for _, u := range udpListeners {
			_ = u.Close()
		}
	}()

	ports := make([]int, 0, count)
	for len(ports) < count {
		u, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		if err != nil {
			return nil, err
		}
		port := u.LocalAddr().(*net.UDPAddr).Port
		udpListeners = append(udpListeners, u)
		ports = append(ports, port)
	}
	return ports, nil
}

func GetFreeUDPPort() (int, error) {
	ports, err := GetFreeUDPPorts(1)
	if err != nil {
		return 0, err
	}
	return ports[0], nil
}

// WaitForTCPPort waits for a TCP port/address to accept connections within timeout or context cancellation.
func WaitForTCPPort(ctx context.Context, address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
		}

		conn, err := net.DialTimeout("tcp", address, 300*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		lastErr = err
		time.Sleep(150 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timeout waiting for %s", address)
	}
	return lastErr
}

func GetLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, address := range addrs {
		if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return "127.0.0.1"
}

var (
	smartIPMutex  sync.RWMutex
	cachedIPv4    string
	cachedIPv4At  time.Time
	cachedIPv6    string
	cachedIPv6At  time.Time
	smartIPTTL    = 5 * time.Minute
	testSmartIPv4 string
	testSmartIPv6 string
)

// SetSmartIPForTest overrides public IP detection for automated unit tests.
// It returns a restore function that resets the test overrides.
func SetSmartIPForTest(ipv4, ipv6 string) func() {
	smartIPMutex.Lock()
	testSmartIPv4 = ipv4
	testSmartIPv6 = ipv6
	smartIPMutex.Unlock()
	return func() {
		smartIPMutex.Lock()
		testSmartIPv4 = ""
		testSmartIPv6 = ""
		smartIPMutex.Unlock()
	}
}

// ResetSmartIPCache resets the cached public IP values.
func ResetSmartIPCache() {
	smartIPMutex.Lock()
	cachedIPv4 = ""
	cachedIPv4At = time.Time{}
	cachedIPv6 = ""
	cachedIPv6At = time.Time{}
	smartIPMutex.Unlock()
}

func GetPublicIPv4() string {
	smartIPMutex.RLock()
	if testSmartIPv4 != "" {
		ip := testSmartIPv4
		smartIPMutex.RUnlock()
		return ip
	}
	if cachedIPv4 != "" && time.Since(cachedIPv4At) < smartIPTTL {
		ip := cachedIPv4
		smartIPMutex.RUnlock()
		return ip
	}
	smartIPMutex.RUnlock()

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://api.ipify.org")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	ip := strings.TrimSpace(string(body))

	if ip != "" && net.ParseIP(ip) != nil {
		smartIPMutex.Lock()
		cachedIPv4 = ip
		cachedIPv4At = time.Now()
		smartIPMutex.Unlock()
	}
	return ip
}

func GetPublicIPv6() string {
	smartIPMutex.RLock()
	if testSmartIPv6 != "" {
		ip := testSmartIPv6
		smartIPMutex.RUnlock()
		return ip
	}
	if cachedIPv6 != "" && time.Since(cachedIPv6At) < smartIPTTL {
		ip := cachedIPv6
		smartIPMutex.RUnlock()
		return ip
	}
	smartIPMutex.RUnlock()

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://api64.ipify.org")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	ip := strings.TrimSpace(string(body))
	if strings.Contains(ip, ":") && net.ParseIP(ip) != nil {
		smartIPMutex.Lock()
		cachedIPv6 = ip
		cachedIPv6At = time.Now()
		smartIPMutex.Unlock()
		return ip
	}
	return ""
}

func GetSmartIP(v6 bool) string {
	if v6 {
		if ip := GetPublicIPv6(); ip != "" {
			return ip
		}
	} else {
		if ip := GetPublicIPv4(); ip != "" {
			return ip
		}
	}
	return GetLocalIP()
}

// --- IPv6 Advanced (Block & NDP) ---

func GenerateRandomIPv6(subnet string) (string, error) {
	_, ipNet, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", err
	}

	ones, bits := ipNet.Mask.Size()
	if bits != 128 {
		return "", fmt.Errorf("not an IPv6 subnet: %s", subnet)
	}

	newIP := make([]byte, 16)
	copy(newIP, ipNet.IP)

	randomBytes := make([]byte, 16)
	rand.Read(randomBytes)

	for i := 0; i < 16; i++ {
		byteStartBit := i * 8
		if byteStartBit >= ones {
			newIP[i] = randomBytes[i]
		} else if byteStartBit+8 > ones {
			mask := byte(0xFF >> (ones - byteStartBit))
			newIP[i] = (newIP[i] & ^mask) | (randomBytes[i] & mask)
		}
	}
	return net.IP(newIP).String(), nil
}

func SetupIPv6Addr(ip string, iface string) error {
	out, _ := exec.Command("ip", "-6", "addr", "show", "dev", iface).Output()
	if strings.Contains(string(out), ip) {
		return nil
	}

	// Use nodad to skip tentative state
	if out, err := exec.Command("ip", "-6", "addr", "add", ip+"/128", "dev", iface, "nodad").CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func RemoveIPv6Addr(ip string, iface string) error {
	// Best effort to remove old IP
	out, err := exec.Command("ip", "-6", "addr", "del", ip+"/128", "dev", iface).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func SetupNDPProxy(ip, iface string) error {
	if out, err := exec.Command("sysctl", "-w", fmt.Sprintf("net.ipv6.conf.%s.proxy_ndp=1", iface)).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "-6", "neigh", "add", "proxy", ip, "dev", iface).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func RemoveNDPProxy(ip, iface string) error {
	return exec.Command("ip", "-6", "neigh", "del", "proxy", ip, "dev", iface).Run()
}

func AutoDetectIPv6Subnet() (string, string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", "", err
	}
	for _, i := range ifaces {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if ipNet.IP.To4() == nil && IsPublicIP(ipNet.IP) {
				ones, _ := ipNet.Mask.Size()
				return fmt.Sprintf("%s/%d", ipNet.IP.Mask(ipNet.Mask).String(), ones), i.Name, nil
			}
		}
	}
	return "", "", fmt.Errorf("no public ipv6 subnet found")
}

func TestIPv6Reachability(ip string) bool {
	target := "[2001:4860:4860::8888]:53"
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)},
		Timeout:   2 * time.Second,
	}
	conn, err := d.Dial("tcp6", target)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// --- Helpers ---

func IsPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return false
	}
	return true
}

func FormatBytes(b int64) string {
	return units.FormatIEC(b)
}

// GetInterfaceByIP finds the network interface name that has the given IP assigned,
// or whose subnet contains the given IP.
func GetInterfaceByIP(ipStr string) (string, error) {
	ipStr = strings.TrimSpace(ipStr)
	if host, _, err := net.SplitHostPort(ipStr); err == nil {
		ipStr = host
	}
	targetIP := net.ParseIP(ipStr)
	if targetIP == nil {
		return "", fmt.Errorf("invalid IP address: %s", ipStr)
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	// 1. Direct match on interface assigned IP
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.Equal(targetIP) {
				return iface.Name, nil
			}
		}
	}

	// 2. Subnet match (interface whose subnet contains targetIP, non-loopback)
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if !ipnet.IP.IsLoopback() && ipnet.Contains(targetIP) {
					return iface.Name, nil
				}
			}
		}
	}

	return "", fmt.Errorf("no interface found for IP %s", ipStr)
}

// LookupMACByIP attempts to find the hardware (MAC) address for a given IP address
// by inspecting the kernel ARP table (/proc/net/arp) or the neighbor table (`ip neigh`).
func LookupMACByIP(ipStr string) (string, error) {
	ipStr = strings.TrimSpace(ipStr)
	if host, _, err := net.SplitHostPort(ipStr); err == nil {
		ipStr = host
	}
	if ipStr == "" {
		return "", fmt.Errorf("empty IP address")
	}

	// 1. Try reading /proc/net/arp
	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		if mac, err := ParseARPTable(string(data), ipStr); err == nil && mac != "" {
			return mac, nil
		}
	}

	// 2. Try `ip neigh show <ip>`
	return LookupMACFromNeigh(ipStr)
}

// ParseARPTable parses the contents of /proc/net/arp and looks up the MAC for targetIP.
func ParseARPTable(content, targetIP string) (string, error) {
	targetIP = strings.TrimSpace(targetIP)
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if i == 0 {
			continue // skip header
		}
		fields := strings.Fields(line)
		if len(fields) >= 4 {
			ip := fields[0]
			hwAddr := fields[3]
			if ip == targetIP && hwAddr != "00:00:00:00:00:00" && hwAddr != "" {
				hw, err := net.ParseMAC(hwAddr)
				if err == nil {
					return hw.String(), nil
				}
				return hwAddr, nil
			}
		}
	}
	return "", fmt.Errorf("MAC not found in ARP table for %s", targetIP)
}

// LookupMACFromNeigh runs `ip neigh show <targetIP>` to find the MAC address.
func LookupMACFromNeigh(targetIP string) (string, error) {
	targetIP = strings.TrimSpace(targetIP)
	if targetIP == "" {
		return "", fmt.Errorf("empty IP address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "neigh", "show", targetIP).Output()
	if err != nil {
		return "", err
	}
	return ParseNeighOutput(string(out))
}

// ParseNeighOutput parses the output of `ip neigh show` to extract the MAC address.
func ParseNeighOutput(output string) (string, error) {
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		for i, field := range fields {
			if field == "lladdr" && i+1 < len(fields) {
				mac := fields[i+1]
				hw, err := net.ParseMAC(mac)
				if err == nil {
					return hw.String(), nil
				}
				return mac, nil
			}
		}
	}
	return "", fmt.Errorf("MAC not found in neighbor output")
}
