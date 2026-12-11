package utils

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestIsWildcardIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"", true},
		{"0.0.0.0", true},
		{"::", true},
		{"[::]", true},
		{"*", true},
		{"127.0.0.1", false},
		{"192.168.1.1", false},
		{"8.8.8.8", false},
		{"::1", false},
	}
	for _, tc := range tests {
		got := IsWildcardIP(tc.ip)
		if got != tc.want {
			t.Errorf("IsWildcardIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestListenAddressesOverlap(t *testing.T) {
	tests := []struct {
		addr1 string
		addr2 string
		want  bool
	}{
		{"127.0.0.1", "127.0.0.1", true},
		{"0.0.0.0", "127.0.0.1", true},
		{"127.0.0.1", "0.0.0.0", true},
		{"::", "192.168.1.100", true},
		{"", "192.168.1.100", true},
		{"192.168.1.100", "192.168.1.100", true},
		{"192.168.1.100", "192.168.1.101", false},
		{"127.0.0.1", "192.168.1.100", false},
		{"10.0.0.1", "10.0.0.2", false},
	}
	for _, tc := range tests {
		got := ListenAddressesOverlap(tc.addr1, tc.addr2)
		if got != tc.want {
			t.Errorf("ListenAddressesOverlap(%q, %q) = %v, want %v", tc.addr1, tc.addr2, got, tc.want)
		}
	}
}

func TestParseARPTable(t *testing.T) {
	sampleARP := `IP address       HW type     Flags       HW address            Mask     Device
10.0.82.21       0x1         0x2         52:54:00:82:00:21     *        virbr82
10.0.82.99       0x1         0x0         00:00:00:00:00:00     *        virbr82
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
`
	mac, err := ParseARPTable(sampleARP, "10.0.82.21")
	if err != nil || mac != "52:54:00:82:00:21" {
		t.Errorf("ParseARPTable(10.0.82.21) = %q, %v, want 52:54:00:82:00:21", mac, err)
	}

	// Incomplete entry with 00:00:00:00:00:00 should not match
	_, err = ParseARPTable(sampleARP, "10.0.82.99")
	if err == nil {
		t.Errorf("expected error for incomplete ARP entry, got nil")
	}

	// Non-existent IP
	_, err = ParseARPTable(sampleARP, "10.0.82.100")
	if err == nil {
		t.Errorf("expected error for nonexistent IP, got nil")
	}
}

func TestParseNeighOutput(t *testing.T) {
	sampleNeigh := `10.0.82.21 dev virbr82 lladdr 52:54:00:82:00:21 REACHABLE
fd00:82::21 dev virbr82 lladdr 52:54:00:82:00:21 STALE
`
	mac, err := ParseNeighOutput(sampleNeigh)
	if err != nil || mac != "52:54:00:82:00:21" {
		t.Errorf("ParseNeighOutput = %q, %v, want 52:54:00:82:00:21", mac, err)
	}

	_, err = ParseNeighOutput("10.0.82.99 dev virbr82 FAILED\n")
	if err == nil {
		t.Errorf("expected error for output without lladdr, got nil")
	}
}

func TestGetInterfaceByIP(t *testing.T) {
	// 127.0.0.1 should match loopback interface (typically "lo")
	iface, err := GetInterfaceByIP("127.0.0.1")
	if err != nil || iface == "" {
		t.Errorf("GetInterfaceByIP(127.0.0.1) = %q, %v", iface, err)
	}

	// Invalid IP
	_, err = GetInterfaceByIP("invalid-ip")
	if err == nil {
		t.Errorf("expected error for invalid IP")
	}
}

func TestSmartIPCacheAndTestOverride(t *testing.T) {
	ResetSmartIPCache()
	defer ResetSmartIPCache()

	// 1. Test override
	restore := SetSmartIPForTest("198.51.100.1", "2001:db8::1")
	if ip4 := GetSmartIP(false); ip4 != "198.51.100.1" {
		t.Errorf("expected mock IPv4 198.51.100.1, got %q", ip4)
	}
	if ip6 := GetSmartIP(true); ip6 != "2001:db8::1" {
		t.Errorf("expected mock IPv6 2001:db8::1, got %q", ip6)
	}
	restore()

	// 2. Test manual cache population & TTL
	smartIPMutex.Lock()
	cachedIPv4 = "203.0.113.50"
	cachedIPv4At = time.Now()
	smartIPMutex.Unlock()

	if ip := GetPublicIPv4(); ip != "203.0.113.50" {
		t.Errorf("expected cached IPv4 203.0.113.50, got %q", ip)
	}

	// 3. Reset
	ResetSmartIPCache()
}

func TestGetFreeUDPPort(t *testing.T) {
	port, err := GetFreeUDPPort()
	if err != nil {
		t.Fatalf("GetFreeUDPPort failed: %v", err)
	}
	if port <= 0 || port > 65535 {
		t.Fatalf("invalid UDP port: %d", port)
	}
	if !IsUDPPortFree(port) {
		t.Fatalf("allocated UDP port %d is not free", port)
	}
}

func TestGetFreeUDPPortsDistinct(t *testing.T) {
	count := 4
	ports, err := GetFreeUDPPorts(count)
	if err != nil {
		t.Fatalf("GetFreeUDPPorts(%d) failed: %v", count, err)
	}
	if len(ports) != count {
		t.Fatalf("got %d ports, want %d", len(ports), count)
	}
	seen := make(map[int]bool)
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			t.Fatalf("invalid UDP port: %d", p)
		}
		if seen[p] {
			t.Fatalf("duplicate port %d in GetFreeUDPPorts output", p)
		}
		seen[p] = true
	}
}

func TestIsPortFreeOnAddressScoped(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen failed: %v", err)
	}
	defer ln.Close()
	tcpPort := ln.Addr().(*net.TCPAddr).Port

	if IsPortFreeOn("127.0.0.1", tcpPort) {
		t.Fatalf("expected 127.0.0.1:%d to be busy", tcpPort)
	}
	if IsPortFreeOn("0.0.0.0", tcpPort) {
		t.Fatalf("expected 0.0.0.0:%d to conflict with 127.0.0.1:%d", tcpPort, tcpPort)
	}
	if !IsPortFreeOn("127.0.0.2", tcpPort) {
		t.Fatalf("expected 127.0.0.2:%d to be free when only 127.0.0.1:%d is bound", tcpPort, tcpPort)
	}
	// Non-local IP (EADDRNOTAVAIL) must not be misreported as port-in-use
	if !IsPortFreeOn("198.51.100.1", tcpPort) {
		t.Fatalf("expected non-local IP 198.51.100.1:%d not to report port-in-use", tcpPort)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen failed: %v", err)
	}
	defer pc.Close()
	udpPort := pc.LocalAddr().(*net.UDPAddr).Port

	if IsUDPPortFreeOn("127.0.0.1", udpPort) {
		t.Fatalf("expected udp 127.0.0.1:%d to be busy", udpPort)
	}
	if IsUDPPortFreeOn("0.0.0.0", udpPort) {
		t.Fatalf("expected udp 0.0.0.0:%d to conflict with 127.0.0.1:%d", udpPort, udpPort)
	}
	if !IsUDPPortFreeOn("127.0.0.2", udpPort) {
		t.Fatalf("expected udp 127.0.0.2:%d to be free when only 127.0.0.1:%d is bound", udpPort, udpPort)
	}
	_ = fmt.Sprintf("%d", tcpPort)
}

