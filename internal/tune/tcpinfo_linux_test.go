//go:build linux

package tune

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseInetDiagMsg_IPv4MappedIPv6RemoteMatch(t *testing.T) {
	// Build a synthetic AF_INET6 inet_diag_msg with dst = ::ffff:203.0.113.50, dport = 443.
	data := make([]byte, inetDiagMsgSize)
	data[0] = unix.AF_INET6
	data[1] = tcpEstablished
	binary.BigEndian.PutUint16(data[4:6], 54321) // local port
	binary.BigEndian.PutUint16(data[6:8], 443)   // remote port
	copy(data[24:40], net.ParseIP("::ffff:203.0.113.50").To16())

	targets := normalizeIPList([]net.IP{net.ParseIP("203.0.113.50")})
	filter := func(_, rPort uint16, remoteIP net.IP) bool {
		return rPort == 443 && matchRemoteIP(remoteIP, targets)
	}

	sm, ok := parseInetDiagMsg(data, filter)
	if !ok {
		t.Fatalf("expected ::ffff:203.0.113.50:443 to match 203.0.113.50:443")
	}
	if sm.RemoteIP != "203.0.113.50" || sm.RemotePort != 443 {
		t.Fatalf("unexpected SocketMetrics: %+v", sm)
	}

	// Non-matching port must be rejected.
	filterWrongPort := func(_, rPort uint16, remoteIP net.IP) bool {
		return rPort == 8443 && matchRemoteIP(remoteIP, targets)
	}
	if _, ok := parseInetDiagMsg(data, filterWrongPort); ok {
		t.Fatalf("expected port mismatch to be rejected")
	}
}

func TestQueryRemoteSockets_LinuxLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer client.Close()

	server := <-accepted
	defer server.Close()

	_, _ = server.Write([]byte("ping"))
	buf := make([]byte, 16)
	_, _ = client.Read(buf)

	// Query with IPv4-mapped IPv6 address ::ffff:127.0.0.1 against IPv4 loopback socket.
	sockets, err := QueryRemoteSockets([]net.IP{net.ParseIP("::ffff:127.0.0.1")}, port)
	if err != nil {
		t.Fatalf("QueryRemoteSockets failed: %v", err)
	}
	if len(sockets) == 0 {
		t.Fatalf("expected at least 1 established socket matching ::ffff:127.0.0.1:%d", port)
	}
	found := false
	for _, s := range sockets {
		if s.RemotePort == port && s.RemoteIP == "127.0.0.1" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("did not find socket with RemoteIP=127.0.0.1 RemotePort=%d in %+v", port, sockets)
	}
}
