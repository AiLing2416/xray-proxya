//go:build !linux

package tune

import "net"

// QueryPortSockets is unsupported on non-Linux platforms.
func QueryPortSockets(ports []uint16) ([]SocketMetrics, error) {
	return nil, ErrTelemetryUnsupported
}

// QueryRemoteSockets is unsupported on non-Linux platforms.
func QueryRemoteSockets(remoteIPs []net.IP, remotePort uint16) ([]SocketMetrics, error) {
	return nil, ErrTelemetryUnsupported
}
