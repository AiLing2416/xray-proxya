//go:build !linux

package tune

// QueryPortSockets is unsupported on non-Linux platforms.
func QueryPortSockets(ports []uint16) ([]SocketMetrics, error) {
	return nil, ErrTelemetryUnsupported
}
