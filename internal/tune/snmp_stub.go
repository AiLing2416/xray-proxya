//go:build !linux

package tune

// ReadSNMPTcpStats is unsupported on non-Linux platforms.
func ReadSNMPTcpStats() (SNMPTcpStats, error) {
	return SNMPTcpStats{}, ErrTelemetryUnsupported
}

// ReadSNMPUdpStats is unsupported on non-Linux platforms.
func ReadSNMPUdpStats() (SNMPUdpStats, error) {
	return SNMPUdpStats{}, ErrTelemetryUnsupported
}
