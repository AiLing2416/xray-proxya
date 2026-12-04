//go:build !linux

package tune

// ReadSNMPTcpStats is unsupported on non-Linux platforms.
func ReadSNMPTcpStats() (SNMPTcpStats, error) {
	return SNMPTcpStats{}, ErrTelemetryUnsupported
}
