//go:build !linux

package tune

// ReadNetDevStats is unsupported on non-Linux platforms.
func ReadNetDevStats() (NetDevStats, error) {
	return NetDevStats{}, ErrTelemetryUnsupported
}
