//go:build linux

package tune

import "os"

// ReadNetDevStats reads /proc/net/dev and sums RX/TX bytes across non-loopback,
// non-virtual-bridge interfaces.
func ReadNetDevStats() (NetDevStats, error) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return NetDevStats{}, err
	}
	defer f.Close()
	return parseNetDevStats(f)
}
