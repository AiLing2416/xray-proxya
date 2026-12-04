//go:build linux

package tune

import "os"

// ReadSNMPTcpStats parses system-wide TCP statistics from /proc/net/snmp.
func ReadSNMPTcpStats() (SNMPTcpStats, error) {
	f, err := os.Open("/proc/net/snmp")
	if err != nil {
		return SNMPTcpStats{}, err
	}
	defer f.Close()
	return parseSNMPTcpStats(f)
}
