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

// ReadSNMPUdpStats parses system-wide UDP datagram statistics from /proc/net/snmp
// and best-effort adds IPv6 UDP datagram counters from /proc/net/snmp6 if present.
func ReadSNMPUdpStats() (SNMPUdpStats, error) {
	f, err := os.Open("/proc/net/snmp")
	if err != nil {
		return SNMPUdpStats{}, err
	}
	defer f.Close()
	stats, err := parseSNMPUdpStats(f)
	if err != nil {
		return SNMPUdpStats{}, err
	}
	if f6, err6 := os.Open("/proc/net/snmp6"); err6 == nil {
		defer f6.Close()
		if u6, errParse := parseSNMP6UdpStats(f6); errParse == nil {
			stats.InDatagrams += u6.InDatagrams
			stats.OutDatagrams += u6.OutDatagrams
		}
	}
	return stats, nil
}
