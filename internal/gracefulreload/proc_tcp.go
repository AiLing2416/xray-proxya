package gracefulreload

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CountActiveTCPConnections counts non-listening, non-TIME_WAIT, non-CLOSED TCP
// sockets (IPv4 + IPv6) currently owned by pid by matching /proc/<pid>/fd socket
// inodes against /proc/<pid>/net/tcp and /proc/<pid>/net/tcp6.
func CountActiveTCPConnections(pid int) (int, error) {
	return countActiveTCPConnectionsWithProc("/proc", pid)
}

func countActiveTCPConnectionsWithProc(procRoot string, pid int) (int, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	fdDir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", fdDir, err)
	}

	inodes := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil {
			// File descriptor may have closed between ReadDir and Readlink.
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inode := target[len("socket:[") : len(target)-1]
			if inode != "" && inode != "0" {
				inodes[inode] = struct{}{}
			}
		}
	}
	if len(inodes) == 0 {
		return 0, nil
	}

	total := 0
	for _, proto := range []string{"tcp", "tcp6"} {
		netFile := filepath.Join(procRoot, strconv.Itoa(pid), "net", proto)
		if _, err := os.Stat(netFile); err != nil {
			netFile = filepath.Join(procRoot, "net", proto)
		}
		n, err := countMatchingProcNetTCP(netFile, inodes)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return 0, err
		}
		total += n
	}
	return total, nil
}

// countMatchingProcNetTCP parses a Linux /proc/net/tcp or /proc/net/tcp6 table
// and counts sockets whose inode is in inodes and whose state is an active TCP
// connection (excluding TCP_LISTEN=0A, TCP_TIME_WAIT=06, and TCP_CLOSE=07).
func countMatchingProcNetTCP(path string, inodes map[string]struct{}) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	count := 0
	scanner := bufio.NewScanner(f)
	// Skip header line
	if !scanner.Scan() {
		return 0, scanner.Err()
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		// Standard columns:
		// 0:sl 1:local_address 2:rem_address 3:st 4:tx_queue:rx_queue 5:tr:tm->when 6:retrnsmt 7:uid 8:timeout 9:inode ...
		if len(fields) < 10 {
			continue
		}
		state := strings.ToUpper(fields[3])
		if state == "0A" || state == "06" || state == "07" {
			// 0A = TCP_LISTEN, 06 = TCP_TIME_WAIT, 07 = TCP_CLOSE
			continue
		}
		inode := fields[9]
		if _, ok := inodes[inode]; ok {
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return count, nil
}

// isLocalTCPPortListening reports whether any local TCP socket (IPv4 or IPv6)
// is in TCP_LISTEN (0A) state on port by reading /proc/net/tcp and /proc/net/tcp6.
// Inspecting /proc avoids sending SYN packets over loopback, which nftables
// `chain input` (`meta mark != 1 ... th dport { ... } drop`) would drop for
// guarded TProxy ports during A/B slot reuse.
func isLocalTCPPortListening(port int) bool {
	return isProcTCPPortListening("/proc", port)
}

func isProcTCPPortListening(procRoot string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	wantHex := fmt.Sprintf(":%04X", port)
	for _, proto := range []string{"tcp", "tcp6"} {
		path := filepath.Join(procRoot, "net", proto)
		if procNetHasListeningPort(path, wantHex) {
			return true
		}
	}
	return false
}

func procNetHasListeningPort(path, wantHexSuffix string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return false
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		if strings.ToUpper(fields[3]) != "0A" {
			continue
		}
		if strings.HasSuffix(strings.ToUpper(fields[1]), wantHexSuffix) {
			return true
		}
	}
	return false
}
