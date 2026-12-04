//go:build linux

package tune

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tcpEstablished   = 1
	inetDiagInfo     = 2
	inetDiagReqSize  = 56
	inetDiagMsgSize  = 72
	nlAttrHeaderSize = 4
)

// QueryPortSockets queries the Linux kernel via NETLINK_SOCK_DIAG for active
// established TCP sockets on the given local ports (both AF_INET and AF_INET6).
// If ports is empty, it returns all established non-loopback TCP sockets.
func QueryPortSockets(ports []uint16) ([]SocketMetrics, error) {
	portSet := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		portSet[p] = struct{}{}
	}

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	tv := unix.Timeval{Sec: 2}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	var out []SocketMetrics
	families := []uint8{unix.AF_INET, unix.AF_INET6}
	for i, family := range families {
		sockets, err := queryFamilySockets(fd, family, uint32(i+1), portSet)
		if err != nil {
			// Gracefully skip AF_INET6 on IPv6-disabled hosts.
			if family == unix.AF_INET6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.ENOENT)) {
				continue
			}
			return nil, err
		}
		out = append(out, sockets...)
	}
	return out, nil
}

func queryFamilySockets(fd int, family uint8, seq uint32, portSet map[uint16]struct{}) ([]SocketMetrics, error) {
	req := buildInetDiagReq(family, seq)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	buf := make([]byte, 65536)
	var out []SocketMetrics

	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		if n == 0 {
			break
		}

		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}

		done := false
		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				done = true
			case unix.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					errno := int32(binary.NativeEndian.Uint32(m.Data[:4]))
					if errno != 0 {
						return nil, syscall.Errno(-errno)
					}
				}
				done = true
			case unix.SOCK_DIAG_BY_FAMILY:
				sm, ok := parseInetDiagMsg(m.Data, portSet)
				if ok {
					out = append(out, sm)
				}
			}
			if done {
				break
			}
		}
		if done {
			break
		}
	}

	return out, nil
}

func buildInetDiagReq(family uint8, seq uint32) []byte {
	const totalLen = syscall.NLMSG_HDRLEN + inetDiagReqSize
	buf := make([]byte, totalLen)

	// nlmsghdr (16 bytes)
	binary.NativeEndian.PutUint32(buf[0:4], totalLen)
	binary.NativeEndian.PutUint16(buf[4:6], unix.SOCK_DIAG_BY_FAMILY)
	binary.NativeEndian.PutUint16(buf[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0)

	// inet_diag_req_v2 (56 bytes)
	payload := buf[syscall.NLMSG_HDRLEN:]
	payload[0] = family
	payload[1] = unix.IPPROTO_TCP
	payload[2] = 1 << (inetDiagInfo - 1) // request INET_DIAG_INFO
	payload[3] = 0
	binary.NativeEndian.PutUint32(payload[4:8], 1<<tcpEstablished)

	return buf
}

func parseInetDiagMsg(data []byte, portSet map[uint16]struct{}) (SocketMetrics, bool) {
	if len(data) < inetDiagMsgSize {
		return SocketMetrics{}, false
	}

	family := data[0]
	state := data[1]
	if state != tcpEstablished {
		return SocketMetrics{}, false
	}

	localPort := binary.BigEndian.Uint16(data[4:6])
	remotePort := binary.BigEndian.Uint16(data[6:8])

	if len(portSet) > 0 {
		if _, ok := portSet[localPort]; !ok {
			return SocketMetrics{}, false
		}
	}

	var remoteIP net.IP
	switch family {
	case unix.AF_INET:
		remoteIP = net.IP(append([]byte(nil), data[24:28]...))
	case unix.AF_INET6:
		remoteIP = net.IP(append([]byte(nil), data[24:40]...))
	default:
		return SocketMetrics{}, false
	}

	if len(portSet) == 0 && remoteIP.IsLoopback() {
		return SocketMetrics{}, false
	}

	sm := SocketMetrics{
		LocalPort:  localPort,
		RemoteIP:   remoteIP.String(),
		RemotePort: remotePort,
		State:      state,
	}

	// Parse Netlink attributes following inet_diag_msg.
	attrs := data[inetDiagMsgSize:]
	for len(attrs) >= nlAttrHeaderSize {
		nlaLen := int(binary.NativeEndian.Uint16(attrs[0:2]))
		nlaType := binary.NativeEndian.Uint16(attrs[2:4]) & 0x7fff
		if nlaLen < nlAttrHeaderSize || nlaLen > len(attrs) {
			break
		}
		if nlaType == inetDiagInfo {
			applyTCPInfo(&sm, attrs[nlAttrHeaderSize:nlaLen])
		}
		aligned := (nlaLen + 3) &^ 3
		if aligned >= len(attrs) {
			break
		}
		attrs = attrs[aligned:]
	}

	return sm, true
}

func applyTCPInfo(sm *SocketMetrics, payload []byte) {
	if len(payload) == 0 {
		return
	}
	var info unix.TCPInfo
	infoSize := int(unsafe.Sizeof(info))
	n := len(payload)
	if n > infoSize {
		n = infoSize
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(&info)), infoSize)
	copy(dst[:n], payload[:n])

	sm.RTTMicros = info.Rtt
	sm.RTTVarMicros = info.Rttvar
	sm.MinRTTMicros = info.Min_rtt
	sm.SndCwnd = info.Snd_cwnd
	sm.SndMSS = info.Snd_mss
	sm.TotalRetrans = info.Total_retrans
	sm.SegsOut = info.Segs_out
	sm.DataSegsOut = info.Data_segs_out
	sm.BytesAcked = info.Bytes_acked
	sm.BytesReceived = info.Bytes_received
	sm.DeliveryRate = info.Delivery_rate
	sm.BusyTimeUs = info.Busy_time
	sm.RwndLimitedUs = info.Rwnd_limited
	sm.SndbufLimUs = info.Sndbuf_limited
	sm.PacingRate = info.Pacing_rate
}
