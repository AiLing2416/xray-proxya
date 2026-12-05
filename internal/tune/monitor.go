package tune

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrTelemetryUnsupported is returned when passive TCP telemetry is not
// supported on the current operating system.
var ErrTelemetryUnsupported = errors.New("passive TCP telemetry unsupported on this platform")

// SocketMetrics holds per-socket TCP_INFO metrics collected from the kernel.
type SocketMetrics struct {
	LocalPort     uint16 `json:"local_port"`
	RemoteIP      string `json:"remote_ip"`
	RemotePort    uint16 `json:"remote_port"`
	State         uint8  `json:"state"`
	RTTMicros     uint32 `json:"rtt_micros"`
	RTTVarMicros  uint32 `json:"rtt_var_micros"`
	MinRTTMicros  uint32 `json:"min_rtt_micros"`
	SndCwnd       uint32 `json:"snd_cwnd"`
	SndMSS        uint32 `json:"snd_mss"`
	TotalRetrans  uint32 `json:"total_retrans"`
	SegsOut       uint32 `json:"segs_out"`
	DataSegsOut   uint32 `json:"data_segs_out"`
	BytesAcked    uint64 `json:"bytes_acked"`
	BytesReceived uint64 `json:"bytes_received"`
	DeliveryRate  uint64 `json:"delivery_rate"`
	BusyTimeUs    uint64 `json:"busy_time_us"`
	RwndLimitedUs uint64 `json:"rwnd_limited_us"`
	SndbufLimUs   uint64 `json:"sndbuf_lim_us"`
	PacingRate    uint64 `json:"pacing_rate"`
}

// SNMPTcpStats holds system-wide TCP counters from /proc/net/snmp.
type SNMPTcpStats struct {
	OutSegs     uint64 `json:"out_segs"`
	RetransSegs uint64 `json:"retrans_segs"`
	InSegs      uint64 `json:"in_segs"`
	InErrs      uint64 `json:"in_errs"`
}

// SNMPUdpStats holds system-wide UDP datagram counters from /proc/net/snmp.
type SNMPUdpStats struct {
	InDatagrams  uint64 `json:"in_datagrams"`
	OutDatagrams uint64 `json:"out_datagrams"`
}

// NetDevStats holds aggregated non-loopback network interface byte counters from /proc/net/dev.
type NetDevStats struct {
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// MonitorState represents the lifecycle state of the Stage 3 passive monitor.
type MonitorState string

const (
	MonitorStateWaiting  MonitorState = "waiting"
	MonitorStateActive   MonitorState = "active"
	MonitorStateCooldown MonitorState = "cooldown"
	MonitorStateDone     MonitorState = "done"
)

// MonitorConfig configures the Stage 3 passive traffic monitor.
type MonitorConfig struct {
	Ports              []uint16
	UDPPorts           []uint16
	SampleInterval     time.Duration
	ActiveThresholdBps float64
	IdleThresholdBps   float64
	CooldownDuration   time.Duration
	WaitTimeout        time.Duration
	MaxActiveDuration  time.Duration
}

func (c MonitorConfig) withDefaults() MonitorConfig {
	if c.SampleInterval <= 0 {
		c.SampleInterval = time.Second
	}
	if c.ActiveThresholdBps <= 0 {
		c.ActiveThresholdBps = 500_000 // 500 kbps
	}
	if c.IdleThresholdBps <= 0 {
		c.IdleThresholdBps = 200_000 // 200 kbps
	}
	if c.CooldownDuration <= 0 {
		c.CooldownDuration = 4 * time.Second
	}
	if c.WaitTimeout <= 0 {
		c.WaitTimeout = 120 * time.Second
	}
	if c.MaxActiveDuration <= 0 {
		c.MaxActiveDuration = 120 * time.Second
	}
	return c
}

// MonitorTick is emitted on each sample interval during passive monitoring.
type MonitorTick struct {
	State            MonitorState  `json:"state"`
	Elapsed          time.Duration `json:"elapsed"`
	CooldownRem      time.Duration `json:"cooldown_rem"`
	ActiveSockets    int           `json:"active_sockets"`
	DownBps          float64       `json:"down_bps"`
	UpBps            float64       `json:"up_bps"`
	AvgRTTMs         float64       `json:"avg_rtt_ms"`
	RetransRatePct   float64       `json:"retrans_rate_pct"`
	SndbufLimitedPct float64       `json:"sndbuf_limited_pct"`
	Transport        string        `json:"transport,omitempty"`
	UDPPackets       uint64        `json:"udp_packets,omitempty"`
}

// MonitorSummary holds aggregated Stage 3 passive telemetry results.
type MonitorSummary struct {
	Ports              []uint16      `json:"ports"`
	UDPPorts           []uint16      `json:"udp_ports,omitempty"`
	ActiveDuration     time.Duration `json:"active_duration"`
	PeakSockets        int           `json:"peak_sockets"`
	TotalDownBytes     uint64        `json:"total_down_bytes"`
	TotalUpBytes       uint64        `json:"total_up_bytes"`
	AvgDownBps         float64       `json:"avg_down_bps"`
	PeakDownBps        float64       `json:"peak_down_bps"`
	AvgUpBps           float64       `json:"avg_up_bps"`
	PeakUpBps          float64       `json:"peak_up_bps"`
	DeliveryRateBps    float64       `json:"delivery_rate_bps"`
	AvgRTTMs           float64       `json:"avg_rtt_ms"`
	MinRTTMs           float64       `json:"min_rtt_ms"`
	P95RTTMs           float64       `json:"p95_rtt_ms"`
	JitterMs           float64       `json:"jitter_ms"`
	RetransRatePct     float64       `json:"retrans_rate_pct"`
	SNMPRetransRatePct float64       `json:"snmp_retrans_rate_pct"`
	SndbufLimitedPct   float64       `json:"sndbuf_limited_pct"`
	RwndLimitedPct     float64       `json:"rwnd_limited_pct"`
	SamplesCount       int           `json:"samples_count"`
	StopReason         string        `json:"stop_reason"`
	Transport          string        `json:"transport,omitempty"`
	UDPPackets         uint64        `json:"udp_packets,omitempty"`
}

type socketKey struct {
	LocalPort  uint16
	RemoteIP   string
	RemotePort uint16
}

type monitorDeps struct {
	querySockets       func(ports []uint16) ([]SocketMetrics, error)
	queryRemoteSockets func(remoteIPs []net.IP, remotePort uint16) ([]SocketMetrics, error)
	readSNMP           func() (SNMPTcpStats, error)
	readNetDev         func() (NetDevStats, error)
	readSNMPUdp        func() (SNMPUdpStats, error)
	now                func() time.Time
	newTicker          func(d time.Duration) (<-chan time.Time, func())
}

func defaultMonitorDeps() monitorDeps {
	return monitorDeps{
		querySockets:       QueryPortSockets,
		queryRemoteSockets: QueryRemoteSockets,
		readSNMP:           ReadSNMPTcpStats,
		readNetDev:         ReadNetDevStats,
		readSNMPUdp:        ReadSNMPUdpStats,
		now:                time.Now,
		newTicker: func(d time.Duration) (<-chan time.Time, func()) {
			t := time.NewTicker(d)
			return t.C, t.Stop
		},
	}
}

// WindowMonitorConfig configures an active-window telemetry sampler that starts
// sampling immediately until ctx is cancelled (e.g., while relayspeed.RunSpeed runs).
type WindowMonitorConfig struct {
	RemoteIPs      []net.IP
	RemotePort     uint16
	TransportHint  string // e.g. "hysteria2" or "udp" skips TCP socket queries
	SampleInterval time.Duration
}

func (c WindowMonitorConfig) withDefaults() WindowMonitorConfig {
	if c.SampleInterval <= 0 {
		c.SampleInterval = 500 * time.Millisecond
	}
	return c
}

// RunWindowMonitor immediately samples outbound TCP_INFO (for RemoteIPs:RemotePort)
// as well as /proc/net/dev and UDP SNMP counters until ctx is cancelled.
// Unlike RunPassiveMonitor, it does not wait for ramp-up or cooldown; ctx cancellation
// is the normal stop signal and returns (summary, nil).
func RunWindowMonitor(ctx context.Context, cfg WindowMonitorConfig, onTick func(MonitorTick)) (*MonitorSummary, error) {
	return runWindowMonitor(ctx, cfg, onTick, defaultMonitorDeps())
}

func runWindowMonitor(ctx context.Context, cfg WindowMonitorConfig, onTick func(MonitorTick), deps monitorDeps) (*MonitorSummary, error) {
	cfg = cfg.withDefaults()

	summary := &MonitorSummary{}
	if cfg.RemotePort > 0 {
		summary.Ports = []uint16{cfg.RemotePort}
	}

	hintLower := strings.ToLower(strings.TrimSpace(cfg.TransportHint))
	skipTCPQuery := hintLower == "hysteria2" || hintLower == "udp"
	tcpHintOnly := hintLower == "tcp"
	if skipTCPQuery && cfg.RemotePort > 0 {
		summary.Ports = nil
		summary.UDPPorts = []uint16{cfg.RemotePort}
	}
	const windowActiveThresholdBps = 200_000.0 // 200 kbps: filter SSH/control/idle_ping chatter

	var prevSockets map[socketKey]SocketMetrics
	if !skipTCPQuery {
		baselineSockets, err := deps.queryRemoteSockets(cfg.RemoteIPs, cfg.RemotePort)
		if err != nil {
			return nil, err
		}
		prevSockets = indexSockets(baselineSockets)
	}

	var snmpStart SNMPTcpStats
	var hasSNMPStart bool
	if deps.readSNMP != nil {
		if st, err := deps.readSNMP(); err == nil {
			snmpStart = st
			hasSNMPStart = true
		}
	}

	var prevNetDev NetDevStats
	var hasPrevNetDev bool
	if deps.readNetDev != nil {
		if nd, err := deps.readNetDev(); err == nil {
			prevNetDev = nd
			hasPrevNetDev = true
		}
	}

	var prevSNMPUdp SNMPUdpStats
	var hasPrevSNMPUdp bool
	if deps.readSNMPUdp != nil {
		if u, err := deps.readSNMPUdp(); err == nil {
			prevSNMPUdp = u
			hasPrevSNMPUdp = true
		}
	}

	startTime := deps.now()
	lastTickTime := startTime

	var sawTCP bool
	var sawUDPNIC bool
	var totalRetrans uint64
	var totalSegsOut uint64
	var totalBusyUs uint64
	var totalSndbufLimUs uint64
	var totalRwndLimUs uint64
	var deliveryRateSum float64
	var rttSamplesMs []float64
	var rttVarSamplesMs []float64
	minRTTMs := math.MaxFloat64

	tickCh, stopTicker := deps.newTicker(cfg.SampleInterval)
	defer stopTicker()

	sampleOnce := func(now time.Time) (int, tickAggregate, string, uint64, error) {
		dt := now.Sub(lastTickTime)
		if dt <= 0 {
			dt = cfg.SampleInterval
		}
		lastTickTime = now
		dtSec := dt.Seconds()

		var currList []SocketMetrics
		var tickAgg tickAggregate
		if !skipTCPQuery {
			var err error
			currList, err = deps.queryRemoteSockets(cfg.RemoteIPs, cfg.RemotePort)
			if err != nil {
				return 0, tickAggregate{}, "", 0, err
			}
			currMap := indexSockets(currList)
			tickAgg = aggregateSocketTick(currList, prevSockets, dtSec)
			prevSockets = currMap
			// Outbound client/gateway direction: BytesReceived is download, BytesAcked is upload.
			tickAgg.deltaDownBytes, tickAgg.deltaUpBytes = tickAgg.deltaUpBytes, tickAgg.deltaDownBytes
			tickAgg.downBps, tickAgg.upBps = tickAgg.upBps, tickAgg.downBps
		}

		var hasNIC bool
		var nicDeltaRx, nicDeltaTx uint64
		var nicDownBps, nicUpBps float64
		if deps.readNetDev != nil {
			if nd, err := deps.readNetDev(); err == nil {
				if hasPrevNetDev {
					nicDeltaRx = safeDelta(nd.RxBytes, prevNetDev.RxBytes)
					nicDeltaTx = safeDelta(nd.TxBytes, prevNetDev.TxBytes)
					// Outbound client/gateway direction: RxBytes is download, TxBytes is upload.
					nicDownBps = float64(nicDeltaRx) * 8.0 / dtSec
					nicUpBps = float64(nicDeltaTx) * 8.0 / dtSec
					hasNIC = true
				}
				prevNetDev = nd
				hasPrevNetDev = true
			}
		}

		var udpDeltaPkts uint64
		if deps.readSNMPUdp != nil {
			if u, err := deps.readSNMPUdp(); err == nil {
				if hasPrevSNMPUdp {
					udpDeltaPkts = safeDelta(u.InDatagrams, prevSNMPUdp.InDatagrams) +
						safeDelta(u.OutDatagrams, prevSNMPUdp.OutDatagrams)
				}
				prevSNMPUdp = u
				hasPrevSNMPUdp = true
			}
		}

		var tickTransport string
		tcpActivity := tickAgg.deltaDownBytes + tickAgg.deltaUpBytes
		nicPeakBps := math.Max(nicDownBps, nicUpBps)
		if !skipTCPQuery && (tcpActivity > 0 || tickAgg.deltaSegsOut > 0) {
			tickTransport = "tcp"
		} else if !tcpHintOnly && hasNIC && ((skipTCPQuery && nicPeakBps >= windowActiveThresholdBps) || (!skipTCPQuery && nicPeakBps >= windowActiveThresholdBps && udpDeltaPkts >= 5)) {
			tickTransport = "udp/nic"
			tickAgg.deltaDownBytes = nicDeltaRx
			tickAgg.deltaUpBytes = nicDeltaTx
			tickAgg.downBps = nicDownBps
			tickAgg.upBps = nicUpBps
			// Prevent idle TCP sockets from poisoning RTT/retrans/delivery metrics.
			tickAgg.hasRTT = false
			tickAgg.hasRTTVar = false
			tickAgg.avgRTTMs = 0
			tickAgg.minRTTMs = 0
			tickAgg.avgRTTVarMs = 0
			tickAgg.deliveryBps = 0
			tickAgg.deltaRetrans = 0
			tickAgg.deltaSegsOut = 0
			tickAgg.deltaBusyUs = 0
			tickAgg.deltaSndbufUs = 0
			tickAgg.deltaRwndUs = 0
			tickAgg.retransPct = 0
			tickAgg.sndbufPct = 0
		}

		if len(currList) > summary.PeakSockets {
			summary.PeakSockets = len(currList)
		}
		if (tickAgg.downBps + tickAgg.upBps) >= windowActiveThresholdBps {
			switch tickTransport {
			case "tcp":
				sawTCP = true
			case "udp/nic":
				sawUDPNIC = true
			}
			summary.UDPPackets += udpDeltaPkts
			recordActiveTick(
				summary, dt, currList, tickAgg,
				&totalRetrans, &totalSegsOut, &totalBusyUs,
				&totalSndbufLimUs, &totalRwndLimUs, &deliveryRateSum,
				&rttSamplesMs, &rttVarSamplesMs, &minRTTMs,
			)
		}

		return len(currList), tickAgg, tickTransport, udpDeltaPkts, nil
	}

	finalize := func(reason string) *MonitorSummary {
		return finalizeMonitorSummary(
			summary, reason, sawTCP, sawUDPNIC, skipTCPQuery,
			totalRetrans, totalSegsOut, totalBusyUs, totalSndbufLimUs, totalRwndLimUs,
			deliveryRateSum, rttSamplesMs, rttVarSamplesMs, minRTTMs,
			hasSNMPStart, snmpStart, deps.readSNMP,
		)
	}

	for {
		select {
		case <-ctx.Done():
			now := deps.now()
			if now.Sub(lastTickTime) >= 50*time.Millisecond {
				_, _, _, _, _ = sampleOnce(now)
			}
			s := finalize("completed")
			if onTick != nil {
				onTick(MonitorTick{
					State:      MonitorStateDone,
					Elapsed:    now.Sub(startTime),
					Transport:  s.Transport,
					UDPPackets: s.UDPPackets,
				})
			}
			return s, nil

		case <-tickCh:
			now := deps.now()
			activeSockets, tickAgg, tickTransport, udpDeltaPkts, err := sampleOnce(now)
			if err != nil {
				return finalize("error"), err
			}
			if onTick != nil {
				onTick(MonitorTick{
					State:            MonitorStateActive,
					Elapsed:          now.Sub(startTime),
					ActiveSockets:    activeSockets,
					DownBps:          tickAgg.downBps,
					UpBps:            tickAgg.upBps,
					AvgRTTMs:         tickAgg.avgRTTMs,
					RetransRatePct:   tickAgg.retransPct,
					SndbufLimitedPct: tickAgg.sndbufPct,
					Transport:        tickTransport,
					UDPPackets:       udpDeltaPkts,
				})
			}
		}
	}
}

// RunPassiveMonitor runs the Stage 3 passive traffic monitor state machine.
// It waits for traffic above ActiveThresholdBps, samples socket-level TCP_INFO
// and throughput until traffic drops below IdleThresholdBps for CooldownDuration,
// and returns the aggregated MonitorSummary.
func RunPassiveMonitor(ctx context.Context, cfg MonitorConfig, onTick func(MonitorTick)) (*MonitorSummary, error) {
	return runPassiveMonitor(ctx, cfg, onTick, defaultMonitorDeps())
}

func runPassiveMonitor(ctx context.Context, cfg MonitorConfig, onTick func(MonitorTick), deps monitorDeps) (*MonitorSummary, error) {
	cfg = cfg.withDefaults()

	summary := &MonitorSummary{
		Ports:    append([]uint16(nil), cfg.Ports...),
		UDPPorts: append([]uint16(nil), cfg.UDPPorts...),
	}

	skipTCPQuery := len(cfg.Ports) == 0 && len(cfg.UDPPorts) > 0

	// Capture baseline socket counters so pre-existing connections don't cause
	// a spike on the first tick.
	var prevSockets map[socketKey]SocketMetrics
	if !skipTCPQuery {
		baselineSockets, err := deps.querySockets(cfg.Ports)
		if err != nil {
			return nil, err
		}
		prevSockets = indexSockets(baselineSockets)
	}

	var snmpStart SNMPTcpStats
	var hasSNMPStart bool
	if st, err := deps.readSNMP(); err == nil {
		snmpStart = st
		hasSNMPStart = true
	}

	var prevNetDev NetDevStats
	var hasPrevNetDev bool
	if deps.readNetDev != nil {
		if nd, err := deps.readNetDev(); err == nil {
			prevNetDev = nd
			hasPrevNetDev = true
		}
	}

	var prevSNMPUdp SNMPUdpStats
	var hasPrevSNMPUdp bool
	if deps.readSNMPUdp != nil {
		if u, err := deps.readSNMPUdp(); err == nil {
			prevSNMPUdp = u
			hasPrevSNMPUdp = true
		}
	}

	startTime := deps.now()
	lastTickTime := startTime
	state := MonitorStateWaiting
	var activeStartTime time.Time
	var cooldownStartTime time.Time

	var sawTCP bool
	var sawUDPNIC bool
	var totalRetrans uint64
	var totalSegsOut uint64
	var totalBusyUs uint64
	var totalSndbufLimUs uint64
	var totalRwndLimUs uint64
	var deliveryRateSum float64
	var rttSamplesMs []float64
	var rttVarSamplesMs []float64
	minRTTMs := math.MaxFloat64

	tickCh, stopTicker := deps.newTicker(cfg.SampleInterval)
	defer stopTicker()

	finalize := func(reason string) *MonitorSummary {
		return finalizeMonitorSummary(
			summary, reason, sawTCP, sawUDPNIC, false,
			totalRetrans, totalSegsOut, totalBusyUs, totalSndbufLimUs, totalRwndLimUs,
			deliveryRateSum, rttSamplesMs, rttVarSamplesMs, minRTTMs,
			hasSNMPStart, snmpStart, deps.readSNMP,
		)
	}

	for {
		select {
		case <-ctx.Done():
			s := finalize("cancelled")
			if onTick != nil {
				onTick(MonitorTick{
					State:   MonitorStateDone,
					Elapsed: deps.now().Sub(startTime),
				})
			}
			return s, ctx.Err()

		case <-tickCh:
			now := deps.now()
			dt := now.Sub(lastTickTime)
			if dt <= 0 {
				dt = cfg.SampleInterval
			}
			lastTickTime = now
			dtSec := dt.Seconds()

			var currList []SocketMetrics
			var tickAgg tickAggregate
			if !skipTCPQuery {
				var err error
				currList, err = deps.querySockets(cfg.Ports)
				if err != nil {
					return finalize("error"), err
				}
				currMap := indexSockets(currList)
				tickAgg = aggregateSocketTick(currList, prevSockets, dtSec)
				prevSockets = currMap
			}

			var hasNIC bool
			var nicDeltaTx, nicDeltaRx uint64
			var nicDownBps, nicUpBps float64
			if deps.readNetDev != nil {
				if nd, err := deps.readNetDev(); err == nil {
					if hasPrevNetDev {
						nicDeltaTx = safeDelta(nd.TxBytes, prevNetDev.TxBytes)
						nicDeltaRx = safeDelta(nd.RxBytes, prevNetDev.RxBytes)
						nicDownBps = float64(nicDeltaTx) * 8.0 / dtSec
						nicUpBps = float64(nicDeltaRx) * 8.0 / dtSec
						hasNIC = true
					}
					prevNetDev = nd
					hasPrevNetDev = true
				}
			}

			var udpDeltaPkts uint64
			if deps.readSNMPUdp != nil {
				if u, err := deps.readSNMPUdp(); err == nil {
					if hasPrevSNMPUdp {
						udpDeltaPkts = safeDelta(u.InDatagrams, prevSNMPUdp.InDatagrams) +
							safeDelta(u.OutDatagrams, prevSNMPUdp.OutDatagrams)
					}
					prevSNMPUdp = u
					hasPrevSNMPUdp = true
				}
			}

			effDownBytes, effUpBytes, effDownBps, effUpBps, activityBps, tickTransport := resolveTickChannel(
				cfg, tickAgg, hasNIC, nicDeltaTx, nicDeltaRx, nicDownBps, nicUpBps, udpDeltaPkts, sawTCP, sawUDPNIC,
			)
			tickAgg.deltaDownBytes = effDownBytes
			tickAgg.deltaUpBytes = effUpBytes
			tickAgg.downBps = effDownBps
			tickAgg.upBps = effUpBps
			if tickTransport == "udp/nic" {
				// Prevent idle TCP sockets from poisoning RTT/retrans/delivery metrics
				// when this tick is attributed to UDP/NIC traffic.
				tickAgg.hasRTT = false
				tickAgg.hasRTTVar = false
				tickAgg.avgRTTMs = 0
				tickAgg.minRTTMs = 0
				tickAgg.avgRTTVarMs = 0
				tickAgg.deliveryBps = 0
				tickAgg.deltaRetrans = 0
				tickAgg.deltaSegsOut = 0
				tickAgg.deltaBusyUs = 0
				tickAgg.deltaSndbufUs = 0
				tickAgg.deltaRwndUs = 0
				tickAgg.retransPct = 0
				tickAgg.sndbufPct = 0
			}

			recordTick := func() {
				switch tickTransport {
				case "tcp":
					sawTCP = true
				case "udp/nic":
					sawUDPNIC = true
				case "mixed":
					sawTCP = true
					sawUDPNIC = true
				}
				summary.UDPPackets += udpDeltaPkts
				recordActiveTick(
					summary, dt, currList, tickAgg,
					&totalRetrans, &totalSegsOut, &totalBusyUs,
					&totalSndbufLimUs, &totalRwndLimUs, &deliveryRateSum,
					&rttSamplesMs, &rttVarSamplesMs, &minRTTMs,
				)
			}

			var cooldownRem time.Duration

			switch state {
			case MonitorStateWaiting:
				if activityBps >= cfg.ActiveThresholdBps {
					state = MonitorStateActive
					activeStartTime = now
					if st, err := deps.readSNMP(); err == nil {
						snmpStart = st
						hasSNMPStart = true
					}
					// Include the ramp-up tick in active metrics.
					recordTick()
				} else if now.Sub(startTime) >= cfg.WaitTimeout {
					s := finalize("wait_timeout")
					emitDoneTick(onTick, now.Sub(startTime), len(currList), tickAgg, s.Transport, s.UDPPackets)
					return s, nil
				}

			case MonitorStateActive:
				if activityBps < cfg.IdleThresholdBps {
					state = MonitorStateCooldown
					cooldownStartTime = now
					cooldownRem = cfg.CooldownDuration
				} else {
					recordTick()
					if now.Sub(activeStartTime) >= cfg.MaxActiveDuration {
						s := finalize("max_active_duration")
						emitDoneTick(onTick, now.Sub(startTime), len(currList), tickAgg, s.Transport, s.UDPPackets)
						return s, nil
					}
				}

			case MonitorStateCooldown:
				if activityBps >= cfg.IdleThresholdBps {
					state = MonitorStateActive
					recordTick()
				} else {
					elapsedCool := now.Sub(cooldownStartTime)
					if elapsedCool >= cfg.CooldownDuration {
						s := finalize("cooldown")
						emitDoneTick(onTick, now.Sub(startTime), len(currList), tickAgg, s.Transport, s.UDPPackets)
						return s, nil
					}
					cooldownRem = cfg.CooldownDuration - elapsedCool
					if now.Sub(activeStartTime) >= cfg.MaxActiveDuration {
						s := finalize("max_active_duration")
						emitDoneTick(onTick, now.Sub(startTime), len(currList), tickAgg, s.Transport, s.UDPPackets)
						return s, nil
					}
				}
			}

			if onTick != nil {
				onTick(MonitorTick{
					State:            state,
					Elapsed:          now.Sub(startTime),
					CooldownRem:      cooldownRem,
					ActiveSockets:    len(currList),
					DownBps:          tickAgg.downBps,
					UpBps:            tickAgg.upBps,
					AvgRTTMs:         tickAgg.avgRTTMs,
					RetransRatePct:   tickAgg.retransPct,
					SndbufLimitedPct: tickAgg.sndbufPct,
					Transport:        tickTransport,
					UDPPackets:       udpDeltaPkts,
				})
			}
		}
	}
}

type tickAggregate struct {
	deltaDownBytes uint64
	deltaUpBytes   uint64
	deltaRetrans   uint64
	deltaSegsOut   uint64
	deltaBusyUs    uint64
	deltaSndbufUs  uint64
	deltaRwndUs    uint64
	downBps        float64
	upBps          float64
	deliveryBps    float64
	avgRTTMs       float64
	avgRTTVarMs    float64
	minRTTMs       float64
	hasRTT         bool
	hasRTTVar      bool
	retransPct     float64
	sndbufPct      float64
}

func aggregateSocketTick(curr []SocketMetrics, prev map[socketKey]SocketMetrics, dtSec float64) tickAggregate {
	var agg tickAggregate
	agg.minRTTMs = math.MaxFloat64

	type rttAccum struct {
		rttSum   float64
		rttCount int
		minRTTMs float64
		varSum   float64
		varCount int
	}
	activeRTT := rttAccum{minRTTMs: math.MaxFloat64}
	idleRTT := rttAccum{minRTTMs: math.MaxFloat64}

	addRTT := func(acc *rttAccum, s SocketMetrics) {
		if s.RTTMicros > 0 {
			ms := float64(s.RTTMicros) / 1000.0
			acc.rttSum += ms
			acc.rttCount++
			if s.MinRTTMicros > 0 {
				minMs := float64(s.MinRTTMicros) / 1000.0
				if minMs < acc.minRTTMs {
					acc.minRTTMs = minMs
				}
			} else if ms < acc.minRTTMs {
				acc.minRTTMs = ms
			}
		}
		if s.RTTVarMicros > 0 {
			acc.varSum += float64(s.RTTVarMicros) / 1000.0
			acc.varCount++
		}
	}

	var deliverySumBytesPerSec uint64

	for _, s := range curr {
		k := socketKey{
			LocalPort:  s.LocalPort,
			RemoteIP:   s.RemoteIP,
			RemotePort: s.RemotePort,
		}
		var dDown, dUp, dRetrans, dSegs, dBusy, dSndbuf, dRwnd uint64
		p, ok := prev[k]
		if !ok {
			dDown = s.BytesAcked
			dUp = s.BytesReceived
			dRetrans = uint64(s.TotalRetrans)
			dSegs = uint64(s.SegsOut)
			dBusy = s.BusyTimeUs
			dSndbuf = s.SndbufLimUs
			dRwnd = s.RwndLimitedUs
		} else {
			dDown = safeDelta(s.BytesAcked, p.BytesAcked)
			dUp = safeDelta(s.BytesReceived, p.BytesReceived)
			dRetrans = safeDelta(uint64(s.TotalRetrans), uint64(p.TotalRetrans))
			dSegs = safeDelta(uint64(s.SegsOut), uint64(p.SegsOut))
			dBusy = safeDelta(s.BusyTimeUs, p.BusyTimeUs)
			dSndbuf = safeDelta(s.SndbufLimUs, p.SndbufLimUs)
			dRwnd = safeDelta(s.RwndLimitedUs, p.RwndLimitedUs)
		}

		agg.deltaDownBytes += dDown
		agg.deltaUpBytes += dUp
		agg.deltaRetrans += dRetrans
		agg.deltaSegsOut += dSegs
		agg.deltaBusyUs += dBusy
		agg.deltaSndbufUs += dSndbuf
		agg.deltaRwndUs += dRwnd

		sockActive := (dDown+dUp) > 0 || dSegs > 0
		if sockActive {
			deliverySumBytesPerSec += s.DeliveryRate
			addRTT(&activeRTT, s)
		} else {
			addRTT(&idleRTT, s)
		}
	}

	chosenRTT := activeRTT
	if chosenRTT.rttCount == 0 {
		chosenRTT = idleRTT
	}

	if dtSec > 0 {
		agg.downBps = float64(agg.deltaDownBytes) * 8.0 / dtSec
		agg.upBps = float64(agg.deltaUpBytes) * 8.0 / dtSec
	}
	agg.deliveryBps = float64(deliverySumBytesPerSec) * 8.0
	if chosenRTT.rttCount > 0 {
		agg.hasRTT = true
		agg.avgRTTMs = chosenRTT.rttSum / float64(chosenRTT.rttCount)
		agg.minRTTMs = chosenRTT.minRTTMs
	}
	if chosenRTT.varCount > 0 {
		agg.hasRTTVar = true
		agg.avgRTTVarMs = chosenRTT.varSum / float64(chosenRTT.varCount)
	}
	if agg.deltaSegsOut > 0 {
		agg.retransPct = clampPct(float64(agg.deltaRetrans) / float64(agg.deltaSegsOut) * 100.0)
	}
	if agg.deltaBusyUs > 0 {
		agg.sndbufPct = clampPct(float64(agg.deltaSndbufUs) / float64(agg.deltaBusyUs) * 100.0)
	}
	return agg
}

func finalizeMonitorSummary(
	summary *MonitorSummary,
	reason string,
	sawTCP, sawUDPNIC, defaultUDPNIC bool,
	totalRetrans, totalSegsOut, totalBusyUs, totalSndbufLimUs, totalRwndLimUs uint64,
	deliveryRateSum float64,
	rttSamplesMs, rttVarSamplesMs []float64,
	minRTTMs float64,
	hasSNMPStart bool,
	snmpStart SNMPTcpStats,
	readSNMP func() (SNMPTcpStats, error),
) *MonitorSummary {
	summary.StopReason = reason
	switch {
	case sawTCP && sawUDPNIC:
		summary.Transport = "mixed"
	case sawTCP:
		summary.Transport = "tcp"
	case sawUDPNIC:
		summary.Transport = "udp/nic"
	case defaultUDPNIC:
		summary.Transport = "udp/nic"
	}
	if summary.ActiveDuration > 0 {
		secs := summary.ActiveDuration.Seconds()
		summary.AvgDownBps = float64(summary.TotalDownBytes) * 8.0 / secs
		summary.AvgUpBps = float64(summary.TotalUpBytes) * 8.0 / secs
	}
	if summary.SamplesCount > 0 {
		summary.DeliveryRateBps = deliveryRateSum / float64(summary.SamplesCount)
	}
	if len(rttSamplesMs) > 0 {
		var sum float64
		for _, v := range rttSamplesMs {
			sum += v
		}
		summary.AvgRTTMs = sum / float64(len(rttSamplesMs))
		sorted := append([]float64(nil), rttSamplesMs...)
		sort.Float64s(sorted)
		idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		summary.P95RTTMs = sorted[idx]
	}
	if minRTTMs < math.MaxFloat64 {
		summary.MinRTTMs = minRTTMs
	}
	if len(rttVarSamplesMs) > 0 {
		var sum float64
		for _, v := range rttVarSamplesMs {
			sum += v
		}
		summary.JitterMs = sum / float64(len(rttVarSamplesMs))
	} else if len(rttSamplesMs) > 1 {
		summary.JitterMs = stdDev(rttSamplesMs, summary.AvgRTTMs)
	}
	if totalSegsOut > 0 {
		summary.RetransRatePct = clampPct(float64(totalRetrans) / float64(totalSegsOut) * 100.0)
	}
	if totalBusyUs > 0 {
		summary.SndbufLimitedPct = clampPct(float64(totalSndbufLimUs) / float64(totalBusyUs) * 100.0)
		summary.RwndLimitedPct = clampPct(float64(totalRwndLimUs) / float64(totalBusyUs) * 100.0)
	}
	if hasSNMPStart && sawTCP && readSNMP != nil {
		if snmpEnd, err := readSNMP(); err == nil {
			dOut := safeDelta(snmpEnd.OutSegs, snmpStart.OutSegs)
			dRetrans := safeDelta(snmpEnd.RetransSegs, snmpStart.RetransSegs)
			if dOut > 0 {
				summary.SNMPRetransRatePct = clampPct(float64(dRetrans) / float64(dOut) * 100.0)
			}
		}
	}
	return summary
}

func recordActiveTick(
	summary *MonitorSummary,
	dt time.Duration,
	currList []SocketMetrics,
	agg tickAggregate,
	totalRetrans, totalSegsOut, totalBusyUs, totalSndbufLimUs, totalRwndLimUs *uint64,
	deliveryRateSum *float64,
	rttSamplesMs, rttVarSamplesMs *[]float64,
	minRTTMs *float64,
) {
	summary.SamplesCount++
	summary.ActiveDuration += dt
	if len(currList) > summary.PeakSockets {
		summary.PeakSockets = len(currList)
	}
	summary.TotalDownBytes += agg.deltaDownBytes
	summary.TotalUpBytes += agg.deltaUpBytes
	if agg.downBps > summary.PeakDownBps {
		summary.PeakDownBps = agg.downBps
	}
	if agg.upBps > summary.PeakUpBps {
		summary.PeakUpBps = agg.upBps
	}
	*totalRetrans += agg.deltaRetrans
	*totalSegsOut += agg.deltaSegsOut
	*totalBusyUs += agg.deltaBusyUs
	*totalSndbufLimUs += agg.deltaSndbufUs
	*totalRwndLimUs += agg.deltaRwndUs
	*deliveryRateSum += agg.deliveryBps

	if agg.hasRTT {
		*rttSamplesMs = append(*rttSamplesMs, agg.avgRTTMs)
		if agg.minRTTMs < *minRTTMs {
			*minRTTMs = agg.minRTTMs
		}
	}
	if agg.hasRTTVar {
		*rttVarSamplesMs = append(*rttVarSamplesMs, agg.avgRTTVarMs)
	}
}

func indexSockets(list []SocketMetrics) map[socketKey]SocketMetrics {
	out := make(map[socketKey]SocketMetrics, len(list))
	for _, s := range list {
		k := socketKey{
			LocalPort:  s.LocalPort,
			RemoteIP:   s.RemoteIP,
			RemotePort: s.RemotePort,
		}
		out[k] = s
	}
	return out
}

func safeDelta(curr, prev uint64) uint64 {
	if curr >= prev {
		return curr - prev
	}
	return curr
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func stdDev(vals []float64, mean float64) float64 {
	if len(vals) < 2 {
		return 0
	}
	var sumSq float64
	for _, v := range vals {
		d := v - mean
		sumSq += d * d
	}
	return math.Sqrt(sumSq / float64(len(vals)))
}

func emitDoneTick(
	onTick func(MonitorTick),
	elapsed time.Duration,
	activeSockets int,
	agg tickAggregate,
	transport string,
	udpPackets uint64,
) {
	if onTick == nil {
		return
	}
	onTick(MonitorTick{
		State:            MonitorStateDone,
		Elapsed:          elapsed,
		ActiveSockets:    activeSockets,
		DownBps:          agg.downBps,
		UpBps:            agg.upBps,
		AvgRTTMs:         agg.avgRTTMs,
		RetransRatePct:   agg.retransPct,
		SndbufLimitedPct: agg.sndbufPct,
		Transport:        transport,
		UDPPackets:       udpPackets,
	})
}

func resolveTickChannel(
	cfg MonitorConfig,
	tcpAgg tickAggregate,
	hasNIC bool,
	nicDeltaTx, nicDeltaRx uint64,
	nicDownBps, nicUpBps float64,
	udpDeltaPkts uint64,
	sawTCP, sawUDPNIC bool,
) (downBytes, upBytes uint64, downBps, upBps, activityBps float64, transport string) {
	tcpTotalBps := tcpAgg.downBps + tcpAgg.upBps
	nicActivityBps := math.Max(nicDownBps, nicUpBps)

	if tcpTotalBps >= cfg.ActiveThresholdBps {
		return tcpAgg.deltaDownBytes, tcpAgg.deltaUpBytes, tcpAgg.downBps, tcpAgg.upBps, tcpTotalBps, "tcp"
	}

	if sawTCP && !sawUDPNIC && tcpTotalBps >= cfg.IdleThresholdBps {
		return tcpAgg.deltaDownBytes, tcpAgg.deltaUpBytes, tcpAgg.downBps, tcpAgg.upBps, tcpTotalBps, "tcp"
	}

	if hasNIC && (nicActivityBps >= cfg.ActiveThresholdBps || (sawUDPNIC && nicActivityBps >= cfg.IdleThresholdBps)) {
		return nicDeltaTx, nicDeltaRx, nicDownBps, nicUpBps, nicActivityBps, "udp/nic"
	}

	if hasNIC && nicActivityBps > tcpTotalBps {
		tr := ""
		if sawUDPNIC || udpDeltaPkts > 0 {
			tr = "udp/nic"
		}
		return nicDeltaTx, nicDeltaRx, nicDownBps, nicUpBps, nicActivityBps, tr
	}

	tr := ""
	if sawTCP || tcpTotalBps > 0 {
		tr = "tcp"
	}
	return tcpAgg.deltaDownBytes, tcpAgg.deltaUpBytes, tcpAgg.downBps, tcpAgg.upBps, tcpTotalBps, tr
}

func maxUint64(a, b uint64) uint64 {
	if a >= b {
		return a
	}
	return b
}

func isExcludedNetDev(iface string) bool {
	if iface == "" || iface == "lo" {
		return true
	}
	for _, prefix := range []string{
		"docker", "veth", "virbr", "br-", "vnet",
		"tun", "tap", "proxya", "ifb", "wg", "tailscale", "dummy", "cni", "flannel", "cali",
	} {
		if strings.HasPrefix(iface, prefix) {
			return true
		}
	}
	return false
}

func parseNetDevStats(r io.Reader) (NetDevStats, error) {
	scanner := bufio.NewScanner(r)
	var stats NetDevStats
	var matched bool
	for scanner.Scan() {
		line := scanner.Text()
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colonIdx])
		if isExcludedNetDev(iface) {
			continue
		}
		fields := strings.Fields(line[colonIdx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, errRx := strconv.ParseUint(fields[0], 10, 64)
		tx, errTx := strconv.ParseUint(fields[8], 10, 64)
		if errRx != nil || errTx != nil {
			continue
		}
		stats.RxBytes += rx
		stats.TxBytes += tx
		matched = true
	}
	if err := scanner.Err(); err != nil {
		return NetDevStats{}, err
	}
	if !matched {
		return NetDevStats{}, errors.New("net/dev: no eligible interfaces found")
	}
	return stats, nil
}

func parseSNMPTcpStats(r io.Reader) (SNMPTcpStats, error) {
	vals, err := parseSNMPSection(r, "Tcp:")
	if err != nil {
		return SNMPTcpStats{}, err
	}
	return SNMPTcpStats{
		OutSegs:     vals["OutSegs"],
		RetransSegs: vals["RetransSegs"],
		InSegs:      vals["InSegs"],
		InErrs:      vals["InErrs"],
	}, nil
}

func parseSNMPUdpStats(r io.Reader) (SNMPUdpStats, error) {
	vals, err := parseSNMPSection(r, "Udp:")
	if err != nil {
		return SNMPUdpStats{}, err
	}
	return SNMPUdpStats{
		InDatagrams:  vals["InDatagrams"],
		OutDatagrams: vals["OutDatagrams"],
	}, nil
}

func parseSNMP6UdpStats(r io.Reader) (SNMPUdpStats, error) {
	scanner := bufio.NewScanner(r)
	var stats SNMPUdpStats
	var matched bool
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Udp6InDatagrams":
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				stats.InDatagrams = v
				matched = true
			}
		case "Udp6OutDatagrams":
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				stats.OutDatagrams = v
				matched = true
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return SNMPUdpStats{}, err
	}
	if !matched {
		return SNMPUdpStats{}, errors.New("snmp6 Udp6 counters not found")
	}
	return stats, nil
}

func parseSNMPSection(r io.Reader, prefix string) (map[string]uint64, error) {
	scanner := bufio.NewScanner(r)
	var headerFields []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if headerFields == nil {
			headerFields = fields[1:]
			continue
		}
		valueFields := fields[1:]
		if len(valueFields) != len(headerFields) {
			return nil, fmt.Errorf("snmp %s header/value column mismatch (%d vs %d)", prefix, len(headerFields), len(valueFields))
		}
		vals := make(map[string]uint64, len(headerFields))
		for i, name := range headerFields {
			val, err := strconv.ParseUint(valueFields[i], 10, 64)
			if err != nil {
				continue
			}
			vals[name] = val
		}
		return vals, nil
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("snmp %s section not found", prefix)
}
