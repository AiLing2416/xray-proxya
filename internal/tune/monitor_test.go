package tune

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu       sync.Mutex
	now      time.Time
	tickCh   chan time.Time
	ackCh    chan struct{}
	readyCh  chan struct{}
	baseline bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{
		now:     time.Unix(1700000000, 0),
		tickCh:  make(chan time.Time),
		ackCh:   make(chan struct{}),
		readyCh: make(chan struct{}),
	}
}

func (c *fakeClock) advance(d time.Duration) {
	<-c.readyCh
	c.mu.Lock()
	c.now = c.now.Add(d)
	t := c.now
	c.mu.Unlock()
	c.tickCh <- t
	<-c.ackCh
}

func (c *fakeClock) deps(
	queryFn func([]uint16) ([]SocketMetrics, error),
	snmpFn func() (SNMPTcpStats, error),
) monitorDeps {
	return monitorDeps{
		querySockets: func(ports []uint16) ([]SocketMetrics, error) {
			res, err := queryFn(ports)
			c.mu.Lock()
			isBaseline := !c.baseline
			c.baseline = true
			c.mu.Unlock()
			if !isBaseline {
				c.ackCh <- struct{}{}
			}
			return res, err
		},
		readSNMP: snmpFn,
		now: func() time.Time {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.now
		},
		newTicker: func(time.Duration) (<-chan time.Time, func()) {
			close(c.readyCh)
			return c.tickCh, func() {}
		},
	}
}

func TestParseSNMPTcpStats(t *testing.T) {
	const sample = `Ip: Forwarding DefaultTTL InReceives
Ip: 1 64 1000
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 42 15 1 2 3 98765 54321 123 4 5 0
Udp: InDatagrams NoPorts
Udp: 100 2
`
	stats, err := parseSNMPTcpStats(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("parseSNMPTcpStats failed: %v", err)
	}
	if stats.InSegs != 98765 || stats.OutSegs != 54321 || stats.RetransSegs != 123 || stats.InErrs != 4 {
		t.Fatalf("unexpected parsed stats: %+v", stats)
	}
}

func TestRunPassiveMonitor_RampUpSamplingCooldown(t *testing.T) {
	clk := newFakeClock()

	// Pre-existing socket has 10MB already acked at baseline (t=0).
	// Ticks:
	// 1s: waiting (100 kbps)
	// 2s: active (8 Mbps = 1,000,000 B/s)
	// 3s: active (16 Mbps = 2,000,000 B/s)
	// 4s: cooldown (0 bps)
	// 5s: cooldown (0 bps) -> CooldownDuration=2s -> done
	snapshots := [][]SocketMetrics{
		// Baseline (t=0)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 10_000_000, BytesReceived: 1_000_000, SegsOut: 1000, TotalRetrans: 10, BusyTimeUs: 1_000_000}},
		// Tick 1 (waiting: +12,500 B = 100 kbps < 500 kbps)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 10_012_500, BytesReceived: 1_000_000, SegsOut: 1010, TotalRetrans: 10, BusyTimeUs: 1_010_000, RTTMicros: 20_000, RTTVarMicros: 2_000, MinRTTMicros: 18_000}},
		// Tick 2 (active: +1,000,000 B = 8 Mbps, +100,000 B up = 800 kbps)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 11_012_500, BytesReceived: 1_100_000, SegsOut: 2010, TotalRetrans: 20, BusyTimeUs: 2_010_000, SndbufLimUs: 100_000, RwndLimitedUs: 50_000, RTTMicros: 30_000, RTTVarMicros: 4_000, MinRTTMicros: 18_000, DeliveryRate: 1_250_000}},
		// Tick 3 (active: +2,000,000 B = 16 Mbps, +200,000 B up = 1.6 Mbps)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 13_012_500, BytesReceived: 1_300_000, SegsOut: 4010, TotalRetrans: 30, BusyTimeUs: 3_010_000, SndbufLimUs: 300_000, RwndLimitedUs: 50_000, RTTMicros: 50_000, RTTVarMicros: 6_000, MinRTTMicros: 18_000, DeliveryRate: 2_250_000}},
		// Tick 4 (cooldown: 0 delta)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 13_012_500, BytesReceived: 1_300_000, SegsOut: 4010, TotalRetrans: 30, BusyTimeUs: 3_010_000, SndbufLimUs: 300_000, RwndLimitedUs: 50_000, RTTMicros: 30_000}},
		// Tick 5 (cooldown: 0 delta)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 13_012_500, BytesReceived: 1_300_000, SegsOut: 4010, TotalRetrans: 30, BusyTimeUs: 3_010_000, SndbufLimUs: 300_000, RwndLimitedUs: 50_000, RTTMicros: 30_000}},
		// Tick 6 (cooldown reaches 2s -> done)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 13_012_500, BytesReceived: 1_300_000, SegsOut: 4010, TotalRetrans: 30, BusyTimeUs: 3_010_000, SndbufLimUs: 300_000, RwndLimitedUs: 50_000, RTTMicros: 30_000}},
	}
	snmpSnaps := []SNMPTcpStats{
		{OutSegs: 1000, RetransSegs: 5},  // initial
		{OutSegs: 1010, RetransSegs: 5},  // at active transition
		{OutSegs: 4010, RetransSegs: 35}, // at done: dOut=3000, dRetrans=30 => 1.0%
	}

	sockIdx := 0
	snmpIdx := 0
	deps := clk.deps(
		func([]uint16) ([]SocketMetrics, error) {
			s := snapshots[sockIdx]
			if sockIdx < len(snapshots)-1 {
				sockIdx++
			}
			return s, nil
		},
		func() (SNMPTcpStats, error) {
			st := snmpSnaps[snmpIdx]
			if snmpIdx < len(snmpSnaps)-1 {
				snmpIdx++
			}
			return st, nil
		},
	)

	cfg := MonitorConfig{
		Ports:              []uint16{443},
		SampleInterval:     time.Second,
		ActiveThresholdBps: 500_000,
		IdleThresholdBps:   200_000,
		CooldownDuration:   2 * time.Second,
		WaitTimeout:        10 * time.Second,
		MaxActiveDuration:  30 * time.Second,
	}

	var ticks []MonitorTick
	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error

	go func() {
		defer close(doneCh)
		summary, runErr = runPassiveMonitor(context.Background(), cfg, func(tk MonitorTick) {
			ticks = append(ticks, tk)
		}, deps)
	}()

	for i := 0; i < 6; i++ {
		clk.advance(time.Second)
	}
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.StopReason != "cooldown" {
		t.Fatalf("expected StopReason=cooldown, got %q", summary.StopReason)
	}
	if summary.Transport != "tcp" {
		t.Fatalf("expected Transport=tcp, got %q", summary.Transport)
	}
	if summary.SamplesCount != 2 {
		t.Fatalf("expected SamplesCount=2, got %d", summary.SamplesCount)
	}
	if summary.TotalDownBytes != 3_000_000 {
		t.Fatalf("expected TotalDownBytes=3000000, got %d", summary.TotalDownBytes)
	}
	if summary.TotalUpBytes != 300_000 {
		t.Fatalf("expected TotalUpBytes=300000, got %d", summary.TotalUpBytes)
	}
	if summary.PeakDownBps != 16_000_000 {
		t.Fatalf("expected PeakDownBps=16000000, got %v", summary.PeakDownBps)
	}
	if summary.AvgDownBps != 12_000_000 {
		t.Fatalf("expected AvgDownBps=12000000, got %v", summary.AvgDownBps)
	}
	if summary.MinRTTMs != 18.0 {
		t.Fatalf("expected MinRTTMs=18.0, got %v", summary.MinRTTMs)
	}
	if summary.AvgRTTMs != 40.0 {
		t.Fatalf("expected AvgRTTMs=40.0, got %v", summary.AvgRTTMs)
	}
	if summary.P95RTTMs != 50.0 {
		t.Fatalf("expected P95RTTMs=50.0, got %v", summary.P95RTTMs)
	}
	if summary.JitterMs != 5.0 {
		t.Fatalf("expected JitterMs=5.0, got %v", summary.JitterMs)
	}
	// Active retrans: (20/3000) * 100 = 0.666...%
	if summary.RetransRatePct < 0.66 || summary.RetransRatePct > 0.67 {
		t.Fatalf("unexpected RetransRatePct: %v", summary.RetransRatePct)
	}
	// SNMP retrans: 30/3000 * 100 = 1.0%
	if summary.SNMPRetransRatePct != 1.0 {
		t.Fatalf("expected SNMPRetransRatePct=1.0, got %v", summary.SNMPRetransRatePct)
	}
	// SndbufLimited: 300_000 / 2_000_000 * 100 = 15%
	if summary.SndbufLimitedPct != 15.0 {
		t.Fatalf("expected SndbufLimitedPct=15.0, got %v", summary.SndbufLimitedPct)
	}
	if len(ticks) == 0 || ticks[0].State != MonitorStateWaiting || ticks[len(ticks)-1].State != MonitorStateDone {
		t.Fatalf("unexpected tick sequence: %+v", ticks)
	}
}

func TestRunPassiveMonitor_BriefDipRecovery(t *testing.T) {
	clk := newFakeClock()

	// Active -> 1s dip (cooldown) -> recovers to active -> 2s idle -> done.
	snapshots := [][]SocketMetrics{
		// Baseline
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 0}},
		// Tick 1: Active (1,000,000 B = 8 Mbps)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000}},
		// Tick 2: Dip (0 B -> enters cooldown)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000}},
		// Tick 3: Recovery (500,000 B = 4 Mbps >= IdleThresholdBps -> back to active)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_500_000}},
		// Tick 4: Idle (0 B -> enters cooldown)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_500_000}},
		// Tick 5: Idle (1s)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_500_000}},
		// Tick 6: Idle (2s -> done)
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_500_000}},
	}

	idx := 0
	deps := clk.deps(
		func([]uint16) ([]SocketMetrics, error) {
			s := snapshots[idx]
			if idx < len(snapshots)-1 {
				idx++
			}
			return s, nil
		},
		func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
	)

	cfg := MonitorConfig{
		Ports:              []uint16{443},
		SampleInterval:     time.Second,
		ActiveThresholdBps: 500_000,
		IdleThresholdBps:   200_000,
		CooldownDuration:   2 * time.Second,
		WaitTimeout:        10 * time.Second,
		MaxActiveDuration:  30 * time.Second,
	}

	var states []MonitorState
	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error

	go func() {
		defer close(doneCh)
		summary, runErr = runPassiveMonitor(context.Background(), cfg, func(tk MonitorTick) {
			states = append(states, tk.State)
		}, deps)
	}()

	for i := 0; i < 6; i++ {
		clk.advance(time.Second)
	}
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.StopReason != "cooldown" {
		t.Fatalf("expected cooldown stop, got %q", summary.StopReason)
	}
	if summary.SamplesCount != 2 {
		t.Fatalf("expected 2 active samples across recovery, got %d", summary.SamplesCount)
	}
	if summary.TotalDownBytes != 1_500_000 {
		t.Fatalf("expected TotalDownBytes=1500000, got %d", summary.TotalDownBytes)
	}
	want := []MonitorState{
		MonitorStateActive,
		MonitorStateCooldown,
		MonitorStateActive,
		MonitorStateCooldown,
		MonitorStateCooldown,
		MonitorStateDone,
	}
	if len(states) != len(want) {
		t.Fatalf("expected states %v, got %v", want, states)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("state[%d]: want %s, got %s (all: %v)", i, want[i], states[i], states)
		}
	}
}

func TestRunPassiveMonitor_WaitTimeoutAndMaxActiveAndCancel(t *testing.T) {
	t.Run("wait_timeout", func(t *testing.T) {
		clk := newFakeClock()
		deps := clk.deps(
			func([]uint16) ([]SocketMetrics, error) { return nil, nil },
			func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		)
		cfg := MonitorConfig{
			SampleInterval: time.Second,
			WaitTimeout:    2 * time.Second,
		}
		doneCh := make(chan struct{})
		var summary *MonitorSummary
		go func() {
			defer close(doneCh)
			summary, _ = runPassiveMonitor(context.Background(), cfg, nil, deps)
		}()
		clk.advance(time.Second)
		clk.advance(time.Second)
		<-doneCh
		if summary.StopReason != "wait_timeout" {
			t.Fatalf("expected wait_timeout, got %q", summary.StopReason)
		}
	})

	t.Run("max_active_duration", func(t *testing.T) {
		clk := newFakeClock()
		var bytes uint64
		deps := clk.deps(
			func([]uint16) ([]SocketMetrics, error) {
				bytes += 1_000_000
				return []SocketMetrics{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 1000, State: 1, BytesAcked: bytes}}, nil
			},
			func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		)
		cfg := MonitorConfig{
			SampleInterval:     time.Second,
			ActiveThresholdBps: 500_000,
			IdleThresholdBps:   200_000,
			MaxActiveDuration:  2 * time.Second,
		}
		doneCh := make(chan struct{})
		var summary *MonitorSummary
		go func() {
			defer close(doneCh)
			summary, _ = runPassiveMonitor(context.Background(), cfg, nil, deps)
		}()
		clk.advance(time.Second)
		clk.advance(time.Second)
		clk.advance(time.Second)
		<-doneCh
		if summary.StopReason != "max_active_duration" {
			t.Fatalf("expected max_active_duration, got %q", summary.StopReason)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		clk := newFakeClock()
		deps := clk.deps(
			func([]uint16) ([]SocketMetrics, error) { return nil, nil },
			func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		)
		ctx, cancel := context.WithCancel(context.Background())
		doneCh := make(chan struct{})
		var summary *MonitorSummary
		var err error
		go func() {
			defer close(doneCh)
			summary, err = runPassiveMonitor(ctx, MonitorConfig{SampleInterval: time.Second}, nil, deps)
		}()
		cancel()
		<-doneCh
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if summary == nil || summary.StopReason != "cancelled" {
			t.Fatalf("expected StopReason=cancelled, got %+v", summary)
		}
	})
}

func TestAggregateSocketTick_SocketChurnNoUnderflow(t *testing.T) {
	prev := indexSockets([]SocketMetrics{
		{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, BytesAcked: 5_000_000, BytesReceived: 500_000, SegsOut: 1000, TotalRetrans: 5},
		{LocalPort: 443, RemoteIP: "5.6.7.8", RemotePort: 50001, BytesAcked: 1_000_000},
	})
	// Socket 1.2.3.4:50000 was replaced with a fresh socket with smaller counters (200_000 < 5_000_000).
	// Socket 5.6.7.8:50001 closed; new socket 9.9.9.9:50002 appeared with 300_000.
	curr := []SocketMetrics{
		{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, BytesAcked: 200_000, BytesReceived: 10_000, SegsOut: 100, TotalRetrans: 1, RTTMicros: 25_000},
		{LocalPort: 443, RemoteIP: "9.9.9.9", RemotePort: 50002, BytesAcked: 300_000, BytesReceived: 20_000, SegsOut: 200, TotalRetrans: 0, RTTMicros: 35_000},
	}

	agg := aggregateSocketTick(curr, prev, 1.0)
	if agg.deltaDownBytes != 500_000 {
		t.Fatalf("expected deltaDownBytes=500000 (no underflow), got %d", agg.deltaDownBytes)
	}
	if agg.deltaUpBytes != 30_000 {
		t.Fatalf("expected deltaUpBytes=30000, got %d", agg.deltaUpBytes)
	}
	if agg.avgRTTMs != 30.0 {
		t.Fatalf("expected avgRTTMs=30.0, got %v", agg.avgRTTMs)
	}
}

func TestAggregateSocketTick_IgnoresIdleBackgroundSocket(t *testing.T) {
	prev := indexSockets([]SocketMetrics{
		// Idle background keep-alive socket with low MinRTT (1ms) and huge stale DeliveryRate (50 MB/s).
		{LocalPort: 443, RemoteIP: "10.0.0.2", RemotePort: 40000, BytesAcked: 1000, BytesReceived: 500, SegsOut: 10, RTTMicros: 1_000, MinRTTMicros: 1_000, DeliveryRate: 50_000_000},
		// Active speedtest socket.
		{LocalPort: 443, RemoteIP: "8.8.8.8", RemotePort: 50000, BytesAcked: 1_000_000, BytesReceived: 10_000, SegsOut: 1000, RTTMicros: 150_000, MinRTTMicros: 140_000, DeliveryRate: 2_000_000},
	})
	curr := []SocketMetrics{
		{LocalPort: 443, RemoteIP: "10.0.0.2", RemotePort: 40000, BytesAcked: 1000, BytesReceived: 500, SegsOut: 10, RTTMicros: 1_000, MinRTTMicros: 1_000, DeliveryRate: 50_000_000},
		{LocalPort: 443, RemoteIP: "8.8.8.8", RemotePort: 50000, BytesAcked: 3_000_000, BytesReceived: 10_000, SegsOut: 2500, RTTMicros: 150_000, MinRTTMicros: 140_000, RTTVarMicros: 5_000, DeliveryRate: 2_000_000},
	}

	agg := aggregateSocketTick(curr, prev, 1.0)
	if agg.deliveryBps != 16_000_000 {
		t.Fatalf("expected deliveryBps=16000000 (excluding idle socket), got %v", agg.deliveryBps)
	}
	if agg.minRTTMs != 140.0 {
		t.Fatalf("expected minRTTMs=140.0 (excluding idle 1ms socket), got %v", agg.minRTTMs)
	}
	if agg.avgRTTMs != 150.0 {
		t.Fatalf("expected avgRTTMs=150.0 (excluding idle 1ms socket), got %v", agg.avgRTTMs)
	}
}

func TestQueryPortSockets_LinuxLoopback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only live netlink test")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer client.Close()

	server := <-accepted
	defer server.Close()

	// Write a small payload so BytesAcked/SegsOut are populated.
	_, _ = server.Write([]byte("hello netlink"))
	buf := make([]byte, 32)
	_, _ = client.Read(buf)

	sockets, err := QueryPortSockets([]uint16{port})
	if err != nil {
		t.Fatalf("QueryPortSockets failed: %v", err)
	}
	if len(sockets) == 0 {
		t.Fatalf("expected at least 1 established socket on port %d", port)
	}
	found := false
	for _, s := range sockets {
		if s.LocalPort == port && s.State == 1 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("did not find established socket on port %d in %+v", port, sockets)
	}

	snmp, err := ReadSNMPTcpStats()
	if err != nil {
		t.Fatalf("ReadSNMPTcpStats failed: %v", err)
	}
	if snmp.OutSegs == 0 && snmp.InSegs == 0 {
		t.Fatalf("expected non-zero /proc/net/snmp TCP stats, got %+v", snmp)
	}

	netDev, err := ReadNetDevStats()
	if err != nil {
		t.Fatalf("ReadNetDevStats failed: %v", err)
	}
	if netDev.RxBytes == 0 && netDev.TxBytes == 0 {
		t.Fatalf("expected non-zero /proc/net/dev stats, got %+v", netDev)
	}

	udpStats, err := ReadSNMPUdpStats()
	if err != nil {
		t.Fatalf("ReadSNMPUdpStats failed: %v", err)
	}
	if udpStats.InDatagrams == 0 && udpStats.OutDatagrams == 0 {
		t.Fatalf("expected non-zero /proc/net/snmp UDP stats, got %+v", udpStats)
	}
}

func (c *fakeClock) depsWithNetDev(
	queryFn func([]uint16) ([]SocketMetrics, error),
	snmpFn func() (SNMPTcpStats, error),
	netDevFn func() (NetDevStats, error),
	snmpUdpFn func() (SNMPUdpStats, error),
) monitorDeps {
	d := c.deps(queryFn, snmpFn)
	d.readNetDev = netDevFn
	d.readSNMPUdp = snmpUdpFn
	return d
}

func TestParseNetDevStatsAndSNMPUdpStats(t *testing.T) {
	const netDevSample = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999 1000    0    0    0     0          0         0 99999999 1000    0    0    0     0       0          0
  eth0:1000000 500    0    0    0     0          0         0 2000000 600    0    0    0     0       0          0
  ens3:  500000  200    0    0    0     0          0         0  700000  300    0    0    0     0       0          0
venet0:  100000   50    0    0    0     0          0         0  200000   60    0    0    0     0       0          0
docker0: 111111   10    0    0    0     0          0         0  222222   20    0    0    0     0       0          0
vethabc: 333333   30    0    0    0     0          0         0  444444   40    0    0    0     0       0          0
virbr0:  555555   50    0    0    0     0          0         0  666666   60    0    0    0     0       0          0
br-1234: 777777   70    0    0    0     0          0         0  888888   80    0    0    0     0       0          0
 vnet0:  999999   90    0    0    0     0          0         0  111111   11    0    0    0     0       0          0
  tun0:  111111   10    0    0    0     0          0         0  111111   10    0    0    0     0       0          0
proxya-tun: 222222 20 0    0    0     0          0         0  222222   20    0    0    0     0       0          0
   wg0:  333333   30    0    0    0     0          0         0  333333   30    0    0    0     0       0          0
  ifb0:  444444   40    0    0    0     0          0         0  444444   40    0    0    0     0       0          0
tailscale0: 555555 50 0    0    0     0          0         0  555555   50    0    0    0     0       0          0
`
	nd, err := parseNetDevStats(strings.NewReader(netDevSample))
	if err != nil {
		t.Fatalf("parseNetDevStats failed: %v", err)
	}
	if nd.RxBytes != 1_600_000 || nd.TxBytes != 2_900_000 {
		t.Fatalf("unexpected NetDevStats: %+v (want Rx=1600000, Tx=2900000)", nd)
	}

	const snmp6Sample = `Ip6InReceives 100
Udp6InDatagrams 4200
Udp6OutDatagrams 3800
`
	udp6, err := parseSNMP6UdpStats(strings.NewReader(snmp6Sample))
	if err != nil {
		t.Fatalf("parseSNMP6UdpStats failed: %v", err)
	}
	if udp6.InDatagrams != 4200 || udp6.OutDatagrams != 3800 {
		t.Fatalf("unexpected SNMP6 UDP stats: %+v", udp6)
	}

	const snmpSample = `Ip: Forwarding DefaultTTL
Ip: 1 64
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 5838169 684 0 6030047 0 0 0 13 0
`
	udp, err := parseSNMPUdpStats(strings.NewReader(snmpSample))
	if err != nil {
		t.Fatalf("parseSNMPUdpStats failed: %v", err)
	}
	if udp.InDatagrams != 5838169 || udp.OutDatagrams != 6030047 {
		t.Fatalf("unexpected SNMPUdpStats: %+v", udp)
	}
}

func TestRunPassiveMonitor_UDPNICFallback(t *testing.T) {
	clk := newFakeClock()

	// Zero TCP sockets on port 443 (e.g. Hysteria2 / QUIC over UDP).
	// Forwarding server: 10 Mbps download produces ~1.25 MB/s NIC RX and ~1.25 MB/s NIC TX.
	// Verify DownBps=10 Mbps (not 20 Mbps) and UpBps=10 Mbps.
	netDevSnaps := []NetDevStats{
		{RxBytes: 100_000, TxBytes: 100_000},     // baseline
		{RxBytes: 110_000, TxBytes: 110_000},     // Tick 1: waiting (+10KB = 80 kbps < 500 kbps)
		{RxBytes: 1_360_000, TxBytes: 1_360_000}, // Tick 2: active (+1.25MB = 10 Mbps)
		{RxBytes: 1_610_000, TxBytes: 3_860_000}, // Tick 3: active (+2.5MB TX = 20 Mbps, +250KB RX = 2 Mbps)
		{RxBytes: 1_610_000, TxBytes: 3_860_000}, // Tick 4: cooldown (0 delta)
		{RxBytes: 1_610_000, TxBytes: 3_860_000}, // Tick 5: cooldown -> done
	}
	udpSnaps := []SNMPUdpStats{
		{InDatagrams: 1000, OutDatagrams: 1000},
		{InDatagrams: 1010, OutDatagrams: 1010},
		{InDatagrams: 2010, OutDatagrams: 2010},
		{InDatagrams: 4010, OutDatagrams: 4010},
		{InDatagrams: 4010, OutDatagrams: 4010},
		{InDatagrams: 4010, OutDatagrams: 4010},
	}

	ndIdx := 0
	udpIdx := 0
	deps := clk.depsWithNetDev(
		func([]uint16) ([]SocketMetrics, error) { return nil, nil },
		func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		func() (NetDevStats, error) {
			s := netDevSnaps[ndIdx]
			if ndIdx < len(netDevSnaps)-1 {
				ndIdx++
			}
			return s, nil
		},
		func() (SNMPUdpStats, error) {
			s := udpSnaps[udpIdx]
			if udpIdx < len(udpSnaps)-1 {
				udpIdx++
			}
			return s, nil
		},
	)

	cfg := MonitorConfig{
		Ports:              []uint16{443},
		SampleInterval:     time.Second,
		ActiveThresholdBps: 500_000,
		IdleThresholdBps:   200_000,
		CooldownDuration:   2 * time.Second,
		WaitTimeout:        10 * time.Second,
		MaxActiveDuration:  30 * time.Second,
	}

	var ticks []MonitorTick
	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error

	go func() {
		defer close(doneCh)
		summary, runErr = runPassiveMonitor(context.Background(), cfg, func(tk MonitorTick) {
			ticks = append(ticks, tk)
		}, deps)
	}()

	for i := 0; i < 6; i++ {
		clk.advance(time.Second)
	}
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.StopReason != "cooldown" {
		t.Fatalf("expected StopReason=cooldown, got %q", summary.StopReason)
	}
	if summary.Transport != "udp/nic" {
		t.Fatalf("expected Transport=udp/nic, got %q", summary.Transport)
	}
	if summary.SamplesCount != 2 {
		t.Fatalf("expected SamplesCount=2, got %d", summary.SamplesCount)
	}
	if summary.TotalDownBytes != 3_750_000 {
		t.Fatalf("expected TotalDownBytes=3750000, got %d", summary.TotalDownBytes)
	}
	if summary.TotalUpBytes != 1_500_000 {
		t.Fatalf("expected TotalUpBytes=1500000, got %d", summary.TotalUpBytes)
	}
	if summary.AvgDownBps != 15_000_000 {
		t.Fatalf("expected AvgDownBps=15000000, got %v", summary.AvgDownBps)
	}
	if summary.PeakDownBps != 20_000_000 {
		t.Fatalf("expected PeakDownBps=20000000, got %v", summary.PeakDownBps)
	}
	if summary.AvgRTTMs != 0 {
		t.Fatalf("expected AvgRTTMs=0 for udp/nic, got %v", summary.AvgRTTMs)
	}
	if summary.UDPPackets != 6000 {
		t.Fatalf("expected UDPPackets=6000, got %d", summary.UDPPackets)
	}
	wantStates := []MonitorState{
		MonitorStateWaiting,
		MonitorStateActive,
		MonitorStateActive,
		MonitorStateCooldown,
		MonitorStateCooldown,
		MonitorStateDone,
	}
	if len(ticks) != len(wantStates) {
		t.Fatalf("expected %d ticks, got %d: %+v", len(wantStates), len(ticks), ticks)
	}
	for i, w := range wantStates {
		if ticks[i].State != w {
			t.Fatalf("tick[%d].State = %s, want %s", i, ticks[i].State, w)
		}
	}
}

func TestRunPassiveMonitor_MixedMode(t *testing.T) {
	clk := newFakeClock()

	// Tick 1: TCP active (8 Mbps = 1,000,000 B/s)
	// Tick 2: TCP idle (0 B), UDP/NIC active (16 Mbps = 2,000,000 B/s)
	// Tick 3 & 4: Cooldown -> done
	sockSnaps := [][]SocketMetrics{
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 0, RTTMicros: 30_000}},
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000, RTTMicros: 40_000, MinRTTMicros: 30_000}},
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000, RTTMicros: 40_000}},
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000}},
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000}},
	}
	netDevSnaps := []NetDevStats{
		{RxBytes: 0, TxBytes: 0},
		{RxBytes: 1_000_000, TxBytes: 1_000_000}, // Tick 1: mirrors TCP
		{RxBytes: 3_000_000, TxBytes: 3_000_000}, // Tick 2: +2,000,000 B UDP/NIC
		{RxBytes: 3_000_000, TxBytes: 3_000_000},
		{RxBytes: 3_000_000, TxBytes: 3_000_000},
	}
	udpSnaps := []SNMPUdpStats{
		{InDatagrams: 0, OutDatagrams: 0},
		{InDatagrams: 0, OutDatagrams: 0},
		{InDatagrams: 1500, OutDatagrams: 1500},
		{InDatagrams: 1500, OutDatagrams: 1500},
		{InDatagrams: 1500, OutDatagrams: 1500},
	}

	sockIdx, ndIdx, udpIdx := 0, 0, 0
	deps := clk.depsWithNetDev(
		func([]uint16) ([]SocketMetrics, error) {
			s := sockSnaps[sockIdx]
			if sockIdx < len(sockSnaps)-1 {
				sockIdx++
			}
			return s, nil
		},
		func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		func() (NetDevStats, error) {
			s := netDevSnaps[ndIdx]
			if ndIdx < len(netDevSnaps)-1 {
				ndIdx++
			}
			return s, nil
		},
		func() (SNMPUdpStats, error) {
			s := udpSnaps[udpIdx]
			if udpIdx < len(udpSnaps)-1 {
				udpIdx++
			}
			return s, nil
		},
	)

	cfg := MonitorConfig{
		Ports:              []uint16{443},
		SampleInterval:     time.Second,
		ActiveThresholdBps: 500_000,
		IdleThresholdBps:   200_000,
		CooldownDuration:   2 * time.Second,
		WaitTimeout:        10 * time.Second,
	}

	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error
	go func() {
		defer close(doneCh)
		summary, runErr = runPassiveMonitor(context.Background(), cfg, nil, deps)
	}()

	for i := 0; i < 5; i++ {
		clk.advance(time.Second)
	}
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.Transport != "mixed" {
		t.Fatalf("expected Transport=mixed, got %q", summary.Transport)
	}
	if summary.SamplesCount != 2 {
		t.Fatalf("expected SamplesCount=2, got %d", summary.SamplesCount)
	}
	if summary.TotalDownBytes != 3_000_000 {
		t.Fatalf("expected TotalDownBytes=3000000, got %d", summary.TotalDownBytes)
	}
	if summary.AvgRTTMs != 40.0 {
		t.Fatalf("expected AvgRTTMs=40.0 from TCP sample, got %v", summary.AvgRTTMs)
	}
}

func TestRunPassiveMonitor_UDPNIC_IgnoresIdleTCPRTT(t *testing.T) {
	clk := newFakeClock()

	// Idle established TCP/443 socket with 2ms RTT must NOT poison UDP/NIC Summary RTT or SNMP retrans.
	idleTCP := []SocketMetrics{
		{LocalPort: 443, RemoteIP: "10.0.0.5", RemotePort: 41000, State: 1, BytesAcked: 5000, RTTMicros: 2_000, MinRTTMicros: 2_000, DeliveryRate: 10_000_000},
	}
	netDevSnaps := []NetDevStats{
		{RxBytes: 0, TxBytes: 0},
		{RxBytes: 1_500_000, TxBytes: 1_500_000}, // 12 Mbps UDP/NIC
		{RxBytes: 1_500_000, TxBytes: 1_500_000},
		{RxBytes: 1_500_000, TxBytes: 1_500_000},
	}
	snmpSnaps := []SNMPTcpStats{
		{OutSegs: 100, RetransSegs: 0},
		{OutSegs: 120, RetransSegs: 2},
		{OutSegs: 200, RetransSegs: 10}, // unrelated background TCP retrans
	}

	ndIdx, snmpIdx := 0, 0
	deps := clk.depsWithNetDev(
		func([]uint16) ([]SocketMetrics, error) { return idleTCP, nil },
		func() (SNMPTcpStats, error) {
			s := snmpSnaps[snmpIdx]
			if snmpIdx < len(snmpSnaps)-1 {
				snmpIdx++
			}
			return s, nil
		},
		func() (NetDevStats, error) {
			s := netDevSnaps[ndIdx]
			if ndIdx < len(netDevSnaps)-1 {
				ndIdx++
			}
			return s, nil
		},
		func() (SNMPUdpStats, error) { return SNMPUdpStats{InDatagrams: 100, OutDatagrams: 100}, nil },
	)

	cfg := MonitorConfig{
		Ports:              []uint16{443},
		SampleInterval:     time.Second,
		ActiveThresholdBps: 500_000,
		IdleThresholdBps:   200_000,
		CooldownDuration:   2 * time.Second,
		WaitTimeout:        10 * time.Second,
	}

	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error
	go func() {
		defer close(doneCh)
		summary, runErr = runPassiveMonitor(context.Background(), cfg, nil, deps)
	}()

	for i := 0; i < 4; i++ {
		clk.advance(time.Second)
	}
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.Transport != "udp/nic" {
		t.Fatalf("expected Transport=udp/nic, got %q", summary.Transport)
	}
	if summary.AvgRTTMs != 0 || summary.MinRTTMs != 0 {
		t.Fatalf("expected AvgRTTMs=0 and MinRTTMs=0 for udp/nic with idle TCP socket, got avg=%v min=%v", summary.AvgRTTMs, summary.MinRTTMs)
	}
	if summary.SNMPRetransRatePct != 0 {
		t.Fatalf("expected SNMPRetransRatePct=0 when sawTCP=false, got %v", summary.SNMPRetransRatePct)
	}
}

func TestRunPassiveMonitor_UDPPortsOnly_SkipsTCPQuery(t *testing.T) {
	clk := newFakeClock()
	queryCalled := false

	netDevSnaps := []NetDevStats{
		{RxBytes: 0, TxBytes: 0},
		{RxBytes: 1_250_000, TxBytes: 1_250_000}, // 10 Mbps
		{RxBytes: 1_250_000, TxBytes: 1_250_000},
		{RxBytes: 1_250_000, TxBytes: 1_250_000},
	}
	ndIdx := 0
	deps := monitorDeps{
		querySockets: func([]uint16) ([]SocketMetrics, error) {
			queryCalled = true
			return nil, nil
		},
		readSNMP: func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		readNetDev: func() (NetDevStats, error) {
			s := netDevSnaps[ndIdx]
			if ndIdx < len(netDevSnaps)-1 {
				ndIdx++
			}
			clk.mu.Lock()
			isBaseline := !clk.baseline
			clk.baseline = true
			clk.mu.Unlock()
			if !isBaseline {
				clk.ackCh <- struct{}{}
			}
			return s, nil
		},
		readSNMPUdp: func() (SNMPUdpStats, error) { return SNMPUdpStats{}, nil },
		now: func() time.Time {
			clk.mu.Lock()
			defer clk.mu.Unlock()
			return clk.now
		},
		newTicker: func(time.Duration) (<-chan time.Time, func()) {
			close(clk.readyCh)
			return clk.tickCh, func() {}
		},
	}

	cfg := MonitorConfig{
		UDPPorts:           []uint16{443},
		SampleInterval:     time.Second,
		ActiveThresholdBps: 500_000,
		IdleThresholdBps:   200_000,
		CooldownDuration:   2 * time.Second,
		WaitTimeout:        10 * time.Second,
	}

	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error
	go func() {
		defer close(doneCh)
		summary, runErr = runPassiveMonitor(context.Background(), cfg, nil, deps)
	}()

	for i := 0; i < 4; i++ {
		clk.advance(time.Second)
	}
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if queryCalled {
		t.Fatalf("expected querySockets to be skipped when Ports is empty and UDPPorts is set")
	}
	if summary.Transport != "udp/nic" {
		t.Fatalf("expected Transport=udp/nic, got %q", summary.Transport)
	}
	if len(summary.UDPPorts) != 1 || summary.UDPPorts[0] != 443 {
		t.Fatalf("expected UDPPorts=[443], got %v", summary.UDPPorts)
	}
}

func TestRunPassiveMonitor_TCPPrimaryStrictWithBackgroundUDP(t *testing.T) {
	clk := newFakeClock()

	// TCP is active at 8 Mbps (1,000,000 B/s), while NIC TX sees 24 Mbps (e.g. in-flight BDP + background)
	// and a DNS UDP packet occurs. TCP must remain strictly primary ("tcp") and use TCP_INFO bytes.
	sockSnaps := [][]SocketMetrics{
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 0, RTTMicros: 150_000}},
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000, RTTMicros: 150_000}},
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000}},
		{{LocalPort: 443, RemoteIP: "1.2.3.4", RemotePort: 50000, State: 1, BytesAcked: 1_000_000}},
	}
	netDevSnaps := []NetDevStats{
		{RxBytes: 0, TxBytes: 0},
		{RxBytes: 3_000_000, TxBytes: 3_000_000},
		{RxBytes: 3_000_000, TxBytes: 3_000_000},
		{RxBytes: 3_000_000, TxBytes: 3_000_000},
	}
	udpSnaps := []SNMPUdpStats{
		{InDatagrams: 10, OutDatagrams: 10},
		{InDatagrams: 11, OutDatagrams: 11}, // 1 DNS query/response
		{InDatagrams: 11, OutDatagrams: 11},
		{InDatagrams: 11, OutDatagrams: 11},
	}

	sIdx, ndIdx, uIdx := 0, 0, 0
	deps := clk.depsWithNetDev(
		func([]uint16) ([]SocketMetrics, error) {
			s := sockSnaps[sIdx]
			if sIdx < len(sockSnaps)-1 {
				sIdx++
			}
			return s, nil
		},
		func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		func() (NetDevStats, error) {
			s := netDevSnaps[ndIdx]
			if ndIdx < len(netDevSnaps)-1 {
				ndIdx++
			}
			return s, nil
		},
		func() (SNMPUdpStats, error) {
			s := udpSnaps[uIdx]
			if uIdx < len(udpSnaps)-1 {
				uIdx++
			}
			return s, nil
		},
	)

	cfg := MonitorConfig{
		Ports:              []uint16{443},
		SampleInterval:     time.Second,
		ActiveThresholdBps: 500_000,
		IdleThresholdBps:   200_000,
		CooldownDuration:   2 * time.Second,
		WaitTimeout:        10 * time.Second,
	}

	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error
	go func() {
		defer close(doneCh)
		summary, runErr = runPassiveMonitor(context.Background(), cfg, nil, deps)
	}()

	for i := 0; i < 4; i++ {
		clk.advance(time.Second)
	}
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.Transport != "tcp" {
		t.Fatalf("expected Transport=tcp, got %q", summary.Transport)
	}
	if summary.TotalDownBytes != 1_000_000 {
		t.Fatalf("expected TotalDownBytes=1000000 from TCP_INFO (not NIC), got %d", summary.TotalDownBytes)
	}
}

func (c *fakeClock) windowDeps(
	remoteQueryFn func([]net.IP, uint16) ([]SocketMetrics, error),
	snmpFn func() (SNMPTcpStats, error),
	netDevFn func() (NetDevStats, error),
	snmpUdpFn func() (SNMPUdpStats, error),
) monitorDeps {
	return monitorDeps{
		queryRemoteSockets: func(ips []net.IP, port uint16) ([]SocketMetrics, error) {
			res, err := remoteQueryFn(ips, port)
			c.mu.Lock()
			isBaseline := !c.baseline
			c.baseline = true
			c.mu.Unlock()
			if !isBaseline {
				c.ackCh <- struct{}{}
			}
			return res, err
		},
		readSNMP:    snmpFn,
		readNetDev:  netDevFn,
		readSNMPUdp: snmpUdpFn,
		now: func() time.Time {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.now
		},
		newTicker: func(time.Duration) (<-chan time.Time, func()) {
			close(c.readyCh)
			return c.tickCh, func() {}
		},
	}
}

func TestRunWindowMonitor_TCPOutbound(t *testing.T) {
	clk := newFakeClock()

	// Outbound client/gateway socket downloading from remote relay 203.0.113.10:443:
	// BytesReceived = download, BytesAcked = upload.
	sockSnaps := [][]SocketMetrics{
		{{LocalPort: 51234, RemoteIP: "203.0.113.10", RemotePort: 443, State: 1, BytesReceived: 0, BytesAcked: 0, SegsOut: 10, TotalRetrans: 0, BusyTimeUs: 100_000}},
		{{LocalPort: 51234, RemoteIP: "203.0.113.10", RemotePort: 443, State: 1, BytesReceived: 2_000_000, BytesAcked: 100_000, SegsOut: 1010, TotalRetrans: 5, BusyTimeUs: 1_100_000, SndbufLimUs: 110_000, RTTMicros: 120_000, MinRTTMicros: 110_000, RTTVarMicros: 4_000, DeliveryRate: 2_000_000}},
		{{LocalPort: 51234, RemoteIP: "203.0.113.10", RemotePort: 443, State: 1, BytesReceived: 6_000_000, BytesAcked: 300_000, SegsOut: 3010, TotalRetrans: 15, BusyTimeUs: 2_100_000, SndbufLimUs: 210_000, RTTMicros: 140_000, MinRTTMicros: 110_000, RTTVarMicros: 6_000, DeliveryRate: 4_000_000}},
	}
	snmpSnaps := []SNMPTcpStats{
		{OutSegs: 100, RetransSegs: 1},
		{OutSegs: 3100, RetransSegs: 16},
	}

	sIdx, snmpIdx := 0, 0
	deps := clk.windowDeps(
		func([]net.IP, uint16) ([]SocketMetrics, error) {
			s := sockSnaps[sIdx]
			if sIdx < len(sockSnaps)-1 {
				sIdx++
			}
			return s, nil
		},
		func() (SNMPTcpStats, error) {
			st := snmpSnaps[snmpIdx]
			if snmpIdx < len(snmpSnaps)-1 {
				snmpIdx++
			}
			return st, nil
		},
		nil,
		nil,
	)

	cfg := WindowMonitorConfig{
		RemoteIPs:      []net.IP{net.ParseIP("203.0.113.10")},
		RemotePort:     443,
		SampleInterval: time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	var ticks []MonitorTick
	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error

	go func() {
		defer close(doneCh)
		summary, runErr = runWindowMonitor(ctx, cfg, func(tk MonitorTick) {
			ticks = append(ticks, tk)
		}, deps)
	}()

	clk.advance(time.Second)
	clk.advance(time.Second)
	cancel()
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.StopReason != "completed" {
		t.Fatalf("expected StopReason=completed, got %q", summary.StopReason)
	}
	if summary.Transport != "tcp" {
		t.Fatalf("expected Transport=tcp, got %q", summary.Transport)
	}
	if summary.SamplesCount != 2 {
		t.Fatalf("expected SamplesCount=2, got %d", summary.SamplesCount)
	}
	if summary.TotalDownBytes != 6_000_000 {
		t.Fatalf("expected TotalDownBytes=6000000 (BytesReceived), got %d", summary.TotalDownBytes)
	}
	if summary.TotalUpBytes != 300_000 {
		t.Fatalf("expected TotalUpBytes=300000 (BytesAcked), got %d", summary.TotalUpBytes)
	}
	if summary.AvgDownBps != 24_000_000 {
		t.Fatalf("expected AvgDownBps=24000000, got %v", summary.AvgDownBps)
	}
	if summary.PeakDownBps != 32_000_000 {
		t.Fatalf("expected PeakDownBps=32000000, got %v", summary.PeakDownBps)
	}
	if summary.MinRTTMs != 110.0 || summary.AvgRTTMs != 130.0 {
		t.Fatalf("unexpected RTT: min=%v avg=%v", summary.MinRTTMs, summary.AvgRTTMs)
	}
	if summary.RetransRatePct < 0.49 || summary.RetransRatePct > 0.51 {
		t.Fatalf("unexpected RetransRatePct: %v", summary.RetransRatePct)
	}
	if len(ticks) < 3 || ticks[0].State != MonitorStateActive || ticks[len(ticks)-1].State != MonitorStateDone {
		t.Fatalf("unexpected tick sequence: %+v", ticks)
	}
}

func TestRunWindowMonitor_UDPNIC_Hysteria2(t *testing.T) {
	clk := newFakeClock()

	netDevSnaps := []NetDevStats{
		{RxBytes: 100_000, TxBytes: 10_000},
		{RxBytes: 2_100_000, TxBytes: 110_000}, // +2MB RX = 16 Mbps down, +100KB TX = 800 kbps up
		{RxBytes: 5_100_000, TxBytes: 210_000}, // +3MB RX = 24 Mbps down, +100KB TX = 800 kbps up
	}
	udpSnaps := []SNMPUdpStats{
		{InDatagrams: 1000, OutDatagrams: 500},
		{InDatagrams: 2500, OutDatagrams: 1000},
		{InDatagrams: 4500, OutDatagrams: 1500},
	}

	ndIdx, udpIdx := 0, 0
	tcpQueried := false
	deps := monitorDeps{
		queryRemoteSockets: func([]net.IP, uint16) ([]SocketMetrics, error) {
			tcpQueried = true
			return nil, nil
		},
		readSNMP: func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		readNetDev: func() (NetDevStats, error) {
			s := netDevSnaps[ndIdx]
			if ndIdx < len(netDevSnaps)-1 {
				ndIdx++
			}
			clk.mu.Lock()
			isBase := !clk.baseline
			clk.baseline = true
			clk.mu.Unlock()
			if !isBase {
				clk.ackCh <- struct{}{}
			}
			return s, nil
		},
		readSNMPUdp: func() (SNMPUdpStats, error) {
			s := udpSnaps[udpIdx]
			if udpIdx < len(udpSnaps)-1 {
				udpIdx++
			}
			return s, nil
		},
		now: func() time.Time {
			clk.mu.Lock()
			defer clk.mu.Unlock()
			return clk.now
		},
		newTicker: func(time.Duration) (<-chan time.Time, func()) {
			close(clk.readyCh)
			return clk.tickCh, func() {}
		},
	}

	cfg := WindowMonitorConfig{
		RemoteIPs:      []net.IP{net.ParseIP("203.0.113.20")},
		RemotePort:     443,
		TransportHint:  "hysteria2",
		SampleInterval: time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error
	go func() {
		defer close(doneCh)
		summary, runErr = runWindowMonitor(ctx, cfg, nil, deps)
	}()

	clk.advance(time.Second)
	clk.advance(time.Second)
	cancel()
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if tcpQueried {
		t.Fatalf("expected TCP socket query to be skipped for TransportHint=hysteria2")
	}
	if summary.Transport != "udp/nic" {
		t.Fatalf("expected Transport=udp/nic, got %q", summary.Transport)
	}
	if summary.TotalDownBytes != 5_000_000 {
		t.Fatalf("expected TotalDownBytes=5000000 (NIC RxBytes), got %d", summary.TotalDownBytes)
	}
	if summary.TotalUpBytes != 200_000 {
		t.Fatalf("expected TotalUpBytes=200000 (NIC TxBytes), got %d", summary.TotalUpBytes)
	}
	if summary.PeakDownBps != 24_000_000 {
		t.Fatalf("expected PeakDownBps=24000000, got %v", summary.PeakDownBps)
	}
	if summary.UDPPackets != 4500 {
		t.Fatalf("expected UDPPackets=4500, got %d", summary.UDPPackets)
	}
	if summary.AvgRTTMs != 0 {
		t.Fatalf("expected AvgRTTMs=0 for udp/nic, got %v", summary.AvgRTTMs)
	}
}

func TestRunWindowMonitor_TCP_IgnoresSSHBackgroundAndIdleStartup(t *testing.T) {
	clk := newFakeClock()

	// Tick 1: StartTestSession startup (0 TCP sockets, +500B SSH background on NIC, 1 UDP DNS packet).
	// Tick 2: Active TCP download (+2,000,000 B = 16 Mbps) + 500B SSH background.
	// Tick 3: Active TCP download (+4,000,000 B = 32 Mbps) + 500B SSH background.
	sockSnaps := [][]SocketMetrics{
		nil, // baseline
		nil, // Tick 1: startup gap before Xray opens outbound TCP socket
		{{LocalPort: 51234, RemoteIP: "203.0.113.10", RemotePort: 443, State: 1, BytesReceived: 2_000_000, BytesAcked: 50_000, SegsOut: 500, RTTMicros: 120_000, MinRTTMicros: 110_000, DeliveryRate: 2_000_000}},
		{{LocalPort: 51234, RemoteIP: "203.0.113.10", RemotePort: 443, State: 1, BytesReceived: 6_000_000, BytesAcked: 150_000, SegsOut: 1500, RTTMicros: 130_000, MinRTTMicros: 110_000, DeliveryRate: 4_000_000}},
	}
	netDevSnaps := []NetDevStats{
		{RxBytes: 1000, TxBytes: 1000},
		{RxBytes: 1500, TxBytes: 1500},         // Tick 1: +500B SSH chatter
		{RxBytes: 2_002_000, TxBytes: 52_000},  // Tick 2: TCP + 500B SSH
		{RxBytes: 6_002_500, TxBytes: 152_500}, // Tick 3: TCP + 500B SSH
	}
	udpSnaps := []SNMPUdpStats{
		{InDatagrams: 10, OutDatagrams: 10},
		{InDatagrams: 11, OutDatagrams: 11}, // 1 DNS pkt during startup
		{InDatagrams: 11, OutDatagrams: 11},
		{InDatagrams: 11, OutDatagrams: 11},
	}

	sIdx, ndIdx, udpIdx := 0, 0, 0
	deps := clk.windowDeps(
		func([]net.IP, uint16) ([]SocketMetrics, error) {
			s := sockSnaps[sIdx]
			if sIdx < len(sockSnaps)-1 {
				sIdx++
			}
			return s, nil
		},
		func() (SNMPTcpStats, error) { return SNMPTcpStats{}, nil },
		func() (NetDevStats, error) {
			s := netDevSnaps[ndIdx]
			if ndIdx < len(netDevSnaps)-1 {
				ndIdx++
			}
			return s, nil
		},
		func() (SNMPUdpStats, error) {
			s := udpSnaps[udpIdx]
			if udpIdx < len(udpSnaps)-1 {
				udpIdx++
			}
			return s, nil
		},
	)

	cfg := WindowMonitorConfig{
		RemoteIPs:      []net.IP{net.ParseIP("203.0.113.10")},
		RemotePort:     443,
		SampleInterval: time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	var summary *MonitorSummary
	var runErr error
	go func() {
		defer close(doneCh)
		summary, runErr = runWindowMonitor(ctx, cfg, nil, deps)
	}()

	clk.advance(time.Second)
	clk.advance(time.Second)
	clk.advance(time.Second)
	cancel()
	<-doneCh

	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if summary.Transport != "tcp" {
		t.Fatalf("expected Transport=tcp (SSH/DNS chatter must not flip to mixed), got %q", summary.Transport)
	}
	if summary.SamplesCount != 2 {
		t.Fatalf("expected SamplesCount=2 (idle startup tick must not dilute), got %d", summary.SamplesCount)
	}
	if summary.AvgDownBps != 24_000_000 {
		t.Fatalf("expected undiluted AvgDownBps=24000000, got %v", summary.AvgDownBps)
	}
	if summary.DeliveryRateBps != 24_000_000 {
		t.Fatalf("expected undiluted DeliveryRateBps=24000000, got %v", summary.DeliveryRateBps)
	}
}
