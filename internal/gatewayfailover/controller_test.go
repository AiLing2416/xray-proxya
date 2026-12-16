package gatewayfailover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- Deterministic test fakes ---

type fakeTimer struct {
	clk      *fakeClock
	deadline time.Time
	ch       chan time.Time
	active   bool
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Stop() bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	was := t.active
	t.active = false
	return was
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{
		clk:      c,
		deadline: c.now.Add(d),
		ch:       make(chan time.Time, 1),
		active:   true,
	}
	if d <= 0 {
		t.active = false
		t.ch <- c.now
		return t
	}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	var toFire []*fakeTimer
	kept := c.timers[:0]
	for _, t := range c.timers {
		if !t.active {
			continue
		}
		if !t.deadline.After(now) {
			t.active = false
			toFire = append(toFire, t)
		} else {
			kept = append(kept, t)
		}
	}
	c.timers = kept
	c.mu.Unlock()

	for _, t := range toFire {
		select {
		case t.ch <- now:
		default:
		}
	}
}

func (c *fakeClock) ActiveTimerCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if t.active {
			n++
		}
	}
	return n
}

type fakeProber struct {
	mu      sync.Mutex
	results []error // popped in order; if empty, returns defaultErr
	defErr  error
	calls   []string
}

func (p *fakeProber) SetDefault(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.defErr = err
}

func (p *fakeProber) Enqueue(errs ...error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.results = append(p.results, errs...)
}

func (p *fakeProber) Probe(ctx context.Context, alias, probeURL string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, alias+"@"+probeURL)
	if len(p.results) > 0 {
		err := p.results[0]
		p.results = p.results[1:]
		return err
	}
	return p.defErr
}

func (p *fakeProber) CallCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

type overrideCall struct {
	BalancerTag string
	Target      string
	Clear       bool
}

type fakeBalancerAPI struct {
	mu       sync.Mutex
	calls    []overrideCall
	override map[string]string
	failNext error
}

func newFakeBalancerAPI() *fakeBalancerAPI {
	return &fakeBalancerAPI{override: make(map[string]string)}
}

func (a *fakeBalancerAPI) OverrideTarget(ctx context.Context, balancerTag, targetOutbound string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, overrideCall{BalancerTag: balancerTag, Target: targetOutbound})
	if a.failNext != nil {
		err := a.failNext
		a.failNext = nil
		return err
	}
	a.override[balancerTag] = targetOutbound
	return nil
}

func (a *fakeBalancerAPI) ClearOverride(ctx context.Context, balancerTag string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, overrideCall{BalancerTag: balancerTag, Clear: true})
	if a.failNext != nil {
		err := a.failNext
		a.failNext = nil
		return err
	}
	delete(a.override, balancerTag)
	return nil
}

func (a *fakeBalancerAPI) CurrentOverride(tag string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.override[tag]
}

func (a *fakeBalancerAPI) Calls() []overrideCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]overrideCall(nil), a.calls...)
}

type fakeStats struct {
	mu    sync.Mutex
	total int64
	err   error
	calls int
}

func (s *fakeStats) Set(total int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total = total
	s.err = err
}

func (s *fakeStats) QueryTotalTraffic(ctx context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.err != nil {
		return 0, s.err
	}
	return s.total, nil
}

func (s *fakeStats) CallCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func waitIdle(t *testing.T, c *Controller) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.WaitIdle(ctx); err != nil {
		t.Fatalf("WaitIdle failed: %v", err)
	}
}

func emitXrayDialFailure(c *Controller, sid int, outboundTag, detail string) {
	c.ObserveLogLine(fmt.Sprintf("2026/12/10 13:42:56.604369 [Info] [%d] app/dispatcher: taking detour [%s] for [tcp:10.0.82.1:18080]", sid, outboundTag))
	c.ObserveLogLine(fmt.Sprintf("2026/12/10 13:42:58.610185 [Info] [%d] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > %s", sid, detail))
}

// --- Tests ---

func TestLogParserRealXrayLinesAndFalsePositives(t *testing.T) {
	specs := []Spec{
		{
			BalancerTag:      "balancer-hy2-fallback-vless",
			OverrideAlias:    "hy2",
			OverrideOutbound: "outbound-hy2",
			FallbackTarget:   "vless",
			FallbackOutbound: "outbound-vless",
		},
	}
	parser := NewLogParser(specs)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. Real Xray 26.10.31 VLESS connection refused via session correlation
	if _, ok := parser.ParseLine("2026/12/10 13:42:56.604369 [Info] [595309785] app/dispatcher: taking detour [outbound-hy2] for [tcp:10.0.82.1:18080]", now); ok {
		t.Fatal("detour line must not trigger failure event")
	}
	ev, ok := parser.ParseLine("2026/12/10 13:42:58.610185 [Info] [595309785] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination > common/retry: [transport/internet/tcp: failed to dial to dest > dial tcp 127.0.0.1:19879: connect: connection refused] > common/retry: all retry attempts failed", now)
	if !ok || ev.OutboundTag != "outbound-hy2" || ev.Reason != "connection refused" {
		t.Fatalf("unexpected event: ok=%v ev=%+v", ok, ev)
	}
	// Duplicate error for the same session ID must NOT double-count.
	if _, ok := parser.ParseLine("2026/12/10 13:42:58.620000 [Info] [595309785] app/proxyman/outbound: failed to dial > connection refused", now); ok {
		t.Fatal("same session ID should not double-count after attribution")
	}

	// 2. Real Xray 26.10.31 Hysteria2 QUIC timeout
	parser.ParseLine("2026/12/10 13:42:36.040842 [Info] [2496337048] app/dispatcher: taking detour [outbound-hy2] for [tcp:10.0.82.1:18080]", now)
	ev, ok = parser.ParseLine("2026/12/10 13:42:41.041783 [Info] [2496337048] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/hysteria: failed to find an available destination > timeout: no recent network activity", now)
	if !ok || ev.OutboundTag != "outbound-hy2" || ev.Reason != "quic/hysteria handshake timeout" {
		t.Fatalf("expected hysteria timeout match, got ok=%v ev=%+v", ok, ev)
	}

	// 3. TLS handshake failure with direct tag mention
	ev, ok = parser.ParseLine("2026/12/10 13:43:00 [Warning] [outbound-hy2] transport/internet/tls: remote error: tls: handshake failure", now)
	if !ok || ev.OutboundTag != "outbound-hy2" || ev.Reason != "tls/quic handshake failure" {
		t.Fatalf("expected TLS handshake failure match, got ok=%v ev=%+v", ok, ev)
	}

	// 4. Boundary safety: outbound-hy2-backup must NOT match outbound-hy2
	if _, ok := parser.ParseLine("2026/12/10 13:43:00 [Warning] [outbound-hy2-backup] dial tcp 1.2.3.4:443: connect: connection refused", now); ok {
		t.Fatal("prefix-colliding outbound tag must not match")
	}

	// 5. False positives that MUST be ignored
	ignoredLines := []string{
		"2026/12/10 13:42:56 from tcp:127.0.0.1:51112 accepted tcp:10.0.82.1:18080 [tproxy-in -> outbound-hy2]",
		"2026/12/10 13:42:56 [Info] [outbound-hy2] HTTP/1.1 502 Bad Gateway",
		"2026/12/10 13:42:56 [Info] [outbound-hy2] remote returned status code 404 not found",
		"2026/12/10 13:42:56 [Info] [outbound-hy2] app/dns: failed to lookup example.invalid: no such host",
		"2026/12/10 13:42:56 [Info] [outbound-hy2] context canceled",
		"2026/12/10 13:42:56 [Info] [outbound-hy2] read tcp 1.2.3.4:443: EOF",
		"2026/12/10 13:42:56 [Info] [outbound-hy2] proxy/freedom: connection refused",
	}
	for _, line := range ignoredLines {
		if ev, ok := parser.ParseLine(line, now); ok {
			t.Errorf("expected line to be ignored, but matched %+v: %s", ev, line)
		}
	}
}

func TestLogTapWriterSuppressesNoisyInfoAndBuffersChunks(t *testing.T) {
	var passthrough bytes.Buffer
	var seen []string
	tap := NewLogTapWriter(&passthrough, true, func(line string) {
		seen = append(seen, line)
	})

	chunks := []string{
		"Xray 25.3.6 (Xray, Penetrates Everything.)\n",
		"2026/12/10 13:42:00 [Warning] core: Xray started\n",
		"2026/12/10 13:42:01 [Info] [12345] app/dispatcher: taking ",
		"detour [outbound-hy2] for [tcp:1.1.1.1:443]\r\n",
		"2026/12/10 13:42:01.604369 [Info] app/dns: returning 2 IP(s) for domain example.com -> [1.1.1.1 1.0.0.1]\n",
		"[Info] transport/internet/tcp: listening TCP on 127.0.0.1:12345\n",
		"2026/12/10 13:42:02 [Error] something critical\n",
		"Failed to start: fatal error\n",
	}
	for _, ch := range chunks {
		if _, err := tap.Write([]byte(ch)); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}
	tap.Flush()

	if len(seen) != 7 {
		t.Fatalf("expected 7 tapped lines, got %d: %v", len(seen), seen)
	}
	if !strings.Contains(seen[2], "taking detour [outbound-hy2]") {
		t.Fatalf("expected reassembled line, got %q", seen[2])
	}
	if !strings.Contains(seen[3], "app/dns: returning 2 IP(s)") {
		t.Fatalf("expected non-session [Info] line to still reach onLine, got %q", seen[3])
	}
	out := passthrough.String()
	if strings.Contains(out, "[Info] [12345]") {
		t.Fatalf("expected session [Info] line to be suppressed from passthrough, got:\n%s", out)
	}
	if strings.Contains(out, "app/dns: returning 2 IP(s)") {
		t.Fatalf("expected non-session [Info] app/dns line to be suppressed from passthrough, got:\n%s", out)
	}
	if strings.Contains(out, "transport/internet/tcp: listening TCP") {
		t.Fatalf("expected bare [Info] line to be suppressed from passthrough, got:\n%s", out)
	}
	if !strings.Contains(out, "Xray 25.3.6") ||
		!strings.Contains(out, "Xray started") ||
		!strings.Contains(out, "something critical") ||
		!strings.Contains(out, "Failed to start: fatal error") {
		t.Fatalf("expected startup/warning/error/fatal lines in passthrough, got:\n%s", out)
	}
}

func TestLogTapWriterDoesNotSuppressWhenDisabled(t *testing.T) {
	var passthrough bytes.Buffer
	var seen []string
	tap := NewLogTapWriter(&passthrough, false, func(line string) {
		seen = append(seen, line)
	})

	line := "2026/12/10 13:42:01.604369 [Info] app/dns: returning 2 IP(s) for domain example.com\n"
	if _, err := tap.Write([]byte(line)); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if len(seen) != 1 {
		t.Fatalf("expected 1 tapped line, got %d", len(seen))
	}
	if passthrough.String() != line {
		t.Fatalf("expected passthrough unchanged when suppressNoisyInfo=false, got %q", passthrough.String())
	}
}

func TestControllerZeroProbesInNormalState(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	api := newFakeBalancerAPI()
	stats := &fakeStats{total: 100}
	statePath := filepath.Join(t.TempDir(), StateFileName)

	ctrl := NewController(Options{
		Mode:        "passive",
		ProbeURL:    DefaultProbeURL,
		Specs:       []Spec{{BalancerTag: "bal-1", OverrideAlias: "hy2", OverrideOutbound: "outbound-hy2", FallbackTarget: "vless", FallbackOutbound: "outbound-vless"}},
		Prober:      prober,
		BalancerAPI: api,
		Stats:       stats,
		Clock:       clk,
		StatePath:   statePath,
		PID:         os.Getpid(),
	})

	ctrl.Start(context.Background())
	defer ctrl.Stop()
	waitIdle(t, ctrl)

	// Advance 2 hours with zero errors -> MUST emit ZERO probes, ZERO stats queries, ZERO timers.
	clk.Advance(2 * time.Hour)
	waitIdle(t, ctrl)

	if prober.CallCount() != 0 {
		t.Fatalf("expected 0 probes in Normal state, got %d", prober.CallCount())
	}
	if stats.CallCount() != 0 {
		t.Fatalf("expected 0 stats queries in Normal state, got %d", stats.CallCount())
	}
	if len(api.Calls()) != 0 {
		t.Fatalf("expected 0 API calls in Normal state, got %+v", api.Calls())
	}
	if clk.ActiveTimerCount() != 0 {
		t.Fatalf("expected 0 active timers in Normal state, got %d", clk.ActiveTimerCount())
	}

	// Snapshot persisted with active state.
	snap, live := ReadLiveSnapshot(statePath)
	if !live || snap == nil || len(snap.Balancers) != 1 || snap.Balancers[0].State != StateActive {
		t.Fatalf("unexpected live snapshot: live=%v snap=%+v", live, snap)
	}

	ctrl.Stop()
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected state file to be removed on Stop(), stat err=%v", err)
	}
}

func TestControllerFalsePositiveGuardAndSlidingWindow(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.SetDefault(nil) // healthy!
	api := newFakeBalancerAPI()

	ctrl := NewController(Options{
		Specs:       []Spec{{BalancerTag: "bal-1", OverrideAlias: "hy2", OverrideOutbound: "outbound-hy2", FallbackTarget: "vless", FallbackOutbound: "outbound-vless"}},
		Prober:      prober,
		BalancerAPI: api,
		Clock:       clk,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	// 2 failures within window -> below threshold (3), zero probes.
	emitXrayDialFailure(ctrl, 1, "outbound-hy2", "proxy/vless/outbound: failed to find an available destination > connection refused")
	emitXrayDialFailure(ctrl, 2, "outbound-hy2", "proxy/vless/outbound: failed to find an available destination > connection refused")
	waitIdle(t, ctrl)
	if prober.CallCount() != 0 {
		t.Fatalf("expected 0 probes for 2 failures, got %d", prober.CallCount())
	}

	// Advance past 15s window -> old 2 expire, so 2 more still don't reach threshold.
	clk.Advance(16 * time.Second)
	emitXrayDialFailure(ctrl, 3, "outbound-hy2", "proxy/vless/outbound: failed to find an available destination > connection refused")
	emitXrayDialFailure(ctrl, 4, "outbound-hy2", "proxy/vless/outbound: failed to find an available destination > connection refused")
	waitIdle(t, ctrl)
	if prober.CallCount() != 0 {
		t.Fatalf("expected 0 probes after window expiry, got %d", prober.CallCount())
	}

	// 3rd failure within window -> triggers 1 confirmation probe; probe succeeds -> stay Normal!
	emitXrayDialFailure(ctrl, 5, "outbound-hy2", "proxy/vless/outbound: failed to find an available destination > connection refused")
	waitIdle(t, ctrl)

	if prober.CallCount() != 1 {
		t.Fatalf("expected 1 confirmation probe, got %d", prober.CallCount())
	}
	if len(api.Calls()) != 0 {
		t.Fatalf("expected 0 OverrideTarget calls when confirmation probe passes, got %+v", api.Calls())
	}
	if snap := ctrl.Snapshot(); snap.Balancers[0].State != StateActive {
		t.Fatalf("expected StateActive after healthy confirmation probe, got %s", snap.Balancers[0].State)
	}
	if clk.ActiveTimerCount() != 0 {
		t.Fatalf("expected 0 timers after returning to Normal, got %d", clk.ActiveTimerCount())
	}
}

func TestControllerFullLifecycleAndExponentialBackoffRecovery(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	// Confirmation fails, then 4 recovery probes fail, then 5th recovery probe succeeds!
	prober.Enqueue(
		errors.New("confirm fail"),
		errors.New("rec fail 1"),
		errors.New("rec fail 2"),
		errors.New("rec fail 3"),
		errors.New("rec fail 4"),
		nil,
	)
	api := newFakeBalancerAPI()
	stats := &fakeStats{total: 1000}
	statePath := filepath.Join(t.TempDir(), StateFileName)

	ctrl := NewController(Options{
		Mode:                  "passive",
		ProbeURL:              "http://10.0.82.1:18080/ip/plain",
		Specs:                 []Spec{{BalancerTag: "balancer-hy2-fallback-vless", OverrideAlias: "hy2", OverrideOutbound: "outbound-hy2", FallbackTarget: "vless", FallbackOutbound: "outbound-vless", Protocol: "udp"}},
		Prober:                prober,
		BalancerAPI:           api,
		Stats:                 stats,
		Clock:                 clk,
		StatePath:             statePath,
		SwitchJitterMin:       -1,
		SwitchJitterMax:       -1,
		BackoffJitterFraction: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	// 1. Trigger 3 failures -> Confirming -> Fallback
	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-hy2", "proxy/hysteria: failed to find an available destination > timeout: no recent network activity")
	}
	waitIdle(t, ctrl)

	if prober.CallCount() != 1 {
		t.Fatalf("expected 1 confirmation probe, got %d", prober.CallCount())
	}
	if got := api.CurrentOverride("balancer-hy2-fallback-vless"); got != "outbound-vless" {
		t.Fatalf("expected override outbound-vless, got %q", got)
	}
	snap := ctrl.Snapshot()
	if snap.Balancers[0].State != StateFallback {
		t.Fatalf("expected StateFallback, got %s", snap.Balancers[0].State)
	}
	if snap.Balancers[0].CurrentTarget != "vless" || snap.Balancers[0].Reason == "" || snap.Balancers[0].Since.IsZero() {
		t.Fatalf("expected fallback metadata populated, got %+v", snap.Balancers[0])
	}

	// Verify persisted snapshot matches Fallback state.
	diskSnap, ok := ReadLiveSnapshot(statePath)
	if !ok || diskSnap.Balancers[0].State != StateFallback {
		t.Fatalf("expected persisted Fallback snapshot, got ok=%v snap=%+v", ok, diskSnap)
	}

	// 2. Verify exponential backoff: 1m -> 2m -> 5m -> 10m -> 10m (recovery on 5th)
	expectedDelays := []time.Duration{
		1 * time.Minute,
		2 * time.Minute,
		5 * time.Minute,
		10 * time.Minute,
		10 * time.Minute,
	}
	traffic := int64(1000)
	for idx, delay := range expectedDelays {
		traffic += 500
		stats.Set(traffic, nil)

		beforeCalls := prober.CallCount()
		// 1 second before deadline: must NOT probe yet.
		clk.Advance(delay - time.Second)
		waitIdle(t, ctrl)
		if prober.CallCount() != beforeCalls {
			t.Fatalf("step %d (%v): probed early! got %d calls, want %d", idx, delay, prober.CallCount(), beforeCalls)
		}

		// Reach exact deadline: must probe once.
		clk.Advance(time.Second)
		waitIdle(t, ctrl)
		if prober.CallCount() != beforeCalls+1 {
			t.Fatalf("step %d (%v): expected probe at deadline, got %d calls, want %d", idx, delay, prober.CallCount(), beforeCalls+1)
		}

		if idx < len(expectedDelays)-1 {
			if st := ctrl.Snapshot().Balancers[0].State; st != StateFallback {
				t.Fatalf("step %d: expected still StateFallback, got %s", idx, st)
			}
		}
	}

	// 3. After 5th recovery probe succeeds -> ClearOverride called, back to StateActive!
	if got := api.CurrentOverride("balancer-hy2-fallback-vless"); got != "" {
		t.Fatalf("expected override cleared after recovery, still %q", got)
	}
	snap = ctrl.Snapshot()
	if snap.Balancers[0].State != StateActive || snap.Balancers[0].CurrentTarget != "hy2" || !snap.Balancers[0].Since.IsZero() {
		t.Fatalf("expected clean StateActive after recovery, got %+v", snap.Balancers[0])
	}

	// 4. Once back in Normal, ALL probing MUST stop!
	callsAtRecovery := prober.CallCount()
	statsAtRecovery := stats.CallCount()
	stats.Set(traffic+99999, nil)
	clk.Advance(3 * time.Hour)
	waitIdle(t, ctrl)
	if prober.CallCount() != callsAtRecovery {
		t.Fatalf("expected ZERO probes after returning to Normal, got +%d", prober.CallCount()-callsAtRecovery)
	}
	if stats.CallCount() != statsAtRecovery {
		t.Fatalf("expected ZERO stats queries after returning to Normal, got +%d", stats.CallCount()-statsAtRecovery)
	}
	if clk.ActiveTimerCount() != 0 {
		t.Fatalf("expected 0 active timers after recovery, got %d", clk.ActiveTimerCount())
	}
}

func TestControllerActiveTrafficGateSkipsIdleRecoveryProbes(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.Enqueue(errors.New("down"), nil) // confirm fails, next probe succeeds
	api := newFakeBalancerAPI()
	stats := &fakeStats{total: 5000}

	ctrl := NewController(Options{
		Specs:                 []Spec{{BalancerTag: "bal-1", PrimaryAlias: "hy2", Candidates: []string{"vless"}, TerminalTarget: "direct"}},
		Prober:                prober,
		BalancerAPI:           api,
		Stats:                 stats,
		Clock:                 clk,
		SwitchJitterMin:       -1,
		SwitchJitterMax:       -1,
		BackoffJitterFraction: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-hy2", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if ctrl.Snapshot().Balancers[0].State != StateFallback {
		t.Fatal("expected StateFallback")
	}
	if prober.CallCount() != 1 {
		t.Fatalf("expected 1 confirm probe, got %d", prober.CallCount())
	}

	// Gateway is completely idle (stats stays 5000): advance 1m twice -> ZERO recovery probes!
	clk.Advance(1 * time.Minute)
	waitIdle(t, ctrl)
	clk.Advance(1 * time.Minute)
	waitIdle(t, ctrl)
	if prober.CallCount() != 1 {
		t.Fatalf("expected idle gateway to skip recovery probes, got %d total probes", prober.CallCount())
	}

	// Traffic resumes (stats delta > 0) -> at next 1m tick (backoff was NOT bumped during idle!), probe runs & recovers!
	stats.Set(5500, nil)
	clk.Advance(1 * time.Minute)
	waitIdle(t, ctrl)
	if prober.CallCount() != 2 {
		t.Fatalf("expected recovery probe once traffic resumed, got %d", prober.CallCount())
	}
	if ctrl.Snapshot().Balancers[0].State != StateActive {
		t.Fatalf("expected StateActive after recovery, got %s", ctrl.Snapshot().Balancers[0].State)
	}
}

func TestControllerStatsUnavailableStillRespectsBackoff(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.Enqueue(errors.New("down"), nil)
	api := newFakeBalancerAPI()
	stats := &fakeStats{err: errors.New("stats api unavailable")}

	ctrl := NewController(Options{
		Specs:                 []Spec{{BalancerTag: "bal-1", PrimaryAlias: "hy2", Candidates: []string{"vless"}, TerminalTarget: "block"}},
		Prober:                prober,
		BalancerAPI:           api,
		Stats:                 stats,
		Clock:                 clk,
		SwitchJitterMin:       -1,
		SwitchJitterMax:       -1,
		BackoffJitterFraction: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-hy2", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-1"); got != "outbound-vless" {
		t.Fatalf("expected override to outbound-vless, got %q", got)
	}

	clk.Advance(1 * time.Minute)
	waitIdle(t, ctrl)
	if prober.CallCount() != 2 || ctrl.Snapshot().Balancers[0].State != StateActive {
		t.Fatalf("expected recovery even when stats unavailable: probes=%d state=%s", prober.CallCount(), ctrl.Snapshot().Balancers[0].State)
	}
}

func TestControllerFailClosedBlockedVsExplicitDirectAndSharedAliasCoalescing(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.SetDefault(errors.New("still down"))
	api := newFakeBalancerAPI()

	ctrl := NewController(Options{
		Specs: []Spec{
			{BalancerTag: "balancer-hy2-fallback-blocked", OverrideAlias: "hy2", OverrideOutbound: "outbound-hy2", FallbackTarget: "block", FallbackOutbound: "blocked"},
			{BalancerTag: "balancer-hy2-fallback-direct", OverrideAlias: "hy2", OverrideOutbound: "outbound-hy2", FallbackTarget: "direct", FallbackOutbound: "direct"},
		},
		Prober:          prober,
		BalancerAPI:     api,
		Clock:           clk,
		SwitchJitterMin: -1,
		SwitchJitterMax: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-hy2", "proxy/hysteria: failed to find an available destination > timeout: no recent network activity")
	}
	waitIdle(t, ctrl)

	// Coalesced: only 1 confirmation probe for shared override alias "hy2"!
	if prober.CallCount() != 1 {
		t.Fatalf("expected 1 coalesced confirmation probe for shared alias, got %d", prober.CallCount())
	}
	if got := api.CurrentOverride("balancer-hy2-fallback-blocked"); got != "blocked" {
		t.Fatalf("expected fail-closed balancer to switch to blocked, got %q", got)
	}
	if got := api.CurrentOverride("balancer-hy2-fallback-direct"); got != "direct" {
		t.Fatalf("expected explicit-direct balancer to switch to direct, got %q", got)
	}
}

func TestSumNonAPITrafficJSON(t *testing.T) {
	raw := []byte(`{
		"stat": [
			{"name": "inbound>>>api>>>traffic>>>uplink", "value": "9999"},
			{"name": "outbound>>>api>>>traffic>>>downlink", "value": 8888},
			{"name": "inbound>>>tproxy-in>>>traffic>>>uplink", "value": "1200"},
			{"name": "outbound>>>outbound-vless>>>traffic>>>downlink", "value": 3400},
			{"name": "user>>>service-user>>>traffic>>>uplink", "value": "500"}
		]
	}`)
	got, err := sumNonAPITrafficJSON(raw)
	if err != nil {
		t.Fatalf("sumNonAPITrafficJSON error: %v", err)
	}
	if got != 4600 {
		t.Fatalf("expected 4600 (1200+3400), got %d", got)
	}
}

func TestReadLiveSnapshotRejectsDeadPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), StateFileName)
	snap := Snapshot{
		PID:     99999999, // nonexistent PID
		Running: true,
		Mode:    "passive",
	}
	if err := WriteSnapshot(path, snap); err != nil {
		t.Fatalf("WriteSnapshot failed: %v", err)
	}
	if got, live := ReadLiveSnapshot(path); live || got != nil {
		t.Fatalf("expected dead PID snapshot to be treated as stale, got live=%v snap=%+v", live, got)
	}

	// PID 0 (used in unit tests) is accepted as live.
	snap.PID = 0
	if err := WriteSnapshot(path, snap); err != nil {
		t.Fatalf("WriteSnapshot failed: %v", err)
	}
	if got, live := ReadLiveSnapshot(path); !live || got == nil {
		t.Fatalf("expected PID 0 snapshot to be live, got live=%v snap=%+v", live, got)
	}
}

func TestControllerOrderMultiHopFallbackAndRecovery(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	// 1. Primary confirm fail -> switches to c1
	// 2. c1 confirm pass (false positive) -> stays on c1
	// 3. c1 confirm fail -> switches to c2
	// 4. Primary recovery probe succeeds -> ClearOverride back to Primary
	prober.Enqueue(
		errors.New("primary down"),
		nil, // c1 false positive
		errors.New("c1 down"),
		nil, // primary recovered
	)
	api := newFakeBalancerAPI()
	stats := &fakeStats{total: 100}

	ctrl := NewController(Options{
		Specs: []Spec{{
			BalancerTag:    "bal-order",
			PrimaryAlias:   "p",
			Strategy:       StrategyOrder,
			Candidates:     []string{"c1", "c2"},
			TerminalTarget: "block",
		}},
		Prober:                prober,
		BalancerAPI:           api,
		Stats:                 stats,
		Clock:                 clk,
		SwitchJitterMin:       -1,
		SwitchJitterMax:       -1,
		BackoffJitterFraction: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	// Zero pre-probing before any failure.
	if prober.CallCount() != 0 {
		t.Fatalf("expected 0 pre-probes, got %d", prober.CallCount())
	}

	// Primary fails 3x -> confirm fails -> switch to c1.
	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-p", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-order"); got != "outbound-c1" {
		t.Fatalf("expected switch to outbound-c1, got %q", got)
	}
	if st := ctrl.Snapshot().Balancers[0]; st.State != StateFallback || st.CurrentTarget != "c1" {
		t.Fatalf("expected StateFallback on c1, got %+v", st)
	}

	// c1 has 3 failures, but confirmation probe passes -> stays on c1!
	for i := 10; i <= 12; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-c1", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-order"); got != "outbound-c1" {
		t.Fatalf("expected to stay on outbound-c1 after false positive, got %q", got)
	}
	if st := ctrl.Snapshot().Balancers[0]; st.State != StateFallback || st.CurrentTarget != "c1" {
		t.Fatalf("expected StateFallback on c1, got %+v", st)
	}

	// c1 fails 3x again -> confirm fails -> advance to c2!
	for i := 20; i <= 22; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-c1", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-order"); got != "outbound-c2" {
		t.Fatalf("expected advance to outbound-c2, got %q", got)
	}
	if st := ctrl.Snapshot().Balancers[0]; st.State != StateFallback || st.CurrentTarget != "c2" {
		t.Fatalf("expected StateFallback on c2, got %+v", st)
	}

	// Traffic increases -> recovery tick probes Primary ("p") and recovers!
	stats.Set(500, nil)
	clk.Advance(1 * time.Minute)
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-order"); got != "" {
		t.Fatalf("expected ClearOverride on recovery, got %q", got)
	}
	if st := ctrl.Snapshot().Balancers[0]; st.State != StateActive || st.CurrentTarget != "p" {
		t.Fatalf("expected StateActive on p after recovery, got %+v", st)
	}

	// Round state was reset on recovery: if p fails again later, c1 is tried first again.
	prober.Enqueue(errors.New("p down again"))
	for i := 30; i <= 32; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-p", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-order"); got != "outbound-c1" {
		t.Fatalf("expected fresh round starting at outbound-c1, got %q", got)
	}
}

func TestControllerRandomShuffleNoRepeatInRound(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.SetDefault(errors.New("all down"))
	api := newFakeBalancerAPI()

	ctrl := NewController(Options{
		Specs: []Spec{{
			BalancerTag:    "bal-rand",
			PrimaryAlias:   "p",
			Strategy:       StrategyRandom,
			Candidates:     []string{"c1", "c2", "c3", "c4"},
			TerminalTarget: "block",
		}},
		Prober:          prober,
		BalancerAPI:     api,
		Clock:           clk,
		Rand:            rand.New(rand.NewSource(42)),
		SwitchJitterMin: -1,
		SwitchJitterMax: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	// Zero pre-probing before failure.
	if prober.CallCount() != 0 {
		t.Fatalf("expected 0 pre-probes in random strategy, got %d", prober.CallCount())
	}

	seen := make(map[string]bool)
	var order []string
	currentOut := "outbound-p"

	for hop := 0; hop < 4; hop++ {
		for i := 1; i <= 3; i++ {
			emitXrayDialFailure(ctrl, hop*10+i, currentOut, "dial tcp 1.2.3.4:443: connect: connection refused")
		}
		waitIdle(t, ctrl)
		nextOut := api.CurrentOverride("bal-rand")
		if nextOut == "" || nextOut == "blocked" || nextOut == "outbound-p" {
			t.Fatalf("hop %d: unexpected candidate %q", hop, nextOut)
		}
		if seen[nextOut] {
			t.Fatalf("hop %d: repeated candidate %q in same round (order=%v)", hop, nextOut, order)
		}
		seen[nextOut] = true
		order = append(order, nextOut)
		currentOut = nextOut
	}
	if len(order) != 4 {
		t.Fatalf("expected 4 unique candidates tried, got %v", order)
	}

	// 5th failure exhausts the round -> switches to terminal "blocked".
	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, 100+i, currentOut, "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-rand"); got != "blocked" {
		t.Fatalf("expected terminal blocked after exhausting all 4 random candidates, got %q", got)
	}
	if st := ctrl.Snapshot().Balancers[0].State; st != StateCooldown {
		t.Fatalf("expected StateCooldown, got %s", st)
	}
}

func TestControllerSwitchJitterAndBackoffJitter(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.Enqueue(errors.New("p down"), nil) // confirm fail, recovery succeed
	api := newFakeBalancerAPI()
	stats := &fakeStats{total: 100}

	// Deterministic RNG so we can verify jitter is within [1s, 5s] for switch and [51s, 69s] for 1m±15% backoff.
	ctrl := NewController(Options{
		Specs: []Spec{{
			BalancerTag:    "bal-jitter",
			PrimaryAlias:   "p",
			Strategy:       StrategyOrder,
			Candidates:     []string{"c1"},
			TerminalTarget: "block",
		}},
		Prober:      prober,
		BalancerAPI: api,
		Stats:       stats,
		Clock:       clk,
		Rand:        rand.New(rand.NewSource(7)),
		// Use default SwitchJitter (1s-5s) and default BackoffJitter (±15%).
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-p", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)

	// Immediately after confirm fails, switch jitter (1s-5s) has NOT elapsed yet!
	if got := api.CurrentOverride("bal-jitter"); got != "" {
		t.Fatalf("expected switch to wait for switch jitter, but already switched to %q", got)
	}

	// Before 1s: still must not have switched.
	clk.Advance(900 * time.Millisecond)
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-jitter"); got != "" {
		t.Fatalf("switched before min 1s jitter: %q", got)
	}

	// Advance past max 5s switch jitter -> switched to outbound-c1!
	clk.Advance(4200 * time.Millisecond)
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-jitter"); got != "outbound-c1" {
		t.Fatalf("expected switch to outbound-c1 after jitter, got %q", got)
	}

	snap := ctrl.Snapshot().Balancers[0]
	backoffDelay := snap.NextProbeAt.Sub(clk.Now())
	minBackoff := 51 * time.Second // 1m - 15%
	maxBackoff := 69 * time.Second // 1m + 15%
	if backoffDelay < minBackoff || backoffDelay > maxBackoff {
		t.Fatalf("expected jittered 1m backoff in [%v, %v], got %v", minBackoff, maxBackoff, backoffDelay)
	}

	// 1ms before NextProbeAt: no recovery probe yet.
	stats.Set(200, nil)
	clk.Advance(backoffDelay - time.Millisecond)
	waitIdle(t, ctrl)
	if prober.CallCount() != 1 {
		t.Fatalf("probed before jittered backoff deadline, calls=%d", prober.CallCount())
	}

	// At exact NextProbeAt: recovery probe runs and recovers.
	clk.Advance(time.Millisecond)
	waitIdle(t, ctrl)
	if prober.CallCount() != 2 || ctrl.Snapshot().Balancers[0].State != StateActive {
		t.Fatalf("expected recovery at jittered backoff deadline, calls=%d state=%s", prober.CallCount(), ctrl.Snapshot().Balancers[0].State)
	}
}

func TestControllerExhaustedCooldownZeroProbesAndReset(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.SetDefault(errors.New("all down"))
	api := newFakeBalancerAPI()
	stats := &fakeStats{total: 100}

	ctrl := NewController(Options{
		Specs: []Spec{{
			BalancerTag:    "bal-cool",
			PrimaryAlias:   "p",
			Strategy:       StrategyOrder,
			Candidates:     []string{"c1"},
			TerminalTarget: "block",
		}},
		Prober:          prober,
		BalancerAPI:     api,
		Stats:           stats,
		Clock:           clk,
		Rand:            rand.New(rand.NewSource(99)),
		SwitchJitterMin: -1,
		SwitchJitterMax: -1,
		// Default CooldownDuration (1h) ± 10% -> [54m, 66m]
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	// Fail Primary -> c1.
	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-p", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-cool"); got != "outbound-c1" {
		t.Fatalf("expected outbound-c1, got %q", got)
	}

	// Fail c1 -> exhausted -> terminal "blocked" + StateCooldown.
	for i := 10; i <= 12; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-c1", "dial tcp 1.2.3.4:443: connect: connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-cool"); got != "blocked" {
		t.Fatalf("expected terminal blocked, got %q", got)
	}
	snap := ctrl.Snapshot().Balancers[0]
	if snap.State != StateCooldown || snap.CooldownUntil.IsZero() {
		t.Fatalf("expected StateCooldown with CooldownUntil, got %+v", snap)
	}
	cooldownDur := snap.CooldownUntil.Sub(clk.Now())
	if cooldownDur < 54*time.Minute || cooldownDur > 66*time.Minute {
		t.Fatalf("expected cooldown in [54m, 66m], got %v", cooldownDur)
	}

	// During cooldown: ZERO probes and ZERO stats queries, even with traffic changes & log errors!
	probesAtCooldown := prober.CallCount()
	statsAtCooldown := stats.CallCount()
	stats.Set(9999, nil)
	emitXrayDialFailure(ctrl, 99, "outbound-p", "dial tcp 1.2.3.4:443: connect: connection refused")
	clk.Advance(cooldownDur - time.Second)
	waitIdle(t, ctrl)
	if prober.CallCount() != probesAtCooldown {
		t.Fatalf("expected ZERO probes during cooldown, got +%d", prober.CallCount()-probesAtCooldown)
	}
	if stats.CallCount() != statsAtCooldown {
		t.Fatalf("expected ZERO stats queries during cooldown, got +%d", stats.CallCount()-statsAtCooldown)
	}
	if ctrl.Snapshot().Balancers[0].State != StateCooldown {
		t.Fatalf("expected still in StateCooldown 1s before expiry, got %s", ctrl.Snapshot().Balancers[0].State)
	}

	// Cooldown expires -> ClearOverride called, reset to StateActive on Primary, ZERO probes during reset!
	clk.Advance(time.Second)
	waitIdle(t, ctrl)
	if prober.CallCount() != probesAtCooldown {
		t.Fatalf("expected ZERO probes on cooldown expiry reset, got +%d", prober.CallCount()-probesAtCooldown)
	}
	if got := api.CurrentOverride("bal-cool"); got != "" {
		t.Fatalf("expected ClearOverride after cooldown expiry, got %q", got)
	}
	snap = ctrl.Snapshot().Balancers[0]
	if snap.State != StateActive || snap.CurrentTarget != "p" || !snap.CooldownUntil.IsZero() {
		t.Fatalf("expected clean StateActive after cooldown expiry, got %+v", snap)
	}
}

func TestControllerFailClosedBlockedVsDirectTerminal(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.SetDefault(errors.New("down"))
	api := newFakeBalancerAPI()

	ctrl := NewController(Options{
		Specs: []Spec{
			{BalancerTag: "bal-default-block", PrimaryAlias: "p1", Candidates: []string{"c1"}}, // empty TerminalTarget -> fail-closed "blocked"
			{BalancerTag: "bal-explicit-direct", PrimaryAlias: "p2", Candidates: []string{"c2"}, TerminalTarget: "direct"},
		},
		Prober:          prober,
		BalancerAPI:     api,
		Clock:           clk,
		SwitchJitterMin: -1,
		SwitchJitterMax: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	// Exhaust bal-default-block: p1 -> c1 -> blocked
	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-p1", "connection refused")
	}
	waitIdle(t, ctrl)
	for i := 4; i <= 6; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-c1", "connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-default-block"); got != "blocked" {
		t.Fatalf("expected fail-closed terminal blocked, got %q", got)
	}

	// Exhaust bal-explicit-direct: p2 -> c2 -> direct
	for i := 11; i <= 13; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-p2", "connection refused")
	}
	waitIdle(t, ctrl)
	for i := 14; i <= 16; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-c2", "connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-explicit-direct"); got != "direct" {
		t.Fatalf("expected fail-open terminal direct, got %q", got)
	}
}

func TestControllerTransientOverrideErrorPreservesCandidate(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	prober := &fakeProber{}
	prober.SetDefault(errors.New("down"))
	api := newFakeBalancerAPI()

	ctrl := NewController(Options{
		Specs: []Spec{{
			BalancerTag:    "bal-retry-cand",
			PrimaryAlias:   "p",
			Strategy:       StrategyOrder,
			Candidates:     []string{"c1", "c2"},
			TerminalTarget: "block",
		}},
		Prober:          prober,
		BalancerAPI:     api,
		Clock:           clk,
		SwitchJitterMin: -1,
		SwitchJitterMax: -1,
	})
	ctrl.Start(context.Background())
	defer ctrl.Stop()

	// Primary -> c1
	for i := 1; i <= 3; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-p", "connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-retry-cand"); got != "outbound-c1" {
		t.Fatalf("expected outbound-c1, got %q", got)
	}

	// Next OverrideTarget (c1 -> c2) fails transiently: must stay on c1 and NOT lose c2!
	api.mu.Lock()
	api.failNext = errors.New("transient grpc error")
	api.mu.Unlock()
	for i := 10; i <= 12; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-c1", "connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-retry-cand"); got != "outbound-c1" {
		t.Fatalf("expected to remain on outbound-c1 after OverrideTarget error, got %q", got)
	}
	if st := ctrl.Snapshot().Balancers[0].State; st != StateFallback {
		t.Fatalf("expected StateFallback, got %s", st)
	}

	// Subsequent failure on c1 must still try c2 (not skip straight to blocked).
	for i := 20; i <= 22; i++ {
		emitXrayDialFailure(ctrl, i, "outbound-c1", "connection refused")
	}
	waitIdle(t, ctrl)
	if got := api.CurrentOverride("bal-retry-cand"); got != "outbound-c2" {
		t.Fatalf("expected c2 to be preserved and tried next, got %q", got)
	}
}

func TestControllerOrderedPrefixBeforeRandomPool(t *testing.T) {
	for seed := int64(1); seed <= 8; seed++ {
		clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
		prober := &fakeProber{}
		prober.SetDefault(errors.New("all down"))
		api := newFakeBalancerAPI()

		ctrl := NewController(Options{
			Specs: []Spec{{
				BalancerTag:      "bal-prefix",
				PrimaryAlias:     "hy2-relay",
				Strategy:         StrategyRandom,
				Candidates:       []string{"hk-relay", "jp1", "jp2", "sg1"},
				OrderedPrefixLen: 1,
				TerminalTarget:   "block",
			}},
			Prober:          prober,
			BalancerAPI:     api,
			Clock:           clk,
			Rand:            rand.New(rand.NewSource(seed)),
			SwitchJitterMin: -1,
			SwitchJitterMax: -1,
		})
		ctrl.Start(context.Background())

		// First hop must always be the ordered prefix "outbound-hk-relay" regardless of RNG seed.
		for i := 1; i <= 3; i++ {
			emitXrayDialFailure(ctrl, i, "outbound-hy2-relay", "connection refused")
		}
		waitIdle(t, ctrl)
		if got := api.CurrentOverride("bal-prefix"); got != "outbound-hk-relay" {
			ctrl.Stop()
			t.Fatalf("seed %d: expected ordered prefix outbound-hk-relay first, got %q", seed, got)
		}

		// Remaining 3 hops must cover jp1, jp2, sg1 without repeats.
		seen := make(map[string]bool)
		currentOut := "outbound-hk-relay"
		for hop := 1; hop <= 3; hop++ {
			for i := 1; i <= 3; i++ {
				emitXrayDialFailure(ctrl, hop*10+i, currentOut, "connection refused")
			}
			waitIdle(t, ctrl)
			nextOut := api.CurrentOverride("bal-prefix")
			if nextOut != "outbound-jp1" && nextOut != "outbound-jp2" && nextOut != "outbound-sg1" {
				ctrl.Stop()
				t.Fatalf("seed %d hop %d: unexpected pool candidate %q", seed, hop, nextOut)
			}
			if seen[nextOut] {
				ctrl.Stop()
				t.Fatalf("seed %d hop %d: repeated candidate %q", seed, hop, nextOut)
			}
			seen[nextOut] = true
			currentOut = nextOut
		}

		// Exhausting all candidates enters terminal blocked.
		for i := 1; i <= 3; i++ {
			emitXrayDialFailure(ctrl, 100+i, currentOut, "connection refused")
		}
		waitIdle(t, ctrl)
		if got := api.CurrentOverride("bal-prefix"); got != "blocked" {
			ctrl.Stop()
			t.Fatalf("seed %d: expected blocked after exhausting prefix + pool, got %q", seed, got)
		}
		ctrl.Stop()
	}
}
