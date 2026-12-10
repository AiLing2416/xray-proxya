package gatewayfailover

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"
)

// Options configures a passive failover Controller.
type Options struct {
	Mode             string
	ProbeURL         string
	Specs            []Spec
	Prober           Prober
	BalancerAPI      BalancerAPI
	Stats            StatsQuerier
	Clock            Clock
	StatePath        string
	PID              int
	FailureThreshold int
	FailureWindow    time.Duration
	ProbeTimeout     time.Duration
	BackoffIntervals []time.Duration
	Logger           func(string)
}

type balancerRuntime struct {
	spec             Spec
	state            State
	failures         []time.Time
	lastReason       string
	since            time.Time
	reason           string
	currentTarget    string
	currentOutbound  string
	nextProbeAt      time.Time
	backoffIdx       int
	recoveryAttempts int
	probing          bool
	lastStatsTotal   int64
	hasStatsBaseline bool
}

type confirmProbeDoneMsg struct {
	alias string
	err   error
}

type fallbackAppliedItem struct {
	balancerTag string
	err         error
	reason      string
}

type fallbackAppliedMsg struct {
	items      []fallbackAppliedItem
	statsTotal int64
	statsOK    bool
}

type recoveryItemResult struct {
	balancerTag string
	skippedIdle bool
	probeErr    error
	clearErr    error
}

type recoveryDoneMsg struct {
	items      []recoveryItemResult
	statsTotal int64
	statsOK    bool
}

type waitIdleReq struct {
	done chan struct{}
}

// Controller manages passive failure detection, confirmation probing, hot-switching via
// Xray RoutingService, and active-traffic-gated exponential backoff recovery for gateway balancers.
type Controller struct {
	mode             string
	probeURL         string
	specs            []Spec
	prober           Prober
	api              BalancerAPI
	stats            StatsQuerier
	clock            Clock
	statePath        string
	pid              int
	failureThreshold int
	failureWindow    time.Duration
	probeTimeout     time.Duration
	backoff          []time.Duration
	logger           func(string)

	parser *LogParser

	mu        sync.RWMutex
	snapshot  Snapshot
	balancers map[string]*balancerRuntime // balancerTag -> runtime
	byOutTag  map[string][]*balancerRuntime

	logCh          chan string
	msgCh          chan interface{}
	waitIdleCh     chan waitIdleReq
	inflightProbes map[string]bool // overrideAlias currently running confirmation probe
	activeWorkers  int
	idleWaiters    []chan struct{}

	startOnce sync.Once
	stopOnce  sync.Once
	cancel    context.CancelFunc
	loopDone  chan struct{}
	workerWG  sync.WaitGroup
}

// NewController constructs a passive failover Controller. It does not start background goroutines
// until Start is called.
func NewController(opts Options) *Controller {
	mode := opts.Mode
	if mode == "" {
		mode = "passive"
	}
	probeURL := opts.ProbeURL
	if probeURL == "" {
		probeURL = DefaultProbeURL
	}
	clk := opts.Clock
	if clk == nil {
		clk = realClock{}
	}
	threshold := opts.FailureThreshold
	if threshold <= 0 {
		threshold = DefaultFailureThreshold
	}
	window := opts.FailureWindow
	if window <= 0 {
		window = DefaultFailureWindow
	}
	probeTimeout := opts.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = DefaultProbeTimeout
	}
	backoff := append([]time.Duration(nil), opts.BackoffIntervals...)
	if len(backoff) == 0 {
		backoff = append([]time.Duration(nil), DefaultBackoffIntervals...)
	}
	pid := opts.PID
	if pid == 0 {
		pid = os.Getpid()
	}

	specsCopy := append([]Spec(nil), opts.Specs...)
	c := &Controller{
		mode:             mode,
		probeURL:         probeURL,
		specs:            specsCopy,
		prober:           opts.Prober,
		api:              opts.BalancerAPI,
		stats:            opts.Stats,
		clock:            clk,
		statePath:        opts.StatePath,
		pid:              pid,
		failureThreshold: threshold,
		failureWindow:    window,
		probeTimeout:     probeTimeout,
		backoff:          backoff,
		logger:           opts.Logger,
		parser:           NewLogParser(specsCopy),
		balancers:        make(map[string]*balancerRuntime, len(specsCopy)),
		byOutTag:         make(map[string][]*balancerRuntime),
		logCh:            make(chan string, 2048),
		msgCh:            make(chan interface{}, 128),
		waitIdleCh:       make(chan waitIdleReq, 16),
		inflightProbes:   make(map[string]bool),
		loopDone:         make(chan struct{}),
	}

	for _, sp := range specsCopy {
		rt := &balancerRuntime{
			spec:            sp,
			state:           StateActive,
			currentTarget:   sp.OverrideAlias,
			currentOutbound: sp.OverrideOutbound,
		}
		c.balancers[sp.BalancerTag] = rt
		c.byOutTag[sp.OverrideOutbound] = append(c.byOutTag[sp.OverrideOutbound], rt)
	}
	c.snapshot = c.buildSnapshotLocked(false)
	return c
}

// Start begins passive log processing. In Normal state it starts ZERO background probes and ZERO timers.
func (c *Controller) Start(ctx context.Context) {
	c.startOnce.Do(func() {
		runCtx, cancel := context.WithCancel(ctx)
		c.cancel = cancel
		c.persistSnapshot(true)
		go c.runLoop(runCtx)
	})
}

// Stop terminates the controller, waits for in-flight workers, and clears the persisted state file.
func (c *Controller) Stop() {
	c.stopOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
			<-c.loopDone
		}
		c.workerWG.Wait()
		if c.statePath != "" {
			_ = ClearStateFile(c.statePath)
		}
	})
}

// ObserveLogLine feeds a single Xray log line into the controller without blocking the caller.
func (c *Controller) ObserveLogLine(line string) {
	if c == nil || line == "" {
		return
	}
	select {
	case c.logCh <- line:
	default:
		// Never block Xray stdout/stderr if the buffer is saturated.
	}
}

// Snapshot returns a thread-safe copy of the controller's current balancer states.
func (c *Controller) Snapshot() Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := c.snapshot
	out.Balancers = append([]BalancerStatus(nil), c.snapshot.Balancers...)
	return out
}

// WaitIdle blocks until all queued log lines, messages, and in-flight async probes/API calls settle.
// Intended primarily for deterministic testing.
func (c *Controller) WaitIdle(ctx context.Context) error {
	req := waitIdleReq{done: make(chan struct{})}
	select {
	case c.waitIdleCh <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.loopDone:
		return nil
	}
	select {
	case <-req.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.loopDone:
		return nil
	}
}

func (c *Controller) runLoop(ctx context.Context) {
	defer close(c.loopDone)

	var recoveryTimer Timer
	var timerCh <-chan time.Time
	var armedAt time.Time

	stopTimer := func() {
		if recoveryTimer != nil {
			recoveryTimer.Stop()
			recoveryTimer = nil
		}
		timerCh = nil
		armedAt = time.Time{}
	}

	rearmTimer := func() {
		var earliest time.Time
		for _, sp := range c.specs {
			rt := c.balancers[sp.BalancerTag]
			if rt.state != StateFallback || rt.probing || rt.nextProbeAt.IsZero() {
				continue
			}
			if earliest.IsZero() || rt.nextProbeAt.Before(earliest) {
				earliest = rt.nextProbeAt
			}
		}
		if earliest.IsZero() {
			stopTimer()
			return
		}
		if recoveryTimer != nil && earliest.Equal(armedAt) {
			return
		}
		stopTimer()
		delay := earliest.Sub(c.clock.Now())
		if delay < 0 {
			delay = 0
		}
		recoveryTimer = c.clock.NewTimer(delay)
		timerCh = recoveryTimer.C()
		armedAt = earliest
	}

	defer stopTimer()

	for {
		c.flushIdleWaitersIfReady()

		select {
		case <-ctx.Done():
			c.flushAllIdleWaiters()
			return

		case line := <-c.logCh:
			c.handleLogLine(ctx, line)
			// Drain any immediately buffered lines before checking waiters/timers.
			for drained := 0; drained < 64; drained++ {
				select {
				case nextLine := <-c.logCh:
					c.handleLogLine(ctx, nextLine)
				default:
					drained = 64
				}
			}
			rearmTimer()

		case raw := <-c.msgCh:
			c.handleAsyncMsg(ctx, raw)
			rearmTimer()

		case <-timerCh:
			stopTimer()
			c.handleRecoveryTick(ctx)
			rearmTimer()

		case req := <-c.waitIdleCh:
			c.idleWaiters = append(c.idleWaiters, req.done)
		}
	}
}

func (c *Controller) flushIdleWaitersIfReady() {
	if len(c.idleWaiters) == 0 {
		return
	}
	if len(c.logCh) > 0 || len(c.msgCh) > 0 || c.activeWorkers > 0 {
		return
	}
	for _, ch := range c.idleWaiters {
		close(ch)
	}
	c.idleWaiters = nil
}

func (c *Controller) flushAllIdleWaiters() {
	for _, ch := range c.idleWaiters {
		close(ch)
	}
	c.idleWaiters = nil
}

func (c *Controller) handleLogLine(ctx context.Context, line string) {
	now := c.clock.Now()
	ev, ok := c.parser.ParseLine(line, now)
	if !ok {
		return
	}

	affected := c.byOutTag[ev.OutboundTag]
	if len(affected) == 0 {
		return
	}

	cutoff := now.Add(-c.failureWindow)
	changed := false
	aliasesToConfirm := make(map[string]bool)

	for _, rt := range affected {
		if rt.state != StateActive {
			continue
		}
		// Prune expired failure timestamps outside sliding window.
		kept := rt.failures[:0]
		for _, ts := range rt.failures {
			if !ts.Before(cutoff) {
				kept = append(kept, ts)
			}
		}
		kept = append(kept, now)
		rt.failures = kept
		rt.lastReason = ev.Reason

		if len(rt.failures) >= c.failureThreshold {
			rt.failures = nil
			rt.state = StateConfirming
			rt.probing = true
			changed = true
			aliasesToConfirm[rt.spec.OverrideAlias] = true
		}
	}

	if changed {
		c.persistSnapshot(true)
	}

	for alias := range aliasesToConfirm {
		if c.inflightProbes[alias] {
			continue
		}
		c.inflightProbes[alias] = true
		c.spawnConfirmProbe(ctx, alias)
	}
}

func (c *Controller) spawnConfirmProbe(ctx context.Context, alias string) {
	c.activeWorkers++
	c.workerWG.Add(1)
	go func() {
		defer c.workerWG.Done()
		probeCtx, cancel := context.WithTimeout(ctx, c.probeTimeout)
		defer cancel()

		var err error
		if c.prober == nil {
			err = fmt.Errorf("no prober configured")
		} else {
			err = c.prober.Probe(probeCtx, alias, c.probeURL)
		}
		c.postMsg(ctx, confirmProbeDoneMsg{alias: alias, err: err})
	}()
}

func (c *Controller) handleAsyncMsg(ctx context.Context, raw interface{}) {
	c.activeWorkers--
	if c.activeWorkers < 0 {
		c.activeWorkers = 0
	}

	switch msg := raw.(type) {
	case confirmProbeDoneMsg:
		delete(c.inflightProbes, msg.alias)
		c.onConfirmProbeDone(ctx, msg)
	case fallbackAppliedMsg:
		c.onFallbackApplied(msg)
	case recoveryDoneMsg:
		c.onRecoveryDone(msg)
	}
}

func (c *Controller) onConfirmProbeDone(ctx context.Context, msg confirmProbeDoneMsg) {
	var confirming []*balancerRuntime
	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		if rt.spec.OverrideAlias == msg.alias && rt.state == StateConfirming {
			confirming = append(confirming, rt)
		}
	}
	if len(confirming) == 0 {
		return
	}

	if msg.err == nil {
		// False-positive guard: override outbound passed active confirmation probe.
		for _, rt := range confirming {
			rt.state = StateActive
			rt.probing = false
			rt.failures = nil
			rt.lastReason = ""
		}
		c.persistSnapshot(true)
		c.logf("ℹ Failover: confirmation probe passed for %s; staying active", msg.alias)
		return
	}

	// Confirmation failed: hot-switch affected balancers to their FallbackOutbound without restarting Xray.
	type switchTarget struct {
		balancerTag      string
		fallbackOutbound string
		reason           string
	}
	targets := make([]switchTarget, 0, len(confirming))
	for _, rt := range confirming {
		reason := rt.lastReason
		if reason == "" {
			reason = msg.err.Error()
		}
		targets = append(targets, switchTarget{
			balancerTag:      rt.spec.BalancerTag,
			fallbackOutbound: rt.spec.FallbackOutbound,
			reason:           reason,
		})
	}

	c.activeWorkers++
	c.workerWG.Add(1)
	go func() {
		defer c.workerWG.Done()

		items := make([]fallbackAppliedItem, 0, len(targets))
		for _, t := range targets {
			apiCtx, cancel := context.WithTimeout(ctx, c.probeTimeout)
			var err error
			if c.api == nil {
				err = fmt.Errorf("no balancer API configured")
			} else {
				err = c.api.OverrideTarget(apiCtx, t.balancerTag, t.fallbackOutbound)
			}
			cancel()
			items = append(items, fallbackAppliedItem{
				balancerTag: t.balancerTag,
				err:         err,
				reason:      t.reason,
			})
		}

		var statsTotal int64
		var statsOK bool
		if c.stats != nil {
			statsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if total, err := c.stats.QueryTotalTraffic(statsCtx); err == nil {
				statsTotal = total
				statsOK = true
			}
			cancel()
		}

		c.postMsg(ctx, fallbackAppliedMsg{
			items:      items,
			statsTotal: statsTotal,
			statsOK:    statsOK,
		})
	}()
}

func (c *Controller) onFallbackApplied(msg fallbackAppliedMsg) {
	now := c.clock.Now()
	changed := false
	for _, item := range msg.items {
		rt := c.balancers[item.balancerTag]
		if rt == nil {
			continue
		}
		rt.probing = false
		if item.err != nil {
			rt.state = StateActive
			rt.failures = nil
			changed = true
			c.logf("▲ Failover: failed to hot-switch balancer %s: %v", rt.spec.BalancerTag, item.err)
			continue
		}
		rt.state = StateFallback
		rt.since = now
		rt.reason = item.reason
		rt.currentTarget = rt.spec.FallbackTarget
		rt.currentOutbound = rt.spec.FallbackOutbound
		rt.backoffIdx = 0
		rt.recoveryAttempts = 0
		rt.nextProbeAt = now.Add(c.backoffInterval(0))
		rt.lastStatsTotal = msg.statsTotal
		rt.hasStatsBaseline = msg.statsOK
		changed = true
		c.logf("▲ Failover: balancer %s switched %s → %s (%s)",
			rt.spec.BalancerTag, rt.spec.OverrideAlias, rt.spec.FallbackTarget, rt.reason)
	}
	if changed {
		c.persistSnapshot(true)
	}
}

func (c *Controller) handleRecoveryTick(ctx context.Context) {
	now := c.clock.Now()
	type dueEntry struct {
		balancerTag      string
		overrideAlias    string
		lastStatsTotal   int64
		hasStatsBaseline bool
	}
	var due []dueEntry
	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		if rt.state != StateFallback || rt.probing || rt.nextProbeAt.IsZero() {
			continue
		}
		if !rt.nextProbeAt.After(now) {
			rt.probing = true
			due = append(due, dueEntry{
				balancerTag:      rt.spec.BalancerTag,
				overrideAlias:    rt.spec.OverrideAlias,
				lastStatsTotal:   rt.lastStatsTotal,
				hasStatsBaseline: rt.hasStatsBaseline,
			})
		}
	}
	if len(due) == 0 {
		return
	}
	c.persistSnapshot(true)

	c.activeWorkers++
	c.workerWG.Add(1)
	go func() {
		defer c.workerWG.Done()

		var statsTotal int64
		var statsOK bool
		if c.stats != nil {
			statsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if total, err := c.stats.QueryTotalTraffic(statsCtx); err == nil {
				statsTotal = total
				statsOK = true
			}
			cancel()
		}

		// Determine which aliases need an active probe (respecting active-traffic gate).
		probeNeeded := make(map[string]bool)
		idleByTag := make(map[string]bool, len(due))
		for _, d := range due {
			if statsOK && d.hasStatsBaseline && statsTotal <= d.lastStatsTotal {
				idleByTag[d.balancerTag] = true
				continue
			}
			probeNeeded[d.overrideAlias] = true
		}

		// Run at most 1 recovery probe per override alias.
		probeErrByAlias := make(map[string]error, len(probeNeeded))
		for alias := range probeNeeded {
			probeCtx, cancel := context.WithTimeout(ctx, c.probeTimeout)
			var err error
			if c.prober == nil {
				err = fmt.Errorf("no prober configured")
			} else {
				err = c.prober.Probe(probeCtx, alias, c.probeURL)
			}
			cancel()
			probeErrByAlias[alias] = err
		}

		results := make([]recoveryItemResult, 0, len(due))
		for _, d := range due {
			if idleByTag[d.balancerTag] {
				results = append(results, recoveryItemResult{
					balancerTag: d.balancerTag,
					skippedIdle: true,
				})
				continue
			}
			pErr := probeErrByAlias[d.overrideAlias]
			var clearErr error
			if pErr == nil {
				apiCtx, cancel := context.WithTimeout(ctx, c.probeTimeout)
				if c.api == nil {
					clearErr = fmt.Errorf("no balancer API configured")
				} else {
					clearErr = c.api.ClearOverride(apiCtx, d.balancerTag)
				}
				cancel()
			}
			results = append(results, recoveryItemResult{
				balancerTag: d.balancerTag,
				probeErr:    pErr,
				clearErr:    clearErr,
			})
		}

		c.postMsg(ctx, recoveryDoneMsg{
			items:      results,
			statsTotal: statsTotal,
			statsOK:    statsOK,
		})
	}()
}

func (c *Controller) onRecoveryDone(msg recoveryDoneMsg) {
	now := c.clock.Now()
	changed := false

	for _, item := range msg.items {
		rt := c.balancers[item.balancerTag]
		if rt == nil || rt.state != StateFallback {
			continue
		}
		rt.probing = false
		changed = true

		if msg.statsOK {
			rt.lastStatsTotal = msg.statsTotal
			rt.hasStatsBaseline = true
		}

		if item.skippedIdle {
			// Active-traffic gate: gateway was idle; skip probe and check again after current backoff.
			rt.nextProbeAt = now.Add(c.backoffInterval(rt.backoffIdx))
			continue
		}

		if item.probeErr == nil && item.clearErr == nil {
			// Recovered! Return to Normal (active) and stop all background probing.
			rt.state = StateActive
			rt.since = time.Time{}
			rt.reason = ""
			rt.lastReason = ""
			rt.failures = nil
			rt.currentTarget = rt.spec.OverrideAlias
			rt.currentOutbound = rt.spec.OverrideOutbound
			rt.nextProbeAt = time.Time{}
			rt.backoffIdx = 0
			rt.recoveryAttempts = 0
			c.logf("✔ Failover: balancer %s recovered → %s", rt.spec.BalancerTag, rt.spec.OverrideAlias)
			continue
		}

		// Recovery failed (or ClearOverride failed): stay in Fallback with exponential backoff.
		rt.recoveryAttempts++
		if rt.backoffIdx < len(c.backoff)-1 {
			rt.backoffIdx++
		}
		rt.nextProbeAt = now.Add(c.backoffInterval(rt.backoffIdx))
		if item.clearErr != nil {
			c.logf("▲ Failover: failed to clear override on balancer %s: %v", rt.spec.BalancerTag, item.clearErr)
		}
	}

	if changed {
		c.persistSnapshot(true)
	}
}

func (c *Controller) backoffInterval(idx int) time.Duration {
	if len(c.backoff) == 0 {
		return time.Minute
	}
	if idx < 0 {
		idx = 0
	}
	if idx >= len(c.backoff) {
		idx = len(c.backoff) - 1
	}
	return c.backoff[idx]
}

func (c *Controller) postMsg(ctx context.Context, msg interface{}) {
	select {
	case c.msgCh <- msg:
	case <-ctx.Done():
	}
}

func (c *Controller) persistSnapshot(running bool) {
	snap := c.buildSnapshotLocked(running)
	c.mu.Lock()
	c.snapshot = snap
	c.mu.Unlock()
	if c.statePath != "" {
		_ = WriteSnapshot(c.statePath, snap)
	}
}

func (c *Controller) buildSnapshotLocked(running bool) Snapshot {
	statuses := make([]BalancerStatus, 0, len(c.specs))
	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		statuses = append(statuses, BalancerStatus{
			BalancerTag:      sp.BalancerTag,
			OverrideAlias:    sp.OverrideAlias,
			OverrideOutbound: sp.OverrideOutbound,
			FallbackTarget:   sp.FallbackTarget,
			FallbackOutbound: sp.FallbackOutbound,
			Protocol:         sp.Protocol,
			State:            rt.state,
			CurrentTarget:    rt.currentTarget,
			CurrentOutbound:  rt.currentOutbound,
			Since:            rt.since,
			Reason:           rt.reason,
			NextProbeAt:      rt.nextProbeAt,
			RecoveryAttempts: rt.recoveryAttempts,
			Probing:          rt.probing,
		})
	}
	return Snapshot{
		PID:       c.pid,
		Running:   running,
		Mode:      c.mode,
		ProbeURL:  c.probeURL,
		UpdatedAt: c.clock.Now().UTC(),
		Balancers: statuses,
	}
}

func (c *Controller) logf(format string, args ...interface{}) {
	if c.logger != nil {
		c.logger(fmt.Sprintf(format, args...))
	}
}
