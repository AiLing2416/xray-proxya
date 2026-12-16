package gatewayfailover

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

// Options configures a passive failover Controller.
type Options struct {
	Mode                   string
	ProbeURL               string
	Specs                  []Spec
	Prober                 Prober
	BalancerAPI            BalancerAPI
	Stats                  StatsQuerier
	Clock                  Clock
	Rand                   *rand.Rand
	StatePath              string
	PID                    int
	FailureThreshold       int
	FailureWindow          time.Duration
	ProbeTimeout           time.Duration
	BackoffIntervals       []time.Duration
	BackoffJitterFraction  float64 // default 0.15 (±15%); <0 disables jitter
	SwitchJitterMin        time.Duration // default 1s; <0 disables jitter
	SwitchJitterMax        time.Duration // default 5s; <0 disables jitter
	CooldownDuration       time.Duration // default 1h; <0 sets 0
	CooldownJitterFraction float64       // default 0.10 (±10%); <0 disables jitter
	Logger                 func(string)
}

type balancerRuntime struct {
	spec                Spec
	state               State
	prevState           State
	failures            []time.Time
	lastReason          string
	since               time.Time
	reason              string
	currentTarget       string
	currentOutbound     string
	confirmingTarget    string
	roundInitialized    bool
	roundQueue          []string
	pendingSwitchAt     time.Time
	pendingSwitchTarget string
	pendingSwitchOut    string
	pendingSwitchTerm   bool
	pendingSwitchReason string
	switching           bool
	nextProbeAt         time.Time
	cooldownUntil       time.Time
	backoffIdx          int
	recoveryAttempts    int
	probing             bool
	lastStatsTotal      int64
	hasStatsBaseline    bool
}

type confirmProbeDoneMsg struct {
	alias string
	err   error
}

type switchTarget struct {
	balancerTag    string
	targetAlias    string
	targetOutbound string
	isTerminal     bool
	reason         string
}

type switchAppliedItem struct {
	balancerTag    string
	targetAlias    string
	targetOutbound string
	isTerminal     bool
	err            error
	reason         string
}

type switchAppliedMsg struct {
	items      []switchAppliedItem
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

type cooldownClearItem struct {
	balancerTag string
	clearErr    error
}

type cooldownClearedMsg struct {
	items []cooldownClearItem
}

type waitIdleReq struct {
	done chan struct{}
}

// Controller manages passive failure detection, confirmation probing, multi-candidate hot-switching via
// Xray RoutingService, active-traffic-gated exponential backoff recovery, and exhausted 1h cooldown.
type Controller struct {
	mode               string
	probeURL           string
	specs              []Spec
	prober             Prober
	api                BalancerAPI
	stats              StatsQuerier
	clock              Clock
	rng                *rand.Rand
	statePath          string
	pid                int
	failureThreshold   int
	failureWindow      time.Duration
	probeTimeout       time.Duration
	backoff            []time.Duration
	backoffJitterFrac  float64
	switchJitterMin    time.Duration
	switchJitterMax    time.Duration
	cooldownDuration   time.Duration
	cooldownJitterFrac float64
	logger             func(string)

	parser *LogParser

	mu        sync.RWMutex
	snapshot  Snapshot
	balancers map[string]*balancerRuntime // balancerTag -> runtime

	logCh          chan string
	msgCh          chan interface{}
	waitIdleCh     chan waitIdleReq
	inflightProbes map[string]bool // target alias currently running confirmation probe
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
	rng := opts.Rand
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano()))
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
	backoffJitterFrac := opts.BackoffJitterFraction
	if backoffJitterFrac < 0 {
		backoffJitterFrac = 0
	} else if backoffJitterFrac == 0 {
		backoffJitterFrac = DefaultBackoffJitterFraction
	}
	switchMin, switchMax := opts.SwitchJitterMin, opts.SwitchJitterMax
	if switchMin < 0 || switchMax < 0 {
		switchMin, switchMax = 0, 0
	} else if switchMin == 0 && switchMax == 0 {
		switchMin, switchMax = DefaultSwitchJitterMin, DefaultSwitchJitterMax
	} else if switchMax < switchMin {
		switchMax = switchMin
	}
	cooldownDur := opts.CooldownDuration
	if cooldownDur < 0 {
		cooldownDur = 0
	} else if cooldownDur == 0 {
		cooldownDur = DefaultCooldownDuration
	}
	cooldownJitterFrac := opts.CooldownJitterFraction
	if cooldownJitterFrac < 0 {
		cooldownJitterFrac = 0
	} else if cooldownJitterFrac == 0 {
		cooldownJitterFrac = DefaultCooldownJitterFraction
	}
	pid := opts.PID
	if pid == 0 {
		pid = os.Getpid()
	}

	specsCopy := make([]Spec, 0, len(opts.Specs))
	for _, sp := range opts.Specs {
		specsCopy = append(specsCopy, normalizeSpec(sp))
	}
	c := &Controller{
		mode:               mode,
		probeURL:           probeURL,
		specs:              specsCopy,
		prober:             opts.Prober,
		api:                opts.BalancerAPI,
		stats:              opts.Stats,
		clock:              clk,
		rng:                rng,
		statePath:          opts.StatePath,
		pid:                pid,
		failureThreshold:   threshold,
		failureWindow:      window,
		probeTimeout:       probeTimeout,
		backoff:            backoff,
		backoffJitterFrac:  backoffJitterFrac,
		switchJitterMin:    switchMin,
		switchJitterMax:    switchMax,
		cooldownDuration:   cooldownDur,
		cooldownJitterFrac: cooldownJitterFrac,
		logger:             opts.Logger,
		parser:             NewLogParser(specsCopy),
		balancers:          make(map[string]*balancerRuntime, len(specsCopy)),
		logCh:              make(chan string, 2048),
		msgCh:              make(chan interface{}, 128),
		waitIdleCh:         make(chan waitIdleReq, 16),
		inflightProbes:     make(map[string]bool),
		loopDone:           make(chan struct{}),
	}

	for _, sp := range specsCopy {
		rt := &balancerRuntime{
			spec:            sp,
			state:           StateActive,
			prevState:       StateActive,
			currentTarget:   sp.PrimaryAlias,
			currentOutbound: sp.PrimaryOutbound,
		}
		c.balancers[sp.BalancerTag] = rt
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
		consider := func(t time.Time) {
			if t.IsZero() {
				return
			}
			if earliest.IsZero() || t.Before(earliest) {
				earliest = t
			}
		}
		for _, sp := range c.specs {
			rt := c.balancers[sp.BalancerTag]
			if !rt.pendingSwitchAt.IsZero() && !rt.switching {
				consider(rt.pendingSwitchAt)
			}
			if rt.state == StateFallback && !rt.probing && !rt.switching && rt.pendingSwitchAt.IsZero() {
				consider(rt.nextProbeAt)
			}
			if rt.state == StateCooldown && !rt.probing && !rt.switching {
				consider(rt.cooldownUntil)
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
			c.handlePendingSwitches(ctx)
			c.handleCooldownExpiry(ctx)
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

	cutoff := now.Add(-c.failureWindow)
	changed := false
	aliasesToConfirm := make(map[string]bool)

	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		if rt.currentOutbound != ev.OutboundTag {
			continue
		}
		if (rt.state != StateActive && rt.state != StateFallback) || rt.probing || rt.switching || !rt.pendingSwitchAt.IsZero() {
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
			rt.prevState = rt.state
			rt.state = StateConfirming
			rt.confirmingTarget = rt.currentTarget
			rt.probing = true
			changed = true
			aliasesToConfirm[rt.confirmingTarget] = true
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
	case switchAppliedMsg:
		c.onSwitchApplied(msg)
	case recoveryDoneMsg:
		c.onRecoveryDone(msg)
	case cooldownClearedMsg:
		c.onCooldownCleared(msg)
	}
}

func (c *Controller) onConfirmProbeDone(ctx context.Context, msg confirmProbeDoneMsg) {
	var confirming []*balancerRuntime
	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		if rt.state == StateConfirming && rt.confirmingTarget == msg.alias {
			confirming = append(confirming, rt)
		}
	}
	if len(confirming) == 0 {
		return
	}

	if msg.err == nil {
		// False-positive guard: current outbound passed active confirmation probe.
		for _, rt := range confirming {
			if rt.prevState == StateFallback {
				rt.state = StateFallback
			} else {
				rt.state = StateActive
			}
			rt.probing = false
			rt.failures = nil
			rt.lastReason = ""
			rt.confirmingTarget = ""
		}
		c.persistSnapshot(true)
		c.logf("ℹ Failover: confirmation probe passed for %s; staying on %s", msg.alias, msg.alias)
		return
	}

	now := c.clock.Now()
	var immediate []switchTarget
	changed := false

	for _, rt := range confirming {
		reason := rt.lastReason
		if reason == "" {
			reason = msg.err.Error()
		}
		rt.probing = false
		rt.confirmingTarget = ""

		if !rt.roundInitialized {
			rt.roundQueue = c.buildRoundQueue(rt.spec)
			rt.roundInitialized = true
		}

		var nextAlias, nextOutbound string
		var isTerminal bool
		if len(rt.roundQueue) > 0 {
			nextAlias = rt.roundQueue[0]
			rt.roundQueue = rt.roundQueue[1:]
			_, nextOutbound = resolveTargetPair(nextAlias)
		} else {
			nextAlias = rt.spec.TerminalTarget
			nextOutbound = rt.spec.TerminalOutbound
			isTerminal = true
		}

		jitter := c.switchJitter()
		if jitter <= 0 {
			rt.switching = true
			immediate = append(immediate, switchTarget{
				balancerTag:    rt.spec.BalancerTag,
				targetAlias:    nextAlias,
				targetOutbound: nextOutbound,
				isTerminal:     isTerminal,
				reason:         reason,
			})
		} else {
			rt.pendingSwitchAt = now.Add(jitter)
			rt.pendingSwitchTarget = nextAlias
			rt.pendingSwitchOut = nextOutbound
			rt.pendingSwitchTerm = isTerminal
			rt.pendingSwitchReason = reason
		}
		changed = true
	}

	if changed {
		c.persistSnapshot(true)
	}
	if len(immediate) > 0 {
		c.spawnSwitchWorker(ctx, immediate)
	}
}

func (c *Controller) buildRoundQueue(sp Spec) []string {
	if len(sp.Candidates) == 0 {
		return nil
	}
	q := append([]string(nil), sp.Candidates...)
	if sp.Strategy == StrategyRandom {
		prefix := sp.OrderedPrefixLen
		if prefix < 0 {
			prefix = 0
		}
		if prefix > len(q) {
			prefix = len(q)
		}
		pool := q[prefix:]
		if len(pool) > 1 {
			for i := len(pool) - 1; i > 0; i-- {
				j := c.rng.Intn(i + 1)
				pool[i], pool[j] = pool[j], pool[i]
			}
		}
	}
	return q
}

func (c *Controller) handlePendingSwitches(ctx context.Context) {
	now := c.clock.Now()
	var due []switchTarget
	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		if rt.pendingSwitchAt.IsZero() || rt.switching {
			continue
		}
		if !rt.pendingSwitchAt.After(now) {
			rt.pendingSwitchAt = time.Time{}
			rt.switching = true
			due = append(due, switchTarget{
				balancerTag:    rt.spec.BalancerTag,
				targetAlias:    rt.pendingSwitchTarget,
				targetOutbound: rt.pendingSwitchOut,
				isTerminal:     rt.pendingSwitchTerm,
				reason:         rt.pendingSwitchReason,
			})
			rt.pendingSwitchTarget = ""
			rt.pendingSwitchOut = ""
			rt.pendingSwitchTerm = false
			rt.pendingSwitchReason = ""
		}
	}
	if len(due) > 0 {
		c.spawnSwitchWorker(ctx, due)
	}
}

func (c *Controller) spawnSwitchWorker(ctx context.Context, targets []switchTarget) {
	c.activeWorkers++
	c.workerWG.Add(1)
	go func() {
		defer c.workerWG.Done()

		needStats := false
		items := make([]switchAppliedItem, 0, len(targets))
		for _, t := range targets {
			if !t.isTerminal {
				needStats = true
			}
			apiCtx, cancel := context.WithTimeout(ctx, c.probeTimeout)
			var err error
			if c.api == nil {
				err = fmt.Errorf("no balancer API configured")
			} else {
				err = c.api.OverrideTarget(apiCtx, t.balancerTag, t.targetOutbound)
			}
			cancel()
			items = append(items, switchAppliedItem{
				balancerTag:    t.balancerTag,
				targetAlias:    t.targetAlias,
				targetOutbound: t.targetOutbound,
				isTerminal:     t.isTerminal,
				err:            err,
				reason:         t.reason,
			})
		}

		var statsTotal int64
		var statsOK bool
		if needStats && c.stats != nil {
			statsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if total, err := c.stats.QueryTotalTraffic(statsCtx); err == nil {
				statsTotal = total
				statsOK = true
			}
			cancel()
		}

		c.postMsg(ctx, switchAppliedMsg{
			items:      items,
			statsTotal: statsTotal,
			statsOK:    statsOK,
		})
	}()
}

func (c *Controller) onSwitchApplied(msg switchAppliedMsg) {
	now := c.clock.Now()
	changed := false
	for _, item := range msg.items {
		rt := c.balancers[item.balancerTag]
		if rt == nil {
			continue
		}
		rt.switching = false
		rt.probing = false
		if item.err != nil {
			if rt.prevState == StateFallback {
				rt.state = StateFallback
				if !item.isTerminal && item.targetAlias != "" {
					rt.roundQueue = append([]string{item.targetAlias}, rt.roundQueue...)
				}
			} else {
				rt.state = StateActive
				rt.roundInitialized = false
				rt.roundQueue = nil
			}
			rt.failures = nil
			changed = true
			c.logf("▲ Failover: failed to hot-switch balancer %s: %v", rt.spec.BalancerTag, item.err)
			continue
		}

		if item.isTerminal {
			cooldownDur := c.jitteredCooldown()
			rt.state = StateCooldown
			if rt.since.IsZero() {
				rt.since = now
			}
			rt.reason = item.reason
			rt.currentTarget = item.targetAlias
			rt.currentOutbound = item.targetOutbound
			rt.cooldownUntil = now.Add(cooldownDur)
			rt.nextProbeAt = time.Time{}
			rt.failures = nil
			changed = true
			c.logf("▲ Failover: balancer %s exhausted → %s (cooldown until %s, %s)",
				rt.spec.BalancerTag, item.targetAlias, rt.cooldownUntil.UTC().Format(time.RFC3339), rt.reason)
			continue
		}

		prevTarget := rt.currentTarget
		rt.state = StateFallback
		if rt.since.IsZero() {
			rt.since = now
		}
		rt.reason = item.reason
		rt.currentTarget = item.targetAlias
		rt.currentOutbound = item.targetOutbound
		rt.cooldownUntil = time.Time{}
		rt.failures = nil
		if rt.prevState == StateActive || rt.nextProbeAt.IsZero() || !rt.nextProbeAt.After(now) {
			rt.backoffIdx = 0
			rt.recoveryAttempts = 0
			rt.nextProbeAt = now.Add(c.jitteredBackoff(0))
		}
		rt.lastStatsTotal = msg.statsTotal
		rt.hasStatsBaseline = msg.statsOK
		changed = true
		c.logf("▲ Failover: balancer %s switched %s → %s (%s)",
			rt.spec.BalancerTag, prevTarget, item.targetAlias, rt.reason)
	}
	if changed {
		c.persistSnapshot(true)
	}
}

func (c *Controller) handleCooldownExpiry(ctx context.Context) {
	now := c.clock.Now()
	var due []string
	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		if rt.state != StateCooldown || rt.probing || rt.switching || rt.cooldownUntil.IsZero() {
			continue
		}
		if !rt.cooldownUntil.After(now) {
			rt.probing = true
			due = append(due, rt.spec.BalancerTag)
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
		items := make([]cooldownClearItem, 0, len(due))
		for _, tag := range due {
			apiCtx, cancel := context.WithTimeout(ctx, c.probeTimeout)
			var clearErr error
			if c.api == nil {
				clearErr = fmt.Errorf("no balancer API configured")
			} else {
				clearErr = c.api.ClearOverride(apiCtx, tag)
			}
			cancel()
			items = append(items, cooldownClearItem{
				balancerTag: tag,
				clearErr:    clearErr,
			})
		}
		c.postMsg(ctx, cooldownClearedMsg{items: items})
	}()
}

func (c *Controller) onCooldownCleared(msg cooldownClearedMsg) {
	now := c.clock.Now()
	changed := false
	for _, item := range msg.items {
		rt := c.balancers[item.balancerTag]
		if rt == nil || rt.state != StateCooldown {
			continue
		}
		rt.probing = false
		changed = true
		if item.clearErr != nil {
			rt.cooldownUntil = now.Add(c.backoffInterval(0))
			c.logf("▲ Failover: failed to clear override after cooldown on balancer %s: %v", rt.spec.BalancerTag, item.clearErr)
			continue
		}
		rt.state = StateActive
		rt.prevState = StateActive
		rt.since = time.Time{}
		rt.reason = ""
		rt.lastReason = ""
		rt.failures = nil
		rt.roundInitialized = false
		rt.roundQueue = nil
		rt.currentTarget = rt.spec.PrimaryAlias
		rt.currentOutbound = rt.spec.PrimaryOutbound
		rt.cooldownUntil = time.Time{}
		rt.nextProbeAt = time.Time{}
		rt.backoffIdx = 0
		rt.recoveryAttempts = 0
		c.logf("✔ Failover: balancer %s cooldown expired → %s", rt.spec.BalancerTag, rt.spec.PrimaryAlias)
	}
	if changed {
		c.persistSnapshot(true)
	}
}

func (c *Controller) handleRecoveryTick(ctx context.Context) {
	now := c.clock.Now()
	type dueEntry struct {
		balancerTag      string
		primaryAlias     string
		lastStatsTotal   int64
		hasStatsBaseline bool
	}
	var due []dueEntry
	for _, sp := range c.specs {
		rt := c.balancers[sp.BalancerTag]
		if rt.state != StateFallback || rt.probing || rt.switching || !rt.pendingSwitchAt.IsZero() || rt.nextProbeAt.IsZero() {
			continue
		}
		if !rt.nextProbeAt.After(now) {
			rt.probing = true
			due = append(due, dueEntry{
				balancerTag:      rt.spec.BalancerTag,
				primaryAlias:     rt.spec.PrimaryAlias,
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

		// Determine which primary aliases need an active probe (respecting active-traffic gate).
		probeNeeded := make(map[string]bool)
		idleByTag := make(map[string]bool, len(due))
		for _, d := range due {
			if statsOK && d.hasStatsBaseline && statsTotal <= d.lastStatsTotal {
				idleByTag[d.balancerTag] = true
				continue
			}
			probeNeeded[d.primaryAlias] = true
		}

		// Run at most 1 recovery probe per primary alias.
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
			pErr := probeErrByAlias[d.primaryAlias]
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
			// Active-traffic gate: gateway was idle; skip probe and check again after current jittered backoff.
			rt.nextProbeAt = now.Add(c.jitteredBackoff(rt.backoffIdx))
			continue
		}

		if item.probeErr == nil && item.clearErr == nil {
			// Recovered! Return to Normal (active), reset round state, and stop all background probing.
			rt.state = StateActive
			rt.prevState = StateActive
			rt.since = time.Time{}
			rt.reason = ""
			rt.lastReason = ""
			rt.failures = nil
			rt.roundInitialized = false
			rt.roundQueue = nil
			rt.currentTarget = rt.spec.PrimaryAlias
			rt.currentOutbound = rt.spec.PrimaryOutbound
			rt.nextProbeAt = time.Time{}
			rt.cooldownUntil = time.Time{}
			rt.backoffIdx = 0
			rt.recoveryAttempts = 0
			c.logf("✔ Failover: balancer %s recovered → %s", rt.spec.BalancerTag, rt.spec.PrimaryAlias)
			continue
		}

		// Recovery failed (or ClearOverride failed): stay in Fallback with jittered exponential backoff.
		rt.recoveryAttempts++
		if rt.backoffIdx < len(c.backoff)-1 {
			rt.backoffIdx++
		}
		rt.nextProbeAt = now.Add(c.jitteredBackoff(rt.backoffIdx))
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

func (c *Controller) applySymmetricJitter(base time.Duration, frac float64) time.Duration {
	if base <= 0 || frac <= 0 {
		return base
	}
	// factor in [1-frac, 1+frac]
	factor := 1.0 + (c.rng.Float64()*2.0-1.0)*frac
	d := time.Duration(float64(base) * factor)
	if d < 0 {
		return 0
	}
	return d
}

func (c *Controller) jitteredBackoff(idx int) time.Duration {
	return c.applySymmetricJitter(c.backoffInterval(idx), c.backoffJitterFrac)
}

func (c *Controller) jitteredCooldown() time.Duration {
	return c.applySymmetricJitter(c.cooldownDuration, c.cooldownJitterFrac)
}

func (c *Controller) switchJitter() time.Duration {
	if c.switchJitterMax <= 0 {
		return 0
	}
	if c.switchJitterMax <= c.switchJitterMin {
		return c.switchJitterMin
	}
	span := c.switchJitterMax - c.switchJitterMin
	return c.switchJitterMin + time.Duration(c.rng.Float64()*float64(span))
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
			PrimaryAlias:     sp.PrimaryAlias,
			PrimaryOutbound:  sp.PrimaryOutbound,
			Strategy:         sp.Strategy,
			Candidates:       append([]string(nil), sp.Candidates...),
			OrderedPrefixLen: sp.OrderedPrefixLen,
			TerminalTarget:   sp.TerminalTarget,
			TerminalOutbound: sp.TerminalOutbound,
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
			CooldownUntil:    rt.cooldownUntil,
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
