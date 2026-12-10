package gatewayfailover

import "time"

// Timer abstracts time.Timer for deterministic unit tests.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// Clock abstracts wall time and timers for deterministic unit tests.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) Timer {
	return &realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r *realTimer) C() <-chan time.Time { return r.t.C }
func (r *realTimer) Stop() bool          { return r.t.Stop() }
