// Package darkbg fixes Lip Gloss's background assumption before Bubble Tea's
// package init runs.
//
// bubbletea v1.3.10 (tea_init.go) calls lipgloss.HasDarkBackground() in init(),
// which triggers termenv.termStatusReport(11) -> OSC 11 + DSR \x1b[6n and a 5s
// OSCTimeout stall on unresponsive PTYs. Because Go's linker orders independent
// package init tasks lexicographically by import path, this package uses the
// local module path "a.local/darkbg" (< "github.com/charmbracelet/bubbletea") so
// its init() executes strictly before bubbletea's init().
package darkbg

import "github.com/charmbracelet/lipgloss"

func init() {
	lipgloss.SetHasDarkBackground(true)
}
