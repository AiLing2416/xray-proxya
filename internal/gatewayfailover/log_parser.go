package gatewayfailover

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
)

// LogEvent represents a tunnel/dial/handshake failure attributed to a watched outbound.
type LogEvent struct {
	OutboundTag string
	Reason      string
	RawLine     string
}

type sessionRecord struct {
	outboundTag string
	seenAt      time.Time
}

const (
	maxTrackedSessions = 4096
	sessionTTL         = 2 * time.Minute
)

var (
	// Matches Xray log session ID bracket right after level tag:
	// e.g. "2026/12/10 13:42:56.604369 [Info] [595309785] app/dispatcher: ..."
	sessionIDPattern = regexp.MustCompile(`\[(?:Info|Warning|Error|Debug)\]\s+\[(\d+)\]`)
	// Matches Xray dispatcher detour attribution:
	// e.g. "app/dispatcher: taking detour [outbound-dead-vless] for [tcp:10.0.82.1:18080]"
	detourPattern = regexp.MustCompile(`app/dispatcher:\s+taking detour \[([^\]]+)\]`)
	// Matches any Xray [Info] log line (session-scoped or subsystem-wide such as app/dns):
	// e.g. "2026/12/10 13:42:56.604369 [Info] [595309785] app/dispatcher: ..."
	// or   "2026/12/10 13:42:56.604369 [Info] app/dns: returning 2 IP(s) for domain ..."
	// or   "[Info] app/dns: ..."
	xrayInfoLinePattern = regexp.MustCompile(`^(?:\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+)?\[Info\](?:\s|$)`)
)

// LogParser passively extracts outbound tunnel/dial/handshake failures from Xray log lines.
type LogParser struct {
	mu               sync.Mutex
	watchedOutbounds map[string]bool
	watchedAliases   map[string]string // alias -> outboundTag
	sessions         map[string]sessionRecord
}

// NewLogParser creates a LogParser tracking the watched balancer primary and candidate outbounds.
func NewLogParser(specs []Spec) *LogParser {
	p := &LogParser{
		watchedOutbounds: make(map[string]bool, len(specs)*2),
		watchedAliases:   make(map[string]string, len(specs)*2),
		sessions:         make(map[string]sessionRecord),
	}
	watch := func(alias, outbound string) {
		if outbound == "" || outbound == "blocked" || outbound == "direct" {
			return
		}
		p.watchedOutbounds[outbound] = true
		if alias != "" {
			p.watchedAliases[alias] = outbound
		}
	}
	for _, raw := range specs {
		s := normalizeSpec(raw)
		watch(s.PrimaryAlias, s.PrimaryOutbound)
		for _, cand := range s.Candidates {
			cAlias, cOut := resolveTargetPair(cand)
			watch(cAlias, cOut)
		}
	}
	return p
}

// ParseLine inspects a single Xray log line. It returns (event, true) only when the line
// represents a genuine tunnel/dial/handshake failure attributable to a watched override outbound.
func (p *LogParser) ParseLine(line string, now time.Time) (LogEvent, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return LogEvent{}, false
	}

	// 1. Track session -> outbound detour mapping from dispatcher info lines.
	if m := detourPattern.FindStringSubmatch(line); len(m) == 2 {
		tag := strings.TrimSpace(m[1])
		if p.isWatchedOutbound(tag) {
			if sid := extractSessionID(line); sid != "" {
				p.recordSession(sid, tag, now)
			}
		}
		return LogEvent{}, false
	}

	// 2. Classify whether this line is a tunnel/dial/handshake failure (ignoring remote HTTP/app errors).
	reason, ok := classifyTunnelFailure(line)
	if !ok {
		return LogEvent{}, false
	}

	// 3. Attribute to a watched override outbound via session ID or direct tag match.
	outboundTag := p.attributeLine(line, now)
	if outboundTag == "" {
		return LogEvent{}, false
	}

	return LogEvent{
		OutboundTag: outboundTag,
		Reason:      reason,
		RawLine:     line,
	}, true
}

func (p *LogParser) isWatchedOutbound(tag string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.watchedOutbounds[tag]
}

func (p *LogParser) recordSession(sid, tag string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sessions) >= maxTrackedSessions {
		cutoff := now.Add(-sessionTTL)
		for k, v := range p.sessions {
			if v.seenAt.Before(cutoff) {
				delete(p.sessions, k)
			}
		}
		// If still full, clear oldest half deterministically-enough by dropping entries.
		if len(p.sessions) >= maxTrackedSessions {
			for k := range p.sessions {
				delete(p.sessions, k)
				if len(p.sessions) < maxTrackedSessions/2 {
					break
				}
			}
		}
	}
	p.sessions[sid] = sessionRecord{outboundTag: tag, seenAt: now}
}

func (p *LogParser) attributeLine(line string, now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	if sid := extractSessionID(line); sid != "" {
		if rec, ok := p.sessions[sid]; ok {
			delete(p.sessions, sid)
			if now.Sub(rec.seenAt) <= sessionTTL {
				return rec.outboundTag
			}
		}
	}

	// Fallback: direct outbound tag reference on the error line itself.
	for tag := range p.watchedOutbounds {
		if containsIdentifierToken(line, tag) {
			return tag
		}
	}

	// Secondary fallback: bracketed or key-value alias reference on the error line.
	for alias, tag := range p.watchedAliases {
		if strings.Contains(line, "["+alias+"]") ||
			strings.Contains(line, "outbound="+alias) ||
			strings.Contains(line, "tag="+alias) {
			return tag
		}
	}

	return ""
}

func extractSessionID(line string) string {
	if m := sessionIDPattern.FindStringSubmatch(line); len(m) == 2 {
		return m[1]
	}
	return ""
}

func containsIdentifierToken(s, token string) bool {
	if token == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(s[start:], token)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(token)
		leftOK := pos == 0 || !isIdentChar(s[pos-1])
		rightOK := end == len(s) || !isIdentChar(s[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + len(token)
	}
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

// classifyTunnelFailure distinguishes genuine tunnel/dial/handshake failures from
// normal access logs, DNS NXDOMAIN, client cancellations, and remote target HTTP errors.
func classifyTunnelFailure(line string) (string, bool) {
	lower := strings.ToLower(line)

	// Explicitly ignore non-error operational/access lines and non-relay subsystems.
	if strings.Contains(lower, " accepted tcp:") ||
		strings.Contains(lower, " accepted udp:") ||
		strings.Contains(lower, "proxy/freedom:") ||
		strings.Contains(lower, "app/dns:") ||
		strings.Contains(lower, "listening tcp on") ||
		strings.Contains(lower, "listening udp on") ||
		strings.Contains(lower, "reading config:") {
		return "", false
	}

	// Strong proxy/transport tunnel failure signals.
	hasOutboundFailureContext := strings.Contains(lower, "app/proxyman/outbound:") ||
		strings.Contains(lower, "proxy/vless") ||
		strings.Contains(lower, "proxy/vmess") ||
		strings.Contains(lower, "proxy/trojan") ||
		strings.Contains(lower, "proxy/shadowsocks") ||
		strings.Contains(lower, "proxy/hysteria") ||
		strings.Contains(lower, "proxy/wireguard") ||
		strings.Contains(lower, "transport/internet") ||
		strings.Contains(lower, "common/retry:") ||
		strings.Contains(lower, "failed to find an available destination") ||
		strings.Contains(lower, "failed to dial")

	// Ignore pure remote HTTP/application errors unless paired with an explicit transport/dial failure.
	if (strings.Contains(lower, "http/1.") || strings.Contains(lower, "http/2") ||
		strings.Contains(lower, "status code 4") || strings.Contains(lower, "status code 5") ||
		strings.Contains(lower, "bad gateway") || strings.Contains(lower, "404 not found") ||
		strings.Contains(lower, "502 bad gateway") || strings.Contains(lower, "503 service unavailable")) &&
		!strings.Contains(lower, "failed to dial") &&
		!strings.Contains(lower, "failed to find an available destination") &&
		!strings.Contains(lower, "handshake") {
		return "", false
	}

	// Ignore benign client abort / idle close without dial or handshake failure.
	if (strings.Contains(lower, "context canceled") || strings.Contains(lower, "use of closed network connection")) &&
		!strings.Contains(lower, "failed to dial") &&
		!strings.Contains(lower, "failed to find an available destination") &&
		!strings.Contains(lower, "handshake") &&
		!strings.Contains(lower, "common/retry: all retry attempts failed") {
		return "", false
	}

	switch {
	case strings.Contains(lower, "connection refused"):
		return "connection refused", true
	case strings.Contains(lower, "timeout: no recent network activity"):
		return "quic/hysteria handshake timeout", true
	case strings.Contains(lower, "tls: handshake failure") ||
		strings.Contains(lower, "remote error: tls:") ||
		strings.Contains(lower, "x509:") ||
		strings.Contains(lower, "failed to handshake") ||
		strings.Contains(lower, "handshake failed") ||
		(strings.Contains(lower, "handshake") && hasOutboundFailureContext):
		return "tls/quic handshake failure", true
	case strings.Contains(lower, "crypto_error") || strings.Contains(lower, "application_error"):
		return "quic/hysteria handshake failure", true
	case strings.Contains(lower, "hysteria") && (strings.Contains(lower, "auth") || strings.Contains(lower, "timeout") || strings.Contains(lower, "failed")):
		return "hysteria tunnel failure", true
	case strings.Contains(lower, "no route to host") || strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "host is down"):
		return "upstream unreachable", true
	case (strings.Contains(lower, "i/o timeout") || strings.Contains(lower, "dial timeout") || strings.Contains(lower, "context deadline exceeded")) && hasOutboundFailureContext:
		return "dial timeout", true
	case strings.Contains(lower, "connection reset by peer") && hasOutboundFailureContext:
		return "connection reset", true
	case strings.Contains(lower, "failed to dial") || strings.Contains(lower, "common/retry: all retry attempts failed") || strings.Contains(lower, "failed to find an available destination"):
		return "upstream dial failed", true
	default:
		return "", false
	}
}

// IsNoisyInfoLine reports whether a line is an Xray [Info] log line (whether session-scoped
// like "[Info] [<sid>]" or subsystem-wide like "[Info] app/dns: ...") that should be kept out
// of stdout/stderr/syslog when loglevel=info is enabled solely for passive failover observation.
func IsNoisyInfoLine(line string) bool {
	return xrayInfoLinePattern.MatchString(strings.TrimSpace(line))
}

// IsNoisySessionInfoLine is retained as an alias for IsNoisyInfoLine.
func IsNoisySessionInfoLine(line string) bool {
	return IsNoisyInfoLine(line)
}

// LogTapWriter forwards Xray output to passthrough while streaming complete lines to onLine.
type LogTapWriter struct {
	mu                sync.Mutex
	passthrough       io.Writer
	suppressNoisyInfo bool
	onLine            func(string)
	buf               bytes.Buffer
}

const maxBufferedLineBytes = 16 * 1024

// NewLogTapWriter creates an io.Writer that taps complete lines for passive log inspection.
func NewLogTapWriter(passthrough io.Writer, suppressNoisyInfo bool, onLine func(string)) *LogTapWriter {
	return &LogTapWriter{
		passthrough:       passthrough,
		suppressNoisyInfo: suppressNoisyInfo,
		onLine:            onLine,
	}
}

func (w *LogTapWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	total := len(p)
	for len(p) > 0 {
		idx := bytes.IndexByte(p, '\n')
		if idx < 0 {
			if w.buf.Len()+len(p) > maxBufferedLineBytes {
				// Flush oversized line to prevent unbounded memory growth.
				w.buf.Write(p)
				w.emitLine(w.buf.String(), false)
				w.buf.Reset()
			} else {
				w.buf.Write(p)
			}
			break
		}
		w.buf.Write(p[:idx])
		w.emitLine(w.buf.String(), true)
		w.buf.Reset()
		p = p[idx+1:]
	}
	return total, nil
}

// Flush emits any remaining buffered partial line.
func (w *LogTapWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() > 0 {
		w.emitLine(w.buf.String(), false)
		w.buf.Reset()
	}
}

func (w *LogTapWriter) emitLine(raw string, hasNewline bool) {
	trimmed := strings.TrimRight(raw, "\r")
	if w.onLine != nil {
		w.onLine(trimmed)
	}
	if w.passthrough != nil {
		if w.suppressNoisyInfo && IsNoisyInfoLine(trimmed) {
			return
		}
		if hasNewline {
			_, _ = io.WriteString(w.passthrough, raw+"\n")
		} else {
			_, _ = io.WriteString(w.passthrough, raw)
		}
	}
}
