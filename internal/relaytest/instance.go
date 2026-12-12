package relaytest

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"
)

// SessionOption configures an isolated temporary Xray test session.
type SessionOption func(*sessionConfig)

type sessionConfig struct {
	enableSOCKS bool
	enableDNS   bool
	overrides   map[string]int
}

// WithDNS enables and allocates a dedicated DNS TCP test listener ("dns-in") for the session.
func WithDNS() SessionOption {
	return func(sc *sessionConfig) {
		sc.enableDNS = true
	}
}

// WithoutSOCKS disables creating the default SOCKS5 test inbound.
func WithoutSOCKS() SessionOption {
	return func(sc *sessionConfig) {
		sc.enableSOCKS = false
	}
}

// WithOverrides passes additional port overrides to the test configuration.
func WithOverrides(overrides map[string]int) SessionOption {
	return func(sc *sessionConfig) {
		for k, v := range overrides {
			sc.overrides[k] = v
		}
	}
}

// sessionStartMu serializes temporary session startup (free-port allocation
// through listener readiness) so concurrent sessions within this process
// cannot be handed the same port between allocation and Xray bind.
// GetFreePorts releases its probe listeners on return, so without this lock
// two racing sessions could receive identical ports.
var sessionStartMu sync.Mutex

// TestSession represents an isolated, running temporary Xray test proxy instance.
type TestSession struct {
	Alias      string
	SOCKSAddr  string
	DNSAddr    string
	Dialer     *utils.SOCKS5Dialer
	HTTPClient *http.Client

	cleanupOnce sync.Once
	cleanupFunc func()
}

// Close terminates and cleans up the temporary Xray instance and resources.
func (s *TestSession) Close() {
	if s == nil {
		return
	}
	s.cleanupOnce.Do(func() {
		if s.cleanupFunc != nil {
			s.cleanupFunc()
		}
	})
}

// ResolveDNS resolves a domain via the session's temporary DNS listener with retry.
func (s *TestSession) ResolveDNS(domain string, qtype uint16, attempts int) ([]string, time.Duration, error) {
	if s.DNSAddr == "" {
		return nil, 0, fmt.Errorf("DNS listener is not enabled for this session (use WithDNS())")
	}
	if attempts < 1 {
		attempts = 1
	}
	var lastAnswers []string
	var lastDuration time.Duration
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		answers, duration, err := xray.ResolveDNSTCP(s.DNSAddr, domain, qtype)
		lastAnswers, lastDuration, lastErr = answers, duration, err
		if err == nil {
			return answers, duration, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return lastAnswers, lastDuration, lastErr
}

// StartTestSession spins up an isolated temporary Xray instance for the given relay outbound.
func StartTestSession(ctx context.Context, cfg *config.UserConfig, alias string, opts ...SessionOption) (*TestSession, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil config provided")
	}

	sc := sessionConfig{
		enableSOCKS: true,
		enableDNS:   false,
		overrides:   make(map[string]int),
	}
	for _, opt := range opts {
		opt(&sc)
	}

	bin := xray.GetXrayBinaryPath()
	if _, err := os.Stat(bin); os.IsNotExist(err) {
		if err := xray.DownloadXray(); err != nil {
			return nil, fmt.Errorf("failed to download xray core: %w", err)
		}
		time.Sleep(500 * time.Millisecond)
	}

	overrides := make(map[string]int)
	for k, v := range sc.overrides {
		overrides[k] = v
	}

	testCfg := *cfg
	testCfg.Role = config.RoleServer
	testCfg.Gateway = config.GatewayConfig{}

	needed := 1 // api
	if sc.enableSOCKS {
		needed++
	}
	if sc.enableDNS {
		needed++
	}
	for _, m := range testCfg.Presets {
		if m.Enabled {
			needed++
		}
	}

	sessionStartMu.Lock()
	defer sessionStartMu.Unlock()

	freePorts, err := utils.GetFreePorts(needed)
	if err != nil {
		return nil, fmt.Errorf("failed to allocate free ports: %w", err)
	}

	var testSocksPort, dnsPort int
	pIdx := 0
	if sc.enableSOCKS {
		testSocksPort = freePorts[pIdx]
		overrides["test-socks"] = testSocksPort
		pIdx++
	}
	if sc.enableDNS {
		dnsPort = freePorts[pIdx]
		overrides["dns-in"] = dnsPort
		pIdx++
	}
	apiPort := freePorts[pIdx]
	overrides["api"] = apiPort
	pIdx++

	for _, m := range testCfg.Presets {
		if m.Enabled {
			overrides[string(m.Mode)] = freePorts[pIdx]
			pIdx++
		}
	}

	jsonData, err := xray.GenerateXrayJSON(&testCfg, overrides, alias)
	if err != nil {
		return nil, fmt.Errorf("generate xray json: %w", err)
	}

	_, cleanup, err := xray.StartXrayTemp(jsonData)
	if err != nil {
		return nil, fmt.Errorf("start xray temp: %w", err)
	}

	session := &TestSession{
		Alias:       alias,
		cleanupFunc: cleanup,
	}

	if sc.enableSOCKS {
		socksAddr := fmt.Sprintf("127.0.0.1:%d", testSocksPort)
		if err := utils.WaitForTCPPort(ctx, socksAddr, 5*time.Second); err != nil {
			cleanup()
			return nil, fmt.Errorf("test socks listener %s not ready: %w", socksAddr, err)
		}
		session.SOCKSAddr = socksAddr

		dialer, err := utils.NewSOCKS5Dialer(socksAddr)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("build socks5 dialer: %w", err)
		}
		session.Dialer = dialer

		transport := &http.Transport{
			Dial:                  dialer.Dial,
			DisableCompression:    true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   32,
			MaxConnsPerHost:       32,
		}
		session.HTTPClient = &http.Client{
			Transport: transport,
			Timeout:   0, // Individual timeouts handled via context
		}
	}

	if sc.enableDNS {
		dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
		if err := utils.WaitForTCPPort(ctx, dnsAddr, 5*time.Second); err != nil {
			cleanup()
			return nil, fmt.Errorf("test dns listener %s not ready: %w", dnsAddr, err)
		}
		session.DNSAddr = dnsAddr
	}

	return session, nil
}
