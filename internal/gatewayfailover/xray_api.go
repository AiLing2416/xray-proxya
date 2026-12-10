package gatewayfailover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/relaytest"
	"xray-proxya/internal/xray"
)

// BalancerAPI controls live Xray balancer overrides via RoutingService without restarting Xray.
type BalancerAPI interface {
	OverrideTarget(ctx context.Context, balancerTag, targetOutbound string) error
	ClearOverride(ctx context.Context, balancerTag string) error
}

// StatsQuerier queries aggregate Xray traffic counters to detect active gateway traffic.
type StatsQuerier interface {
	QueryTotalTraffic(ctx context.Context) (int64, error)
}

// Prober performs a single active confirmation or recovery probe through an override relay.
type Prober interface {
	Probe(ctx context.Context, overrideAlias, probeURL string) error
}

// XrayCLIBalancerAPI invokes `xray api bo` against Xray's local gRPC RoutingService.
type XrayCLIBalancerAPI struct {
	APIPort int
}

// OverrideTarget hot-switches balancerTag to targetOutbound via RoutingService.OverrideBalancerTarget.
func (a *XrayCLIBalancerAPI) OverrideTarget(ctx context.Context, balancerTag, targetOutbound string) error {
	if a == nil || a.APIPort <= 0 {
		return fmt.Errorf("xray API port is not configured")
	}
	bin := xray.GetXrayBinaryPath()
	cmd := exec.CommandContext(ctx, bin,
		"api", "bo",
		fmt.Sprintf("--server=127.0.0.1:%d", a.APIPort),
		"-t", "3",
		"-b", balancerTag,
		targetOutbound,
	)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+xray.GetXrayAssetPath())
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("override balancer %s -> %s: %s", balancerTag, targetOutbound, msg)
	}
	return nil
}

// ClearOverride removes any active override on balancerTag so Xray resumes selecting its primary override outbound.
func (a *XrayCLIBalancerAPI) ClearOverride(ctx context.Context, balancerTag string) error {
	if a == nil || a.APIPort <= 0 {
		return fmt.Errorf("xray API port is not configured")
	}
	bin := xray.GetXrayBinaryPath()
	cmd := exec.CommandContext(ctx, bin,
		"api", "bo",
		fmt.Sprintf("--server=127.0.0.1:%d", a.APIPort),
		"-t", "3",
		"-b", balancerTag,
		"-r",
	)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+xray.GetXrayAssetPath())
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("clear balancer override %s: %s", balancerTag, msg)
	}
	return nil
}

// XrayStatsQuerier queries Xray's StatsService for aggregate non-API inbound/outbound byte counts.
type XrayStatsQuerier struct {
	APIPort int
}

// QueryTotalTraffic returns the sum of all non-API inbound and outbound traffic counters.
func (q *XrayStatsQuerier) QueryTotalTraffic(ctx context.Context) (int64, error) {
	if q == nil || q.APIPort <= 0 {
		return 0, fmt.Errorf("xray API port is not configured")
	}
	bin := xray.GetXrayBinaryPath()
	cmd := exec.CommandContext(ctx, bin,
		"api", "statsquery",
		fmt.Sprintf("--server=127.0.0.1:%d", q.APIPort),
		"--pattern=",
		"--reset=false",
	)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+xray.GetXrayAssetPath())
	out, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	return sumNonAPITrafficJSON(out)
}

func sumNonAPITrafficJSON(rawJSON []byte) (int64, error) {
	var raw map[string]interface{}
	if err := json.Unmarshal(rawJSON, &raw); err != nil {
		return 0, err
	}
	statVal, ok := raw["stat"]
	if !ok || statVal == nil {
		return 0, nil
	}
	var total int64
	accumulate := func(m map[string]interface{}) {
		name, _ := m["name"].(string)
		if name == "" || strings.Contains(name, ">>>api>>>") {
			return
		}
		if !strings.HasPrefix(name, "inbound>>>") && !strings.HasPrefix(name, "outbound>>>") {
			return
		}
		var val int64
		switch v := m["value"].(type) {
		case float64:
			val = int64(v)
		case string:
			_, _ = fmt.Sscanf(v, "%d", &val)
		}
		total += val
	}
	switch typed := statVal.(type) {
	case []interface{}:
		for _, item := range typed {
			if m, ok := item.(map[string]interface{}); ok {
				accumulate(m)
			}
		}
	case map[string]interface{}:
		accumulate(typed)
	}
	return total, nil
}

// RelayTestProber runs a single ephemeral probe through the specified relay alias using relaytest.
type RelayTestProber struct {
	UserConfig *config.UserConfig
}

// Probe spins up an isolated temporary Xray test session for overrideAlias, performs one HTTP GET
// against probeURL within ctx's deadline, and tears down the temporary session immediately.
func (p *RelayTestProber) Probe(ctx context.Context, overrideAlias, probeURL string) error {
	if p == nil || p.UserConfig == nil {
		return fmt.Errorf("missing user configuration for probe")
	}
	if strings.TrimSpace(probeURL) == "" {
		probeURL = DefaultProbeURL
	}
	session, err := relaytest.StartTestSession(ctx, p.UserConfig, overrideAlias)
	if err != nil {
		return fmt.Errorf("start probe session for %s: %w", overrideAlias, err)
	}
	defer func() {
		if session.HTTPClient != nil {
			session.HTTPClient.CloseIdleConnections()
		}
		session.Close()
	}()

	client := *session.HTTPClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return fmt.Errorf("build probe request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("probe %s via %s: %w", probeURL, overrideAlias, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("probe %s via %s returned HTTP %d", probeURL, overrideAlias, resp.StatusCode)
	}
	return nil
}
