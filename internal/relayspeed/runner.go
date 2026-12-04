package relayspeed

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/relaytest"
)

// RunSpeed executes a speed test against a single relay node.
func RunSpeed(
	ctx context.Context,
	cfg *config.UserConfig,
	alias string,
	opts Options,
	progressCb ProgressCallback,
) (*SpeedResult, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil configuration")
	}

	var targetCO *config.CustomOutbound
	for _, co := range cfg.CustomOutbounds {
		if co.Alias == alias {
			targetCO = &co
			break
		}
	}
	if targetCO == nil {
		return nil, fmt.Errorf("relay %q not found", alias)
	}

	provider, err := resolveProvider(opts)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	res := &SpeedResult{
		Alias:    alias,
		Provider: provider.DisplayName(),
	}

	session, err := relaytest.StartTestSession(ctx, cfg, alias)
	if err != nil {
		res.Error = err.Error()
		res.TotalDurationMs = time.Since(start).Milliseconds()
		return res, nil
	}
	defer session.Close()

	client := session.HTTPClient
	prober := NewLatencyProber(session.Dialer)
	defer prober.Close()

	return runSpeedWithClient(ctx, client, prober, provider, alias, opts, start, progressCb)
}

// NewDirectHTTPClient returns an HTTP/1.1-only client configured for direct outbound speed tests
// without using environment proxy variables. HTTP/2 is disabled so multi-thread tests open
// independent TCP sockets instead of multiplexing onto one connection.
func NewDirectHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		DisableCompression:    true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport: transport,
	}
}

// RunDirectSpeed executes a speed test directly (without SOCKS5 proxy) against the given provider.
// If provider is nil, it resolves one using opts.Provider / opts.CustomDownloadURL / opts.CustomUploadURL.
func RunDirectSpeed(
	ctx context.Context,
	provider Provider,
	label string,
	opts Options,
	progressCb ProgressCallback,
) (*SpeedResult, error) {
	if provider == nil {
		var err error
		provider, err = resolveProvider(opts)
		if err != nil {
			return nil, err
		}
	}
	if label == "" {
		label = provider.DisplayName()
	}

	start := time.Now()
	client := NewDirectHTTPClient()
	defer client.CloseIdleConnections()

	probeClient := NewDirectHTTPClient()
	defer probeClient.CloseIdleConnections()

	prober := NewDirectLatencyProber(probeClient, provider)
	defer prober.Close()

	return runSpeedWithClient(ctx, client, prober, provider, label, opts, start, progressCb)
}

func resolveProvider(opts Options) (Provider, error) {
	id := opts.Provider
	if (id == "ookla" || id == "speedtest") && (opts.OoklaSearch != "" || opts.OoklaServerID != "") {
		return NewOoklaProvider(OoklaOptions{
			Search:   opts.OoklaSearch,
			ServerID: opts.OoklaServerID,
		}), nil
	}
	return GetProvider(opts.Provider, opts.CustomDownloadURL, opts.CustomUploadURL)
}

func runSpeedWithClient(
	ctx context.Context,
	client *http.Client,
	prober *LatencyProber,
	provider Provider,
	alias string,
	opts Options,
	start time.Time,
	progressCb ProgressCallback,
) (*SpeedResult, error) {
	res := &SpeedResult{
		Alias:    alias,
		Provider: provider.DisplayName(),
	}

	// 1. Measure Idle Latency
	if progressCb != nil {
		progressCb(ProgressUpdate{
			Alias: alias,
			Phase: "idle_ping",
		})
	}
	idleLat := measureIdleLatencyWithProgress(ctx, prober, defaultIdlePingRuns, alias, progressCb)

	runDL := opts.Direction == DirectionDownload || opts.Direction == DirectionBoth || opts.Direction == ""
	runUL := opts.Direction == DirectionUpload || opts.Direction == DirectionBoth

	// 2. Download Test
	if runDL {
		var dlMetrics *SpeedMetrics
		var dlErr error

		if opts.Auto && !opts.FixedSize {
			var bestThreads int
			dlMetrics, bestThreads, dlErr = RunAdaptiveBandwidthTest(ctx, client, prober, provider, DirectionDownload, opts.Threads, idleLat, alias, progressCb)
			if dlErr == nil && dlMetrics != nil {
				res.OptimalThreads = bestThreads
				res.AdaptiveSizeBytes = dlMetrics.BytesTransferred
			}
		} else {
			if progressCb != nil {
				var targetDur time.Duration
				if opts.DurationSeconds > 0 && !opts.FixedSize {
					targetDur = time.Duration(opts.DurationSeconds) * time.Second
				}
				progressCb(ProgressUpdate{
					Alias:         alias,
					Phase:         "download",
					Direction:     DirectionDownload,
					TotalDuration: targetDur,
					TotalBytes:    opts.SizeBytes,
					StepThreads:   opts.Threads,
				})
			}
			dlMetrics, dlErr = runBandwidthTest(ctx, client, prober, provider, DirectionDownload, opts.SizeBytes, opts.DurationSeconds, opts.FixedSize, opts.Threads, idleLat, alias, progressCb)
		}

		if dlErr != nil {
			if opts.Direction == DirectionDownload {
				res.Error = fmt.Sprintf("download failed: %v", dlErr)
				res.TotalDurationMs = time.Since(start).Milliseconds()
				return res, nil
			}
			// If both, record partial error
			res.Error = fmt.Sprintf("download failed: %v", dlErr)
		} else {
			res.Download = dlMetrics
		}
	}

	// 3. Upload Test
	if runUL {
		if !provider.SupportsUpload() {
			if opts.Direction == DirectionUpload {
				res.Error = fmt.Sprintf("provider %s does not support upload testing", provider.DisplayName())
				res.TotalDurationMs = time.Since(start).Milliseconds()
				return res, nil
			}
		} else {
			var ulMetrics *SpeedMetrics
			var ulErr error

			if opts.Auto && !opts.FixedSize {
				var bestThreads int
				ulMetrics, bestThreads, ulErr = RunAdaptiveBandwidthTest(ctx, client, prober, provider, DirectionUpload, opts.Threads, idleLat, alias, progressCb)
				if ulErr == nil && ulMetrics != nil {
					res.UploadOptimalThreads = bestThreads
					res.UploadAdaptiveSizeBytes = ulMetrics.BytesTransferred
					if res.OptimalThreads == 0 {
						res.OptimalThreads = bestThreads
					}
					if res.AdaptiveSizeBytes == 0 {
						res.AdaptiveSizeBytes = ulMetrics.BytesTransferred
					}
				}
			} else {
				if progressCb != nil {
					var targetDur time.Duration
					if opts.DurationSeconds > 0 && !opts.FixedSize {
						targetDur = time.Duration(opts.DurationSeconds) * time.Second
					}
					progressCb(ProgressUpdate{
						Alias:         alias,
						Phase:         "upload",
						Direction:     DirectionUpload,
						TotalDuration: targetDur,
						TotalBytes:    opts.SizeBytes,
						StepThreads:   opts.Threads,
					})
				}
				ulMetrics, ulErr = runBandwidthTest(ctx, client, prober, provider, DirectionUpload, opts.SizeBytes, opts.DurationSeconds, opts.FixedSize, opts.Threads, idleLat, alias, progressCb)
			}

			if ulErr != nil {
				if res.Error != "" {
					res.Error += fmt.Sprintf("; upload failed: %v", ulErr)
				} else {
					res.Error = fmt.Sprintf("upload failed: %v", ulErr)
				}
			} else {
				res.Upload = ulMetrics
			}
		}
	}

	res.TotalDurationMs = time.Since(start).Milliseconds()
	res.Provider = provider.DisplayName()
	if progressCb != nil {
		progressCb(ProgressUpdate{
			Alias: alias,
			Phase: "done",
		})
	}

	return res, nil
}

// RunSpeedQueue executes speed tests sequentially across multiple relay nodes (strict FIFO queue).
func RunSpeedQueue(
	ctx context.Context,
	cfg *config.UserConfig,
	aliases []string,
	opts Options,
	progressCb ProgressCallback,
) ([]*SpeedResult, error) {
	if len(aliases) == 0 {
		return nil, nil
	}

	results := make([]*SpeedResult, 0, len(aliases))

	for _, alias := range aliases {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}

		res, err := RunSpeed(ctx, cfg, alias, opts, progressCb)
		if err != nil {
			res = &SpeedResult{
				Alias:    alias,
				Provider: opts.Provider,
				Error:    err.Error(),
			}
		}
		results = append(results, res)
	}

	return results, nil
}
