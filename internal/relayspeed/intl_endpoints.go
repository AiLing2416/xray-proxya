package relayspeed

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	RegionUSWest = "us-west"
	RegionUSEast = "us-east"
	RegionEU     = "eu"
	RegionAPJP   = "ap-jp"
	RegionAPSG   = "ap-sg"

	intlProbeTimeout = 3 * time.Second
)

// IntlEndpoint describes a curated international HTTP/HTTPS Looking Glass endpoint.
type IntlEndpoint struct {
	ID          string `json:"id"`
	Region      string `json:"region"`
	City        string `json:"city"`
	Provider    string `json:"provider"`
	DownloadURL string `json:"download_url"`
	UploadURL   string `json:"upload_url,omitempty"`
}

var supportedIntlRegions = []string{
	RegionUSWest,
	RegionUSEast,
	RegionEU,
	RegionAPJP,
	RegionAPSG,
}

var intlRegionCities = map[string]string{
	RegionUSWest: "Los Angeles",
	RegionUSEast: "Ashburn",
	RegionEU:     "Frankfurt",
	RegionAPJP:   "Tokyo",
	RegionAPSG:   "Singapore",
}

var curatedIntlEndpoints = []IntlEndpoint{
	// us-west
	{
		ID:          "vultr-lax",
		Region:      RegionUSWest,
		City:        "Los Angeles",
		Provider:    "Vultr",
		DownloadURL: "https://lax-ca-us-ping.vultr.com/vultr.com.100MB.bin",
	},
	{
		ID:          "hetzner-hil",
		Region:      RegionUSWest,
		City:        "Hillsboro",
		Provider:    "Hetzner",
		DownloadURL: "https://hil-speed.hetzner.com/100MB.bin",
	},
	// us-east
	{
		ID:          "hetzner-ash",
		Region:      RegionUSEast,
		City:        "Ashburn",
		Provider:    "Hetzner",
		DownloadURL: "https://ash-speed.hetzner.com/100MB.bin",
	},
	{
		ID:          "vultr-nj",
		Region:      RegionUSEast,
		City:        "Newark",
		Provider:    "Vultr",
		DownloadURL: "https://nj-us-ping.vultr.com/vultr.com.100MB.bin",
	},
	// eu
	{
		ID:          "hetzner-fsn",
		Region:      RegionEU,
		City:        "Falkenstein",
		Provider:    "Hetzner",
		DownloadURL: "https://fsn1-speed.hetzner.com/100MB.bin",
	},
	{
		ID:          "hetzner-nbg",
		Region:      RegionEU,
		City:        "Nuremberg",
		Provider:    "Hetzner",
		DownloadURL: "https://nbg1-speed.hetzner.com/100MB.bin",
	},
	{
		ID:          "vultr-fra",
		Region:      RegionEU,
		City:        "Frankfurt",
		Provider:    "Vultr",
		DownloadURL: "https://fra-de-ping.vultr.com/vultr.com.100MB.bin",
	},
	// ap-jp
	{
		ID:          "vultr-hnd",
		Region:      RegionAPJP,
		City:        "Tokyo",
		Provider:    "Vultr",
		DownloadURL: "https://hnd-jp-ping.vultr.com/vultr.com.100MB.bin",
	},
	// ap-sg
	{
		ID:          "hetzner-sin",
		Region:      RegionAPSG,
		City:        "Singapore",
		Provider:    "Hetzner",
		DownloadURL: "https://sin-speed.hetzner.com/100MB.bin",
	},
	{
		ID:          "vultr-sgp",
		Region:      RegionAPSG,
		City:        "Singapore",
		Provider:    "Vultr",
		DownloadURL: "https://sgp-ping.vultr.com/vultr.com.100MB.bin",
	},
}

// SupportedIntlRegions returns the supported international region identifiers.
func SupportedIntlRegions() []string {
	out := make([]string, len(supportedIntlRegions))
	copy(out, supportedIntlRegions)
	return out
}

// IntlRegionCity returns the representative city name for a region (for Ookla &search= fallback).
func IntlRegionCity(region string) string {
	return intlRegionCities[strings.ToLower(strings.TrimSpace(region))]
}

// CuratedIntlEndpoints returns the curated Looking Glass endpoints for the given region.
func CuratedIntlEndpoints(region string) []IntlEndpoint {
	norm := strings.ToLower(strings.TrimSpace(region))
	var out []IntlEndpoint
	for _, ep := range curatedIntlEndpoints {
		if ep.Region == norm {
			out = append(out, ep)
		}
	}
	return out
}

// SelectHealthyEndpoint concurrently probes all curated endpoints in a region using
// GET + Range: bytes=0-0 (never HEAD, as Hetzner rejects HEAD) and returns the fastest
// healthy endpoint and its measured RTT.
func SelectHealthyEndpoint(ctx context.Context, client *http.Client, region string) (*IntlEndpoint, time.Duration, error) {
	endpoints := CuratedIntlEndpoints(region)
	if len(endpoints) == 0 {
		return nil, 0, fmt.Errorf("no curated endpoints for region %q", region)
	}
	return selectHealthyFromEndpoints(ctx, client, endpoints)
}

func selectHealthyFromEndpoints(ctx context.Context, client *http.Client, endpoints []IntlEndpoint) (*IntlEndpoint, time.Duration, error) {
	if len(endpoints) == 0 {
		return nil, 0, fmt.Errorf("no endpoints to probe")
	}
	if client == nil {
		client = http.DefaultClient
	}

	probeCtx, cancel := context.WithTimeout(ctx, intlProbeTimeout)
	defer cancel()

	type probeResult struct {
		ep  IntlEndpoint
		rtt time.Duration
		err error
	}

	results := make(chan probeResult, len(endpoints))
	for _, ep := range endpoints {
		go func(e IntlEndpoint) {
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, e.DownloadURL, nil)
			if err != nil {
				results <- probeResult{ep: e, err: err}
				return
			}
			req.Header.Set("Range", "bytes=0-0")
			applyBrowserHeaders(req, &CustomProvider{})

			start := time.Now()
			resp, err := client.Do(req)
			rtt := time.Since(start)
			if err != nil {
				results <- probeResult{ep: e, err: err}
				return
			}
			// Read at most 1 byte and close immediately in case a server ignores Range and returns 200.
			_, _ = io.CopyN(io.Discard, resp.Body, 1)
			resp.Body.Close()

			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
				results <- probeResult{ep: e, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
				return
			}
			results <- probeResult{ep: e, rtt: rtt}
		}(ep)
	}

	var best *IntlEndpoint
	var bestRTT time.Duration
	var errs []string

	for i := 0; i < len(endpoints); i++ {
		select {
		case res := <-results:
			if res.err == nil {
				if best == nil || res.rtt < bestRTT {
					epCopy := res.ep
					best = &epCopy
					bestRTT = res.rtt
				}
			} else {
				errs = append(errs, fmt.Sprintf("%s: %v", res.ep.ID, res.err))
			}
		case <-probeCtx.Done():
			if best != nil {
				return best, bestRTT, nil
			}
			return nil, 0, fmt.Errorf("endpoint health check timed out: %w", probeCtx.Err())
		}
	}

	if best == nil {
		return nil, 0, fmt.Errorf("all endpoints failed (%s)", strings.Join(errs, "; "))
	}
	return best, bestRTT, nil
}

// NewIntlProvider selects the fastest healthy Looking Glass endpoint in the region
// and wraps it in a named CustomProvider. If all Looking Glass endpoints fail,
// it automatically falls back to OoklaProvider with &search=<region city>.
func NewIntlProvider(ctx context.Context, client *http.Client, region string) (Provider, *IntlEndpoint, error) {
	norm := strings.ToLower(strings.TrimSpace(region))
	city := IntlRegionCity(norm)
	endpoints := CuratedIntlEndpoints(norm)
	if len(endpoints) == 0 && city == "" {
		return nil, nil, fmt.Errorf("unknown international region %q", region)
	}

	if len(endpoints) > 0 {
		ep, _, err := selectHealthyFromEndpoints(ctx, client, endpoints)
		if err == nil && ep != nil {
			name := fmt.Sprintf("%s (%s, %s)", ep.Provider, ep.City, ep.Region)
			cp, cpErr := NewNamedCustomProvider(name, ep.DownloadURL, ep.UploadURL)
			if cpErr == nil {
				return cp, ep, nil
			}
		}
	}

	ookla := NewOoklaProvider(OoklaOptions{Search: city})
	return ookla, nil, nil
}

// AutoSelectIntlRegions picks 2 cross-continent regions based on the Stage 1 local country code.
func AutoSelectIntlRegions(localCC string) []string {
	cc := strings.ToUpper(strings.TrimSpace(localCC))
	switch cc {
	case "JP", "SG", "HK", "CN", "TW", "KR", "MY", "TH", "VN", "PH", "ID":
		return []string{RegionUSWest, RegionEU}
	case "US", "CA", "MX":
		return []string{RegionAPJP, RegionEU}
	case "DE", "GB", "UK", "FR", "NL", "FI", "SE", "NO", "CH", "AT", "IT", "ES", "PL", "IE", "BE", "CZ", "DK":
		return []string{RegionUSEast, RegionAPSG}
	case "AU", "NZ":
		return []string{RegionUSWest, RegionAPSG}
	default:
		return []string{RegionUSWest, RegionAPJP}
	}
}
