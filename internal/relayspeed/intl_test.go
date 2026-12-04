package relayspeed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOoklaSearchAndServerID(t *testing.T) {
	var seenSearch atomic.Value
	var mux http.ServeMux

	var srvURL string
	mux.HandleFunc("/api/servers", func(w http.ResponseWriter, r *http.Request) {
		seenSearch.Store(r.URL.Query().Get("search"))
		servers := []ooklaJSONServer{
			{
				ID:              "1001",
				URL:             srvURL + "/speedtest/upload.php",
				Name:            "Los Angeles, CA",
				Country:         "United States",
				CC:              "US",
				Sponsor:         "TestISP-1",
				Host:            "la1.example.com:8080",
				Distance:        12.5,
				HTTPSFunctional: 0,
			},
			{
				ID:              "1002",
				URL:             srvURL + "/speedtest2/upload.php",
				Name:            "Los Angeles, CA",
				Country:         "United States",
				CC:              "US",
				Sponsor:         "TestISP-2",
				Host:            "la2.example.com:8080",
				Distance:        15.0,
				HTTPSFunctional: 0,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(servers)
	})
	mux.HandleFunc("/speedtest/latency.txt", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(25 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/speedtest2/latency.txt", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/speedtest2/upload.php", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/speedtest/upload.php", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/speedtest2/random1000x1000.jpg", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 1024))
	})

	srv := httptest.NewServer(&mux)
	defer srv.Close()
	srvURL = srv.URL

	// 1. Test Search + lowest RTT selection
	p := NewOoklaProvider(OoklaOptions{Search: "Los Angeles"})
	p.apiURL = srv.URL + "/api/servers?engine=js"

	req, err := p.GetDownloadRequest(context.Background(), srv.Client(), 1024)
	if err != nil {
		t.Fatalf("GetDownloadRequest failed: %v", err)
	}
	if req == nil {
		t.Fatal("expected non-nil request")
	}
	if got, _ := seenSearch.Load().(string); got != "Los Angeles" {
		t.Fatalf("expected search query 'Los Angeles', got %q", got)
	}

	info := p.SelectedServer()
	if info == nil {
		t.Fatal("expected SelectedServer() to be non-nil")
	}
	if info.ID != "1002" {
		t.Fatalf("expected lowest-RTT server 1002, got %q", info.ID)
	}
	if info.CC != "US" || info.Sponsor != "TestISP-2" {
		t.Fatalf("unexpected SelectedServer metadata: %+v", info)
	}
	if !strings.Contains(p.DisplayName(), "TestISP-2") {
		t.Fatalf("unexpected DisplayName: %q", p.DisplayName())
	}

	// 2. Test explicit ServerID selection
	pByID := NewOoklaProvider(OoklaOptions{ServerID: "1001"})
	pByID.apiURL = srv.URL + "/api/servers?engine=js"
	if _, err := pByID.GetPingRequest(context.Background(), srv.Client()); err != nil {
		t.Fatalf("GetPingRequest failed: %v", err)
	}
	infoByID := pByID.SelectedServer()
	if infoByID == nil || infoByID.ID != "1001" {
		t.Fatalf("expected ServerID 1001, got %+v", infoByID)
	}

	// 3. Test zero-value backward compatibility
	zero := &OoklaProvider{}
	if zero.ID() != "ookla" || !zero.SupportsUpload() || zero.SelectedServer() != nil {
		t.Fatalf("unexpected zero-value OoklaProvider behavior")
	}
}

func TestCuratedIntlEndpointsAndRegions(t *testing.T) {
	regions := SupportedIntlRegions()
	if len(regions) != 5 {
		t.Fatalf("expected 5 regions, got %v", regions)
	}
	for _, r := range regions {
		if IntlRegionCity(r) == "" {
			t.Fatalf("missing city for region %q", r)
		}
		eps := CuratedIntlEndpoints(r)
		if len(eps) == 0 {
			t.Fatalf("expected curated endpoints for region %q", r)
		}
		for _, ep := range eps {
			if strings.Contains(ep.DownloadURL, "linode.com") ||
				strings.Contains(ep.DownloadURL, "clouvider.net") ||
				strings.Contains(ep.DownloadURL, "ewr-nj-ping.vultr.com") {
				t.Fatalf("curated endpoint %s uses dead URL: %s", ep.ID, ep.DownloadURL)
			}
		}
	}
}

func TestSelectHealthyEndpointRangeAndFailover(t *testing.T) {
	var headSeen atomic.Bool

	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			headSeen.Store(true)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer deadSrv.Close()

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			headSeen.Store(true)
		}
		time.Sleep(40 * time.Millisecond)
		w.Header().Set("Content-Range", "bytes 0-0/1000")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("x"))
	}))
	defer slowSrv.Close()

	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			headSeen.Store(true)
		}
		if r.Method != http.MethodGet || r.Header.Get("Range") != "bytes=0-0" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", "bytes 0-0/1000")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("x"))
	}))
	defer fastSrv.Close()

	eps := []IntlEndpoint{
		{ID: "dead", Region: RegionEU, City: "Dead", Provider: "Dead", DownloadURL: deadSrv.URL + "/100MB.bin"},
		{ID: "slow", Region: RegionEU, City: "Slow", Provider: "Slow", DownloadURL: slowSrv.URL + "/100MB.bin"},
		{ID: "fast", Region: RegionEU, City: "Fast", Provider: "Fast", DownloadURL: fastSrv.URL + "/100MB.bin"},
	}

	best, rtt, err := selectHealthyFromEndpoints(context.Background(), http.DefaultClient, eps)
	if err != nil {
		t.Fatalf("selectHealthyFromEndpoints failed: %v", err)
	}
	if headSeen.Load() {
		t.Fatal("health check must NEVER send HEAD requests (Hetzner rejects HEAD)")
	}
	if best == nil || best.ID != "fast" {
		t.Fatalf("expected fastest healthy endpoint 'fast', got %+v", best)
	}
	if rtt <= 0 {
		t.Fatalf("expected positive RTT, got %v", rtt)
	}

	// All fail case
	_, _, err = selectHealthyFromEndpoints(context.Background(), http.DefaultClient, eps[:1])
	if err == nil {
		t.Fatal("expected error when all endpoints fail")
	}
}

func TestNewIntlProviderOoklaFallback(t *testing.T) {
	// Use a client that fails all connections immediately so LG probe fails and falls back to Ookla.
	failClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("simulated network failure")
		}),
	}

	prov, ep, err := NewIntlProvider(context.Background(), failClient, RegionAPJP)
	if err != nil {
		t.Fatalf("NewIntlProvider failed: %v", err)
	}
	if ep != nil {
		t.Fatalf("expected nil IntlEndpoint on Ookla fallback, got %+v", ep)
	}
	ooklaProv, ok := prov.(*OoklaProvider)
	if !ok {
		t.Fatalf("expected *OoklaProvider fallback, got %T", prov)
	}
	if ooklaProv.opts.Search != "Tokyo" {
		t.Fatalf("expected Ookla Search 'Tokyo', got %q", ooklaProv.opts.Search)
	}

	// Unknown region returns error
	if _, _, err := NewIntlProvider(context.Background(), failClient, "unknown-region"); err == nil {
		t.Fatal("expected error for unknown region")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAutoSelectIntlRegions(t *testing.T) {
	cases := []struct {
		cc   string
		want []string
	}{
		{"JP", []string{RegionUSWest, RegionEU}},
		{"sg", []string{RegionUSWest, RegionEU}},
		{"CN", []string{RegionUSWest, RegionEU}},
		{"US", []string{RegionAPJP, RegionEU}},
		{"CA", []string{RegionAPJP, RegionEU}},
		{"DE", []string{RegionUSEast, RegionAPSG}},
		{"GB", []string{RegionUSEast, RegionAPSG}},
		{"AU", []string{RegionUSWest, RegionAPSG}},
		{"", []string{RegionUSWest, RegionAPJP}},
		{"BR", []string{RegionUSWest, RegionAPJP}},
	}

	for _, tc := range cases {
		got := AutoSelectIntlRegions(tc.cc)
		if len(got) != len(tc.want) || got[0] != tc.want[0] || got[1] != tc.want[1] {
			t.Errorf("AutoSelectIntlRegions(%q) = %v, want %v", tc.cc, got, tc.want)
		}
	}
}

func TestDirectLatencyProberAndRunDirectSpeed(t *testing.T) {
	dc := NewDirectHTTPClient()
	tr, ok := dc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", dc.Transport)
	}
	if tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || !tr.DisableCompression {
		t.Fatalf("expected HTTP/1.1-only transport with DisableCompression, got ForceAttemptHTTP2=%v TLSNextProto=%v DisableCompression=%v",
			tr.ForceAttemptHTTP2, tr.TLSNextProto != nil, tr.DisableCompression)
	}

	payload := bytes.Repeat([]byte("Z"), 512*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-0" {
			time.Sleep(15 * time.Millisecond)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-0/%d", len(payload)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[:1])
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	cp, err := NewNamedCustomProvider("TestHetzner (Ashburn, us-east)", srv.URL+"/100MB.bin", "")
	if err != nil {
		t.Fatalf("NewNamedCustomProvider failed: %v", err)
	}

	prober := NewDirectLatencyProber(srv.Client(), cp)
	defer prober.Close()
	rtt, err := prober.Probe(context.Background(), 2*time.Second)
	if err != nil {
		t.Fatalf("DirectLatencyProber.Probe failed: %v", err)
	}
	if rtt < 10*time.Millisecond {
		t.Fatalf("expected HTTP RTT >= 10ms, got %v", rtt)
	}

	res, err := RunDirectSpeed(context.Background(), cp, "us-east", Options{
		Direction: DirectionDownload,
		SizeBytes: int64(len(payload)),
		FixedSize: true,
		Threads:   2,
	}, nil)
	if err != nil {
		t.Fatalf("RunDirectSpeed failed: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected RunDirectSpeed error: %s", res.Error)
	}
	if res.Alias != "us-east" || res.Provider != "TestHetzner (Ashburn, us-east)" {
		t.Fatalf("unexpected result metadata: alias=%q provider=%q", res.Alias, res.Provider)
	}
	if res.Download == nil || res.Download.BytesTransferred == 0 || res.Download.AvgSpeedBps <= 0 {
		t.Fatalf("expected valid download metrics, got %+v", res.Download)
	}
	if res.Download.IdleLatencyAvg <= 0 {
		t.Fatalf("expected positive IdleLatencyAvg, got %v", res.Download.IdleLatencyAvg)
	}
}
