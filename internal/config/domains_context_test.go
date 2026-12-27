package config

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDetectCloudVendorContext_RacesEndpointsAndCancelsSlowOne(t *testing.T) {
	slowCanceled := make(chan struct{}, 1)
	slowServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			select {
			case slowCanceled <- struct{}{}:
			default:
			}
		case <-time.After(2500 * time.Millisecond):
			_, _ = w.Write([]byte(`{"org":"Google LLC"}`))
		}
	}))
	defer slowServer.Close()

	fastServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"org":"AS16509 Amazon.com, Inc."}`))
	}))
	defer fastServer.Close()

	start := time.Now()
	got := detectCloudVendorWithEndpoints(context.Background(), []string{slowServer.URL, fastServer.URL}, fastServer.Client())
	elapsed := time.Since(start)

	if got != VendorAWS {
		t.Fatalf("detectCloudVendorWithEndpoints = %q, want %q", got, VendorAWS)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("expected fast endpoint race to return in <500ms, took %v", elapsed)
	}
	select {
	case <-slowCanceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected losing slow endpoint request to be canceled")
	}
}

func TestDetectCloudVendorContext_FallbackAndCancellation(t *testing.T) {
	nonCloudServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"org":"AS14061 DigitalOcean, LLC"}`))
	}))
	defer nonCloudServer.Close()

	oracleServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(30 * time.Millisecond)
		_, _ = w.Write([]byte(`{"asn_organization":"Oracle Corporation"}`))
	}))
	defer oracleServer.Close()

	got := detectCloudVendorWithEndpoints(context.Background(), []string{nonCloudServer.URL, oracleServer.URL}, oracleServer.Client())
	if got != VendorOracle {
		t.Fatalf("expected %q when one endpoint is non-cloud and second is oracle, got %q", VendorOracle, got)
	}

	// Pre-canceled context returns empty immediately even with slow server.
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer hanging.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	if got := detectCloudVendorWithEndpoints(ctx, []string{hanging.URL}, hanging.Client()); got != "" {
		t.Fatalf("expected empty vendor for canceled context, got %q", got)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("canceled DetectCloudVendorContext took too long: %v", time.Since(start))
	}
}

func TestBenchmarkDomainsContext_SingleBatch11DomainsAndCancellation(t *testing.T) {
	testHost := "batch.target.local"
	cert, pool := generateTestCert(t, testHost)

	ln, cleanup := startMockServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2"},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer cleanup()

	var maxInFlight atomic.Int32
	var inFlight atomic.Int32
	allEleven := make(chan struct{})
	var closeOnce atomic.Bool

	opts := targetValidatorOptions{
		rootCAs: pool,
		dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 11 && closeOnce.CompareAndSwap(false, true) {
				close(allEleven)
			}
			// Wait briefly for all 11 domains to enter concurrently so single-batch concurrency is proven.
			select {
			case <-allEleven:
			case <-time.After(300 * time.Millisecond):
			case <-ctx.Done():
				inFlight.Add(-1)
				return nil, ctx.Err()
			}
			defer inFlight.Add(-1)
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
		},
	}

	domains := make([]string, 11)
	for i := range domains {
		domains[i] = fmt.Sprintf("%s:443", testHost)
	}
	// NormalizeRealityTarget rejects identical? No, all have testHost matching cert; vary nothing or vary port? Same host works.
	best, rtt, err := benchmarkDomainsContextInternal(context.Background(), domains, 2*time.Second, opts)
	if err != nil {
		t.Fatalf("benchmarkDomainsContextInternal failed: %v", err)
	}
	if best == "" || rtt <= 0 {
		t.Fatalf("unexpected best=%q rtt=%v", best, rtt)
	}
	if maxInFlight.Load() < 11 {
		t.Fatalf("expected >= 11 concurrent workers for 11 domains (single batch), got %d", maxInFlight.Load())
	}

	// Pre-canceled context returns ctx.Err() immediately.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = BenchmarkDomainsContext(canceledCtx, []string{"pkg.go.dev"}, 5*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for pre-canceled ctx, got %v", err)
	}

	// Mid-flight cancellation interrupts blocked dialer immediately.
	midCtx, midCancel := context.WithCancel(context.Background())
	blockingOpts := targetValidatorOptions{
		dialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	go func() {
		time.Sleep(40 * time.Millisecond)
		midCancel()
	}()
	start := time.Now()
	_, _, err = benchmarkDomainsContextInternal(midCtx, []string{"example.com"}, 5*time.Second, blockingOpts)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on mid-flight cancel, got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("mid-flight cancel took too long: %v", time.Since(start))
	}
}
