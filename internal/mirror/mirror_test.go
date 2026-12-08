package mirror

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestIsBlockedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.1.2.3",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"255.255.255.255",
		"224.0.0.1",
		"::1",
		"::",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !isBlockedAddr(addr) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"151.101.1.69",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if isBlockedAddr(addr) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestParseTargetURL(t *testing.T) {
	tests := []struct {
		name     string
		rest     string
		rawQuery string
		want     string
		wantErr  bool
	}{
		{
			name: "standard https",
			rest: "https://deb.debian.org/debian/dists/bookworm/Release",
			want: "https://deb.debian.org/debian/dists/bookworm/Release",
		},
		{
			name: "collapsed single slash",
			rest: "https:/deb.debian.org/debian/dists/bookworm/Release",
			want: "https://deb.debian.org/debian/dists/bookworm/Release",
		},
		{
			name:     "preserve query string",
			rest:     "http://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/APKINDEX.tar.gz",
			rawQuery: "v=1&arch=x86_64",
			want:     "http://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/APKINDEX.tar.gz?v=1&arch=x86_64",
		},
		{
			name:    "reject ftp",
			rest:    "ftp://example.com/file",
			wantErr: true,
		},
		{
			name:    "reject credentials",
			rest:    "https://user:pass@example.com/file",
			wantErr: true,
		},
		{
			name:    "reject empty",
			rest:    "",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseTargetURL(tc.rest, tc.rawQuery)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("got %q, want %q", got.String(), tc.want)
			}
		})
	}
}

func TestMatchAndServeFallthroughOnWrongToken(t *testing.T) {
	h := newTestHandler(Config{Enabled: true, Token: "SecretToken123456789012"}, true)
	req := httptest.NewRequest(http.MethodGet, "/wrong/https://example.com/", nil)
	rec := httptest.NewRecorder()

	if matched := h.MatchAndServe(rec, req); matched {
		t.Fatalf("expected non-matching token to fall through")
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("expected empty body on fallthrough")
	}
}

func TestMatchAndServeStreamingRedirectHeadersAndCookieIsolation(t *testing.T) {
	var upstreamCookie, upstreamAuth, upstreamRange string

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/final?ok=1", http.StatusFound)
		case "/final":
			upstreamCookie = r.Header.Get("Cookie")
			upstreamAuth = r.Header.Get("Authorization")
			upstreamRange = r.Header.Get("Range")
			w.Header().Set("Set-Cookie", "evil=1; Path=/")
			w.Header().Set("ETag", `"abc123"`)
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte("raw-package-payload-" + r.URL.RawQuery))
			_ = gz.Close()
		default:
			http.NotFound(w, r)
		}
	}))
	defer targetSrv.Close()

	const token = "AbCdEfGhIjKlMnOpQrStUvWx"
	h := newTestHandler(Config{Enabled: true, Token: token}, true)

	req := httptest.NewRequest(http.MethodGet, "/"+token+"/"+targetSrv.URL+"/redirect", nil)
	req.RequestURI = "/" + token + "/" + targetSrv.URL + "/redirect"
	req.Header.Set("Cookie", "skin_session=secret")
	req.Header.Set("Authorization", "Bearer topsecret")
	req.Header.Set("Range", "bytes=0-100")

	rec := httptest.NewRecorder()
	if !h.MatchAndServe(rec, req) {
		t.Fatalf("expected token to match")
	}

	res := rec.Result()
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	if upstreamCookie != "" {
		t.Errorf("upstream leaked Cookie: %q", upstreamCookie)
	}
	if upstreamAuth != "" {
		t.Errorf("upstream leaked Authorization: %q", upstreamAuth)
	}
	if upstreamRange != "bytes=0-100" {
		t.Errorf("Range header not preserved: %q", upstreamRange)
	}
	if res.Header.Get("Set-Cookie") != "" {
		t.Errorf("upstream Set-Cookie leaked to client: %q", res.Header.Get("Set-Cookie"))
	}
	if res.Header.Get("ETag") != `"abc123"` {
		t.Errorf("ETag not preserved: %q", res.Header.Get("ETag"))
	}
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("Content-Encoding not preserved: %q", res.Header.Get("Content-Encoding"))
	}

	// Verify body was NOT transparently decompressed by Go http.Transport.
	gzr, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatalf("expected raw gzip stream, got error: %v", err)
	}
	defer gzr.Close()
	raw, err := io.ReadAll(gzr)
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	if string(raw) != "raw-package-payload-ok=1" {
		t.Fatalf("payload = %q, want %q", string(raw), "raw-package-payload-ok=1")
	}
}

func TestMatchAndServeRejectsPostAndSSRF(t *testing.T) {
	const token = "AbCdEfGhIjKlMnOpQrStUvWx"
	h := NewHandler(Config{Enabled: true, Token: token})

	// 1. POST rejected with 405
	reqPost := httptest.NewRequest(http.MethodPost, "/"+token+"/https://example.com/", strings.NewReader("x"))
	reqPost.RequestURI = "/" + token + "/https://example.com/"
	recPost := httptest.NewRecorder()
	if !h.MatchAndServe(recPost, reqPost) {
		t.Fatalf("expected POST to match prefix")
	}
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", recPost.Code)
	}

	// 2. Loopback SSRF blocked with 403
	reqSSRF := httptest.NewRequest(http.MethodGet, "/"+token+"/http://127.0.0.1:8080/secret", nil)
	reqSSRF.RequestURI = "/" + token + "/http://127.0.0.1:8080/secret"
	recSSRF := httptest.NewRecorder()
	if !h.MatchAndServe(recSSRF, reqSSRF) {
		t.Fatalf("expected SSRF request to match prefix")
	}
	if recSSRF.Code != http.StatusForbidden {
		t.Fatalf("SSRF status = %d, want 403", recSSRF.Code)
	}
}
