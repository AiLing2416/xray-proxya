package mirror

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	maxRedirects = 10
)

var (
	errBlockedTarget = errors.New("target address is blocked by SSRF policy")
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix  = netip.MustParsePrefix("198.18.0.0/15")
)

// Config holds runtime settings for the path-authenticated mirror proxy.
type Config struct {
	Enabled bool
	Token   string
}

// Handler serves streaming HTTP/HTTPS GET/HEAD requests behind a secret path prefix.
type Handler struct {
	enabled         bool
	token           string
	client          *http.Client
	allowPrivateIPs bool // tests only
}

// NewHandler builds a mirror proxy handler with SSRF protection and streaming transport.
func NewHandler(cfg Config) *Handler {
	h := &Handler{
		enabled: cfg.Enabled && strings.TrimSpace(cfg.Token) != "",
		token:   strings.TrimSpace(cfg.Token),
	}
	h.client = h.buildHTTPClient()
	return h
}

func newTestHandler(cfg Config, allowPrivateIPs bool) *Handler {
	h := &Handler{
		enabled:         cfg.Enabled && strings.TrimSpace(cfg.Token) != "",
		token:           strings.TrimSpace(cfg.Token),
		allowPrivateIPs: allowPrivateIPs,
	}
	h.client = h.buildHTTPClient()
	return h
}

func (h *Handler) buildHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy:                 nil, // direct outbound only
		DialContext:           h.safeDialContext(dialer),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true, // preserve raw bytes & Content-Length for apt/apk/dnf
	}

	return &http.Client{
		Transport: transport,
		Timeout:   0, // allow streaming large packages without an overall deadline
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("unsupported redirect scheme %q", req.URL.Scheme)
			}
			// Never forward auth/cookies across redirects.
			req.Header.Del("Cookie")
			req.Header.Del("Authorization")
			req.Header.Del("Proxy-Authorization")
			return nil
		},
	}
}

func (h *Handler) safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if h.allowPrivateIPs {
			return dialer.DialContext(ctx, network, addr)
		}

		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
		}

		// If host is already an IP literal, check directly.
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			if isBlockedAddr(parsed) {
				return nil, fmt.Errorf("%w: %s", errBlockedTarget, parsed.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
		}

		// Resolve DNS once and dial the validated IP directly to prevent DNS rebinding.
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}

		var allowed []netip.Addr
		for _, ip := range ips {
			if isBlockedAddr(ip) {
				return nil, fmt.Errorf("%w: %s resolved to %s", errBlockedTarget, host, ip.String())
			}
			allowed = append(allowed, ip.Unmap())
		}

		var lastErr error
		for _, ip := range allowed {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

func isBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() ||
		a.IsPrivate() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a.IsMulticast() ||
		a.IsUnspecified() ||
		a.IsInterfaceLocalMulticast() {
		return true
	}
	if a.Is4() {
		if cgnatPrefix.Contains(a) || benchmarkPrefix.Contains(a) {
			return true
		}
		// Broadcast 255.255.255.255 and 0.0.0.0/8 ("this network").
		b := a.As4()
		if b[0] == 0 || (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) {
			return true
		}
	}
	return false
}

// MatchAndServe checks whether r targets the secret mirror prefix.
// If it does not match, it returns false without writing anything so the caller
// can fall back seamlessly to the decoy web skin.
func (h *Handler) MatchAndServe(w http.ResponseWriter, r *http.Request) bool {
	if h == nil || !h.enabled || h.token == "" || r == nil {
		return false
	}

	rawPath, rawQuery := extractRawPathAndQuery(r)
	rest, matched := matchSecretPrefix(rawPath, h.token)
	if !matched {
		return false
	}

	h.serveTarget(w, r, rest, rawQuery)
	return true
}

func extractRawPathAndQuery(r *http.Request) (string, string) {
	if uri := strings.TrimSpace(r.RequestURI); uri != "" {
		// Handle absolute-form request-target if sent by a client.
		if strings.HasPrefix(uri, "http://") || strings.HasPrefix(uri, "https://") {
			if idx := strings.Index(uri, "://"); idx >= 0 {
				afterScheme := uri[idx+3:]
				if slash := strings.IndexByte(afterScheme, '/'); slash >= 0 {
					uri = afterScheme[slash:]
				} else {
					uri = "/"
				}
			}
		}
		if q := strings.IndexByte(uri, '?'); q >= 0 {
			return uri[:q], uri[q+1:]
		}
		return uri, ""
	}
	if r.URL == nil {
		return "/", ""
	}
	return r.URL.EscapedPath(), r.URL.RawQuery
}

func matchSecretPrefix(rawPath, token string) (string, bool) {
	if !strings.HasPrefix(rawPath, "/") {
		return "", false
	}
	trimmed := rawPath[1:]
	var seg, rest string
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		seg = trimmed[:idx]
		rest = trimmed[idx+1:]
	} else {
		seg = trimmed
		rest = ""
	}
	if len(seg) == 0 || subtle.ConstantTimeCompare([]byte(seg), []byte(token)) != 1 {
		return "", false
	}
	return rest, true
}

func parseTargetURL(rest, rawQuery string) (*url.URL, error) {
	target := strings.TrimSpace(rest)
	if target == "" {
		return nil, errors.New("missing target URL")
	}

	// Tolerate single-slash collapse by intermediaries or browsers (https:/host -> https://host).
	lower := strings.ToLower(target)
	switch {
	case strings.HasPrefix(lower, "https://"):
		// already canonical
	case strings.HasPrefix(lower, "http://"):
		// already canonical
	case strings.HasPrefix(lower, "https:/"):
		target = "https://" + target[len("https:/"):]
	case strings.HasPrefix(lower, "http:/"):
		target = "http://" + target[len("http:/"):]
	default:
		return nil, errors.New("target URL must start with http:// or https://")
	}

	if rawQuery != "" {
		if strings.Contains(target, "?") {
			target += "&" + rawQuery
		} else {
			target += "?" + rawQuery
		}
	}

	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported target scheme %q", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("target URL is missing host")
	}
	if u.User != nil {
		return nil, errors.New("credentials in target URL are not permitted")
	}
	return u, nil
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

var strippedRequestHeaders = map[string]struct{}{
	"Host":              {},
	"Cookie":            {},
	"Authorization":     {},
	"Referer":           {},
	"Origin":            {},
	"X-Forwarded-For":   {},
	"X-Forwarded-Host":  {},
	"X-Forwarded-Proto": {},
	"Forwarded":         {},
}

func connectionTokens(h http.Header) map[string]struct{} {
	var tokens map[string]struct{}
	for _, val := range h.Values("Connection") {
		for _, part := range strings.Split(val, ",") {
			name := http.CanonicalHeaderKey(strings.TrimSpace(part))
			if name == "" {
				continue
			}
			if tokens == nil {
				tokens = make(map[string]struct{})
			}
			tokens[name] = struct{}{}
		}
	}
	return tokens
}

func (h *Handler) serveTarget(w http.ResponseWriter, r *http.Request, rest, rawQuery string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	targetURL, err := parseTargetURL(rest, rawQuery)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), nil)
	if err != nil {
		http.Error(w, "Invalid upstream request", http.StatusBadRequest)
		return
	}

	reqConnTokens := connectionTokens(r.Header)
	for k, vals := range r.Header {
		ck := http.CanonicalHeaderKey(k)
		if _, skip := hopByHopHeaders[ck]; skip {
			continue
		}
		if _, skip := strippedRequestHeaders[ck]; skip {
			continue
		}
		if _, skip := reqConnTokens[ck]; skip {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(ck, v)
		}
	}

	resp, err := h.client.Do(upReq)
	if err != nil {
		if errors.Is(err, errBlockedTarget) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(err, context.Canceled) {
			return
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respConnTokens := connectionTokens(resp.Header)
	dst := w.Header()
	for k, vals := range resp.Header {
		ck := http.CanonicalHeaderKey(k)
		if _, skip := hopByHopHeaders[ck]; skip {
			continue
		}
		if _, skip := respConnTokens[ck]; skip {
			continue
		}
		// Never let upstream Set-Cookie pollute the decoy skin origin.
		if ck == "Set-Cookie" {
			continue
		}
		for _, v := range vals {
			dst.Add(ck, v)
		}
	}

	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, resp.Body)
}
