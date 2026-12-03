package sub

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/endpoint"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"
)

// ValidateListenAddress checks whether listen is a valid subscription bind address.
// Empty string (defaults to 127.0.0.1), "localhost", or any valid IPv4/IPv6 address
// (including loopback, private, CGNAT, wildcard 0.0.0.0 / ::, or public IP) is accepted.
func ValidateListenAddress(listen string) error {
	listen = strings.TrimSpace(listen)
	if listen == "" || strings.EqualFold(listen, "localhost") {
		return nil
	}
	if net.ParseIP(listen) == nil {
		return fmt.Errorf("subscription listener address must be a valid IP address or localhost: %s", listen)
	}
	return nil
}

// IsLoopbackListenAddress reports whether listen targets a loopback address.
// An empty string is treated as the default loopback address (127.0.0.1).
func IsLoopbackListenAddress(listen string) bool {
	listen = strings.TrimSpace(listen)
	if listen == "" || strings.EqualFold(listen, "localhost") {
		return true
	}
	ip := net.ParseIP(listen)
	return ip != nil && ip.IsLoopback()
}

func StartSubServer(instance config.SubscriptionServiceConfig) error {
	if instance.Port <= 0 || instance.Port > 65535 {
		return fmt.Errorf("subscription listener port must be between 1 and 65535")
	}
	listen := strings.TrimSpace(instance.Listen)
	if listen == "" {
		listen = "127.0.0.1"
	}
	if err := ValidateListenAddress(listen); err != nil {
		return err
	}
	if !IsLoopbackListenAddress(listen) {
		fmt.Printf("⚠️  Subscription server is binding to non-loopback address %s over plaintext HTTP. Restrict access with a firewall/tunnel or place it behind an HTTPS reverse proxy.\n", listen)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", httpUnifiedSubHandler(instance.AdminSub))

	addr := net.JoinHostPort(listen, strconv.Itoa(instance.Port))
	fmt.Printf("🔓 Subscription server listening on http://%s\n", addr)
	return http.ListenAndServe(addr, mux)
}

func constantTimeEquals(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func httpUnifiedSubHandler(admin config.AdminSubConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.Trim(r.URL.Path, "/")
		if token == "" {
			http.NotFound(w, r)
			return
		}

		cfg, err := config.LoadConfig()
		if err != nil {
			http.Error(w, "Failed to load config", http.StatusInternalServerError)
			return
		}

		// 1. Match Admin Token using freshly loaded AdminSub configuration
		effectiveAdmin := cfg.AdminSub
		if effectiveAdmin.Token == "" {
			effectiveAdmin = admin
		}
		if effectiveAdmin.Token != "" && constantTimeEquals(effectiveAdmin.Token, token) {
			handleAdminSubRequest(w, cfg, effectiveAdmin)
			return
		}

		// 2. Match Guest UUID (or SubToken)
		for i := range cfg.Guests {
			g := &cfg.Guests[i]
			if (g.UUID != "" && constantTimeEquals(g.UUID, token)) || (g.SubToken != "" && constantTimeEquals(g.SubToken, token)) {
				handleGuestSubRequest(w, cfg, g)
				return
			}
		}

		// 3. Match legacy custom subscriptions
		for _, s := range cfg.Subscriptions {
			if s.Token != "" && constantTimeEquals(s.Token, token) {
				handleLegacySubscriptionRequest(w, cfg, s)
				return
			}
		}

		// 4. Not found
		http.NotFound(w, r)
	}
}

func handleAdminSubRequest(w http.ResponseWriter, cfg *config.UserConfig, admin config.AdminSubConfig) {
	var targets []xray.TargetNode
	epSpec := admin.Endpoint
	if epSpec == "" {
		if admin.AddressNode != "" {
			epSpec = admin.AddressNode
		} else {
			epSpec = "default"
		}
	}
	if resolvedTargets, err := endpoint.ResolveTargets(cfg, epSpec, "admin", true); err == nil && len(resolvedTargets) > 0 {
		for _, rt := range resolvedTargets {
			targets = append(targets, xray.TargetNode{
				Address: rt.Address,
				Alias:   rt.Alias,
			})
		}
	} else {
		if err != nil {
			log.Printf("⚠️ Admin sub: failed to resolve endpoint targets %q: %v; falling back to node address", epSpec, err)
		}
		addr := ResolveNodeAddress(cfg, admin.AddressNode)
		targets = append(targets, xray.TargetNode{Address: addr})
	}

	links := generateSubscriptionLinksWithTargets(cfg, admin.TargetType, admin.TargetAlias, targets)
	if len(links) == 0 {
		http.Error(w, "No links generated for this subscription", http.StatusInternalServerError)
		return
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(encoded))
}

func handleGuestSubRequest(w http.ResponseWriter, cfg *config.UserConfig, guest *config.GuestConfig) {
	now := time.Now()

	// If guest is disabled by admin, ONLY output the memorial node
	if !guest.Enabled {
		memorialNode := GenerateMemorialShadowsocksNodeWithRemark(*guest, fmt.Sprintf("%s is disabled", guest.Alias))
		encoded := base64.StdEncoding.EncodeToString([]byte(memorialNode))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(encoded))
		return
	}

	// Guest is enabled: output regular proxy nodes
	var targets []xray.TargetNode
	epSpec := strings.TrimSpace(guest.Endpoint)
	if epSpec == "" {
		epSpec = "default"
	}
	if resolvedTargets, err := endpoint.ResolveTargets(cfg, epSpec, "guest:"+guest.Alias, true); err == nil && len(resolvedTargets) > 0 {
		for _, rt := range resolvedTargets {
			targets = append(targets, xray.TargetNode{
				Address: rt.Address,
				Alias:   rt.Alias,
			})
		}
	} else {
		if err != nil {
			log.Printf("⚠️ Guest %s sub: failed to resolve endpoint targets %q: %v; falling back to node address", guest.Alias, epSpec, err)
		}
		addr := ResolveNodeAddress(cfg)
		targets = append(targets, xray.TargetNode{Address: addr})
	}
	links := xray.GenerateGuestLinksWithTargets(cfg, targets, guest.UUID, guest.Alias)
	if len(links) == 0 {
		http.Error(w, "No links generated for this guest", http.StatusInternalServerError)
		return
	}

	notifyMode := guest.NormalizedNotifyMode()
	if notifyMode == config.GuestNotifyHeader || notifyMode == config.GuestNotifyAll {
		totalBytes := guest.EffectiveLimitBytes()
		if totalBytes < 0 {
			totalBytes = 0
		}
		expire := guest.NextResetTimestamp(now)
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", guest.UsedBytes, totalBytes, expire))
		w.Header().Set("Profile-Update-Interval", "12")
		w.Header().Set("Profile-Title", fmt.Sprintf("Guest-%s", guest.Alias))
	}

	if notifyMode == config.GuestNotifyRemark || notifyMode == config.GuestNotifyAll {
		memorialNode := GenerateMemorialShadowsocksNode(*guest, now)
		links = append([]string{memorialNode}, links...)
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(encoded))
}

func handleLegacySubscriptionRequest(w http.ResponseWriter, cfg *config.UserConfig, sub config.Subscription) {
	addr := ResolveNodeAddress(cfg, sub.Address)
	links := generateSubscriptionLinks(cfg, sub.TargetType, sub.TargetAlias, addr)
	if len(links) == 0 {
		http.Error(w, "No links generated for this subscription", http.StatusInternalServerError)
		return
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(encoded))
}

func generateSubscriptionLinks(cfg *config.UserConfig, targetType string, targetAlias string, addr string) []string {
	var targets []xray.TargetNode
	for _, a := range strings.Split(addr, ",") {
		if a = strings.TrimSpace(a); a != "" {
			targets = append(targets, xray.TargetNode{Address: a})
		}
	}
	return generateSubscriptionLinksWithTargets(cfg, targetType, targetAlias, targets)
}

func generateSubscriptionLinksWithTargets(cfg *config.UserConfig, targetType string, targetAlias string, targets []xray.TargetNode) []string {
	switch targetType {
	case "direct":
		return xray.GenerateLinksWithTargets(cfg, targets)
	case "outbound":
		var targetOutbound *config.CustomOutbound
		for _, o := range cfg.CustomOutbounds {
			if o.Alias == targetAlias {
				targetOutbound = &o
				break
			}
		}
		if targetOutbound != nil {
			return xray.GenerateRelayLinksWithTargets(cfg, targets, *targetOutbound)
		}
	case "guest":
		var targetGuest *config.GuestConfig
		for _, g := range cfg.Guests {
			if strings.EqualFold(g.Alias, targetAlias) {
				targetGuest = &g
				break
			}
		}
		if targetGuest != nil {
			return xray.GenerateGuestLinksWithTargets(cfg, targets, targetGuest.UUID, targetGuest.Alias)
		}
	}
	return nil
}

func ResolveNodeAddress(cfg *config.UserConfig, override ...string) string {
	if len(override) > 0 && strings.TrimSpace(override[0]) != "" {
		return strings.TrimSpace(override[0])
	}
	if cfg != nil {
		if addr := strings.TrimSpace(cfg.AddressNode); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(cfg.AdminSub.AddressNode); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(cfg.AdminSub.Address); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(cfg.GuestSubAddress); addr != "" {
			return addr
		}
		if resolved, err := endpoint.Resolve(cfg, "default"); err == nil && len(resolved) > 0 {
			return strings.Join(resolved, ",")
		}
	}
	return utils.GetSmartIP(false)
}

func ResolveSubAddress(cfg *config.UserConfig, override ...string) string {
	return ResolveSubAddressWithDefaultIP(cfg, "", override...)
}

// ResolveSubAddressWithDefaultIP resolves the advertised host/URL for subscription entrypoints.
// When explicit GateURL/AddressSub overrides are unset, it falls back to the "default" endpoint
// (taking the first address for multi-target static endpoints, and skipping dynamic-v6 endpoints
// whose addresses rotate and retire). If defaultIP is provided, it avoids blocking IPv4 detection.
func ResolveSubAddressWithDefaultIP(cfg *config.UserConfig, defaultIP string, override ...string) string {
	if len(override) > 0 && strings.TrimSpace(override[0]) != "" {
		return strings.TrimSpace(override[0])
	}
	if cfg != nil {
		if addr := strings.TrimSpace(cfg.GateURL); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(cfg.AddressSub); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(cfg.AdminSub.AddressSub); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(cfg.AdminSub.Address); addr != "" {
			return addr
		}
		if addr := strings.TrimSpace(cfg.GuestSubAddress); addr != "" {
			return addr
		}
		if ep, ok := cfg.Endpoints["default"]; ok && ep.Type != config.EndpointTypeDynamicV6 {
			if defaultIP != "" && ep.Type == config.EndpointTypeAuto && !strings.EqualFold(ep.Family, "v6") {
				return defaultIP
			}
			if targets, err := endpoint.ResolveTargetsWithDefaultIP(cfg, "default", "", false, defaultIP); err == nil && len(targets) > 0 {
				if addr := strings.TrimSpace(targets[0].Address); addr != "" {
					return addr
				}
			}
		}
	}
	if strings.TrimSpace(defaultIP) != "" {
		return strings.TrimSpace(defaultIP)
	}
	return utils.GetSmartIP(false)
}

func FormatSubURL(hostOrURL string, port int, tokenOrUUID string, optionalCfg ...*config.UserConfig) string {
	raw := strings.TrimSpace(hostOrURL)
	if raw == "" {
		raw = utils.GetSmartIP(false)
	}
	// Level 1: Explicit declaration priority (100% respect user scheme)
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		u, err := url.Parse(raw)
		if err == nil {
			u.Path = path.Join(u.Path, tokenOrUUID)
			return u.String()
		}
	}

	host := raw
	effPort := port
	if h, pStr, err := net.SplitHostPort(raw); err == nil {
		host = h
		if p, err := strconv.Atoi(pStr); err == nil {
			effPort = p
		}
	}

	scheme := "http"

	var hostPart string
	if effPort > 0 && !((scheme == "https" && effPort == 443) || (scheme == "http" && effPort == 80)) {
		hostPart = net.JoinHostPort(host, strconv.Itoa(effPort))
	} else {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			hostPart = "[" + host + "]"
		} else {
			hostPart = host
		}
	}
	return fmt.Sprintf("%s://%s/%s", scheme, hostPart, tokenOrUUID)
}

func ValidatePrivateBindAddress(bind string) error {
	bind = strings.TrimSpace(bind)
	switch bind {
	case "", "localhost":
		return nil
	}
	ip := net.ParseIP(bind)
	if ip == nil {
		return fmt.Errorf("guest subscription bind address must be an IP or localhost: %s", bind)
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return nil
	}
	return errors.New("guest subscription bind address must be loopback or private")
}

const (
	MemorialSSCipher   = "aes-256-gcm"
	MemorialSSPassword = "jun-04-1989"
	MemorialSSAddress  = "127.0.0.1:1"
)

func GenerateMemorialShadowsocksNodeWithRemark(guest config.GuestConfig, remark string) string {
	auth := base64.StdEncoding.EncodeToString([]byte(MemorialSSCipher + ":" + MemorialSSPassword))
	return fmt.Sprintf("ss://%s@%s#%s", auth, MemorialSSAddress, url.PathEscape(remark))
}

func GenerateMemorialShadowsocksNode(guest config.GuestConfig, now time.Time) string {
	remark := formatGuestSubRemark(guest, now)
	return GenerateMemorialShadowsocksNodeWithRemark(guest, remark)
}

func formatGuestSubRemark(guest config.GuestConfig, now time.Time) string {
	if !guest.Enabled {
		return fmt.Sprintf("%s is disabled", guest.Alias)
	}
	days := guest.DaysUntilReset(now)
	limitBytes := guest.EffectiveLimitBytes()
	usedStr := config.FormatByteSize(guest.UsedBytes)
	limitStr := config.FormatByteSize(limitBytes)
	if limitBytes > 0 && guest.UsedBytes >= limitBytes {
		return fmt.Sprintf("EXPIRED: Quota Exceeded (%s / %s) | Reset in %dd", usedStr, limitStr, days)
	}
	return fmt.Sprintf("TRAFFIC: %s / %s | RESET: %dd", usedStr, limitStr, days)
}

func FormatGuestSubRemarkForDisplay(guest config.GuestConfig, now time.Time) string {
	return formatGuestSubRemark(guest, now)
}

func daysUntilReset(resetDay int, now time.Time) int {
	g := config.GuestConfig{ResetDay: resetDay}
	return g.DaysUntilReset(now)
}

func clampResetDay(resetDay int, year int, month time.Month, location *time.Location) int {
	return config.ClampResetDay(resetDay, year, month, location)
}
