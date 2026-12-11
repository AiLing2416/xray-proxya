package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"xray-proxya/internal/config"
	"xray-proxya/internal/ui"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"

	"github.com/spf13/cobra"
)

var (
	proxyListJSON bool
	proxyListAll  bool

	proxySocksPort int
	proxyHttpPort  int
	proxyListenIP  string

	proxySetSocksPort int
	proxySetHttpPort  int
	proxySetListenIP  string

	proxyUnsetSocks bool
	proxyUnsetHttp  bool

	proxyRunSocksPort int
	proxyRunHttpPort  int
	proxyRunListenIP  string
)

var proxyCmd = &cobra.Command{
	Use:     "proxy",
	Aliases: []string{"proxies", "localproxy"},
	Short:   "Manage and run local SOCKS/HTTP proxy listeners",
	Long:    "Manage and run local SOCKS5 and HTTP proxy listeners for relays. Each protocol can be enabled independently for persistent STAGING configuration or temporary foreground execution.",
	Example: `  # List all local proxy listeners
  xray-proxya proxy list

  # Configure SOCKS-only local proxy in STAGING
  xray-proxya proxy set node-us -p 10808 -l 127.0.0.1
  xray-proxya apply

  # Configure HTTP-only local proxy in STAGING
  xray-proxya proxy set node-us --http-port 10809
  xray-proxya apply

  # Test connectivity of configured local proxy
  xray-proxya proxy test node-us

  # Run temporary standalone proxy in foreground
  xray-proxya proxy run node-us -p 20808 -l 0.0.0.0`,
}

type ProxyListItemJSON struct {
	Alias          string `json:"alias"`
	State          string `json:"state"`     // ON, DISABLED, OFF, PENDING
	Protocols      string `json:"protocols"` // BOTH, SOCKS, HTTP, OFF
	SocksPort      int    `json:"socks_port"`
	HttpPort       int    `json:"http_port"`
	ListenIP       string `json:"listen_ip"`
	RemoteEndpoint string `json:"remote_endpoint"`
	Applied        bool   `json:"applied"`
}

func isProxyApplied(stagingCO config.CustomOutbound, activeCfg *config.UserConfig) bool {
	if !config.StagingExists() {
		return true
	}
	if activeCfg == nil {
		return false
	}
	var activeCO *config.CustomOutbound
	for i := range activeCfg.CustomOutbounds {
		if activeCfg.CustomOutbounds[i].Alias == stagingCO.Alias {
			activeCO = &activeCfg.CustomOutbounds[i]
			break
		}
	}
	if !stagingCO.HasLocalProxy() {
		if activeCO != nil && activeCO.HasLocalProxy() {
			return false
		}
		return true
	}
	if activeCO == nil || !activeCO.HasLocalProxy() {
		return false
	}
	if activeCO.InternalProxyPort != stagingCO.InternalProxyPort {
		return false
	}
	if activeCO.InternalHttpPort != stagingCO.InternalHttpPort {
		return false
	}
	if activeCO.EffectiveListenAddr() != stagingCO.EffectiveListenAddr() {
		return false
	}
	if activeCO.Enabled != stagingCO.Enabled {
		return false
	}
	return true
}

func formatProxyPort(port int, colorEnabled bool) string {
	if port > 0 {
		return strconv.Itoa(port)
	}
	return ui.Gray("-", colorEnabled)
}

func formatProxyProtocolStatus(status string, colorEnabled bool) string {
	if status == "OFF" {
		return ui.Gray(status, colorEnabled)
	}
	return ui.Cyan(status, colorEnabled)
}

func formatInternalProxySummary(co config.CustomOutbound) string {
	var parts []string
	if co.HasSocksProxy() {
		parts = append(parts, fmt.Sprintf("socks:%d", co.InternalProxyPort))
	}
	if co.HasHttpProxy() {
		parts = append(parts, fmt.Sprintf("http:%d", co.InternalHttpPort))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func runProxyList(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}

	var activeCfg *config.UserConfig
	if config.StagingExists() {
		activeCfg, _ = config.LoadConfigEx(false)
	} else {
		activeCfg = cfg
	}

	if proxyListJSON {
		items := make([]ProxyListItemJSON, 0)
		for _, co := range cfg.CustomOutbounds {
			if !proxyListAll && !co.HasLocalProxy() {
				continue
			}
			applied := isProxyApplied(co, activeCfg)
			state := "OFF"
			protocols := co.ProxyProtocolStatus()
			socksPort := 0
			httpPort := 0
			listenIP := "-"

			if co.HasLocalProxy() {
				if !applied {
					state = "PENDING"
				} else if co.Enabled {
					state = "ON"
				} else {
					state = "DISABLED"
				}
				socksPort = co.InternalProxyPort
				httpPort = co.InternalHttpPort
				listenIP = co.EffectiveListenAddr()
			} else if !applied {
				state = "PENDING"
			}

			items = append(items, ProxyListItemJSON{
				Alias:          co.Alias,
				State:          state,
				Protocols:      protocols,
				SocksPort:      socksPort,
				HttpPort:       httpPort,
				ListenIP:       listenIP,
				RemoteEndpoint: outboundRemoteSummary(co),
				Applied:        applied,
			})
		}
		data, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return fmt.Errorf("Failed to serialize proxy list JSON: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	configuredCount := 0
	for _, co := range cfg.CustomOutbounds {
		if co.HasLocalProxy() {
			configuredCount++
		}
	}

	if len(cfg.CustomOutbounds) == 0 || (!proxyListAll && configuredCount == 0) {
		fmt.Println(ui.Notice("No local proxy listeners configured. Use 'xray-proxya proxy set <alias> -p <port>' or '--http-port <port>' to configure one."))
		return nil
	}

	colorEnabled := ui.IsColorEnabled()
	hasPending := false
	t := ui.NewTable("ALIAS", "STATE", "PROTOCOLS", "SOCKS PORT", "HTTP PORT", "LISTEN IP", "REMOTE ENDPOINT")
	t.SetAlignment(1, ui.AlignCenter)
	t.SetAlignment(2, ui.AlignCenter)
	t.SetAlignment(3, ui.AlignRight)
	t.SetAlignment(4, ui.AlignRight)

	for _, co := range cfg.CustomOutbounds {
		if !proxyListAll && !co.HasLocalProxy() {
			continue
		}

		state := ui.Gray("OFF", colorEnabled)
		protocolsStr := formatProxyProtocolStatus(co.ProxyProtocolStatus(), colorEnabled)
		socksPortStr := ui.Gray("-", colorEnabled)
		httpPortStr := ui.Gray("-", colorEnabled)
		listenIP := ui.Gray("-", colorEnabled)

		applied := isProxyApplied(co, activeCfg)
		if !applied {
			hasPending = true
		}

		if co.HasLocalProxy() {
			if !applied {
				state = ui.Yellow("PENDING", colorEnabled)
			} else if co.Enabled {
				state = ui.Green("ON", colorEnabled)
			} else {
				state = ui.Gray("DISABLED", colorEnabled)
			}
			socksPortStr = formatProxyPort(co.InternalProxyPort, colorEnabled)
			httpPortStr = formatProxyPort(co.InternalHttpPort, colorEnabled)
			listenIP = co.EffectiveListenAddr()
		} else if !applied {
			state = ui.Yellow("PENDING", colorEnabled)
		}

		t.AddRow(
			co.Alias,
			state,
			protocolsStr,
			socksPortStr,
			httpPortStr,
			listenIP,
			outboundRemoteSummary(co),
		)
	}

	fmt.Println()
	fmt.Print(t.Render())
	if hasPending {
		fmt.Printf("\n%s\n", ui.Warning("Pending changes in STAGING. Run 'xray-proxya apply' to commit."))
	} else {
		fmt.Println()
	}
	return nil
}

var proxyListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List all configured local SOCKS/HTTP proxies",
	Args:    cobra.NoArgs,
	RunE:    runProxyList,
}

func runProxySet(cmd *cobra.Command, args []string) error {
	alias := args[0]

	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}

	out := cmd.OutOrStdout()
	colorEnabled := ui.IsColorEnabled()

	for i, co := range cfg.CustomOutbounds {
		if co.Alias != alias {
			continue
		}

		socksSpecified := cmd.Flags().Changed("port") || cmd.Flags().Changed("socks-port")
		socksPort := proxySetSocksPort
		if !socksSpecified && proxySocksPort != 0 {
			socksPort = proxySocksPort
			socksSpecified = true
		}

		httpSpecified := cmd.Flags().Changed("http-port")
		httpPort := proxySetHttpPort
		if !httpSpecified && proxyHttpPort != 0 {
			httpPort = proxyHttpPort
			httpSpecified = true
		}

		listenSpecified := cmd.Flags().Changed("listen")
		listenIP := proxySetListenIP
		if !listenSpecified && proxyListenIP != "" && proxyListenIP != "127.0.0.1" {
			listenIP = proxyListenIP
			listenSpecified = true
		}

		// Require at least one protocol port unless updating --listen on an already-configured proxy.
		if !socksSpecified && !httpSpecified {
			if !listenSpecified || !co.HasLocalProxy() {
				return fmt.Errorf("Specify at least one protocol port: -p/--socks-port and/or --http-port (e.g. 'xray-proxya proxy set %s -p 10808' or '--http-port 10809').", alias)
			}
		}

		// 1. Determine listen address
		if listenSpecified {
			if ip := net.ParseIP(listenIP); ip == nil {
				return fmt.Errorf("Invalid listen IP address: %s", listenIP)
			}
		} else {
			listenIP = co.EffectiveListenAddr()
		}

		// 2. Determine SOCKS port (never auto-allocate if not requested)
		if socksSpecified {
			if socksPort < 1 || socksPort > 65535 {
				return fmt.Errorf("Invalid SOCKS port: %d (must be between 1 and 65535)", socksPort)
			}
		} else {
			socksPort = co.InternalProxyPort
		}

		// 3. Determine HTTP port (never derive socks+1 or auto-allocate if not requested)
		if httpSpecified {
			if httpPort < 1 || httpPort > 65535 {
				return fmt.Errorf("Invalid HTTP port: %d (must be between 1 and 65535)", httpPort)
			}
		} else {
			httpPort = co.InternalHttpPort
		}

		if err := config.CheckProxyPortConflict(cfg, alias, listenIP, socksPort, httpPort); err != nil {
			return fmt.Errorf("Port conflict: %w", err)
		}

		// Check if ports are already legitimately owned by this relay in active configuration
		socksOwnedBySelf := false
		httpOwnedBySelf := false
		if activeCfg, _ := config.LoadConfig(); activeCfg != nil {
			for _, aco := range activeCfg.CustomOutbounds {
				if aco.Alias == alias && aco.HasLocalProxy() {
					activeSocks := aco.InternalProxyPort
					activeHttp := aco.InternalHttpPort
					activeListen := aco.EffectiveListenAddr()
					if utils.ListenAddressesOverlap(listenIP, activeListen) {
						if socksPort > 0 && (socksPort == activeSocks || socksPort == activeHttp) {
							socksOwnedBySelf = true
						}
						if httpPort > 0 && (httpPort == activeSocks || httpPort == activeHttp) {
							httpOwnedBySelf = true
						}
					}
					break
				}
			}
		}

		if socksPort > 0 && !socksOwnedBySelf {
			if !utils.IsPortFreeOn(listenIP, socksPort) || !utils.IsUDPPortFreeOn(listenIP, socksPort) {
				return fmt.Errorf("SOCKS Port %d is in use on the host.", socksPort)
			}
		}
		if httpPort > 0 && !httpOwnedBySelf {
			if !utils.IsPortFreeOn(listenIP, httpPort) {
				return fmt.Errorf("HTTP Port %d is in use on the host.", httpPort)
			}
		}

		cfg.CustomOutbounds[i].InternalProxyPort = socksPort
		cfg.CustomOutbounds[i].InternalHttpPort = httpPort
		cfg.CustomOutbounds[i].InternalListenAddr = listenIP

		if err := cfg.SaveEx(true); err != nil {
			return fmt.Errorf("Failed to save staging config: %w", err)
		}
		fmt.Fprintln(out, ui.Success(fmt.Sprintf("Configured local proxy for '%s' in STAGING:", alias)))
		fmt.Fprintf(out, "  SOCKS Port : %s\n", formatProxyPort(socksPort, colorEnabled))
		fmt.Fprintf(out, "  HTTP Port  : %s\n", formatProxyPort(httpPort, colorEnabled))
		fmt.Fprintf(out, "  Listen IP  : %s\n", listenIP)
		fmt.Fprintf(out, "  Protocols  : %s\n", formatProxyProtocolStatus(cfg.CustomOutbounds[i].ProxyProtocolStatus(), colorEnabled))
		fmt.Fprintf(out, "%s Run '%s' to commit changes.\n", ui.Cyan("▸", colorEnabled), ui.Bold("xray-proxya apply", colorEnabled))
		return nil
	}
	return fmt.Errorf("Relay '%s' not found.", alias)
}

var proxySetCmd = &cobra.Command{
	Use:   "set <alias>",
	Short: "Configure local SOCKS/HTTP proxy for a relay in STAGING",
	Example: `  # Configure SOCKS-only listener on localhost
  xray-proxya proxy set node-us -p 10808

  # Configure HTTP-only listener on localhost
  xray-proxya proxy set node-us --http-port 10809

  # Configure both SOCKS and HTTP ports with LAN sharing
  xray-proxya proxy set node-hk --socks-port 10810 --http-port 10811 --listen 0.0.0.0`,
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE:              runProxySet,
}

func runProxyUnset(cmd *cobra.Command, args []string) error {
	alias := args[0]
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}

	out := cmd.OutOrStdout()
	colorEnabled := ui.IsColorEnabled()

	unsetSocks := proxyUnsetSocks
	unsetHttp := proxyUnsetHttp
	if !unsetSocks && !unsetHttp {
		unsetSocks = true
		unsetHttp = true
	}

	for i, co := range cfg.CustomOutbounds {
		if co.Alias != alias {
			continue
		}
		if !co.HasLocalProxy() {
			fmt.Fprintln(out, ui.Notice(fmt.Sprintf("Local proxy for '%s' was not configured.", alias)))
			return nil
		}
		if unsetSocks && !unsetHttp && !co.HasSocksProxy() {
			fmt.Fprintln(out, ui.Notice(fmt.Sprintf("SOCKS5 proxy for '%s' was not configured.", alias)))
			return nil
		}
		if unsetHttp && !unsetSocks && !co.HasHttpProxy() {
			fmt.Fprintln(out, ui.Notice(fmt.Sprintf("HTTP proxy for '%s' was not configured.", alias)))
			return nil
		}

		if unsetSocks {
			cfg.CustomOutbounds[i].InternalProxyPort = 0
		}
		if unsetHttp {
			cfg.CustomOutbounds[i].InternalHttpPort = 0
		}
		if !cfg.CustomOutbounds[i].HasLocalProxy() {
			cfg.CustomOutbounds[i].InternalListenAddr = ""
		}

		if err := cfg.SaveEx(true); err != nil {
			return fmt.Errorf("Failed to save staging config: %w", err)
		}

		updated := cfg.CustomOutbounds[i]
		switch {
		case !updated.HasLocalProxy():
			fmt.Fprintln(out, ui.Success(fmt.Sprintf("Disabled local proxy for '%s' in STAGING.", alias)))
		case unsetSocks && updated.HasHttpProxy():
			fmt.Fprintln(out, ui.Success(fmt.Sprintf("Disabled SOCKS5 proxy for '%s' in STAGING (HTTP remains on %s).",
				alias, net.JoinHostPort(updated.EffectiveListenAddr(), strconv.Itoa(updated.InternalHttpPort)))))
		case unsetHttp && updated.HasSocksProxy():
			fmt.Fprintln(out, ui.Success(fmt.Sprintf("Disabled HTTP proxy for '%s' in STAGING (SOCKS5 remains on %s).",
				alias, net.JoinHostPort(updated.EffectiveListenAddr(), strconv.Itoa(updated.InternalProxyPort)))))
		}
		fmt.Fprintf(out, "%s Run '%s' to commit changes.\n", ui.Cyan("▸", colorEnabled), ui.Bold("xray-proxya apply", colorEnabled))
		return nil
	}
	return fmt.Errorf("Relay '%s' not found.", alias)
}

var proxyUnsetCmd = &cobra.Command{
	Use:   "unset <alias>",
	Short: "Disable local SOCKS/HTTP proxy for a relay in STAGING",
	Example: `  # Disable all local proxy listeners for a relay
  xray-proxya proxy unset node-us
  xray-proxya apply

  # Disable only the HTTP listener while keeping SOCKS5 active
  xray-proxya proxy unset node-us --http

  # Disable only the SOCKS5 listener while keeping HTTP active
  xray-proxya proxy unset node-us --socks`,
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeConfiguredProxyAliasesArg,
	RunE:              runProxyUnset,
}

func runProxyRun(cmd *cobra.Command, args []string) error {
	alias := args[0]
	cfg, _ := config.LoadConfigEx(true)
	if cfg == nil {
		cfg, _ = config.LoadConfig()
	}
	if cfg == nil {
		return fmt.Errorf("Configuration could not be loaded.")
	}

	var targetCO *config.CustomOutbound
	for i := range cfg.CustomOutbounds {
		if cfg.CustomOutbounds[i].Alias == alias {
			targetCO = &cfg.CustomOutbounds[i]
			break
		}
	}
	if targetCO == nil {
		return fmt.Errorf("Relay '%s' not found.", alias)
	}

	socksSpecified := cmd.Flags().Changed("port") || cmd.Flags().Changed("socks-port") || proxyRunSocksPort != 0
	httpSpecified := cmd.Flags().Changed("http-port") || proxyRunHttpPort != 0
	listenSpecified := cmd.Flags().Changed("listen") || proxyRunListenIP != ""

	socksPort := 0
	httpPort := 0
	listenIP := proxyRunListenIP

	// Listen IP
	if !listenSpecified {
		listenIP = targetCO.EffectiveListenAddr()
	}
	if ip := net.ParseIP(listenIP); ip == nil {
		return fmt.Errorf("Invalid listen IP address: %s", listenIP)
	}

	// Determine protocol ports: run only explicitly requested protocol(s), or fall back
	// to the relay's configured protocol(s) when neither port flag is supplied.
	if socksSpecified || httpSpecified {
		if socksSpecified {
			socksPort = proxyRunSocksPort
			if socksPort < 1 || socksPort > 65535 {
				return fmt.Errorf("Invalid SOCKS port: %d (must be between 1 and 65535)", socksPort)
			}
		}
		if httpSpecified {
			httpPort = proxyRunHttpPort
			if httpPort < 1 || httpPort > 65535 {
				return fmt.Errorf("Invalid HTTP port: %d (must be between 1 and 65535)", httpPort)
			}
		}
	} else if targetCO.HasLocalProxy() {
		socksPort = targetCO.InternalProxyPort
		httpPort = targetCO.InternalHttpPort
	} else {
		return fmt.Errorf("Specify at least one protocol port: -p/--socks-port and/or --http-port (e.g. 'xray-proxya proxy run %s -p 20808' or '--http-port 20809').", alias)
	}

	if socksPort > 0 && httpPort > 0 && socksPort == httpPort {
		return fmt.Errorf("SOCKS port and HTTP port cannot be the same (%d).", socksPort)
	}

	if socksPort > 0 {
		if !utils.IsPortFreeOn(listenIP, socksPort) || !utils.IsUDPPortFreeOn(listenIP, socksPort) {
			return fmt.Errorf("SOCKS Port %d is in use on the host.", socksPort)
		}
	}
	if httpPort > 0 {
		if !utils.IsPortFreeOn(listenIP, httpPort) {
			return fmt.Errorf("HTTP Port %d is in use on the host.", httpPort)
		}
	}

	// Setup a temporary configuration copy with only our target node and configured proxy ports
	tempCfg := *cfg
	tempCfg.Role = config.RoleServer
	tempCfg.Gateway = config.GatewayConfig{}
	tempCfg.Presets = []config.ModeInfo{} // disable all presets to avoid port conflicts

	// Find and configure only the target outbound, ensuring it's enabled and has the right ports
	tempCfg.CustomOutbounds = []config.CustomOutbound{}
	coCopy := *targetCO
	coCopy.Enabled = true
	coCopy.InternalProxyPort = socksPort
	coCopy.InternalHttpPort = httpPort
	coCopy.InternalListenAddr = listenIP
	tempCfg.CustomOutbounds = append(tempCfg.CustomOutbounds, coCopy)

	// Build and start
	apiPort, _ := xray.GetFreePort()
	overrides := map[string]int{
		"api":        apiPort,
		"test-socks": 0, // Disable global test socks for clarity
	}
	jsonData, err := xray.GenerateXrayJSON(&tempCfg, overrides, "")
	if err != nil {
		return fmt.Errorf("Failed to generate config: %w", err)
	}

	var stderrBuf bytes.Buffer
	cmdProc, cleanup, err := xray.StartXrayTempWithOutput(jsonData, &stderrBuf)
	if err != nil {
		return fmt.Errorf("Failed to start temporary Xray instance: %w", err)
	}
	defer cleanup()

	// Wait for all enabled listeners to become ready
	type waitListener struct {
		label string
		port  int
	}
	var listeners []waitListener
	if socksPort > 0 {
		listeners = append(listeners, waitListener{label: "SOCKS", port: socksPort})
	}
	if httpPort > 0 {
		listeners = append(listeners, waitListener{label: "HTTP", port: httpPort})
	}

	probeHost := normalizeProbeListenIP(listenIP)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, lis := range listeners {
		dialAddr := net.JoinHostPort(probeHost, strconv.Itoa(lis.port))
		if err := utils.WaitForTCPPort(ctx, dialAddr, 5*time.Second); err != nil {
			if cmdProc.Process != nil {
				if sigErr := cmdProc.Process.Signal(syscall.Signal(0)); sigErr != nil {
					outStr := strings.TrimSpace(stderrBuf.String())
					if outStr != "" {
						return fmt.Errorf("Temporary Xray instance exited prematurely: %s", outStr)
					}
					return fmt.Errorf("Temporary Xray instance exited prematurely: %w", sigErr)
				}
			}
			outStr := strings.TrimSpace(stderrBuf.String())
			if outStr != "" {
				return fmt.Errorf("%s listener %s not ready: %v (xray stderr: %s)", lis.label, dialAddr, err, outStr)
			}
			return fmt.Errorf("%s listener %s not ready: %w", lis.label, dialAddr, err)
		}
	}

	out := cmd.OutOrStdout()
	fmt.Fprintln(out, ui.Success("Temporary local proxy started:"))
	if socksPort > 0 {
		fmt.Fprintf(out, "  SOCKS5 : %s\n", net.JoinHostPort(listenIP, strconv.Itoa(socksPort)))
	}
	if httpPort > 0 {
		fmt.Fprintf(out, "  HTTP   : %s\n", net.JoinHostPort(listenIP, strconv.Itoa(httpPort)))
	}
	fmt.Fprintf(out, "  Target : %s (%s)\n", alias, outboundRemoteSummary(coCopy))
	fmt.Fprintln(out, "\nPress Ctrl+C to terminate...")

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Fprintln(out, "\nStopping proxy...")
	return nil
}

var proxyRunCmd = &cobra.Command{
	Use:   "run <alias>",
	Short: "Run a temporary standalone local SOCKS/HTTP proxy for a relay",
	Example: `  # Run temporary SOCKS-only proxy in foreground
  xray-proxya proxy run node-us -p 20808

  # Run temporary HTTP-only proxy in foreground
  xray-proxya proxy run node-us --http-port 20809

  # Run temporary dual-protocol proxy with LAN sharing
  xray-proxya proxy run node-us -p 20808 --http-port 20809 -l 0.0.0.0`,
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeRelayAliasesArg,
	RunE:              runProxyRun,
}

func normalizeProbeListenIP(listenIP string) string {
	if listenIP == "" || listenIP == "0.0.0.0" {
		return "127.0.0.1"
	}
	if listenIP == "::" {
		return "::1"
	}
	return listenIP
}

func testHTTPProxy(proxyAddr string) error {
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		return err
	}
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: 8 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   12 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	targets := []string{
		"http://cp.cloudflare.com/generate_204",
		"http://connectivitycheck.gstatic.com/generate_204",
		"http://1.1.1.1",
	}
	var lastErr error
	for _, target := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			return nil
		}
		lastErr = err
	}
	return lastErr
}

func runProxyTest(cmd *cobra.Command, args []string) error {
	alias := args[0]
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}

	var targetCO *config.CustomOutbound
	for i := range cfg.CustomOutbounds {
		if cfg.CustomOutbounds[i].Alias == alias {
			targetCO = &cfg.CustomOutbounds[i]
			break
		}
	}
	if targetCO == nil {
		return fmt.Errorf("Relay '%s' not found.", alias)
	}

	if !targetCO.HasLocalProxy() {
		return fmt.Errorf("Local proxy is not configured for '%s'. Configure it first with 'xray-proxya proxy set %s -p <socks_port>' or '--http-port <http_port>'.", alias, alias)
	}

	var activeCfg *config.UserConfig
	if config.StagingExists() {
		activeCfg, _ = config.LoadConfigEx(false)
	} else {
		activeCfg = cfg
	}
	applied := isProxyApplied(*targetCO, activeCfg)
	out := cmd.OutOrStdout()

	probeListenIP := normalizeProbeListenIP(targetCO.InternalListenAddr)

	if targetCO.HasSocksProxy() {
		socksAddr := net.JoinHostPort(probeListenIP, strconv.Itoa(targetCO.InternalProxyPort))
		dialer, err := utils.NewSOCKS5Dialer(socksAddr)
		if err != nil {
			if !applied {
				fmt.Fprintf(out, "ℹ Hint: Local proxy for '%s' is in STAGING but not yet active. Run 'xray-proxya apply' to start it.\n", alias)
			}
			return fmt.Errorf("Failed to create SOCKS dialer: %w", err)
		}

		fmt.Fprintf(out, "→ Testing local SOCKS5 proxy at %s...\n", socksAddr)

		socksTargets := []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"}
		var lastTCPErr error
		tcpOK := false
		for _, target := range socksTargets {
			conn, err := dialer.Dial("tcp", target)
			if err == nil {
				conn.Close()
				tcpOK = true
				break
			}
			lastTCPErr = err
		}
		if !tcpOK {
			if !applied {
				fmt.Fprintf(out, "ℹ Hint: Local proxy for '%s' is in STAGING but not yet active. Run 'xray-proxya apply' to start it.\n", alias)
			}
			return fmt.Errorf("TCP test failed: %w", lastTCPErr)
		}
		fmt.Fprintln(out, ui.Success("SOCKS5 TCP connectivity OK."))

		// Test UDP query/ping if supported
		duration, err := xray.TestUDP(socksAddr, "user-"+alias, "test")
		if err == nil {
			fmt.Fprintln(out, ui.Success(fmt.Sprintf("SOCKS5 UDP connectivity OK (%dms).", duration.Milliseconds())))
		} else {
			fmt.Fprintln(out, ui.Warning(fmt.Sprintf("SOCKS5 UDP test failed: %v", err)))
		}
	}

	if targetCO.HasHttpProxy() {
		httpAddr := net.JoinHostPort(probeListenIP, strconv.Itoa(targetCO.InternalHttpPort))
		fmt.Fprintf(out, "→ Testing local HTTP proxy at %s...\n", httpAddr)
		if err := testHTTPProxy(httpAddr); err != nil {
			if !applied {
				fmt.Fprintf(out, "ℹ Hint: Local proxy for '%s' is in STAGING but not yet active. Run 'xray-proxya apply' to start it.\n", alias)
			}
			return fmt.Errorf("HTTP proxy test failed: %w", err)
		}
		fmt.Fprintln(out, ui.Success("HTTP proxy connectivity OK."))
	}

	if proxyTestProbe {
		fmt.Fprintln(out, "\nProbing outbound IP via local proxy...")
		runProxyProbeTarget(alias, *targetCO)
	}

	return nil
}

func completeConfiguredProxyAliasesArg(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		cfg, _ = config.LoadConfig()
	}
	if cfg == nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	var results []string
	for _, co := range cfg.CustomOutbounds {
		if co.HasLocalProxy() {
			desc := fmt.Sprintf("%s\t%s", co.Alias, formatInternalProxySummary(co))
			results = append(results, desc)
		}
	}
	return results, cobra.ShellCompDirectiveNoFileComp
}

var proxyTestProbe bool

var proxyTestCmd = &cobra.Command{
	Use:   "test <alias>",
	Short: "Test connectivity of a configured local proxy",
	Example: `  # Test connectivity of configured local proxy
  xray-proxya proxy test node-us

  # Test connectivity and probe outbound public IP
  xray-proxya proxy test node-us --probe`,
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeConfiguredProxyAliasesArg,
	RunE:              runProxyTest,
}

func resolveProxyTargets(co config.CustomOutbound) (string, string) {
	listenHost := normalizeProbeListenIP(co.InternalListenAddr)
	var socksTarget, httpTarget string
	if co.HasSocksProxy() {
		socksTarget = net.JoinHostPort(listenHost, strconv.Itoa(co.InternalProxyPort))
	}
	if co.HasHttpProxy() {
		httpTarget = net.JoinHostPort(listenHost, strconv.Itoa(co.InternalHttpPort))
	}
	return socksTarget, httpTarget
}

func runProxyProbeTarget(alias string, co config.CustomOutbound) {
	socksTarget, httpTarget := resolveProxyTargets(co)
	if socksTarget != "" {
		printProxyProbe(alias, "SOCKS", probeBoundProxy("socks5h://"+socksTarget))
	}
	if httpTarget != "" {
		printProxyProbe(alias, "HTTP", probeBoundProxy("http://"+httpTarget))
	}
}

func runProxyProbe(cmd *cobra.Command, args []string) error {
	alias := args[0]
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}

	var targetCO *config.CustomOutbound
	for i := range cfg.CustomOutbounds {
		if cfg.CustomOutbounds[i].Alias == alias {
			targetCO = &cfg.CustomOutbounds[i]
			break
		}
	}
	if targetCO == nil {
		return fmt.Errorf("Relay '%s' not found.", alias)
	}

	if !targetCO.HasLocalProxy() {
		return fmt.Errorf("Local proxy is not configured for '%s'. Configure it first with 'xray-proxya proxy set %s -p <socks_port>' or '--http-port <http_port>'.", alias, alias)
	}

	runProxyProbeTarget(alias, *targetCO)
	return nil
}

var proxyProbeCmd = &cobra.Command{
	Use:   "probe <alias>",
	Short: "Probe outbound public IP addresses via configured local proxy",
	Example: `  # Probe outbound IPv4/IPv6 via configured local proxy
  xray-proxya proxy probe node-us`,
	Args:              cobra.ExactArgs(1),
	ValidArgsFunction: completeConfiguredProxyAliasesArg,
	RunE:              runProxyProbe,
}

var proxyEnvUnset bool

func runProxyEnv(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	if proxyEnvUnset {
		fmt.Fprintln(out, "unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY")
		return nil
	}

	if len(args) == 0 {
		return fmt.Errorf("Please specify a relay alias (e.g. 'xray-proxya proxy env <alias>') or use --unset")
	}

	alias := args[0]
	cfg, err := config.LoadConfigEx(true)
	if err != nil || cfg == nil {
		return fmt.Errorf("Failed to load staging config.")
	}

	var targetCO *config.CustomOutbound
	for i := range cfg.CustomOutbounds {
		if cfg.CustomOutbounds[i].Alias == alias {
			targetCO = &cfg.CustomOutbounds[i]
			break
		}
	}
	if targetCO == nil {
		return fmt.Errorf("Relay '%s' not found.", alias)
	}

	if !targetCO.HasLocalProxy() {
		return fmt.Errorf("Local proxy is not configured for '%s'. Configure it first with 'xray-proxya proxy set %s -p <socks_port>' or '--http-port <http_port>'.", alias, alias)
	}

	listenIP := normalizeProbeListenIP(targetCO.InternalListenAddr)
	if strings.Contains(listenIP, ":") && !strings.HasPrefix(listenIP, "[") {
		listenIP = "[" + listenIP + "]"
	}

	if targetCO.HasHttpProxy() {
		httpURL := fmt.Sprintf("http://%s:%d", listenIP, targetCO.InternalHttpPort)
		fmt.Fprintf(out, "export http_proxy=%q\n", httpURL)
		fmt.Fprintf(out, "export https_proxy=%q\n", httpURL)
		fmt.Fprintf(out, "export HTTP_PROXY=%q\n", httpURL)
		fmt.Fprintf(out, "export HTTPS_PROXY=%q\n", httpURL)
	}
	if targetCO.HasSocksProxy() {
		socksURL := fmt.Sprintf("socks5h://%s:%d", listenIP, targetCO.InternalProxyPort)
		fmt.Fprintf(out, "export all_proxy=%q\n", socksURL)
		fmt.Fprintf(out, "export ALL_PROXY=%q\n", socksURL)
	}
	return nil
}

var proxyEnvCmd = &cobra.Command{
	Use:   "env [alias]",
	Short: "Output shell export commands for local HTTP/SOCKS proxy",
	Long:  "Generate shell export/unset statements for configured local proxy protocols (http_proxy/https_proxy for HTTP, all_proxy for SOCKS5). Can be used with 'eval $(xray-proxya proxy env <alias>)'.",
	Example: `  # Set proxy environment variables in current shell
  eval $(xray-proxya proxy env node-us)

  # Unset proxy environment variables
  eval $(xray-proxya proxy env --unset)`,
	Args:              cobra.MaximumNArgs(1),
	ValidArgsFunction: completeConfiguredProxyAliasesArg,
	RunE:              runProxyEnv,
}

func init() {
	proxyListCmd.Flags().BoolVar(&proxyListJSON, "json", false, "Output local proxies in JSON format")
	proxyListCmd.Flags().BoolVarP(&proxyListAll, "all", "a", false, "List all relays including those without local proxy")

	proxySetCmd.Flags().IntVarP(&proxySetSocksPort, "port", "p", 0, "SOCKS5 proxy port (alias for --socks-port)")
	proxySetCmd.Flags().IntVar(&proxySetSocksPort, "socks-port", 0, "SOCKS5 proxy port")
	proxySetCmd.Flags().IntVar(&proxySetHttpPort, "http-port", 0, "HTTP proxy port")
	proxySetCmd.Flags().StringVarP(&proxySetListenIP, "listen", "l", "127.0.0.1", "IP address to listen on")
	proxySetCmd.RegisterFlagCompletionFunc("listen", completeIPListenAddresses)

	proxyUnsetCmd.Flags().BoolVar(&proxyUnsetSocks, "socks", false, "Disable only the SOCKS5 proxy listener")
	proxyUnsetCmd.Flags().BoolVar(&proxyUnsetHttp, "http", false, "Disable only the HTTP proxy listener")

	proxyRunCmd.Flags().IntVarP(&proxyRunSocksPort, "port", "p", 0, "SOCKS5 proxy port (alias for --socks-port)")
	proxyRunCmd.Flags().IntVar(&proxyRunSocksPort, "socks-port", 0, "SOCKS5 proxy port")
	proxyRunCmd.Flags().IntVar(&proxyRunHttpPort, "http-port", 0, "HTTP proxy port")
	proxyRunCmd.Flags().StringVarP(&proxyRunListenIP, "listen", "l", "", "IP address to listen on")
	proxyRunCmd.RegisterFlagCompletionFunc("listen", completeIPListenAddresses)

	proxyTestCmd.Flags().BoolVarP(&proxyTestProbe, "probe", "p", false, "Probe outbound IP address after connectivity tests")

	proxyEnvCmd.Flags().BoolVarP(&proxyEnvUnset, "unset", "u", false, "Output shell unset commands")

	proxyCmd.AddCommand(proxyListCmd, proxySetCmd, proxyUnsetCmd, proxyRunCmd, proxyTestCmd, proxyEnvCmd, proxyProbeCmd)
	rootCmd.AddCommand(proxyCmd)
}
