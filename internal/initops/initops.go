package initops

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"xray-proxya/internal/config"
	"xray-proxya/internal/gateway"
	"xray-proxya/internal/gatewayconf"
	"xray-proxya/internal/service"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"

	"github.com/google/uuid"
)

// StepID identifies a discrete stage of initialization for progress reporting.
type StepID string

const (
	StepPreflight StepID = "preflight"
	StepReality   StepID = "reality"
	StepBinary    StepID = "binary"
	StepGenerate  StepID = "generate"
	StepCommit    StepID = "commit"
)

// StepStatus describes the live status of a step.
type StepStatus string

const (
	StatusPending StepStatus = "pending"
	StatusRunning StepStatus = "running"
	StatusDone    StepStatus = "done"
	StatusFailed  StepStatus = "failed"
)

// ProgressEvent reports step transitions and live log details during initialization.
type ProgressEvent struct {
	Step    StepID
	Status  StepStatus
	Message string
	Detail  string
}

// PreflightInfo summarizes host readiness before running initialization.
type PreflightInfo struct {
	IsRoot            bool
	ViaSudo           bool
	UserName          string
	InitType          service.InitType
	ConfigDir         string
	ConfigExists      bool
	XrayPath          string
	XrayPresent       bool
	MissingGatewayBin []string
}

// Hooks allows CLI or unit tests to override side-effecting steps.
type Hooks struct {
	PrepareFreshInit      func()
	LookPath              func(string) (string, error)
	EnsureXrayBinary      func(onLog func(string)) error
	RealityTargetSelector func(onLog func(string)) (sni string, dest string, err error)
	GatewayEnvProbe       *GatewayEnvProbe
}

// Options configures an initialization run.
type Options struct {
	Context    context.Context
	Role       config.AppRole
	Force      bool
	OnProgress func(ProgressEvent)
	Hooks      Hooks
}

// Result contains the initialized configuration and selected metadata.
type Result struct {
	Config          *config.UserConfig
	SelectedSNI     string
	SelectedDest    string
	GatewayConfPath string
}

// InspectPreflight inspects local host dependencies without mutating files.
func InspectPreflight(lookPath func(string) (string, error)) PreflightInfo {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	isRoot := os.Geteuid() == 0
	viaSudo := isRoot && service.DirectRootServiceError() != nil
	xrayPath := xray.GetXrayBinaryPath()
	_, xrayStatErr := os.Stat(xrayPath)
	_, cfgStatErr := os.Stat(config.GetConfigPath())

	var missing []string
	for _, bin := range []string{"nft", "ip"} {
		if _, err := lookPath(bin); err != nil {
			missing = append(missing, bin)
		}
	}

	return PreflightInfo{
		IsRoot:            isRoot,
		ViaSudo:           viaSudo,
		UserName:          service.CurrentLingerUser(),
		InitType:          service.CurrentProvider().Type(),
		ConfigDir:         config.GetConfigDir(),
		ConfigExists:      cfgStatErr == nil,
		XrayPath:          xrayPath,
		XrayPresent:       xrayStatErr == nil,
		MissingGatewayBin: missing,
	}
}

// SelectServerRealityTarget detects the cloud provider (if any) and benchmarks REALITY candidate domains.
func SelectServerRealityTarget(onLog func(string)) (string, string, error) {
	return SelectServerRealityTargetContext(context.Background(), onLog)
}

// SelectServerRealityTargetContext detects the cloud provider (if any) and benchmarks REALITY
// candidate domains with context cancellation support.
func SelectServerRealityTargetContext(ctx context.Context, onLog func(string)) (string, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}

	emit := func(msg string) {
		if onLog != nil {
			onLog(msg)
		}
	}

	emit("Auto-detecting cloud provider for server...")
	detectedVendor := config.DetectCloudVendorContext(ctx)
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if detectedVendor != "" {
		emit(fmt.Sprintf("Detected cloud provider: [%s]", detectedVendor))
		domains, err := config.GetCloudVendorDomains(detectedVendor)
		if err == nil && len(domains) > 0 {
			emit(fmt.Sprintf("Benchmarking [%s] candidate pool (%d domains)...", detectedVendor, len(domains)))
			bestDomain, rtt, err := config.BenchmarkDomainsContext(ctx, domains, 5*time.Second)
			if err == nil {
				dest := net.JoinHostPort(bestDomain, "443")
				emit(fmt.Sprintf("Selected [%s] REALITY target: %s (RTT: %.1fms, TLS 1.3 OK)", detectedVendor, bestDomain, float64(rtt.Microseconds())/1000.0))
				return bestDomain, dest, nil
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", "", ctxErr
			}
			emit(fmt.Sprintf("Candidate domains in [%s] failed qualification: %v. Falling back to generic pool.", detectedVendor, err))
		} else {
			emit(fmt.Sprintf("No candidate domains available for [%s]. Falling back to generic pool.", detectedVendor))
		}
	} else {
		emit("Cloud provider not recognized or non-cloud IP. Using generic global domain pool.")
	}

	if err := ctx.Err(); err != nil {
		return "", "", err
	}

	genericDomains, err := config.GetCloudVendorDomains(config.VendorGeneric)
	if err != nil || len(genericDomains) == 0 {
		return "", "", fmt.Errorf("no generic candidate domains available: %w", err)
	}

	emit(fmt.Sprintf("Benchmarking generic candidate pool (%d domains)...", len(genericDomains)))
	bestDomain, rtt, err := config.BenchmarkDomainsContext(ctx, genericDomains, 5*time.Second)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", "", ctxErr
		}
		return "", "", fmt.Errorf("all candidate REALITY domains failed qualification: %w", err)
	}
	dest := net.JoinHostPort(bestDomain, "443")
	emit(fmt.Sprintf("Selected generic REALITY target: %s (RTT: %.1fms, TLS 1.3 OK)", bestDomain, float64(rtt.Microseconds())/1000.0))
	return bestDomain, dest, nil
}

// EnsureXrayBinary checks whether Xray core is installed and downloads it when missing.
func EnsureXrayBinary(onLog func(string)) error {
	emit := func(msg string) {
		if onLog != nil {
			onLog(msg)
		}
	}
	xrayPath := xray.GetXrayBinaryPath()
	if _, err := os.Stat(xrayPath); os.IsNotExist(err) {
		emit("Xray core not found. Downloading...")
		if err := xray.DownloadXray(); err != nil {
			return err
		}
		emit("Xray core downloaded.")
		return nil
	}
	emit("Xray core binary already present.")
	return nil
}

// PrepareFreshInit stops existing services and removes stale runtime artifacts before initializing.
func PrepareFreshInit(onWarn func(string)) {
	if os.Geteuid() == 0 {
		if err := gateway.CleanupFirewall(); err != nil && onWarn != nil {
			onWarn(fmt.Sprintf("Failed to clean gateway firewall: %v", err))
		}
		_ = xray.StopXrayService()
	} else {
		_ = xray.StopXrayService()
	}
	for _, name := range []string{
		"config.active.json",
		"pathd.json",
		"gateway.policy-rules.json",
		"gateway.tun.disabled",
		"gateway.path-tun.disabled",
		"tune.runtime.json",
		".tune_state",
	} {
		_ = os.Remove(filepath.Join(config.GetConfigDir(), name))
	}
}

// Run executes the full Xray-Proxya initialization flow and emits structured progress events.
func Run(opts Options) (*Result, error) {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	report := func(step StepID, status StepStatus, msg, detail string) {
		if opts.OnProgress != nil {
			opts.OnProgress(ProgressEvent{
				Step:    step,
				Status:  status,
				Message: msg,
				Detail:  detail,
			})
		}
	}

	lookPath := opts.Hooks.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	prepareFn := opts.Hooks.PrepareFreshInit
	if prepareFn == nil {
		prepareFn = func() {
			PrepareFreshInit(func(warn string) {
				report(StepPreflight, StatusRunning, "Preflight checks", warn)
			})
		}
	}
	ensureBinFn := opts.Hooks.EnsureXrayBinary
	if ensureBinFn == nil {
		ensureBinFn = EnsureXrayBinary
	}
	realityFn := opts.Hooks.RealityTargetSelector
	if realityFn == nil {
		realityFn = func(onLog func(string)) (string, string, error) {
			return SelectServerRealityTargetContext(ctx, onLog)
		}
	}

	// Step 1: Preflight checks
	if err := ctx.Err(); err != nil {
		report(StepPreflight, StatusFailed, "Initialization cancelled", err.Error())
		return nil, err
	}
	report(StepPreflight, StatusRunning, "Checking prerequisites...", "")
	configPath := config.GetConfigPath()
	if _, err := os.Stat(configPath); err == nil && !opts.Force {
		err := fmt.Errorf("configuration already exists at %s", configPath)
		report(StepPreflight, StatusFailed, "Configuration already exists", err.Error())
		return nil, err
	}

	if opts.Role != config.RoleServer && opts.Role != config.RoleGateway {
		err := fmt.Errorf("invalid role: %q", opts.Role)
		report(StepPreflight, StatusFailed, "Invalid role", err.Error())
		return nil, err
	}

	if opts.Role == config.RoleGateway {
		var missing []string
		for _, bin := range []string{"nft", "ip"} {
			if _, err := lookPath(bin); err != nil {
				missing = append(missing, bin)
			}
		}
		if len(missing) > 0 {
			err := fmt.Errorf("Missing required gateway dependencies in PATH: %s (install nftables and iproute2)", strings.Join(missing, ", "))
			report(StepPreflight, StatusFailed, "Missing gateway dependencies", err.Error())
			return nil, err
		}
	}
	report(StepPreflight, StatusDone, "Preflight checks passed", "")

	// Step 2: Server REALITY target qualification (runs before cleanup/prepare!)
	var selectedSNI, selectedDest string
	if opts.Role == config.RoleServer {
		if err := ctx.Err(); err != nil {
			report(StepReality, StatusFailed, "Initialization cancelled", err.Error())
			return nil, err
		}
		report(StepReality, StatusRunning, "Detecting cloud & benchmarking REALITY...", "")
		var err error
		selectedSNI, selectedDest, err = realityFn(func(detail string) {
			report(StepReality, StatusRunning, "Benchmarking REALITY target...", detail)
		})
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				err = ctxErr
			}
			report(StepReality, StatusFailed, "REALITY qualification failed", err.Error())
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			report(StepReality, StatusFailed, "Initialization cancelled", err.Error())
			return nil, err
		}
		report(StepReality, StatusDone, fmt.Sprintf("REALITY target: %s", selectedSNI), "")
	}

	if err := ctx.Err(); err != nil {
		report(StepBinary, StatusFailed, "Initialization cancelled", err.Error())
		return nil, err
	}

	// Preflight succeeded; now clean stale runtime files and ensure Xray core binary exists.
	prepareFn()

	// Step 3: Ensure Xray binary
	if err := ctx.Err(); err != nil {
		report(StepBinary, StatusFailed, "Initialization cancelled", err.Error())
		return nil, err
	}
	report(StepBinary, StatusRunning, "Ensuring Xray core binary...", "")
	if err := ensureBinFn(func(detail string) {
		report(StepBinary, StatusRunning, "Ensuring Xray core binary...", detail)
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		report(StepBinary, StatusFailed, "Xray binary check failed", err.Error())
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		report(StepBinary, StatusFailed, "Initialization cancelled", err.Error())
		return nil, err
	}
	report(StepBinary, StatusDone, "Xray core ready", "")

	// Step 4: Generate keys, internal ports, role defaults, and 6 presets
	if err := ctx.Err(); err != nil {
		report(StepGenerate, StatusFailed, "Initialization cancelled", err.Error())
		return nil, err
	}
	report(StepGenerate, StatusRunning, "Generating keys, certificates & presets...", "")
	cfg := &config.UserConfig{Role: opts.Role, UUID: uuid.New().String()}
	cfg.APIInbound, _ = utils.GetFreePort()
	cfg.TestInbound, _ = utils.GetFreePort()
	report(StepGenerate, StatusRunning, "Generating keys, certificates & presets...",
		fmt.Sprintf("Internal Ports: API=%d, Test=%d", cfg.APIInbound, cfg.TestInbound))

	if opts.Role == config.RoleServer {
		cfg.Endpoints = map[string]config.EndpointConfig{
			"default": {
				Type:   config.EndpointTypeAuto,
				Family: "v4",
			},
		}
	}

	if opts.Role == config.RoleGateway {
		cfg.Gateway.LocalEnabled = true
		cfg.Gateway.LANEnabled = true
		cfg.Gateway.Mode = "tproxy"
		cfg.Gateway.TProxyPort = config.AllocateTProxyBasePort()
		if opts.Force || !config.GatewayConfExists() {
			envProbe := opts.Hooks.GatewayEnvProbe
			if envProbe == nil && opts.Hooks.LookPath != nil {
				envProbe = &GatewayEnvProbe{LookPath: opts.Hooks.LookPath}
			}
			env := ApplyGatewayEnvDefaults(&cfg.Gateway, envProbe)
			var envNotes []string
			if env.DNSMode != "" {
				envNotes = append(envNotes, "dns_mode="+env.DNSMode)
			}
			if env.NATDisabled {
				envNotes = append(envNotes, "nat=false")
			}
			if len(envNotes) > 0 {
				report(StepGenerate, StatusRunning, "Generating keys, certificates & presets...",
					fmt.Sprintf("Gateway (Local & LAN) enabled by default (%s).", strings.Join(envNotes, ", ")))
			} else {
				report(StepGenerate, StatusRunning, "Generating keys, certificates & presets...",
					"Gateway (Local & LAN) enabled by default.")
			}
		} else {
			if iface, err := gateway.DetectDefaultInterface(); err == nil {
				cfg.Gateway.LANInterface = iface
			}
			report(StepGenerate, StatusRunning, "Generating keys, certificates & presets...",
				"Gateway (Local & LAN) enabled by default.")
		}
	}

	pk, pub, _ := xray.GenerateX25519()
	enc, dec, _ := xray.GenerateMLKEM()
	isRoot := os.Geteuid() == 0
	offset := 0
	if !isRoot {
		offset = 10000
	}

	specs := []struct {
		mode config.PresetMode
		base int
	}{
		{config.ModeVLESSVision, 443},
		{config.ModeVLESSReality, 8443},
		{config.ModeVLESSXHTTP, 8080},
		{config.ModeVMessWS, 8081},
		{config.ModeShadowsocks, 8082},
		{config.ModeHysteria2, 443},
	}

	for _, s := range specs {
		actualPort := s.base + offset
		switch s.mode {
		case config.ModeHysteria2:
			if !utils.IsUDPPortFree(actualPort) {
				for {
					p, err := xray.GetFreeUDPPort()
					if err != nil {
						break
					}
					if p >= 10000 {
						actualPort = p
						break
					}
				}
			}
		case config.ModeShadowsocks:
			if !utils.IsPortFree(actualPort) || !utils.IsUDPPortFree(actualPort) {
				for {
					p, err := xray.GetFreePort()
					if err != nil {
						break
					}
					if p >= 10000 && utils.IsPortFree(p) && utils.IsUDPPortFree(p) {
						actualPort = p
						break
					}
				}
			}
		default:
			if !utils.IsPortFree(actualPort) {
				for {
					p, err := xray.GetFreePort()
					if err != nil {
						break
					}
					if p >= 10000 {
						actualPort = p
						break
					}
				}
			}
		}

		// Server role defaults to ENABLED only for Preset 1 (ModeVLESSVision).
		// Gateway role defaults to all disabled.
		enabled := (opts.Role == config.RoleServer && s.mode == config.ModeVLESSVision)
		m := config.ModeInfo{Mode: s.mode, Enabled: enabled, Port: actualPort}

		switch s.mode {
		case config.ModeVLESSVision:
			m.SNI = selectedSNI
			m.Dest = selectedDest
			if opts.Role == config.RoleServer {
				fp, err := config.GetRandomRealityFingerprint()
				if err != nil {
					err = fmt.Errorf("generate reality fingerprint: %w", err)
					report(StepGenerate, StatusFailed, "Preset generation failed", err.Error())
					return nil, err
				}
				m.Fingerprint = fp
			}
			m.Settings.PrivateKey, m.Settings.PublicKey, m.Settings.ShortID = pk, pub, utils.GenerateRandomString(4)
		case config.ModeVLESSReality:
			m.SNI = selectedSNI
			m.Dest = selectedDest
			m.Path = "/" + utils.GenerateRandomString(8)
			if opts.Role == config.RoleServer {
				fp, err := config.GetRandomRealityFingerprint()
				if err != nil {
					err = fmt.Errorf("generate reality fingerprint: %w", err)
					report(StepGenerate, StatusFailed, "Preset generation failed", err.Error())
					return nil, err
				}
				m.Fingerprint = fp
			}
			m.Settings.PrivateKey, m.Settings.PublicKey, m.Settings.ShortID = pk, pub, utils.GenerateRandomString(4)
		case config.ModeVLESSXHTTP:
			m.Path = "/" + utils.GenerateRandomString(8)
			m.Settings.Password, m.Settings.PrivateKey = enc, dec
		case config.ModeVMessWS:
			m.Path = "/" + utils.GenerateRandomString(8)
		case config.ModeShadowsocks:
			m.Settings.Cipher, m.Settings.Password = "aes-256-gcm", utils.GenerateRandomString(16)
		case config.ModeHysteria2:
			m.SNI = selectedSNI
			m.Dest = selectedDest
			certPEM, keyPEM, pubHash, err := config.GenerateSelfSignedCert(selectedSNI)
			if err != nil {
				err = fmt.Errorf("generate hysteria2 self-signed cert: %w", err)
				report(StepGenerate, StatusFailed, "Preset generation failed", err.Error())
				return nil, err
			}
			m.Settings.CertPEM = certPEM
			m.Settings.PrivateKey = keyPEM
			m.Settings.PublicKey = pubHash
			m.Settings.Password = utils.GenerateRandomString(16)
		}
		cfg.Presets = append(cfg.Presets, m)
	}
	report(StepGenerate, StatusDone, "Generated keys, certs & 6 presets", "")

	// Step 5: Save & commit initial config (SaveJSON leaves any existing
	// gateway.conf untouched so fresh gateway.conf is only written below when
	// absent or --force is set).
	if err := ctx.Err(); err != nil {
		report(StepCommit, StatusFailed, "Initialization cancelled", err.Error())
		return nil, err
	}
	report(StepCommit, StatusRunning, "Committing initial active configuration...", "")
	if err := cfg.SaveJSON(true); err != nil {
		report(StepCommit, StatusFailed, "Failed to save configuration", err.Error())
		return nil, err
	}
	if err := config.CommitStaging(); err != nil {
		report(StepCommit, StatusFailed, "Failed to commit configuration", err.Error())
		return nil, err
	}

	var gwConfPath string
	if opts.Role == config.RoleGateway {
		confPath := config.GetGatewayConfPath()
		if opts.Force || !config.GatewayConfExists() {
			content := gatewayconf.GenerateFromUserConfig(cfg)
			if err := os.WriteFile(confPath, []byte(content), 0600); err != nil {
				report(StepCommit, StatusFailed, "Failed to write gateway.conf", err.Error())
				return nil, err
			}
			gwConfPath = confPath
			report(StepCommit, StatusRunning, "Committing initial active configuration...",
				fmt.Sprintf("Created declarative gateway configuration at: %s", confPath))
		}
	}

	report(StepCommit, StatusDone, "Initial configuration committed", "")
	return &Result{
		Config:          cfg,
		SelectedSNI:     selectedSNI,
		SelectedDest:    selectedDest,
		GatewayConfPath: gwConfPath,
	}, nil
}
