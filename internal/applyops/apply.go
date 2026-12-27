package applyops

import (
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"xray-proxya/internal/config"
	"xray-proxya/internal/endpoint"
	"xray-proxya/internal/gatewayconf"
	"xray-proxya/internal/presets"
	"xray-proxya/internal/service"
)

type Impact struct {
	XrayConfigChanged     bool
	SubListenerChanged    bool
	SubContentChanged     bool
	GatewayRuntimeChanged bool
	PathdConfigChanged    bool
	ChangedSections       []string
	EndpointDiffs         []string
}

type Options struct {
	Force  bool
	Full   bool
	DryRun bool
	Start  bool
	Hard   bool
}

func ApplyPending(opts Options) ([]string, error) {
	var result []string
	var applyErr error
	if err := config.WithLifecycleLock(func() error {
		result, applyErr = applyPendingLocked(opts)
		return applyErr
	}); err != nil {
		return result, err
	}
	return result, applyErr
}

func applyPendingLocked(opts Options) ([]string, error) {
	var dryRunInMemoryCfg *config.UserConfig
	var directConfCfg *config.UserConfig
	var gatewayWarning string
	if config.GatewayConfStaged() || config.GatewayConfExists() {
		confPath := config.GetGatewayConfPathEx(true)
		if !config.GatewayConfStaged() {
			confPath = config.GetGatewayConfPathEx(false)
		}
		activeCfg, _ := config.LoadConfigEx(false)
		stagingCfg, _ := config.LoadConfigEx(true)
		baseCfg := stagingCfg
		if baseCfg == nil && activeCfg != nil {
			cp := *activeCfg
			baseCfg = &cp
		}
		if baseCfg != nil {
			if baseCfg.Role == config.RoleGateway {
				data, err := os.ReadFile(confPath)
				if err != nil {
					return nil, fmt.Errorf("failed to read %s: %w", confPath, err)
				}
				// AUTO-CONFIG conflicts (same canonical `set` key defined both
				// inside and outside AUTO-CONFIG) block apply before parse/
				// compile (CLI and TUI alike, incl. --force/--dry-run). A `set`
				// key present ONLY outside AUTO-CONFIG is user-owned READ ONLY
				// and allowed.
				if conflicts := gatewayconf.DetectConflicts(string(data)); len(conflicts) > 0 {
					return nil, fmt.Errorf("AUTO-CONFIG conflicts in %s:\n%s\nMove the line into the AUTO-CONFIG block or delete it, then retry.", confPath, strings.Join(conflicts, "\n"))
				}
				ast, err := gatewayconf.Parse(string(data))
				if err != nil {
					return nil, fmt.Errorf("syntax error in %s: %w", confPath, err)
				}
				compiledGw, err := gatewayconf.Compile(ast, gatewayconf.WithUserConfig(baseCfg))
				if err != nil {
					return nil, fmt.Errorf("compile error in %s: %w", confPath, err)
				}

				gatewayChanged := activeCfg == nil || !reflect.DeepEqual(activeCfg.Gateway, *compiledGw)
				if gatewayChanged || config.StagingExists() {
					baseCfg.Gateway = *compiledGw
					if opts.DryRun && !config.StagingExists() {
						dryRunInMemoryCfg = baseCfg
					} else if !config.StagingExists() && gatewayChanged {
						directConfCfg = baseCfg
					}
				}
			} else {
				roleDesc := string(baseCfg.Role)
				if roleDesc == "" {
					roleDesc = "unset"
				}
				gatewayWarning = fmt.Sprintf("⚠️  gateway.conf is present but current role is %s (not gateway); gateway configuration will not be compiled/applied.", roleDesc)
			}
		} else {
			gatewayWarning = "⚠️  gateway.conf is present but configuration is uninitialized (not gateway role); gateway configuration will not be compiled/applied."
		}
	}

	if !config.StagingExists() && dryRunInMemoryCfg == nil && directConfCfg == nil {
		if gatewayWarning != "" {
			return []string{
				gatewayWarning,
				"ℹ️  No pending changes in STAGING (working configuration is clean).",
			}, nil
		}
		return []string{"ℹ️  No pending changes in STAGING (working configuration is clean)."}, nil
	}

	activeCfg, err := config.LoadConfigEx(false)
	if err != nil {
		activeCfg = nil
	}
	var cfg *config.UserConfig
	if dryRunInMemoryCfg != nil {
		cfg = dryRunInMemoryCfg
	} else if directConfCfg != nil {
		cfg = directConfCfg
	} else {
		cfg, err = config.LoadConfigEx(true)
		if err != nil {
			return nil, fmt.Errorf("failed to load STAGING config: %w", err)
		}
	}

	if cfg.Role == config.RoleServer && cfg.Mirror.Enabled {
		if err := config.ValidateMirror(cfg); err != nil {
			return nil, err
		}
	}

	if cfg.Role == config.RoleGateway {
		if err := config.ValidateGatewayMode(cfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayDNS(cfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayRulesForMode(cfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayRuleTargets(cfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayInterfaces(cfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayPorts(cfg); err != nil {
			return nil, err
		}
		if err := config.ValidateGatewayReloadDrain(cfg); err != nil {
			return nil, err
		}
		for _, pf := range cfg.Gateway.PortForwards {
			if err := config.ValidatePortForwardRule(pf); err != nil {
				return nil, err
			}
		}
	}

	impact := BuildImpact(activeCfg, cfg)

	if opts.DryRun {
		preview := BuildDryRunPreview(activeCfg, cfg, impact, opts)
		if gatewayWarning != "" {
			preview = append([]string{gatewayWarning}, preview...)
		}
		return preview, nil
	}

	if err := presets.RegenerateMarkedModes(cfg); err != nil {
		return nil, fmt.Errorf("failed to regenerate preset secrets: %w", err)
	}
	if err := cfg.SaveEx(true); err != nil {
		return nil, fmt.Errorf("failed to persist regenerated STAGING config: %w", err)
	}

	gatewaySyncRequired := cfg.Role == config.RoleGateway && impact.GatewayRuntimeChanged

	actx := &ApplyContext{
		Options:             opts,
		ActiveCfg:           activeCfg,
		StagingCfg:          cfg,
		Impact:              impact,
		GatewaySyncRequired: gatewaySyncRequired,
		Lines:               make([]string, 0, 16),
	}
	if gatewayWarning != "" {
		actx.AppendLine(gatewayWarning)
	}

	// Record validation hints
	validateXray := opts.Full || impact.XrayConfigChanged
	if opts.Force {
		actx.AppendLine("⚠️  Skipping validation due to --force flag.")
	} else if !validateXray {
		actx.AppendLine("ℹ️  No Xray-facing changes detected; skipping Xray validation.")
	}

	pipeline := NewApplyPipeline()
	if err := pipeline.Execute(actx); err != nil {
		return actx.Lines, err
	}

	if !actx.XrayRestarted && !actx.SubRestarted {
		actx.AppendLine("✅ Changes committed without service restart.")
	} else {
		actx.AppendLine("✅ All changes applied.")
	}

	return actx.Lines, nil
}

func ClearPending() error {
	return config.ClearStaging()
}

// DiffEndpoints compares active and staging Endpoints maps and returns a list of formatted change descriptions.
func DiffEndpoints(active, staging map[string]config.EndpointConfig) []string {
	var diffs []string
	// Check added or modified
	for name, stgEp := range staging {
		actEp, exists := active[name]
		if !exists {
			target := endpoint.GetTargetDescription(stgEp)
			diffs = append(diffs, fmt.Sprintf("Added endpoint '%s' (%s, target: %s)", name, stgEp.Type, target))
		} else if !reflect.DeepEqual(actEp, stgEp) {
			oldTarget := endpoint.GetTargetDescription(actEp)
			newTarget := endpoint.GetTargetDescription(stgEp)
			diffs = append(diffs, fmt.Sprintf("Modified endpoint '%s' (%s -> %s, target: %s -> %s)", name, actEp.Type, stgEp.Type, oldTarget, newTarget))
		}
	}
	// Check removed
	for name, actEp := range active {
		if _, exists := staging[name]; !exists {
			target := endpoint.GetTargetDescription(actEp)
			diffs = append(diffs, fmt.Sprintf("Removed endpoint '%s' (%s, target: %s)", name, actEp.Type, target))
		}
	}
	sort.Strings(diffs)
	return diffs
}

func BuildImpact(activeCfg, stagingCfg *config.UserConfig) Impact {
	impact := Impact{}
	if stagingCfg == nil {
		return impact
	}
	if activeCfg == nil {
		impact.XrayConfigChanged = true
		impact.SubListenerChanged = stagingCfg.AdminSub.Port > 0 || stagingCfg.SubPort > 0
		impact.SubContentChanged = stagingCfg.AdminSub.Token != "" || len(stagingCfg.Subscriptions) > 0 || len(stagingCfg.Endpoints) > 0
		impact.GatewayRuntimeChanged = stagingCfg.Gateway.LocalEnabled ||
			stagingCfg.Gateway.LANEnabled ||
			stagingCfg.Gateway.DNSListen != "" ||
			stagingCfg.Gateway.EffectiveDNSMode() != config.DNSModeIntercept ||
			stagingCfg.Gateway.TCPRelay != "" ||
			stagingCfg.Gateway.UDPRelay != "" ||
			stagingCfg.Gateway.EffectiveQUICPolicy() != config.QUICPolicyUDP ||
			stagingCfg.Gateway.LocalRelay != "" ||
			stagingCfg.Gateway.LocalTCPRelay != "" ||
			stagingCfg.Gateway.LocalUDPRelay != "" ||
			stagingCfg.Gateway.LocalQUICPolicy != "" ||
			stagingCfg.Gateway.FailOpen ||
			len(stagingCfg.Gateway.ZoneDefaultRelays) > 0 ||
			len(stagingCfg.Gateway.ZoneDefaultTCPRelays) > 0 ||
			len(stagingCfg.Gateway.ZoneDefaultUDPRelays) > 0 ||
			len(stagingCfg.Gateway.ZoneDefaultQUICPolicies) > 0 ||
			len(stagingCfg.Gateway.Rules) > 0 ||
			len(stagingCfg.Gateway.EffectiveLANInterfaces()) > 0 ||
			len(stagingCfg.Gateway.PortForwards) > 0 ||
			len(stagingCfg.Gateway.EffectiveIsolatedInterfaces()) > 0
		impact.PathdConfigChanged = stagingCfg.Role == config.RoleServer && stagingCfg.Path.Token != ""
		impact.ChangedSections = []string{"initial_apply"}
		if len(stagingCfg.Endpoints) > 0 {
			impact.EndpointDiffs = DiffEndpoints(nil, stagingCfg.Endpoints)
		}
		return impact
	}

	mark := func(section string) {
		for _, existing := range impact.ChangedSections {
			if existing == section {
				return
			}
		}
		impact.ChangedSections = append(impact.ChangedSections, section)
	}

	if activeCfg.Role != stagingCfg.Role {
		impact.XrayConfigChanged = true
		impact.SubContentChanged = true
		mark("role")
	}
	if activeCfg.UUID != stagingCfg.UUID {
		impact.XrayConfigChanged = true
		impact.SubContentChanged = true
		mark("uuid")
	}
	if activeCfg.APIInbound != stagingCfg.APIInbound {
		impact.XrayConfigChanged = true
		mark("api_inbound")
	}
	if activeCfg.TestInbound != stagingCfg.TestInbound {
		impact.XrayConfigChanged = true
		mark("test_inbound")
	}
	if activeCfg.SkinPort != stagingCfg.SkinPort {
		impact.XrayConfigChanged = true
		mark("skin_port")
	}
	if activeCfg.Mirror != stagingCfg.Mirror {
		impact.XrayConfigChanged = true
		mark("mirror")
	}
	if !reflect.DeepEqual(activeCfg.Presets, stagingCfg.Presets) {
		impact.XrayConfigChanged = true
		impact.SubContentChanged = true
		mark("presets")
	}
	if customOutboundsAffectXray(activeCfg.CustomOutbounds, stagingCfg.CustomOutbounds) {
		impact.XrayConfigChanged = true
		impact.SubContentChanged = true
		if stagingCfg.Role == config.RoleGateway || activeCfg.Role == config.RoleGateway {
			impact.GatewayRuntimeChanged = true
		}
		mark("custom_outbounds")
	}
	if relayPathCredentialsChanged(activeCfg, stagingCfg) {
		mark("relay.path")
		if activeCfg.Gateway.RelayAlias == stagingCfg.Gateway.RelayAlias &&
			stagingCfg.Gateway.RelayAlias != "" &&
			selectedRelayPathChanged(activeCfg, stagingCfg) {
			impact.XrayConfigChanged = true
			impact.GatewayRuntimeChanged = true
		}
	}
	if guestsAffectXray(activeCfg.Guests, stagingCfg.Guests) {
		impact.XrayConfigChanged = true
		mark("guests")
	}
	if guestsAffectGuestSub(activeCfg.Guests, stagingCfg.Guests) {
		impact.SubContentChanged = true
		mark("guest_sub")
	}
	if activeCfg.Gateway.RelayAlias != stagingCfg.Gateway.RelayAlias {
		impact.XrayConfigChanged = true
		impact.GatewayRuntimeChanged = true
		impact.SubContentChanged = true
		mark("gateway.relay_alias")
	}
	if activeCfg.Gateway.TCPRelay != stagingCfg.Gateway.TCPRelay {
		impact.XrayConfigChanged = true
		impact.GatewayRuntimeChanged = true
		mark("gateway.tcp_relay")
	}
	if activeCfg.Gateway.UDPRelay != stagingCfg.Gateway.UDPRelay {
		impact.XrayConfigChanged = true
		impact.GatewayRuntimeChanged = true
		mark("gateway.udp_relay")
	}
	if activeCfg.Gateway.EffectiveQUICPolicy() != stagingCfg.Gateway.EffectiveQUICPolicy() {
		impact.XrayConfigChanged = true
		if !reflect.DeepEqual(config.GatewayTProxyBindings(activeCfg), config.GatewayTProxyBindings(stagingCfg)) {
			impact.GatewayRuntimeChanged = true
		}
		mark("gateway.quic")
	}
	if activeCfg.Gateway.EffectiveFailoverMode() != stagingCfg.Gateway.EffectiveFailoverMode() ||
		activeCfg.Gateway.EffectiveFailoverProbeURL() != stagingCfg.Gateway.EffectiveFailoverProbeURL() {
		impact.XrayConfigChanged = true
		mark("gateway.failover")
	}
	if activeCfg.Gateway.RelayFallback != stagingCfg.Gateway.RelayFallback ||
		activeCfg.Gateway.LocalFallback != stagingCfg.Gateway.LocalFallback ||
		!reflect.DeepEqual(activeCfg.Gateway.ZoneDefaultFallbacks, stagingCfg.Gateway.ZoneDefaultFallbacks) {
		impact.XrayConfigChanged = true
		if !reflect.DeepEqual(config.GatewayTProxyBindings(activeCfg), config.GatewayTProxyBindings(stagingCfg)) {
			impact.GatewayRuntimeChanged = true
		}
		mark("gateway.failover")
	}
	if !reflect.DeepEqual(activeCfg.Gateway.BypassCountries, stagingCfg.Gateway.BypassCountries) {
		impact.XrayConfigChanged = true
		impact.GatewayRuntimeChanged = true
		mark("gateway.bypass_countries")
	}
	if !reflect.DeepEqual(activeCfg.Path, stagingCfg.Path) {
		if stagingCfg.Role == config.RoleServer {
			impact.PathdConfigChanged = true
			mark("pathd")
		} else {
			mark("path")
		}
	}
	if !reflect.DeepEqual(activeCfg.AdminSub, stagingCfg.AdminSub) {
		impact.SubListenerChanged = true
		impact.SubContentChanged = true
		mark("admin_sub")
	}
	if activeCfg.SubPort != stagingCfg.SubPort {
		impact.SubListenerChanged = true
		mark("sub_port")
	}
	if activeCfg.GuestSubPort != stagingCfg.GuestSubPort || activeCfg.GuestSubBind != stagingCfg.GuestSubBind {
		impact.SubListenerChanged = true
		mark("guest_sub_listener")
	}
	if activeCfg.GuestSubAddress != stagingCfg.GuestSubAddress {
		impact.SubContentChanged = true
		mark("guest_sub_address")
	}
	if activeCfg.AddressSub != stagingCfg.AddressSub || activeCfg.AddressNode != stagingCfg.AddressNode {
		impact.SubContentChanged = true
		mark("address_sub_node")
	}
	if activeCfg.GateURL != stagingCfg.GateURL {
		impact.SubContentChanged = true
		mark("gate_url")
	}
	if !reflect.DeepEqual(activeCfg.Endpoints, stagingCfg.Endpoints) {
		impact.SubContentChanged = true
		mark("endpoints")
		impact.EndpointDiffs = DiffEndpoints(activeCfg.Endpoints, stagingCfg.Endpoints)
	}
	if !reflect.DeepEqual(activeCfg.Subscriptions, stagingCfg.Subscriptions) {
		impact.SubContentChanged = true
		mark("subscriptions")
	}
	if !reflect.DeepEqual(activeCfg.IPv6Rotation, stagingCfg.IPv6Rotation) || !reflect.DeepEqual(activeCfg.IPv6Rotations, stagingCfg.IPv6Rotations) {
		impact.SubContentChanged = true
		mark("ipv6_rotation")
	}

	if activeCfg.Gateway.LocalEnabled != stagingCfg.Gateway.LocalEnabled ||
		activeCfg.Gateway.LANEnabled != stagingCfg.Gateway.LANEnabled ||
		activeCfg.Gateway.FailOpen != stagingCfg.Gateway.FailOpen ||
		activeCfg.Gateway.LocalRelay != stagingCfg.Gateway.LocalRelay ||
		activeCfg.Gateway.LocalTCPRelay != stagingCfg.Gateway.LocalTCPRelay ||
		activeCfg.Gateway.LocalUDPRelay != stagingCfg.Gateway.LocalUDPRelay ||
		activeCfg.Gateway.LocalQUICPolicy != stagingCfg.Gateway.LocalQUICPolicy ||
		!reflect.DeepEqual(activeCfg.Gateway.ZoneDefaultRelays, stagingCfg.Gateway.ZoneDefaultRelays) ||
		!reflect.DeepEqual(activeCfg.Gateway.ZoneDefaultTCPRelays, stagingCfg.Gateway.ZoneDefaultTCPRelays) ||
		!reflect.DeepEqual(activeCfg.Gateway.ZoneDefaultUDPRelays, stagingCfg.Gateway.ZoneDefaultUDPRelays) ||
		!reflect.DeepEqual(activeCfg.Gateway.ZoneDefaultQUICPolicies, stagingCfg.Gateway.ZoneDefaultQUICPolicies) ||
		activeCfg.Gateway.Mode != stagingCfg.Gateway.Mode ||
		activeCfg.Gateway.EffectiveTUNEnabled() != stagingCfg.Gateway.EffectiveTUNEnabled() ||
		activeCfg.Gateway.LANInterface != stagingCfg.Gateway.LANInterface ||
		!reflect.DeepEqual(activeCfg.Gateway.EffectiveLANInterfaces(), stagingCfg.Gateway.EffectiveLANInterfaces()) ||
		!reflect.DeepEqual(activeCfg.Gateway.EffectiveIsolatedInterfaces(), stagingCfg.Gateway.EffectiveIsolatedInterfaces()) ||
		activeCfg.Gateway.WANInterface != stagingCfg.Gateway.WANInterface ||
		activeCfg.Gateway.NATDisabled != stagingCfg.Gateway.NATDisabled ||
		!reflect.DeepEqual(activeCfg.Gateway.Rules, stagingCfg.Gateway.Rules) ||
		!reflect.DeepEqual(activeCfg.Gateway.DestRules, stagingCfg.Gateway.DestRules) ||
		!reflect.DeepEqual(activeCfg.Gateway.PortForwards, stagingCfg.Gateway.PortForwards) ||
		activeCfg.Gateway.State != stagingCfg.Gateway.State ||
		activeCfg.Gateway.TProxyPort != stagingCfg.Gateway.TProxyPort ||
		activeCfg.Gateway.DNSListen != stagingCfg.Gateway.DNSListen ||
		activeCfg.Gateway.EffectiveDNSMode() != stagingCfg.Gateway.EffectiveDNSMode() ||
		!reflect.DeepEqual(activeCfg.Gateway.BypassDNS, stagingCfg.Gateway.BypassDNS) {
		impact.GatewayRuntimeChanged = true
		impact.XrayConfigChanged = true
		mark("gateway.runtime")
	}

	if activeCfg.Gateway.DNSStrategy != stagingCfg.Gateway.DNSStrategy ||
		!reflect.DeepEqual(activeCfg.Gateway.DNSServers, stagingCfg.Gateway.DNSServers) ||
		activeCfg.Gateway.BootstrapDNS != stagingCfg.Gateway.BootstrapDNS ||
		!reflect.DeepEqual(activeCfg.Gateway.DNSRecords, stagingCfg.Gateway.DNSRecords) {
		impact.XrayConfigChanged = true
		mark("gateway.dns")
	}

	if !reflect.DeepEqual(activeCfg.Gateway.DomainRules, stagingCfg.Gateway.DomainRules) {
		impact.XrayConfigChanged = true
		mark("gateway.domain_rules")
	}

	if activeCfg.Gateway.ReloadDrain != stagingCfg.Gateway.ReloadDrain {
		mark("gateway.reload_drain")
		if (activeCfg.Gateway.EffectiveReloadDrain() > 0) != (stagingCfg.Gateway.EffectiveReloadDrain() > 0) {
			impact.GatewayRuntimeChanged = true
		}
	}

	return impact
}

func customOutboundsAffectXray(active, staging []config.CustomOutbound) bool {
	activeCopy := append([]config.CustomOutbound(nil), active...)
	stagingCopy := append([]config.CustomOutbound(nil), staging...)
	for i := range activeCopy {
		activeCopy[i].Path = nil
	}
	for i := range stagingCopy {
		stagingCopy[i].Path = nil
	}
	return !reflect.DeepEqual(activeCopy, stagingCopy)
}

func relayPathCredentialsChanged(active, staging *config.UserConfig) bool {
	if active == nil || staging == nil {
		return false
	}
	byAlias := make(map[string]*config.PathConfig, len(active.CustomOutbounds))
	for i := range active.CustomOutbounds {
		byAlias[active.CustomOutbounds[i].Alias] = active.CustomOutbounds[i].Path
	}
	for i := range staging.CustomOutbounds {
		outbound := &staging.CustomOutbounds[i]
		if !reflect.DeepEqual(byAlias[outbound.Alias], outbound.Path) {
			return true
		}
		delete(byAlias, outbound.Alias)
	}
	return len(byAlias) != 0
}

func selectedRelayPathChanged(active, staging *config.UserConfig) bool {
	if active == nil || staging == nil || active.Gateway.RelayAlias == "" ||
		active.Gateway.RelayAlias != staging.Gateway.RelayAlias {
		return false
	}
	return !reflect.DeepEqual(pathForRelay(active, active.Gateway.RelayAlias), pathForRelay(staging, staging.Gateway.RelayAlias))
}

func pathForRelay(cfg *config.UserConfig, alias string) *config.PathConfig {
	for i := range cfg.CustomOutbounds {
		if cfg.CustomOutbounds[i].Alias == alias {
			return cfg.CustomOutbounds[i].Path
		}
	}
	return nil
}

func syncPathdConfig(cfg *config.UserConfig) error {
	if cfg == nil || cfg.Role != config.RoleServer {
		return nil
	}
	path := service.PathdConfigPath()
	if cfg.Path.Token == "" {
		if os.Geteuid() == 0 && service.IsUnitActive(service.PathdUnit) {
			return fmt.Errorf("Pathd is active; disable or stop it with the service command before removing its configuration")
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := service.WritePathdConfig(cfg); err != nil {
		return err
	}
	if os.Geteuid() == 0 && service.IsUnitActive(service.PathdUnit) {
		if err := service.Restart(service.PathdUnit); err != nil {
			return fmt.Errorf("restart active Pathd service: %w", err)
		}
	}
	return nil
}

func HasSubServiceInstalled() bool {
	return service.IsUnitInstalled(service.SubUnit)
}

func RestartSubServiceIfInstalled() error {
	if !HasSubServiceInstalled() {
		return nil
	}
	return service.Restart(service.SubUnit)
}

func AnySubServiceActive() bool {
	return service.IsUnitActive(service.SubUnit)
}

func IsPathdServiceActive() bool {
	if os.Geteuid() != 0 {
		return false
	}
	return service.IsUnitActive(service.PathdUnit)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func subServicePath() string {
	return service.ManagedUnitPath(service.SubUnit)
}

func guestsAffectXray(activeGuests, stagingGuests []config.GuestConfig) bool {
	if len(activeGuests) != len(stagingGuests) {
		return true
	}
	for i := range activeGuests {
		a := activeGuests[i]
		b := stagingGuests[i]
		if a.Alias != b.Alias ||
			a.UUID != b.UUID ||
			a.Enabled != b.Enabled ||
			a.OutboundLink != b.OutboundLink ||
			!reflect.DeepEqual(a.OutboundConf, b.OutboundConf) {
			return true
		}
	}
	return false
}

func guestsAffectGuestSub(activeGuests, stagingGuests []config.GuestConfig) bool {
	if len(activeGuests) != len(stagingGuests) {
		return true
	}
	for i := range activeGuests {
		if !reflect.DeepEqual(activeGuests[i], stagingGuests[i]) {
			return true
		}
	}
	return false
}

// BuildDryRunPreview formats the dry-run inspection output without altering any system state.
func BuildDryRunPreview(activeCfg, stagingCfg *config.UserConfig, impact Impact, opts Options) []string {
	lines := []string{
		"🔎 DRY-RUN: Changes preview (No files modified, no services affected)",
		"----------------------------------------------------------------------",
	}

	sectionsStr := fmt.Sprintf("%v", impact.ChangedSections)
	if len(impact.ChangedSections) == 0 {
		sectionsStr = "[]"
	}
	lines = append(lines, fmt.Sprintf("Changed Sections : %s", sectionsStr))
	if len(impact.EndpointDiffs) > 0 {
		lines = append(lines, "Endpoint Changes :")
		for _, diff := range impact.EndpointDiffs {
			lines = append(lines, fmt.Sprintf("  • %s", diff))
		}
	}
	lines = append(lines, "Service Actions:")

	var actions []string

	// 1. Core Service
	if opts.Full || impact.XrayConfigChanged {
		coreActive := service.IsUnitActive(service.MainUnit)
		if coreActive {
			if canGracefulHandover(activeCfg, stagingCfg, opts) {
				actions = append(actions, fmt.Sprintf("  - Core Service        : [State: Active]  -> Will GRACEFUL RELOAD (drain up to %ds)", stagingCfg.Gateway.EffectiveReloadDrain()))
			} else if opts.Hard {
				actions = append(actions, "  - Core Service        : [State: Active]  -> Will RESTART (--hard requested)")
			} else {
				actions = append(actions, "  - Core Service        : [State: Active]  -> Will RESTART")
			}
		} else {
			if opts.Start {
				actions = append(actions, "  - Core Service        : [State: Stopped] -> Will START (--start requested)")
			} else {
				actions = append(actions, "  - Core Service        : [State: Stopped] -> Will keep STOPPED (config only)")
			}
		}
	}

	// 2. Subscription Service
	if opts.Full || impact.SubListenerChanged {
		subActive := service.IsUnitActive(service.SubUnit)
		if subActive {
			actions = append(actions, "  - Subscription Service: [State: Active]  -> Will RESTART")
		} else {
			if opts.Start {
				actions = append(actions, "  - Subscription Service: [State: Stopped] -> Will START (--start requested)")
			} else {
				actions = append(actions, "  - Subscription Service: [State: Stopped] -> Will keep STOPPED (config only)")
			}
		}
	} else if impact.SubContentChanged {
		actions = append(actions, "  - Subscription Service: (Hot-reload on next request, no restart needed)")
	}

	// 3. Pathd Service
	if impact.PathdConfigChanged {
		pathdActive := service.IsUnitActive(service.PathdUnit)
		if pathdActive {
			actions = append(actions, "  - Pathd Service       : [State: Active]  -> Will RESTART")
		} else {
			if opts.Start {
				actions = append(actions, "  - Pathd Service       : [State: Stopped] -> Will START (--start requested)")
			} else {
				actions = append(actions, "  - Pathd Service       : [State: Stopped] -> Will keep STOPPED (config only)")
			}
		}
	}

	if len(actions) == 0 {
		lines = append(lines, "  (No services affected; configuration changes take effect without restart)")
	} else {
		lines = append(lines, actions...)
	}

	lines = append(lines, "----------------------------------------------------------------------")
	return lines
}
