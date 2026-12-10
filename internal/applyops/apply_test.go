package applyops

import (
	"os"
	"strings"
	"testing"

	"xray-proxya/internal/config"
)

func TestBuildImpactDetectsPathdChanges(t *testing.T) {
	active := &config.UserConfig{Role: config.RoleServer}
	staging := &config.UserConfig{Role: config.RoleServer}
	staging.Path = config.PathConfig{Listen: "127.0.0.1:19090", Token: "token", IdleSeconds: 20}

	impact := BuildImpact(active, staging)
	if !impact.PathdConfigChanged || impact.XrayConfigChanged || impact.GatewayRuntimeChanged {
		t.Fatalf("path change impact = %#v", impact)
	}
	for _, section := range impact.ChangedSections {
		if section == "pathd" {
			return
		}
	}
	t.Fatalf("path change was not marked: %#v", impact.ChangedSections)
}

func TestBuildImpactRestartsGatewayOnlyForSelectedRelayPath(t *testing.T) {
	active := &config.UserConfig{
		Role:    config.RoleGateway,
		Gateway: config.GatewayConfig{RelayAlias: "a"},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "a", Path: &config.PathConfig{Token: "token-a"}},
			{Alias: "b", Path: &config.PathConfig{Token: "token-b"}},
		},
	}
	staging := *active
	staging.CustomOutbounds = append([]config.CustomOutbound(nil), active.CustomOutbounds...)
	endpoint := *staging.CustomOutbounds[1].Path
	endpoint.Token = "rotated-token-b"
	staging.CustomOutbounds[1].Path = &endpoint

	impact := BuildImpact(active, &staging)
	if impact.XrayConfigChanged || impact.GatewayRuntimeChanged {
		t.Fatalf("non-selected relay PathLink change should not restart Gateway: %#v", impact)
	}

	endpoint = *staging.CustomOutbounds[0].Path
	endpoint.Token = "rotated-token-a"
	staging.CustomOutbounds[0].Path = &endpoint
	impact = BuildImpact(active, &staging)
	if !impact.XrayConfigChanged || !impact.GatewayRuntimeChanged {
		t.Fatalf("selected relay PathLink change must restart Gateway: %#v", impact)
	}
}

func TestBuildDryRunPreview(t *testing.T) {
	impact := Impact{
		XrayConfigChanged:  true,
		SubListenerChanged: true,
		ChangedSections:    []string{"presets", "custom_outbounds"},
	}
	lines := BuildDryRunPreview(nil, nil, impact, Options{DryRun: true})
	fullText := strings.Join(lines, "\n")

	if !strings.Contains(fullText, "DRY-RUN: Changes preview") {
		t.Fatalf("missing dry-run header: %s", fullText)
	}
	if !strings.Contains(fullText, "Changed Sections : [presets custom_outbounds]") {
		t.Fatalf("missing changed sections: %s", fullText)
	}
	if !strings.Contains(fullText, "Core Service") {
		t.Fatalf("missing Core Service action: %s", fullText)
	}
	if !strings.Contains(fullText, "Subscription Service") {
		t.Fatalf("missing Subscription Service action: %s", fullText)
	}
}

func TestApplyPendingDryRunDoesNotCommit(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	active := &config.UserConfig{Role: config.RoleServer, UUID: "orig-uuid"}
	staging := &config.UserConfig{Role: config.RoleServer, UUID: "new-uuid"}
	if err := active.SaveEx(false); err != nil {
		t.Fatalf("save active: %v", err)
	}
	if err := staging.SaveEx(true); err != nil {
		t.Fatalf("save staging: %v", err)
	}

	lines, err := ApplyPending(Options{DryRun: true})
	if err != nil {
		t.Fatalf("ApplyPending dry-run failed: %v", err)
	}

	fullText := strings.Join(lines, "\n")
	if !strings.Contains(fullText, "DRY-RUN: Changes preview") {
		t.Fatalf("expected dry-run preview, got:\n%s", fullText)
	}
	if !strings.Contains(fullText, "uuid") {
		t.Fatalf("expected uuid in changed sections, got:\n%s", fullText)
	}

	// Staging must still exist!
	if !config.StagingExists() {
		t.Fatal("staging file should not have been removed or committed by dry-run")
	}

	loadedActive, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("load active: %v", err)
	}
	if loadedActive.UUID != "orig-uuid" {
		t.Fatalf("active config should remain untouched, got UUID=%s", loadedActive.UUID)
	}
}

func TestStoppedServiceActionableHints(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	active := &config.UserConfig{Role: config.RoleServer, UUID: "old-uuid"}
	staging := &config.UserConfig{Role: config.RoleServer, UUID: "new-uuid"}
	if err := active.SaveEx(false); err != nil {
		t.Fatalf("save active: %v", err)
	}
	if err := staging.SaveEx(true); err != nil {
		t.Fatalf("save staging: %v", err)
	}

	lines, err := ApplyPending(Options{Force: true})
	if err != nil {
		t.Fatalf("ApplyPending failed: %v", err)
	}

	fullText := strings.Join(lines, "\n")
	if !strings.Contains(fullText, "xray-proxya service start core") {
		t.Fatalf("expected actionable hint for stopped core service, got:\n%s", fullText)
	}
}

func TestBuildImpactDetectsEndpointChanges(t *testing.T) {
	active := &config.UserConfig{
		Role: config.RoleServer,
		Endpoints: map[string]config.EndpointConfig{
			"default":   {Type: config.EndpointTypeAuto, Family: "v4"},
			"to-remove": {Type: config.EndpointTypeStatic, Host: "old.example.com"},
			"to-modify": {Type: config.EndpointTypeStatic, Host: "mod1.example.com"},
		},
	}
	staging := &config.UserConfig{
		Role: config.RoleServer,
		Endpoints: map[string]config.EndpointConfig{
			"default":   {Type: config.EndpointTypeAuto, Family: "v4"},
			"to-modify": {Type: config.EndpointTypeStatic, Host: "mod2.example.com"},
			"to-add":    {Type: config.EndpointTypeStatic, Host: "new.example.com"},
		},
	}

	impact := BuildImpact(active, staging)
	if !impact.SubContentChanged {
		t.Fatal("expected SubContentChanged to be true on endpoint changes")
	}
	foundEndpointsSection := false
	for _, s := range impact.ChangedSections {
		if s == "endpoints" {
			foundEndpointsSection = true
			break
		}
	}
	if !foundEndpointsSection {
		t.Fatalf("expected 'endpoints' in changed sections, got %v", impact.ChangedSections)
	}

	diffText := strings.Join(impact.EndpointDiffs, "\n")
	if !strings.Contains(diffText, "Added endpoint 'to-add'") {
		t.Errorf("expected added endpoint diff, got: %s", diffText)
	}
	if !strings.Contains(diffText, "Modified endpoint 'to-modify'") {
		t.Errorf("expected modified endpoint diff, got: %s", diffText)
	}
	if !strings.Contains(diffText, "Removed endpoint 'to-remove'") {
		t.Errorf("expected removed endpoint diff, got: %s", diffText)
	}
}

func TestDryRunPreviewDisplaysEndpointDiffs(t *testing.T) {
	impact := Impact{
		ChangedSections: []string{"endpoints"},
		EndpointDiffs: []string{
			"Added endpoint 'hk-node' (static, target: hk.example.com)",
		},
	}
	lines := BuildDryRunPreview(nil, nil, impact, Options{DryRun: true})
	fullText := strings.Join(lines, "\n")

	if !strings.Contains(fullText, "Endpoint Changes :") {
		t.Fatalf("expected 'Endpoint Changes :' in dry-run preview, got:\n%s", fullText)
	}
	if !strings.Contains(fullText, "Added endpoint 'hk-node'") {
		t.Fatalf("expected 'Added endpoint 'hk-node'' in dry-run preview, got:\n%s", fullText)
	}
}

func TestApplyPendingDisplaysEndpointChanges(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tempDir)

	active := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-apply-ep",
		Endpoints: map[string]config.EndpointConfig{
			"default": {Type: config.EndpointTypeAuto, Family: "v4"},
		},
	}
	staging := &config.UserConfig{
		Role: config.RoleServer,
		UUID: "test-uuid-apply-ep",
		Endpoints: map[string]config.EndpointConfig{
			"default": {Type: config.EndpointTypeAuto, Family: "v4"},
			"my-ep":   {Type: config.EndpointTypeStatic, Host: "ep.example.com"},
		},
	}
	if err := active.SaveEx(false); err != nil {
		t.Fatalf("save active: %v", err)
	}
	if err := staging.SaveEx(true); err != nil {
		t.Fatalf("save staging: %v", err)
	}

	lines, err := ApplyPending(Options{Force: true})
	if err != nil {
		t.Fatalf("ApplyPending failed: %v", err)
	}

	fullText := strings.Join(lines, "\n")
	if !strings.Contains(fullText, "Endpoint changes:") {
		t.Fatalf("expected 'Endpoint changes:' in apply output, got:\n%s", fullText)
	}
	if !strings.Contains(fullText, "Added endpoint 'my-ep'") {
		t.Fatalf("expected 'Added endpoint 'my-ep'' in apply output, got:\n%s", fullText)
	}
}

func TestBuildImpactDetectsGatewayDNSAndTProxyPortChanges(t *testing.T) {
	baseActive := func() *config.UserConfig {
		return &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:        "tproxy",
				State:       "proxy",
				TProxyPort:  12345,
				DNSListen:   ":53",
				DNSStrategy: "UseIP",
				DNSServers:  []string{"1.1.1.1"},
				DNSRecords:  map[string][]string{"router.lan": {"10.0.82.1"}},
			},
		}
	}

	// 1. TProxyPort change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.TProxyPort = 12346
		impact := BuildImpact(active, staging)
		if !impact.GatewayRuntimeChanged || !impact.XrayConfigChanged {
			t.Errorf("TProxyPort change: expected GatewayRuntimeChanged and XrayConfigChanged to be true, got: %+v", impact)
		}
	}

	// 2. DNSListen change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.DNSListen = ":5353"
		impact := BuildImpact(active, staging)
		if !impact.GatewayRuntimeChanged || !impact.XrayConfigChanged {
			t.Errorf("DNSListen change: expected GatewayRuntimeChanged and XrayConfigChanged to be true, got: %+v", impact)
		}
	}

	// 3. DNSStrategy change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.DNSStrategy = "UseIPv4"
		impact := BuildImpact(active, staging)
		if !impact.XrayConfigChanged {
			t.Errorf("DNSStrategy change: expected XrayConfigChanged to be true, got: %+v", impact)
		}
		found := false
		for _, s := range impact.ChangedSections {
			if s == "gateway.dns" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected 'gateway.dns' in ChangedSections, got: %v", impact.ChangedSections)
		}
	}

	// 4. DNSServers change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.DNSServers = []string{"8.8.8.8"}
		impact := BuildImpact(active, staging)
		if !impact.XrayConfigChanged {
			t.Errorf("DNSServers change: expected XrayConfigChanged to be true, got: %+v", impact)
		}
	}

	// 5. DNSRecords change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.DNSRecords = map[string][]string{"router.lan": {"10.0.82.1", "fd00:82::1"}}
		impact := BuildImpact(active, staging)
		if !impact.XrayConfigChanged {
			t.Errorf("DNSRecords change: expected XrayConfigChanged to be true, got: %+v", impact)
		}
	}

	// 6. Initial apply with DNSListen
	{
		staging := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				DNSListen: ":53",
			},
		}
		impact := BuildImpact(nil, staging)
		if !impact.GatewayRuntimeChanged {
			t.Errorf("Initial apply with DNSListen: expected GatewayRuntimeChanged to be true, got: %+v", impact)
		}
	}
}

func TestBuildImpactGatewayRouter(t *testing.T) {
	baseActive := func() *config.UserConfig {
		return &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				State:        "proxy",
				LANEnabled:   true,
				LANInterface: "eth1",
				WANInterface: "eth0",
				NATDisabled:  false,
				Rules:        []config.GatewayRule{{Interface: "eth1", Target: "direct"}},
			},
		}
	}

	// 1. LANInterfaces change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.LANInterface = "eth1,eth2"
		staging.Gateway.LANInterfaces = []string{"eth1", "eth2"}
		impact := BuildImpact(active, staging)
		if !impact.GatewayRuntimeChanged || !impact.XrayConfigChanged {
			t.Errorf("LANInterfaces change: expected GatewayRuntimeChanged and XrayConfigChanged true, got: %+v", impact)
		}
	}

	// 2. WANInterface change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.WANInterface = "eth3"
		impact := BuildImpact(active, staging)
		if !impact.GatewayRuntimeChanged || !impact.XrayConfigChanged {
			t.Errorf("WANInterface change: expected GatewayRuntimeChanged and XrayConfigChanged true, got: %+v", impact)
		}
	}

	// 3. NATDisabled change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.NATDisabled = true
		impact := BuildImpact(active, staging)
		if !impact.GatewayRuntimeChanged || !impact.XrayConfigChanged {
			t.Errorf("NATDisabled change: expected GatewayRuntimeChanged and XrayConfigChanged true, got: %+v", impact)
		}
	}

	// 4. Rules change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.Rules = append(staging.Gateway.Rules, config.GatewayRule{MAC: "52:54:00:83:00:11", Target: "block"})
		impact := BuildImpact(active, staging)
		if !impact.GatewayRuntimeChanged || !impact.XrayConfigChanged {
			t.Errorf("Rules change: expected GatewayRuntimeChanged and XrayConfigChanged true, got: %+v", impact)
		}
	}

	// 5. Initial apply with Rules
	{
		staging := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Rules: []config.GatewayRule{{Interface: "eth1", Target: "direct"}},
			},
		}
		impact := BuildImpact(nil, staging)
		if !impact.GatewayRuntimeChanged {
			t.Errorf("Initial apply with Rules: expected GatewayRuntimeChanged true, got: %+v", impact)
		}
	}

	// 6. IsolatedInterfaces change
	{
		active := baseActive()
		staging := baseActive()
		staging.Gateway.IsolatedInterfaces = []string{"eth1"}
		impact := BuildImpact(active, staging)
		if !impact.GatewayRuntimeChanged || !impact.XrayConfigChanged {
			t.Errorf("IsolatedInterfaces change: expected GatewayRuntimeChanged and XrayConfigChanged true, got: %+v", impact)
		}
	}

	// 7. Initial apply with IsolatedInterfaces
	{
		staging := &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				IsolatedInterfaces: []string{"eth1"},
			},
		}
		impact := BuildImpact(nil, staging)
		if !impact.GatewayRuntimeChanged {
			t.Errorf("Initial apply with IsolatedInterfaces: expected GatewayRuntimeChanged true, got: %+v", impact)
		}
	}
}

func TestApplyPending_GatewayConfSync(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tmpDir)

	active := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			Mode:         "tproxy",
			WANInterface: "eth0",
			LANInterfaces: []string{"eth1"},
			LocalEnabled: true,
			LANEnabled:   true,
			RelayAlias:   "relay-a",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "relay-a", Enabled: true},
			{Alias: "relay-b", Enabled: true},
		},
	}
	if err := active.SaveEx(false); err != nil {
		t.Fatalf("failed to save active config: %v", err)
	}

	// 1. Initial check: clean
	lines, err := ApplyPending(Options{})
	if err != nil {
		t.Fatalf("ApplyPending failed: %v", err)
	}
	if len(lines) == 0 || !strings.Contains(lines[0], "clean") {
		t.Fatalf("expected clean message, got: %v", lines)
	}

	// 2. Create gateway.conf with a new rule
	confText := `# Gateway config test
def zone wan eth0
def zone lan eth1
def device test-dev mac=52:54:00:84:00:11
local -> relay-a
zone lan -> relay-a
device test-dev -> relay-b
`
	confPath := config.GetGatewayConfPathEx(true)
	if err := os.WriteFile(confPath, []byte(confText), 0600); err != nil {
		t.Fatalf("failed to write gateway.conf.staging: %v", err)
	}

	// 3. DryRun test: must detect changes without committing
	dryLines, err := ApplyPending(Options{DryRun: true})
	if err != nil {
		t.Fatalf("ApplyPending dry-run failed: %v", err)
	}
	fullDry := strings.Join(dryLines, "\n")
	if !strings.Contains(fullDry, "DRY-RUN: Changes preview") {
		t.Errorf("expected dry-run preview, got:\n%s", fullDry)
	}

	// 4. Force apply: commits the gateway.conf to active configuration
	_, err = ApplyPending(Options{Force: true})
	if err != nil {
		t.Fatalf("ApplyPending force failed: %v", err)
	}

	// 5. Verify active config has the new rule from gateway.conf
	loaded, err := config.LoadConfigEx(false)
	if err != nil {
		t.Fatalf("failed to reload active config: %v", err)
	}
	if len(loaded.Gateway.Rules) != 1 {
		t.Fatalf("expected 1 rule in active config, got %d: %+v", len(loaded.Gateway.Rules), loaded.Gateway.Rules)
	}
	rule := loaded.Gateway.Rules[0]
	if rule.MAC != "52:54:00:84:00:11" || rule.Target != "relay-b" {
		t.Errorf("expected rule MAC 52:54:00:84:00:11 -> relay-b, got: %+v", rule)
	}
}

func TestApplyPending_GatewayConfNonGatewayRoleNotice(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XRAY_PROXYA_CONFIG_DIR", tmpDir)

	active := &config.UserConfig{
		Role: config.RoleServer,
	}
	if err := active.SaveEx(false); err != nil {
		t.Fatalf("failed to save active config: %v", err)
	}

	confText := `def zone wan eth0
def zone lan eth1
local -> direct
`
	confPath := config.GetGatewayConfPathEx(false)
	if err := os.WriteFile(confPath, []byte(confText), 0600); err != nil {
		t.Fatalf("failed to write gateway.conf: %v", err)
	}

	// 1. Clean staging: apply pending should return warning along with clean message
	lines, err := ApplyPending(Options{})
	if err != nil {
		t.Fatalf("ApplyPending failed: %v", err)
	}
	joined := strings.Join(lines, "\n")
	expectedNotice := "⚠️  gateway.conf is present but current role is server (not gateway); gateway configuration will not be compiled/applied."
	if !strings.Contains(joined, expectedNotice) {
		t.Errorf("expected notice %q in clean apply output, got:\n%s", expectedNotice, joined)
	}

	// 2. Staged server change + dry-run: notice should be present in preview
	stg := &config.UserConfig{
		Role: config.RoleServer,
		Path: config.PathConfig{Listen: "127.0.0.1:19090", Token: "abc"},
	}
	if err := stg.SaveEx(true); err != nil {
		t.Fatalf("failed to save staging config: %v", err)
	}

	dryLines, err := ApplyPending(Options{DryRun: true})
	if err != nil {
		t.Fatalf("ApplyPending dry-run failed: %v", err)
	}
	joinedDry := strings.Join(dryLines, "\n")
	if !strings.Contains(joinedDry, expectedNotice) {
		t.Errorf("expected notice %q in dry-run preview, got:\n%s", expectedNotice, joinedDry)
	}

	// 3. Actual apply: notice should be in apply output
	applyLines, err := ApplyPending(Options{Force: true})
	if err != nil {
		t.Fatalf("ApplyPending force failed: %v", err)
	}
	joinedApply := strings.Join(applyLines, "\n")
	if !strings.Contains(joinedApply, expectedNotice) {
		t.Errorf("expected notice %q in apply output, got:\n%s", expectedNotice, joinedApply)
	}

	// 4. Role client notice
	activeClient := &config.UserConfig{Role: config.AppRole("client")}
	_ = activeClient.SaveEx(false)
	_ = config.ClearStaging()
	clientLines, err := ApplyPending(Options{})
	if err != nil {
		t.Fatalf("ApplyPending client role failed: %v", err)
	}
	joinedClient := strings.Join(clientLines, "\n")
	if !strings.Contains(joinedClient, "current role is client (not gateway)") {
		t.Errorf("expected client role notice, got:\n%s", joinedClient)
	}

	// 5. Uninitialized config notice
	_ = os.Remove(config.GetConfigPath())
	_ = os.Remove(config.GetConfigPath() + ".staging")
	uninitLines, err := ApplyPending(Options{})
	if err != nil {
		t.Fatalf("ApplyPending uninitialized failed: %v", err)
	}
	joinedUninit := strings.Join(uninitLines, "\n")
	if !strings.Contains(joinedUninit, "configuration is uninitialized") {
		t.Errorf("expected uninitialized notice, got:\n%s", joinedUninit)
	}
}

func TestBuildImpact_GatewayCustomOutboundsLocalRelayZoneDefaultsFailOpen(t *testing.T) {
	makeBase := func() *config.UserConfig {
		return &config.UserConfig{
			Role: config.RoleGateway,
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "r1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
			Gateway: config.GatewayConfig{
				Mode:       "tproxy",
				State:      "proxy",
				RelayAlias: "r1",
			},
		}
	}
	base := makeBase()

	stgOutbound := makeBase()
	stgOutbound.CustomOutbounds[0].Config = map[string]interface{}{"protocol": "blackhole"}
	impOut := BuildImpact(base, stgOutbound)
	if !impOut.XrayConfigChanged || !impOut.GatewayRuntimeChanged {
		t.Fatalf("custom outbound change on gateway must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impOut)
	}

	stgLocalRelay := makeBase()
	stgLocalRelay.Gateway.LocalRelay = "r1"
	impLR := BuildImpact(base, stgLocalRelay)
	if !impLR.XrayConfigChanged || !impLR.GatewayRuntimeChanged {
		t.Fatalf("LocalRelay change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impLR)
	}

	stgZone := makeBase()
	stgZone.Gateway.ZoneDefaultRelays = map[string]string{"eth1": "r1"}
	impZone := BuildImpact(base, stgZone)
	if !impZone.XrayConfigChanged || !impZone.GatewayRuntimeChanged {
		t.Fatalf("ZoneDefaultRelays change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impZone)
	}

	stgFailOpen := makeBase()
	stgFailOpen.Gateway.FailOpen = true
	impFO := BuildImpact(base, stgFailOpen)
	if !impFO.GatewayRuntimeChanged {
		t.Fatalf("FailOpen change must set GatewayRuntimeChanged: %+v", impFO)
	}

	// DNSMode equivalent unset vs intercept
	stgIntercept := makeBase()
	stgIntercept.Gateway.DNSMode = config.DNSModeIntercept
	impInt := BuildImpact(base, stgIntercept)
	if impInt.GatewayRuntimeChanged || impInt.XrayConfigChanged {
		t.Fatalf("unset vs intercept DNSMode should have no impact, got: %+v", impInt)
	}

	// DNSMode changed to local / off
	for _, mode := range []string{config.DNSModeLocal, config.DNSModeOff} {
		stgMode := makeBase()
		stgMode.Gateway.DNSMode = mode
		impMode := BuildImpact(base, stgMode)
		if !impMode.GatewayRuntimeChanged || !impMode.XrayConfigChanged {
			t.Fatalf("DNSMode change to %s must set GatewayRuntimeChanged and XrayConfigChanged, got: %+v", mode, impMode)
		}
	}

	// Initial apply with non-default DNSMode
	impInit := BuildImpact(nil, &config.UserConfig{
		Role:    config.RoleGateway,
		Gateway: config.GatewayConfig{DNSMode: config.DNSModeLocal},
	})
	if !impInit.GatewayRuntimeChanged {
		t.Fatalf("Initial apply with DNSMode=local must set GatewayRuntimeChanged, got: %+v", impInit)
	}
}

func TestBuildImpact_GatewayDomainRules(t *testing.T) {
	active := &config.UserConfig{
		Role: config.RoleGateway,
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "r1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "r2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
		Gateway: config.GatewayConfig{
			State:      "proxy",
			Mode:       "tproxy",
			LANEnabled: true,
			RelayAlias: "r1",
		},
	}
	staging := &config.UserConfig{
		Role:            active.Role,
		CustomOutbounds: active.CustomOutbounds,
		Gateway: config.GatewayConfig{
			State:      "proxy",
			Mode:       "tproxy",
			LANEnabled: true,
			RelayAlias: "r1",
			DomainRules: []config.GatewayDomainRule{
				{Domain: "openai.com", Target: "r2"},
			},
		},
	}

	impact := BuildImpact(active, staging)
	if !impact.XrayConfigChanged {
		t.Fatalf("DomainRules change must set XrayConfigChanged=true, got: %+v", impact)
	}
	if impact.GatewayRuntimeChanged {
		t.Fatalf("DomainRules change must not require nftables reload (GatewayRuntimeChanged=false), got: %+v", impact)
	}
	found := false
	for _, sec := range impact.ChangedSections {
		if sec == "gateway.domain_rules" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected 'gateway.domain_rules' in ChangedSections, got: %v", impact.ChangedSections)
	}
}

func TestBuildImpact_GatewaySplitProxy(t *testing.T) {
	makeBase := func() *config.UserConfig {
		return &config.UserConfig{
			Role: config.RoleGateway,
			Gateway: config.GatewayConfig{
				Mode:       "tproxy",
				State:      "proxy",
				RelayAlias: "r1",
			},
		}
	}
	base := makeBase()

	stgTCP := makeBase()
	stgTCP.Gateway.TCPRelay = "r2"
	impTCP := BuildImpact(base, stgTCP)
	if !impTCP.XrayConfigChanged || !impTCP.GatewayRuntimeChanged {
		t.Fatalf("TCPRelay change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impTCP)
	}

	stgUDP := makeBase()
	stgUDP.Gateway.UDPRelay = "r3"
	impUDP := BuildImpact(base, stgUDP)
	if !impUDP.XrayConfigChanged || !impUDP.GatewayRuntimeChanged {
		t.Fatalf("UDPRelay change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impUDP)
	}

	// Unset QUICPolicy vs explicit "udp" has no impact
	stgQUICDefault := makeBase()
	stgQUICDefault.Gateway.QUICPolicy = config.QUICPolicyUDP
	impQUICDef := BuildImpact(base, stgQUICDefault)
	if impQUICDef.XrayConfigChanged || impQUICDef.GatewayRuntimeChanged {
		t.Fatalf("unset vs udp QUICPolicy should have no impact: %+v", impQUICDef)
	}

	// QUICPolicy change to tcp triggers XrayConfigChanged
	stgQUICTCP := makeBase()
	stgQUICTCP.Gateway.QUICPolicy = config.QUICPolicyTCP
	impQUICTCP := BuildImpact(base, stgQUICTCP)
	if !impQUICTCP.XrayConfigChanged {
		t.Fatalf("QUICPolicy change must set XrayConfigChanged: %+v", impQUICTCP)
	}

	// LocalTCPRelay / ZoneDefaultUDPRelays change triggers both
	stgLocalSplit := makeBase()
	stgLocalSplit.Gateway.LocalTCPRelay = "r2"
	impLS := BuildImpact(base, stgLocalSplit)
	if !impLS.XrayConfigChanged || !impLS.GatewayRuntimeChanged {
		t.Fatalf("LocalTCPRelay change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impLS)
	}

	stgZoneSplit := makeBase()
	stgZoneSplit.Gateway.ZoneDefaultUDPRelays = map[string]string{"eth1": "r3"}
	impZS := BuildImpact(base, stgZoneSplit)
	if !impZS.XrayConfigChanged || !impZS.GatewayRuntimeChanged {
		t.Fatalf("ZoneDefaultUDPRelays change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impZS)
	}

	// Rule-level QUIC changes on local, zone, and client rules trigger both XrayConfigChanged and GatewayRuntimeChanged
	stgLocalQUIC := makeBase()
	stgLocalQUIC.Gateway.LocalQUICPolicy = config.QUICPolicyBlock
	impLQ := BuildImpact(base, stgLocalQUIC)
	if !impLQ.XrayConfigChanged || !impLQ.GatewayRuntimeChanged {
		t.Fatalf("LocalQUICPolicy change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impLQ)
	}

	stgZoneQUIC := makeBase()
	stgZoneQUIC.Gateway.ZoneDefaultQUICPolicies = map[string]string{"eth1": config.QUICPolicyBlock}
	impZQ := BuildImpact(base, stgZoneQUIC)
	if !impZQ.XrayConfigChanged || !impZQ.GatewayRuntimeChanged {
		t.Fatalf("ZoneDefaultQUICPolicies change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impZQ)
	}

	stgRuleQUIC := makeBase()
	stgRuleQUIC.Gateway.Rules = []config.GatewayRule{{MAC: "52:54:00:83:00:11", Target: "r1", QUICPolicy: config.QUICPolicyBlock}}
	impRQ := BuildImpact(base, stgRuleQUIC)
	if !impRQ.XrayConfigChanged || !impRQ.GatewayRuntimeChanged {
		t.Fatalf("GatewayRule.QUICPolicy change must set XrayConfigChanged and GatewayRuntimeChanged: %+v", impRQ)
	}

	// Global QUICPolicy change that alters TProxy bindings (direct udp=block under quic=udp vs quic=tcp)
	// must also trigger GatewayRuntimeChanged.
	baseDirBlk := makeBase()
	baseDirBlk.Gateway.RelayAlias = "direct"
	baseDirBlk.Gateway.Rules = []config.GatewayRule{{MAC: "52:54:00:83:00:11", Target: "direct", UDPTarget: "block"}}
	stgDirBlk := makeBase()
	stgDirBlk.Gateway.RelayAlias = "direct"
	stgDirBlk.Gateway.QUICPolicy = config.QUICPolicyTCP
	stgDirBlk.Gateway.Rules = []config.GatewayRule{{MAC: "52:54:00:83:00:11", Target: "direct", UDPTarget: "block"}}
	impDirBlk := BuildImpact(baseDirBlk, stgDirBlk)
	if !impDirBlk.XrayConfigChanged || !impDirBlk.GatewayRuntimeChanged {
		t.Fatalf("global QUICPolicy change altering TProxy bindings must set both XrayConfigChanged and GatewayRuntimeChanged: %+v", impDirBlk)
	}

	// Initial apply with LocalQUICPolicy / ZoneDefaultQUICPolicies sets GatewayRuntimeChanged
	initCfg := &config.UserConfig{
		Role: config.RoleGateway,
		Gateway: config.GatewayConfig{
			LocalQUICPolicy: config.QUICPolicyBlock,
		},
	}
	if impInit := BuildImpact(nil, initCfg); !impInit.GatewayRuntimeChanged {
		t.Fatalf("initial apply with LocalQUICPolicy must set GatewayRuntimeChanged: %+v", impInit)
	}
}



