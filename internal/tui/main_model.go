/*
================================================================================
                       XRAY-PROXYA TUI DESIGN PRINCIPLES
================================================================================
1. STAGING-FIRST ARCHITECTURE:
   - All configuration modifications (Presets, Relays, Guests, Gateway config)
     are staged immediately in staging memory/file.
   - Global [A] applies pending changes with validation; [U] discards (Undo).
   - [X] Remove directly deletes items from staging without modals because
     staging safety guarantees undoability.

2. CLEAN INFORMATION BAR (INFO PANE):
   - Content is pure data (links, details, logs, metrics). No key hints inside.
   - In-place interaction: [Enter] on multi-choice items or [Z] Zero opens
     prompt/selection directly inside the Info Bar.
   - All prompt titles and labels use regular non-bold blue styling.
   - Large Info Mode [+/-] expands height to 40% of terminal for deep inspection.
   - Transient messages (status/notice) temporarily take over Info Bar content
     for 1 second before reverting to underlying data.
   - Sticky Override messages (e.g. system call exit!=0 error output or in-flight
     test state) replace normal info until user interacts or test finishes.
   - Relay test/info/speed results are preserved in memory per item until exit.

3. DUAL-CLIPBOARD & TERMINAL INTEGRATION:
   - [C] Copy triggers OSC 52 (remote SSH/local clipboard write) + local clipboard.
   - Visual feedback: [C] Copy badge in footer glows GREEN for 1s upon copying.
   - OSC 8 hyperlinking is attached directly to the [C] Copy footer badge.

4. HARMONIZED SHORTCUTS & NAVIGATION:
   - [Space] universally toggles boolean states across all tabs.
   - [Enter] universally activates in-bar selection for multi-choice options.
   - [L] triggers a one-time log tail snapshot.
   - [F] triggers live log follow mode (Green Title), stops on any keypress.
   - Footer auto-wraps cleanly across multiple lines on narrow terminals.
================================================================================
*/

package tui

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"xray-proxya/internal/applyops"
	"xray-proxya/internal/config"
	"xray-proxya/internal/endpoint"
	"xray-proxya/internal/gateway"
	"xray-proxya/internal/initops"
	"xray-proxya/internal/relaysub"
	"xray-proxya/internal/relaytest"
	"xray-proxya/internal/service"
	"xray-proxya/internal/sharelink"
	"xray-proxya/internal/sub"
	"xray-proxya/internal/trafficstats"
	"xray-proxya/internal/tune"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/google/uuid"
)

type sessionTab int

const (
	tabStatus sessionTab = iota
	tabService
	tabPresets
	tabRelays
	tabGuests
	tabGateway
)

type inputMode int

const (
	inputNone inputMode = iota
	inputAddRelayAlias
	inputAddRelay
	inputAddGuest
	inputSetGuestQuota
	inputSetGuestZero
	inputSetGuestOutbound
	inputSetGuestEndpoint
	inputBypassCountries
	inputGatewayField
)

type statsMsg struct {
	direct   int64
	relay    int64
	active   bool
	pid      int
	allStats map[string]int64
	service  xray.ServiceState
}

// Overridable hooks for deterministic unit tests and async helpers.
var (
	getServiceStateFn      = xray.GetServiceState
	queryManagedServicesFn = QueryManagedServices
	loadActiveConfigFn     = config.LoadConfig
	loadConfigExFn         = config.LoadConfigEx
	stagingExistsFn        = config.StagingExists
)

type serviceStatusLoadedMsg struct {
	seq     uint64
	state   xray.ServiceState
	managed []ManagedServiceItem
}

type applyResultMsg struct {
	lines        []string
	conflicts    []string
	err          error
	loaded       bool
	active       *config.UserConfig
	staging      *config.UserConfig
	hasStaging   bool
	serviceState xray.ServiceState
	managed      []ManagedServiceItem
}

type serviceActionMsg struct {
	action     string
	output     string
	err        error
	state      xray.ServiceState
	managed    []ManagedServiceItem
	hasManaged bool
}

type serviceFollowTickMsg struct{}
type clearNoticeMsg struct{}

type serviceLogsMsg struct {
	body string
	err  error
}

type publicIPMsg struct {
	ip string
}

type relayInfoMsg struct {
	alias string
	body  string
	err   error
}

type relaySpeedMsg struct {
	alias string
	body  string
	err   error
}

type relayTestMsg struct {
	alias string
	tcp   string
	udp   string
	dns   string
	ipv4  string
	ipv6  string
	raw   string
	err   error
}

type Model struct {
	active          *config.UserConfig
	staging         *config.UserConfig
	currentTab      sessionTab
	cursor          int
	listScroll      int
	statusScroll    int
	width           int
	height          int
	directStat      int64
	relayStat       int64
	coreActive      bool
	corePID         int
	lastStats       map[string]int64
	relayResults    map[string]relayTestMsg
	relayTestMap    map[string]string
	relayInfoMap    map[string]string
	relaySpeedMap   map[string]string
	relayViewMode   map[string]string
	relayLoading    string
	detailScroll    int
	cachedIP        string
	localIP         string
	useLocalIP      bool
	serviceState         xray.ServiceState
	managedServices      []ManagedServiceItem
	serviceStatusLoading bool
	serviceStatusLoaded  bool
	serviceStatusSeq     uint64
	hasStaging           bool
	serviceFollow        bool
	serviceLogs     string
	relayAlias      string

	// Unified transient notice in info bar (1s overlay)
	transientMsg   string
	transientUntil time.Time

	// Temporary override info (e.g. in-flight testing state or exit != 0 output)
	overrideMsg string

	// Large info pane (40% height)
	largeInfo bool
	// Transient feedback manager
	flash *FlashManager

	// In-bar input mode
	inputMode            inputMode
	textInput            textinput.Model
	inputValidationError string

	// In-bar selection mode
	infoSelectMode    bool
	infoSelectTitle   string
	infoSelectChoices []string
	infoSelectIdx     int
	infoSelectMulti   bool         // checkbox mode: Space toggles, Enter confirms
	infoSelectChecked map[int]bool // checked choice indices in multi mode
	infoSelectTarget  string       // "guest-outbound-choice", "guest-endpoint-choice", "gw-state", "gw-dns-mode", "gw-iface", "gw-relay"

	// Logs in info bar
	infoShowLogs bool

	// Service configuration management (two-tier in-bar tree)
	servicePropMode        bool
	servicePropEdit        bool
	serviceConfigItem      ManagedServiceItem
	serviceProps           []ServiceProperty
	servicePropIndex       int
	serviceChoiceOptions   []string
	serviceChoiceIdx       int
	serviceValidationError string

	// Relay configuration management (three-tier in-bar menu: Menu -> Properties -> Edit)
	relayMenuMode        bool
	relayMenuItems       []RelayMenuItem
	relayMenuIndex       int
	relayConfigAlias     string
	relayPropMode        bool
	relayPropSection     string
	relayProps           []ServiceProperty
	relayPropIndex       int
	relayPropEdit        bool
	relayValidationError string

	// Preset configuration management (two-tier in-bar menu: Properties -> Edit)
	presetPropMode        bool
	presetPropEdit        bool
	presetConfigIdx       int
	presetProps           []ServiceProperty
	presetPropIndex       int
	presetChoiceOptions   []string
	presetChoiceIdx       int
	presetSkinPending     string // non-empty during Step 2 (Skin Domain input) of Skin flow
	presetProbing         bool
	presetProbeSeq        int
	presetProbeLabel      string
	presetValidationError string

	// Gateway runtime flags and cached render snapshot (refreshed asynchronously)
	gwNftables        bool
	gwTProxy          bool
	gwTun             bool
	gwForward         bool
	gwLocalTestIP     string
	gwLANTestIP       string
	gwSnapshot        GatewaySnapshot
	gwConfSeq         uint64
	gwRuntimeSeq      uint64
	gwConfInFlight    bool
	gwRuntimeInFlight bool

	// Gateway stage-1 field editing / search
	gwInputKey         string // registry key being text-edited (inputGatewayField)
	gwSearchMode       bool
	gwSearchQuery      string
	gwSearchCandidates []int // field indices matching the query
	gwSearchIdx        int   // index into candidates highlighted in info pane

	// Gateway stage-2 rule-collection editor (entered from Rules row)
	gwRuleMode            bool
	gwRuleEdit            bool
	gwRuleIsNew           bool
	gwRuleKind            gwRuleKind
	gwRuleFixed           bool // single-collection mode (Local/Zone route editors): no Tab cycling
	gwRuleIdx             int
	gwRuleOldLine         string // formatted line before edit ("" when adding)
	gwRuleValidationError string

	// First-run uninitialized SETUP flow
	setupStage       setupStage
	setupPreflight   initops.PreflightInfo
	setupRoleIdx     int
	setupActionIdx   int
	setupLingerIdx   int
	setupLingerUser  string
	setupInstallPlan service.InstallPlan
	setupSteps       []setupStepItem
	setupLogs        []string
	setupErr         string
	setupScroll      int
	setupCancel      context.CancelFunc
	setupRunSeq      uint64

	// Service tab in-bar install / setup / uninstall / linger flow
	svcSetupStage      svcSetupStage
	svcSetupSeq        uint64
	svcSetupPlan       service.InstallPlan
	svcSetupMenuIdx    int
	svcSetupLingerIdx  int
	svcSetupLingerUser string
	svcSetupFromMenu   bool
	svcSetupOpLabel    string
	svcSetupErr        string
}

func (m *Model) setNotice(msg string) tea.Cmd {
	m.transientMsg = msg
	m.transientUntil = time.Now().Add(1 * time.Second)
	return tea.Tick(1*time.Second, func(time.Time) tea.Msg {
		return clearNoticeMsg{}
	})
}

func (m *Model) setOverride(msg string) {
	m.overrideMsg = msg
}

func (m *Model) saveStagingConfig() error {
	if m.staging == nil {
		return nil
	}
	err := m.staging.SaveEx(true)
	if err == nil {
		m.hasStaging = true
	}
	return err
}

func refreshServiceStatusCmd(active *config.UserConfig, seq uint64) tea.Cmd {
	snap := cloneUserConfig(active)
	return func() tea.Msg {
		return serviceStatusLoadedMsg{
			seq:     seq,
			state:   getServiceStateFn(),
			managed: queryManagedServicesFn(snap),
		}
	}
}

func tickStats(apiPort int) tea.Cmd {
	return tea.Tick(2*time.Second, func(t time.Time) tea.Msg {
		service := getServiceStateFn()
		active, pid := service.Active, service.PID
		allStats, _ := xray.GetXrayStats(apiPort)
		summary := trafficstats.Summarize(allStats)
		return statsMsg{
			direct:   summary.Direct,
			relay:    summary.Relay,
			active:   active,
			pid:      pid,
			allStats: allStats,
			service:  service,
		}
	})
}

func tickServiceLogs() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg {
		return serviceFollowTickMsg{}
	})
}

func refreshServiceLogs(lines int) tea.Cmd {
	return func() tea.Msg {
		body, err := xray.ReadLogTail(lines)
		return serviceLogsMsg{body: body, err: err}
	}
}

func refreshUnitLogs(unit string, lines int) tea.Cmd {
	return func() tea.Msg {
		body, err := xray.JournalTail(unit, lines)
		return serviceLogsMsg{body: body, err: err}
	}
}

func fetchPublicIP() tea.Cmd {
	return func() tea.Msg {
		ip := utils.GetPublicIPv4()
		if ip == "" {
			ip = utils.GetLocalIP()
		}
		return publicIPMsg{ip: ip}
	}
}

func fetchRelayTest(alias string) tea.Cmd {
	return func() tea.Msg {
		exe, err := os.Executable()
		if err != nil {
			return relayTestMsg{alias: alias, err: err}
		}
		cmd := exec.Command(exe, "relay", "test", alias, "--json")
		out, err := cmd.CombinedOutput()
		// A failed node now exits non-zero after rendering its JSON result;
		// parse the result whenever present instead of discarding it.
		var res relaytest.TestResult
		if jsonErr := json.Unmarshal(out, &res); jsonErr == nil && res.Alias != "" {
			tcpStr := "--"
			if res.Transport.TCPRTTMs > 0 {
				tcpStr = fmt.Sprintf("%dms", res.Transport.TCPRTTMs)
			} else if res.Transport.TCPStatus != "" {
				tcpStr = string(res.Transport.TCPStatus)
			}
			udpStr := "--"
			if res.Transport.UDPRTTMs > 0 {
				udpStr = fmt.Sprintf("%dms", res.Transport.UDPRTTMs)
			} else if res.Transport.UDPStatus != "" {
				udpStr = string(res.Transport.UDPStatus)
			}
			dnsStr := "--"
			if item, ok := res.Transport.RawItems["dns53"]; ok {
				if item.RTTMs > 0 {
					dnsStr = fmt.Sprintf("%dms", item.RTTMs)
				} else {
					dnsStr = string(item.Status)
				}
			} else if res.Transport.UDPStatus == relaytest.StatusPass {
				dnsStr = "OK"
			}
			ipv4Str := res.ExitIP.IPv4
			if ipv4Str == "" {
				ipv4Str = "--"
			}
			ipv6Str := res.ExitIP.IPv6
			if ipv6Str == "" {
				ipv6Str = "--"
			}
			terminalText := strings.TrimSpace(relaytest.RenderTerminal([]*relaytest.TestResult{&res}))
			return relayTestMsg{
				alias: alias,
				tcp:   tcpStr,
				udp:   udpStr,
				dns:   dnsStr,
				ipv4:  ipv4Str,
				ipv6:  ipv6Str,
				raw:   terminalText,
			}
		}
		if err != nil {
			return relayTestMsg{alias: alias, tcp: "Fail", udp: "Fail", dns: "Fail", ipv4: "--", ipv6: "--", raw: string(out), err: err}
		}
		return relayTestMsg{alias: alias, tcp: "OK", udp: "OK", dns: "OK", ipv4: "--", ipv6: "--", raw: strings.TrimSpace(string(out))}
	}
}

func fetchRelayInfo(alias string) tea.Cmd {
	return func() tea.Msg {
		exe, err := os.Executable()
		if err != nil {
			return relayInfoMsg{alias: alias, err: err}
		}
		cmd := exec.Command(exe, "relay", "info", alias)
		out, err := cmd.CombinedOutput()
		return relayInfoMsg{alias: alias, body: strings.TrimSpace(string(out)), err: err}
	}
}

func buildRelaySpeedArgs(alias string, isLarge bool) []string {
	args := []string{"relay", "speed", alias, "--auto", "--no-progress"}
	if isLarge {
		args = append(args, "--chart")
	}
	return args
}

func fetchRelaySpeed(alias string, isLarge bool, termWidth, termHeight int) tea.Cmd {
	return func() tea.Msg {
		exe, err := os.Executable()
		if err != nil {
			return relaySpeedMsg{alias: alias, err: err}
		}
		args := buildRelaySpeedArgs(alias, isLarge)
		cmd := exec.Command(exe, args...)
		if termWidth > 0 && termHeight > 0 {
			cmd.Env = append(os.Environ(),
				fmt.Sprintf("COLUMNS=%d", termWidth),
				fmt.Sprintf("LINES=%d", termHeight),
			)
		}
		out, err := cmd.CombinedOutput()
		return relaySpeedMsg{alias: alias, body: strings.TrimSpace(string(out)), err: err}
	}
}

type relaySubsUpdatedMsg struct {
	added   int
	updated int
	removed int
	err     error
}

func updateRelaySubsCmd() tea.Cmd {
	return func() tea.Msg {
		cfg, err := config.LoadConfigEx(true)
		if err != nil || cfg == nil {
			return relaySubsUpdatedMsg{err: fmt.Errorf("failed to load STAGING configuration")}
		}
		if len(cfg.RelaySubs) == 0 {
			return relaySubsUpdatedMsg{err: fmt.Errorf("no upstream subscriptions configured")}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		var targets []string
		for name := range cfg.RelaySubs {
			targets = append(targets, name)
		}
		sort.Strings(targets)

		totalAdded, totalUpdated, totalRemoved := 0, 0, 0
		for _, name := range targets {
			subURL := cfg.RelaySubs[name]
			body, err := relaysub.FetchSubscription(ctx, subURL)
			if err != nil {
				continue
			}
			nodes, _, err := relaysub.ParseSubscription(name, body)
			if err != nil {
				continue
			}
			diff := relaysub.ComputeDiff(name, cfg.CustomOutbounds, nodes)
			cfg.CustomOutbounds = diff.MergedOutbounds
			totalAdded += len(diff.Added)
			totalUpdated += len(diff.Updated)
			totalRemoved += len(diff.Removed)
		}

		if err := cfg.SaveEx(true); err != nil {
			return relaySubsUpdatedMsg{err: err}
		}
		return relaySubsUpdatedMsg{
			added:   totalAdded,
			updated: totalUpdated,
			removed: totalRemoved,
		}
	}
}

func InitialModel() Model {
	hasStaging := stagingExistsFn()
	active, _ := loadActiveConfigFn()
	var staging *config.UserConfig
	if hasStaging {
		staging, _ = loadConfigExFn(true)
	}
	if staging == nil {
		staging = cloneUserConfig(active)
	}

	ti := textinput.New()
	ti.Focus()

	locIP := utils.GetLocalIP()
	m := Model{
		active:        active,
		staging:       staging,
		hasStaging:    hasStaging,
		currentTab:    tabStatus,
		cursor:        0,
		relayResults:  make(map[string]relayTestMsg),
		relayTestMap:  make(map[string]string),
		relayInfoMap:  make(map[string]string),
		relaySpeedMap: make(map[string]string),
		relayViewMode: make(map[string]string),
		textInput:     ti,
		cachedIP:      locIP,
		localIP:       locIP,
		flash:         NewFlashManager(),
	}

	if active == nil && staging == nil {
		m.setupStage = setupStageRole
		m.setupPreflight = inspectPreflightFn()
		m.setupRoleIdx = 0
		return m
	}

	m.serviceStatusLoading = true
	m.serviceStatusSeq = 1
	return m
}

func (m *Model) getFlash() *FlashManager {
	if m.flash == nil {
		m.flash = NewFlashManager()
	}
	return m.flash
}

func (m Model) Init() tea.Cmd {
	if m.setupStage != setupStageNone {
		return nil
	}
	apiPort := 10085
	if m.staging != nil && m.staging.APIInbound > 0 {
		apiPort = m.staging.APIInbound
	}
	cmds := []tea.Cmd{
		refreshServiceStatusCmd(m.active, m.serviceStatusSeq),
		tickStats(apiPort),
		fetchPublicIP(),
	}
	if m.isGatewayRole() {
		cmds = append(cmds,
			refreshGatewayConfCmd(m.gwConfSeq),
			refreshGatewayRuntimeCmd(m.gwRuntimeSeq, m.gatewayVerifyTarget()),
		)
	}
	return tea.Batch(cmds...)
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case clearNoticeMsg:
		return m, nil

	case FlashExpiryMsg:
		m.getFlash().Expire(msg.ID)
		return m, nil

	case statsMsg:
		m.directStat = msg.direct
		m.relayStat = msg.relay
		m.coreActive = msg.active
		m.corePID = msg.pid
		m.lastStats = msg.allStats
		m.serviceState = msg.service
		apiPort := 10085
		if m.staging != nil && m.staging.APIInbound > 0 {
			apiPort = m.staging.APIInbound
		}
		cmds := []tea.Cmd{tickStats(apiPort)}
		if m.isGatewayRole() && m.currentTab == tabGateway {
			if gwCmd := m.triggerGatewayRefreshIfIdle(); gwCmd != nil {
				cmds = append(cmds, gwCmd)
			}
		}
		return m, tea.Batch(cmds...)

	case gatewayConfRefreshMsg:
		if msg.seq != m.gwConfSeq {
			return m, nil
		}
		m.gwConfInFlight = false
		m.gwSnapshot.Conflicts = msg.conflicts
		m.gwSnapshot.ConflictKeys = msg.conflictKeys
		m.gwSnapshot.ReadOnlyKeys = msg.readOnlyKeys
		m.gwSnapshot.OutsideLines = msg.outsideLines
		m.gwSnapshot.RouteLines = msg.routeLines
		m.gwSnapshot.ConfLoaded = true
		if m.gwRuleMode {
			m.gwRulesClamp()
		}
		return m, nil

	case gatewayRuntimeRefreshMsg:
		if msg.seq != m.gwRuntimeSeq {
			return m, nil
		}
		m.gwRuntimeInFlight = false
		m.gwNftables = msg.nft
		m.gwTProxy = msg.tproxy
		m.gwTun = msg.tun
		m.gwForward = msg.fwd
		m.gwSnapshot.DefaultWAN = msg.defaultWAN
		m.gwSnapshot.HostIfaces = msg.hostIfaces
		m.gwSnapshot.LocalIfaces = msg.localIfaces
		m.gwSnapshot.VerifyProblems = msg.verifyProblems
		m.gwSnapshot.RuntimeLoaded = true
		return m, nil

	case publicIPMsg:
		if msg.ip != "" {
			m.cachedIP = msg.ip
		}
		return m, nil

	case presetProbeResultMsg:
		if !m.presetProbing || msg.seq != m.presetProbeSeq {
			return m, nil
		}
		m.presetProbing = false
		m.presetProbeLabel = ""
		notice, err := applyPresetProbeResult(m.staging, msg)
		if err != nil {
			m.presetValidationError = err.Error()
			return m, nil
		}
		if m.staging != nil {
			_ = m.saveStagingConfig()
		}
		m.presetPropEdit = false
		m.presetSkinPending = ""
		m.presetValidationError = ""
		m.textInput.Blur()
		m.presetProps = loadPresetProperties(m.staging, m.presetConfigIdx)
		if notice != "" {
			return m, m.setNotice(notice)
		}
		return m, nil

	case relayTestMsg:
		m.relayLoading = ""
		m.relayResults[msg.alias] = msg
		if msg.err != nil && strings.TrimSpace(msg.raw) == "" {
			m.setOverride(fmt.Sprintf("Relay Test Error (exit != 0):\n%v\n%s", msg.err, msg.raw))
			return m, nil
		}
		m.relayTestMap[msg.alias] = msg.raw
		m.relayViewMode[msg.alias] = "test"
		m.overrideMsg = ""
		return m, nil

	case relayInfoMsg:
		m.relayLoading = ""
		if msg.err != nil && strings.TrimSpace(msg.body) == "" {
			m.setOverride(fmt.Sprintf("Relay Info Error (exit != 0):\n%v\n%s", msg.err, msg.body))
			return m, nil
		}
		m.relayInfoMap[msg.alias] = msg.body
		m.relayViewMode[msg.alias] = "info"
		m.overrideMsg = ""
		return m, nil

	case relaySpeedMsg:
		m.relayLoading = ""
		if msg.err != nil && strings.TrimSpace(msg.body) == "" {
			m.setOverride(fmt.Sprintf("Relay Speed Error (exit != 0):\n%v\n%s", msg.err, msg.body))
			return m, nil
		}
		m.relaySpeedMap[msg.alias] = msg.body
		m.relayViewMode[msg.alias] = "speed"
		m.overrideMsg = ""
		return m, nil

	case relaySubsUpdatedMsg:
		m.overrideMsg = ""
		if msg.err != nil {
			m.setOverride(fmt.Sprintf("Subscription Update Error:\n%v", msg.err))
			return m, m.setNotice("sub update failed")
		}
		if st, err := loadConfigExFn(true); err == nil && st != nil {
			m.staging = st
			m.hasStaging = stagingExistsFn()
		}
		if m.staging != nil && m.cursor >= len(m.staging.CustomOutbounds) {
			m.cursor = max(0, len(m.staging.CustomOutbounds)-1)
		}
		if m.staging != nil {
			m.clampListScroll(len(m.staging.CustomOutbounds))
		}
		return m, m.setNotice(fmt.Sprintf("subs updated: +%d, ~%d, -%d", msg.added, msg.updated, msg.removed))

	case serviceLogsMsg:
		m.serviceLogs = msg.body
		return m, nil

	case serviceFollowTickMsg:
		if m.serviceFollow && m.infoShowLogs {
			unit := xray.MainServiceUnit
			if m.currentTab == tabService && m.cursor < len(m.managedServices) {
				unit = m.managedServices[m.cursor].UnitName
			}
			return m, tea.Batch(refreshUnitLogs(unit, m.getLargeInfoLineCount()), tickServiceLogs())
		}
		return m, nil

	case serviceStatusLoadedMsg:
		if msg.seq != m.serviceStatusSeq {
			return m, nil
		}
		m.serviceState = msg.state
		m.managedServices = msg.managed
		m.serviceStatusLoading = false
		m.serviceStatusLoaded = true
		return m, nil

	case svcSetupPlanMsg:
		return m.handleSvcSetupPlan(msg)

	case setupStreamEventMsg:
		if msg.seq != m.setupRunSeq || m.setupStage != setupStageRunning {
			return m, nil
		}
		if !msg.done {
			m.applySetupProgress(msg.event)
			if msg.ch != nil {
				return m, waitForSetupStream(msg.ctx, msg.seq, msg.ch)
			}
			return m, nil
		}
		m.cancelSetupInit()
		if msg.err != nil {
			m.setupStage = setupStageFailed
			m.setupErr = msg.err.Error()
			return m, nil
		}
		m.reloadAfterSetup()
		cfg := m.active
		if cfg == nil && msg.res != nil {
			cfg = msg.res.Config
			m.active = cfg
			m.staging = cloneUserConfig(cfg)
		}
		if msg.hasInstallPlan {
			m.setupInstallPlan = msg.installPlan
		} else {
			m.setupInstallPlan = inspectInstallPlanFn(cfg)
		}
		m.setupStage = setupStagePostInstall
		m.setupActionIdx = 0
		m.setupErr = ""
		return m, nil

	case setupInstallResultMsg:
		m.reloadAfterSetup()
		if msg.hasPlan {
			m.setupInstallPlan = msg.plan
		} else {
			m.setupInstallPlan = inspectInstallPlanFn(m.active)
		}
		if msg.err != nil {
			m.setupStage = setupStagePostInstall
			m.setupErr = msg.err.Error()
			m.setupActionIdx = 0
			return m, nil
		}
		if msg.promptLinger {
			m.setupStage = setupStageLinger
			m.setupLingerIdx = 0 // default: Enable
			m.setupLingerUser = msg.lingerUser
			m.setupErr = ""
			return m, nil
		}
		cmd := m.finishSetup(fmt.Sprintf("Setup complete: %s services installed", m.setupInstallPlan.InitType))
		return m, cmd

	case setupLingerResultMsg:
		if msg.err != nil {
			m.setupStage = setupStageLinger
			m.setupErr = msg.err.Error()
			m.setupLingerIdx = 0
			return m, nil
		}
		cmd := m.finishSetup(fmt.Sprintf("Setup complete: services installed & linger enabled (%s)", msg.user))
		return m, cmd

	case svcSetupOpMsg:
		return m.handleSvcSetupOpResult(msg)

	case serviceActionMsg:
		m.serviceState = msg.state
		var cmds []tea.Cmd
		if msg.hasManaged {
			m.managedServices = msg.managed
			m.serviceStatusLoading = false
			m.serviceStatusLoaded = true
		} else {
			m.serviceStatusSeq++
			cmds = append(cmds, refreshServiceStatusCmd(m.active, m.serviceStatusSeq))
		}
		if msg.err != nil {
			errMsg := fmt.Sprintf("Service Error (exit != 0):\n%v", msg.err)
			if msg.output != "" {
				errMsg += "\n" + msg.output
			}
			m.setOverride(errMsg)
			cmds = append(cmds, m.setNotice(fmt.Sprintf("%s failed", msg.action)))
		} else {
			m.overrideMsg = ""
			cmds = append(cmds, m.setNotice(fmt.Sprintf("%s completed", msg.action)))
		}
		return m, tea.Batch(cmds...)

	case applyResultMsg:
		if len(msg.conflicts) > 0 {
			m.gwSnapshot.Conflicts = append([]string(nil), msg.conflicts...)
			m.gwSnapshot.ConfLoaded = true
			m.gwConfSeq++
			m.gwConfInFlight = false
			m.setOverride("Apply blocked: AUTO-CONFIG conflicts in gateway.conf.staging:\n" + strings.Join(msg.conflicts, "\n") + "\nMove the line into the AUTO-CONFIG block or delete it, then retry.")
			return m, m.setNotice("apply blocked by AUTO-CONFIG conflict")
		}
		var cmd tea.Cmd
		if msg.err != nil {
			outText := strings.Join(msg.lines, "\n")
			if strings.TrimSpace(outText) == "" {
				outText = msg.err.Error()
			}
			m.setOverride(fmt.Sprintf("Apply Error (exit != 0):\n%s", outText))
			cmd = m.setNotice("apply failed")
			flashCmd := m.getFlash().Trigger("apply", FlashError, 1*time.Second)
			return m, tea.Batch(cmd, flashCmd)
		} else {
			m.overrideMsg = ""
			cmd = m.setNotice(summarizeActionResult(msg.lines, msg.err))
			flashCmd := m.getFlash().Trigger("apply", FlashSuccess, 1*time.Second)
			cmds := []tea.Cmd{cmd, flashCmd}
			if msg.loaded {
				m.active = msg.active
				m.staging = msg.staging
				m.hasStaging = msg.hasStaging
				m.serviceState = msg.serviceState
				m.managedServices = msg.managed
				m.serviceStatusLoading = false
				m.serviceStatusLoaded = true
			} else {
				m.hasStaging = stagingExistsFn()
				m.serviceStatusSeq++
				cmds = append(cmds, refreshServiceStatusCmd(m.active, m.serviceStatusSeq))
			}
			if gwCmd := m.triggerGatewayRefresh(true, true); gwCmd != nil {
				cmds = append(cmds, gwCmd)
			}
			return m, tea.Batch(cmds...)
		}

	case gatewayActionResultMsg:
		var cmd tea.Cmd
		if msg.err != nil {
			m.setOverride(fmt.Sprintf("Gateway %s Error (exit != 0):\n%v", msg.action, msg.err))
			cmd = m.setNotice(fmt.Sprintf("gateway %s failed", msg.action))
		} else {
			m.overrideMsg = ""
			cmd = m.setNotice(fmt.Sprintf("gateway %s applied", msg.action))
		}
		if gwCmd := m.triggerGatewayRefresh(true, true); gwCmd != nil {
			return m, tea.Batch(cmd, gwCmd)
		}
		return m, cmd

	case gatewayTestResultMsg:
		var cmd tea.Cmd
		if msg.err != nil {
			if msg.row == 0 {
				m.gwLocalTestIP = "ERR"
			} else {
				m.gwLANTestIP = "ERR"
			}
			m.setOverride(fmt.Sprintf("Gateway Route Test Error:\n%v", msg.err))
			cmd = m.setNotice("test failed")
		} else {
			if msg.row == 0 {
				m.gwLocalTestIP = msg.ip
			} else {
				m.gwLANTestIP = msg.ip
			}
			m.overrideMsg = ""
			cmd = m.setNotice(fmt.Sprintf("test completed, egress: %s", msg.ip))
		}
		return m, cmd

	case tea.KeyMsg:
		s := msg.String()

		// First-run uninitialized SETUP flow handles all keys until finished.
		if m.setupStage != setupStageNone {
			return m.handleSetupKey(s)
		}

		// Any keypress stops live log follow mode (unless it's 'f'/'F' which explicitly toggles follow)
		if m.serviceFollow && s != "f" && s != "F" {
			m.serviceFollow = false
			if s == "tab" || s == "shift+tab" {
				m.infoShowLogs = false
			}
		}

		// -------------------------------------------------------------
		// 00. SERVICE SETUP / INSTALL / LINGER FLOW
		// -------------------------------------------------------------
		if m.svcSetupStage != svcSetupNone {
			return m.handleSvcSetupKey(s)
		}

		// -------------------------------------------------------------
		// 0. GATEWAY RULE-COLLECTION EDITOR (stage 2)
		// -------------------------------------------------------------
		if m.gwRuleMode {
			return m.handleGatewayRuleKey(msg, s)
		}

		// -------------------------------------------------------------
		// 0b. GATEWAY FIELD SEARCH MODE
		// -------------------------------------------------------------
		if m.gwSearchMode {
			switch s {
			case "esc":
				m.gwSearchMode = false
				m.gwSearchQuery = ""
				m.gwSearchCandidates = nil
				m.gwSearchIdx = 0
				m.textInput.Blur()
				return m, nil
			case "enter":
				if len(m.gwSearchCandidates) > 0 && m.gwSearchIdx >= 0 && m.gwSearchIdx < len(m.gwSearchCandidates) {
					m.cursor = gatewayFieldRow(m.gwSearchCandidates[m.gwSearchIdx])
					m.clampListScroll(gatewayRowCount())
				}
				m.gwSearchMode = false
				m.gwSearchQuery = ""
				m.gwSearchCandidates = nil
				m.gwSearchIdx = 0
				m.textInput.Blur()
				m.overrideMsg = ""
				return m, nil
			case "up", "k":
				if len(m.gwSearchCandidates) > 0 {
					m.gwSearchIdx = (m.gwSearchIdx - 1 + len(m.gwSearchCandidates)) % len(m.gwSearchCandidates)
				}
				return m, nil
			case "down", "j":
				if len(m.gwSearchCandidates) > 0 {
					m.gwSearchIdx = (m.gwSearchIdx + 1) % len(m.gwSearchCandidates)
				}
				return m, nil
			case "backspace":
				if len(m.gwSearchQuery) > 0 {
					r := []rune(m.gwSearchQuery)
					m.gwSearchQuery = string(r[:len(r)-1])
				}
				m.refreshGatewaySearch()
				return m, nil
			default:
				if len(s) == 1 {
					m.gwSearchQuery += s
					m.refreshGatewaySearch()
				}
				return m, nil
			}
		}

		// -------------------------------------------------------------
		// 1. IN-BAR INPUT MODE HANDLING
		// -------------------------------------------------------------
		if m.inputMode != inputNone {
			switch s {
			case "esc":
				m.inputMode = inputNone
				m.inputValidationError = ""
				m.textInput.Blur()
				return m, nil
			case "enter":
				return m.submitInput()
			default:
				if m.inputValidationError != "" {
					m.inputValidationError = ""
				}
				var cmd tea.Cmd
				m.textInput, cmd = m.textInput.Update(msg)
				return m, cmd
			}
		}

		// -------------------------------------------------------------
		// 2. IN-BAR SELECTION MODE HANDLING
		// -------------------------------------------------------------
		if m.infoSelectMode {
			switch s {
			case "esc":
				m.infoSelectMode = false
				m.infoSelectMulti = false
				return m, nil
			case " ":
				if m.infoSelectMulti && m.infoSelectIdx >= 0 && m.infoSelectIdx < len(m.infoSelectChoices) {
					if m.infoSelectChecked == nil {
						m.infoSelectChecked = map[int]bool{}
					}
					m.infoSelectChecked[m.infoSelectIdx] = !m.infoSelectChecked[m.infoSelectIdx]
				}
				return m, nil
			case "up", "k", "left", "h":
				if len(m.infoSelectChoices) > 0 {
					m.infoSelectIdx = (m.infoSelectIdx - 1 + len(m.infoSelectChoices)) % len(m.infoSelectChoices)
				}
				return m, nil
			case "down", "j", "right", "l":
				if len(m.infoSelectChoices) > 0 {
					m.infoSelectIdx = (m.infoSelectIdx + 1) % len(m.infoSelectChoices)
				}
				return m, nil
			case "pgup":
				if len(m.infoSelectChoices) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.infoSelectIdx = max(0, m.infoSelectIdx-step)
				}
				return m, nil
			case "pgdown":
				if len(m.infoSelectChoices) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.infoSelectIdx = min(len(m.infoSelectChoices)-1, m.infoSelectIdx+step)
				}
				return m, nil
			case "home":
				if len(m.infoSelectChoices) > 0 {
					m.infoSelectIdx = 0
				}
				return m, nil
			case "end":
				if len(m.infoSelectChoices) > 0 {
					m.infoSelectIdx = len(m.infoSelectChoices) - 1
				}
				return m, nil
			case "enter":
				return m.confirmInfoSelect()
			}
			return m, nil
		}

		// -------------------------------------------------------------
		// 2b. SERVICE PROPERTY EDIT MODE (Level 2)
		// -------------------------------------------------------------
		if m.servicePropEdit {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			if m.servicePropIndex >= 0 && m.servicePropIndex < len(m.serviceProps) {
				prop := m.serviceProps[m.servicePropIndex]
				if prop.Type == PropInput {
					if prop.Key == "Token" && isAltG(msg) {
						m.textInput.SetValue(utils.GenerateAlphanumericToken(16))
						m.serviceValidationError = ""
						return m, nil
					}
					switch s {
					case "esc":
						m.servicePropEdit = false
						m.serviceValidationError = ""
						m.textInput.Blur()
						return m, nil
					case "enter":
						val := m.textInput.Value()
						if err := validateAndApplyServiceProp(m.staging, m.serviceConfigItem, prop, val); err != nil {
							m.serviceValidationError = err.Error()
							return m, nil
						}
						_ = m.saveStagingConfig()
						m.servicePropEdit = false
						m.serviceValidationError = ""
						m.textInput.Blur()
						m.serviceProps = loadServiceProperties(m.staging, m.serviceConfigItem)
						return m, nil
					default:
						if m.serviceValidationError != "" {
							m.serviceValidationError = ""
						}
						var cmd tea.Cmd
						m.textInput, cmd = m.textInput.Update(msg)
						return m, cmd
					}
				} else if prop.Type == PropChoice {
					switch s {
					case "esc":
						m.servicePropEdit = false
						m.serviceValidationError = ""
						return m, nil
					case "up", "k", "left", "h":
						if len(m.serviceChoiceOptions) > 0 {
							m.serviceChoiceIdx = (m.serviceChoiceIdx - 1 + len(m.serviceChoiceOptions)) % len(m.serviceChoiceOptions)
						}
						return m, nil
					case "down", "j", "right", "l":
						if len(m.serviceChoiceOptions) > 0 {
							m.serviceChoiceIdx = (m.serviceChoiceIdx + 1) % len(m.serviceChoiceOptions)
						}
						return m, nil
					case "pgup":
						if len(m.serviceChoiceOptions) > 0 {
							step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
							m.serviceChoiceIdx = max(0, m.serviceChoiceIdx-step)
						}
						return m, nil
					case "pgdown":
						if len(m.serviceChoiceOptions) > 0 {
							step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
							m.serviceChoiceIdx = min(len(m.serviceChoiceOptions)-1, m.serviceChoiceIdx+step)
						}
						return m, nil
					case "enter":
						if len(m.serviceChoiceOptions) > 0 {
							val := m.serviceChoiceOptions[m.serviceChoiceIdx]
							if err := validateAndApplyServiceProp(m.staging, m.serviceConfigItem, prop, val); err != nil {
								m.serviceValidationError = err.Error()
								return m, nil
							}
							_ = m.saveStagingConfig()
							m.servicePropEdit = false
							m.serviceValidationError = ""
							m.serviceProps = loadServiceProperties(m.staging, m.serviceConfigItem)
							return m, nil
						}
						m.servicePropEdit = false
						return m, nil
					}
					return m, nil
				}
			}
			m.servicePropEdit = false
			return m, nil
		}

		// -------------------------------------------------------------
		// 2c. SERVICE PROPERTY LIST MODE (Level 1)
		// -------------------------------------------------------------
		if m.servicePropMode {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			switch s {
			case "esc":
				m.servicePropMode = false
				m.serviceValidationError = ""
				return m, nil
			case "up", "k":
				if m.servicePropIndex > 0 {
					m.servicePropIndex--
				}
				return m, nil
			case "down", "j":
				if m.servicePropIndex < len(m.serviceProps)-1 {
					m.servicePropIndex++
				}
				return m, nil
			case "pgup":
				if len(m.serviceProps) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.servicePropIndex = max(0, m.servicePropIndex-step)
				}
				return m, nil
			case "pgdown":
				if len(m.serviceProps) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.servicePropIndex = min(len(m.serviceProps)-1, m.servicePropIndex+step)
				}
				return m, nil
			case " ":
				if m.servicePropIndex >= 0 && m.servicePropIndex < len(m.serviceProps) {
					prop := m.serviceProps[m.servicePropIndex]
					if prop.Type == PropBool {
						newBool := !prop.BoolVal
						_ = validateAndApplyServiceProp(m.staging, m.serviceConfigItem, prop, boolToString(newBool))
						_ = m.saveStagingConfig()
						m.serviceProps = loadServiceProperties(m.staging, m.serviceConfigItem)
						return m, nil
					}
				}
				return m, nil
			case "enter":
				if m.servicePropIndex >= 0 && m.servicePropIndex < len(m.serviceProps) {
					prop := m.serviceProps[m.servicePropIndex]
					if prop.Type == PropBool {
						newBool := !prop.BoolVal
						_ = validateAndApplyServiceProp(m.staging, m.serviceConfigItem, prop, boolToString(newBool))
						_ = m.saveStagingConfig()
						m.serviceProps = loadServiceProperties(m.staging, m.serviceConfigItem)
						return m, nil
					}
					if prop.Type == PropInput {
						m.servicePropEdit = true
						m.serviceValidationError = ""
						m.textInput.SetValue(prop.Value)
						m.textInput.Focus()
						return m, nil
					}
					if prop.Type == PropChoice {
						m.servicePropEdit = true
						m.serviceValidationError = ""
						m.serviceChoiceOptions = prop.Choices
						m.serviceChoiceIdx = 0
						for i, c := range prop.Choices {
							if c == prop.Value {
								m.serviceChoiceIdx = i
								break
							}
						}
						return m, nil
					}
				}
				return m, nil
			case "+", "=":
				m.largeInfo = true
				return m, nil
			case "-":
				m.largeInfo = false
				return m, nil
			}
			return m, nil
		}

		// -------------------------------------------------------------
		// 2g0. PRESET ASYNC PROBE IN-FLIGHT GUARD
		// -------------------------------------------------------------
		if m.presetProbing {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			if s == "esc" {
				m.presetProbing = false
				m.presetProbeSeq++
				m.presetProbeLabel = ""
				m.presetValidationError = ""
				return m, m.setNotice("validation cancelled")
			}
			return m, nil
		}

		// -------------------------------------------------------------
		// 2g. PRESET PROPERTY EDIT MODE (Level 2)
		// -------------------------------------------------------------
		if m.presetPropEdit {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			if m.presetPropIndex >= 0 && m.presetPropIndex < len(m.presetProps) {
				prop := m.presetProps[m.presetPropIndex]

				// Two-step Skin flow: Step 1 chooses template; Step 2 inputs Skin Domain.
				// Pressing Esc in either step cancels the entire Skin change.
				if prop.Key == "Skin" && m.presetSkinPending == "" {
					switch s {
					case "esc":
						m.presetPropEdit = false
						m.presetSkinPending = ""
						m.presetValidationError = ""
						return m, nil
					case "up", "k":
						if m.presetChoiceIdx > 0 {
							m.presetChoiceIdx--
							m.presetValidationError = ""
						}
						return m, nil
					case "down", "j":
						if m.presetChoiceIdx < len(m.presetChoiceOptions)-1 {
							m.presetChoiceIdx++
							m.presetValidationError = ""
						}
						return m, nil
					case "enter":
						if m.presetChoiceIdx < 0 || m.presetChoiceIdx >= len(m.presetChoiceOptions) {
							return m, nil
						}
						chosen := m.presetChoiceOptions[m.presetChoiceIdx]
						if chosen == "OFF" {
							if err := applyPresetSkinOff(m.staging, m.presetConfigIdx); err != nil {
								m.presetValidationError = err.Error()
								return m, nil
							}
							if m.staging != nil {
								_ = m.saveStagingConfig()
							}
							m.presetPropEdit = false
							m.presetSkinPending = ""
							m.presetValidationError = ""
							m.presetProps = loadPresetProperties(m.staging, m.presetConfigIdx)
							return m, m.setNotice("Skin → OFF")
						}
						if err := validatePresetSkinChoice(m.staging, m.presetConfigIdx, chosen); err != nil {
							m.presetValidationError = err.Error()
							return m, nil
						}
						m.presetSkinPending = chosen
						m.presetValidationError = ""
						m.textInput.SetValue(defaultPresetSkinDomain(m.staging.Presets[m.presetConfigIdx]))
						m.textInput.Focus()
						return m, nil
					}
					return m, nil
				}

				if prop.Key == "Skin" && m.presetSkinPending != "" {
					switch s {
					case "esc":
						// Cancel the entire two-step Skin edit without mutating staging.
						m.presetPropEdit = false
						m.presetSkinPending = ""
						m.presetValidationError = ""
						m.textInput.Blur()
						return m, nil
					case "enter":
						domain := m.textInput.Value()
						skin := m.presetSkinPending
						if err := validateAndApplyPresetSkin(m.staging, m.presetConfigIdx, skin, domain); err != nil {
							m.presetValidationError = err.Error()
							return m, nil
						}
						if m.staging != nil {
							_ = m.saveStagingConfig()
						}
						appliedDomain := m.staging.Presets[m.presetConfigIdx].SkinDomain
						m.presetPropEdit = false
						m.presetSkinPending = ""
						m.presetValidationError = ""
						m.textInput.Blur()
						m.presetProps = loadPresetProperties(m.staging, m.presetConfigIdx)
						return m, m.setNotice(fmt.Sprintf("Skin → %s (%s)", skin, appliedDomain))
					default:
						if m.presetValidationError != "" {
							m.presetValidationError = ""
						}
						var cmd tea.Cmd
						m.textInput, cmd = m.textInput.Update(msg)
						return m, cmd
					}
				}

				switch s {
				case "esc":
					m.presetPropEdit = false
					m.presetValidationError = ""
					m.textInput.Blur()
					return m, nil
				case "enter":
					val := m.textInput.Value()
					switch prop.Key {
					case "Port":
						if err := validateAndApplyPresetPort(m.staging, m.presetConfigIdx, val); err != nil {
							m.presetValidationError = err.Error()
							return m, nil
						}
						if m.staging != nil {
							_ = m.saveStagingConfig()
						}
						m.presetPropEdit = false
						m.presetValidationError = ""
						m.textInput.Blur()
						m.presetProps = loadPresetProperties(m.staging, m.presetConfigIdx)
						return m, nil

					case "Listen":
						notice, err := validateAndApplyPresetListen(m.staging, m.presetConfigIdx, val)
						if err != nil {
							m.presetValidationError = err.Error()
							return m, nil
						}
						if m.staging != nil {
							_ = m.saveStagingConfig()
						}
						m.presetPropEdit = false
						m.presetValidationError = ""
						m.textInput.Blur()
						m.presetProps = loadPresetProperties(m.staging, m.presetConfigIdx)
						if notice != "" {
							return m, m.setNotice(notice)
						}
						return m, nil

					case "SNI":
						m.presetProbeSeq++
						label, cmd, err := startPresetSNIProbe(m.staging, m.presetConfigIdx, m.presetProbeSeq, val)
						if err != nil {
							m.presetValidationError = err.Error()
							return m, nil
						}
						m.presetProbing = true
						m.presetProbeLabel = label
						m.presetValidationError = ""
						return m, cmd

					case "Dest":
						m.presetProbeSeq++
						label, cmd, err := startPresetDestProbe(m.staging, m.presetConfigIdx, m.presetProbeSeq, val)
						if err != nil {
							m.presetValidationError = err.Error()
							return m, nil
						}
						m.presetProbing = true
						m.presetProbeLabel = label
						m.presetValidationError = ""
						return m, cmd
					}
				default:
					if m.presetValidationError != "" {
						m.presetValidationError = ""
					}
					var cmd tea.Cmd
					m.textInput, cmd = m.textInput.Update(msg)
					return m, cmd
				}
			}
			m.presetPropEdit = false
			return m, nil
		}

		// -------------------------------------------------------------
		// 2h. PRESET PROPERTY LIST MODE (Level 1)
		// -------------------------------------------------------------
		if m.presetPropMode {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			switch s {
			case "esc":
				m.presetPropMode = false
				m.presetSkinPending = ""
				m.presetValidationError = ""
				return m, nil
			case "up", "k":
				if m.presetPropIndex > 0 {
					m.presetPropIndex--
					m.presetValidationError = ""
				}
				return m, nil
			case "down", "j":
				if m.presetPropIndex < len(m.presetProps)-1 {
					m.presetPropIndex++
					m.presetValidationError = ""
				}
				return m, nil
			case "pgup":
				if len(m.presetProps) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.presetPropIndex = max(0, m.presetPropIndex-step)
					m.presetValidationError = ""
				}
				return m, nil
			case "pgdown":
				if len(m.presetProps) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.presetPropIndex = min(len(m.presetProps)-1, m.presetPropIndex+step)
					m.presetValidationError = ""
				}
				return m, nil
			case " ":
				if m.presetPropIndex >= 0 && m.presetPropIndex < len(m.presetProps) {
					prop := m.presetProps[m.presetPropIndex]
					if prop.Key == "MLDSA65" {
						return m.togglePresetMLDSA65()
					}
				}
				return m, nil
			case "enter":
				if m.presetPropIndex >= 0 && m.presetPropIndex < len(m.presetProps) {
					prop := m.presetProps[m.presetPropIndex]
					m.presetValidationError = ""
					switch prop.Type {
					case PropBool:
						if prop.Key == "MLDSA65" {
							return m.togglePresetMLDSA65()
						}
					case PropChoice:
						if prop.Key == "Skin" {
							m.presetPropEdit = true
							m.presetSkinPending = ""
							m.presetChoiceOptions = prop.Choices
							m.presetChoiceIdx = 0
							curSkin := ""
							if m.staging != nil && m.presetConfigIdx >= 0 && m.presetConfigIdx < len(m.staging.Presets) {
								curSkin = m.staging.Presets[m.presetConfigIdx].Skin
							}
							if curSkin != "" {
								for i, c := range m.presetChoiceOptions {
									if c == curSkin {
										m.presetChoiceIdx = i
										break
									}
								}
							}
							return m, nil
						}
					case PropInput:
						if prop.Key == "SNI" && m.staging != nil && m.presetConfigIdx < len(m.staging.Presets) && m.staging.Presets[m.presetConfigIdx].Skin != "" {
							m.presetValidationError = "disable Skin before changing SNI"
							return m, nil
						}
						if prop.Key == "Dest" && m.staging != nil && m.presetConfigIdx < len(m.staging.Presets) {
							p := m.staging.Presets[m.presetConfigIdx]
							if p.Skin != "" {
								m.presetValidationError = "disable Skin before changing Dest"
								return m, nil
							}
							if p.SNI == "" {
								m.presetValidationError = "set SNI before configuring Dest"
								return m, nil
							}
						}
						m.presetPropEdit = true
						initialVal := prop.Value
						if initialVal == "-" {
							initialVal = ""
						}
						m.textInput.SetValue(initialVal)
						m.textInput.Focus()
						return m, nil
					}
				}
				return m, nil
			case "+", "=":
				m.largeInfo = true
				return m, nil
			case "-":
				m.largeInfo = false
				return m, nil
			}
			return m, nil
		}

		// -------------------------------------------------------------
		// 2d. RELAY PROPERTY EDIT MODE (Level 3)
		// -------------------------------------------------------------
		if m.relayPropEdit {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			if m.relayPropIndex >= 0 && m.relayPropIndex < len(m.relayProps) {
				prop := m.relayProps[m.relayPropIndex]
				if prop.Key == "Token" && isAltG(msg) {
					m.textInput.SetValue(utils.GenerateAlphanumericToken(16))
					m.relayValidationError = ""
					return m, nil
				}
				switch s {
				case "esc":
					m.relayPropEdit = false
					m.relayValidationError = ""
					m.textInput.Blur()
					return m, nil
				case "enter":
					val := m.textInput.Value()
					if err := validateAndApplyRelayProp(m.staging, m.relayConfigAlias, m.relayPropSection, prop, val); err != nil {
						m.relayValidationError = err.Error()
						return m, nil
					}
					if m.staging != nil {
						_ = m.saveStagingConfig()
					}
					m.relayPropEdit = false
					m.relayValidationError = ""
					m.textInput.Blur()
					m.relayProps = loadRelayProperties(m.staging, m.relayConfigAlias, m.relayPropSection)
					m.relayMenuItems = loadRelayMenuItems(m.staging, m.relayConfigAlias)
					return m, nil
				default:
					if m.relayValidationError != "" {
						m.relayValidationError = ""
					}
					var cmd tea.Cmd
					m.textInput, cmd = m.textInput.Update(msg)
					return m, cmd
				}
			}
			m.relayPropEdit = false
			return m, nil
		}

		// -------------------------------------------------------------
		// 2e. RELAY PROPERTY LIST MODE (Level 2)
		// -------------------------------------------------------------
		if m.relayPropMode {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			switch s {
			case "esc":
				m.relayPropMode = false
				m.relayValidationError = ""
				m.relayMenuItems = loadRelayMenuItems(m.staging, m.relayConfigAlias)
				return m, nil
			case "up", "k":
				if m.relayPropIndex > 0 {
					m.relayPropIndex--
				}
				return m, nil
			case "down", "j":
				if m.relayPropIndex < len(m.relayProps)-1 {
					m.relayPropIndex++
				}
				return m, nil
			case "pgup":
				if len(m.relayProps) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.relayPropIndex = max(0, m.relayPropIndex-step)
				}
				return m, nil
			case "pgdown":
				if len(m.relayProps) > 0 {
					step := max(1, m.detailPaneHeightForFooter(m.footerLineCount())-1)
					m.relayPropIndex = min(len(m.relayProps)-1, m.relayPropIndex+step)
				}
				return m, nil
			case "enter":
				if m.relayPropIndex >= 0 && m.relayPropIndex < len(m.relayProps) {
					prop := m.relayProps[m.relayPropIndex]
					m.relayPropEdit = true
					m.relayValidationError = ""
					initialVal := prop.Value
					if (prop.Key == "SocksPort" || prop.Key == "HttpPort") && initialVal == "OFF" {
						initialVal = ""
					}
					m.textInput.SetValue(initialVal)
					m.textInput.Focus()
					return m, nil
				}
				return m, nil
			case "+", "=":
				m.largeInfo = true
				return m, nil
			case "-":
				m.largeInfo = false
				return m, nil
			}
			return m, nil
		}

		// -------------------------------------------------------------
		// 2f. RELAY TOP-LEVEL MENU MODE (Level 1)
		// -------------------------------------------------------------
		if m.relayMenuMode {
			if s == "ctrl+c" {
				return m, tea.Quit
			}
			switch s {
			case "esc":
				m.relayMenuMode = false
				m.relayValidationError = ""
				return m, nil
			case "up", "k":
				m.relayValidationError = ""
				if m.relayMenuIndex > 0 {
					m.relayMenuIndex--
				}
				return m, nil
			case "down", "j":
				m.relayValidationError = ""
				if m.relayMenuIndex < len(m.relayMenuItems)-1 {
					m.relayMenuIndex++
				}
				return m, nil
			case "enter":
				if m.relayMenuIndex >= 0 && m.relayMenuIndex < len(m.relayMenuItems) {
					item := m.relayMenuItems[m.relayMenuIndex]
					if item.Disabled {
						reason := item.DisabledReason
						if reason == "" {
							reason = "this option is not available"
						}
						m.relayValidationError = reason
						return m, m.setNotice(reason)
					}
					m.relayPropSection = item.Key
					m.relayProps = loadRelayProperties(m.staging, m.relayConfigAlias, item.Key)
					m.relayPropIndex = 0
					m.relayPropMode = true
					m.relayPropEdit = false
					m.relayValidationError = ""
					return m, nil
				}
				return m, nil
			case "+", "=":
				m.largeInfo = true
				return m, nil
			case "-":
				m.largeInfo = false
				return m, nil
			}
			return m, nil
		}

		// -------------------------------------------------------------
		// 3. GLOBAL SHORTCUTS
		// -------------------------------------------------------------
		switch s {
		case "ctrl+c", "q", "Q":
			return m, tea.Quit

		case "tab":
			m.nextTab()
			if m.currentTab == tabGateway {
				return m, m.triggerGatewayRefresh(true, true)
			}
			return m, nil

		case "shift+tab":
			m.prevTab()
			if m.currentTab == tabGateway {
				return m, m.triggerGatewayRefresh(true, true)
			}
			return m, nil

		case "+", "=":
			m.largeInfo = true
			return m, nil

		case "-":
			m.largeInfo = false
			return m, nil

		case "a", "A":
			if m.svcSetupStage != svcSetupNone || m.servicePropMode || m.servicePropEdit || m.presetPropMode || m.presetPropEdit || m.inputMode != inputNone || m.infoSelectMode || m.gwSearchMode || m.gwRuleMode {
				return m, nil
			}
			if m.currentTab == tabService {
				if !hasAnyServiceStagedChanges(m.active, m.staging, m.managedServices) {
					return m, nil
				}
			}
			if m.currentTab == tabGateway {
				if conflicts := m.gwSnapshot.Conflicts; len(conflicts) > 0 {
					m.setOverride("Apply blocked: AUTO-CONFIG conflicts in gateway.conf.staging:\n" + strings.Join(conflicts, "\n") + "\nMove the line into the AUTO-CONFIG block or delete it, then retry.")
					return m, m.setNotice("apply blocked by AUTO-CONFIG conflict")
				}
			}
			return m, m.performApply()

		case "u", "U":
			if m.svcSetupStage != svcSetupNone || m.servicePropMode || m.servicePropEdit || m.presetPropMode || m.presetPropEdit || m.inputMode != inputNone || m.infoSelectMode || m.gwRuleMode {
				return m, nil
			}
			if m.currentTab == tabService {
				if !hasAnyServiceStagedChanges(m.active, m.staging, m.managedServices) {
					return m, nil
				}
			}
			_ = applyops.ClearPending()
			m.active, _ = loadActiveConfigFn()
			hasStaging := stagingExistsFn()
			var staging *config.UserConfig
			if hasStaging {
				staging, _ = loadConfigExFn(true)
			}
			if staging == nil {
				staging = cloneUserConfig(m.active)
			}
			m.staging = staging
			m.hasStaging = hasStaging
			m.relayResults = make(map[string]relayTestMsg)
			m.overrideMsg = ""
			m.clampCurrentTabCursor()
			flashCmd := m.getFlash().Trigger("undo", FlashSuccess, 1*time.Second)
			cmds := []tea.Cmd{m.setNotice("staging reset"), flashCmd}
			if gwCmd := m.triggerGatewayRefresh(true, true); gwCmd != nil {
				cmds = append(cmds, gwCmd)
			}
			return m, tea.Batch(cmds...)

		case "c", "C":
			if m.currentTab == tabStatus || m.currentTab == tabService {
				return m, nil
			}
			text := m.getSelectedCopyContent()
			if text != "" {
				writeOSC52(text)
				_ = clipboard.WriteAll(text)
				flashCmd := m.getFlash().Trigger("copy", FlashSuccess, 1*time.Second)
				return m, flashCmd
			}
			return m, nil
		}

		// -------------------------------------------------------------
		// 4. TAB-SPECIFIC SHORTCUTS
		// -------------------------------------------------------------
		switch m.currentTab {

		// =============================================================
		// STATUS TAB
		// =============================================================
		case tabStatus:
			switch s {
			case "up", "k":
				if m.statusScroll > 0 {
					m.statusScroll--
				}
				return m, nil

			case "down", "j":
				m.statusScroll++
				m.clampStatusScroll()
				return m, nil

			case "pgup":
				step := max(1, m.mainPaneHeight()-1)
				m.statusScroll = max(0, m.statusScroll-step)
				return m, nil

			case "pgdown":
				step := max(1, m.mainPaneHeight()-1)
				m.statusScroll += step
				m.clampStatusScroll()
				return m, nil

			case "home":
				m.statusScroll = 0
				return m, nil

			case "end":
				m.statusScroll = m.statusMaxScroll()
				return m, nil

			case "s", "S":
				if m.serviceStatusLoading {
					return m, m.setNotice("loading service status...")
				}
				if !m.serviceState.Active && !m.serviceState.UnitInstalled {
					return m, m.setNotice("core service not installed; switch to SERVICE tab to install")
				}
				action := "start"
				if m.serviceState.Active {
					action = "stop"
				}
				noticeCmd := m.setNotice(fmt.Sprintf("%sing main service...", action))
				return m, tea.Batch(runMainServiceAction(action, m.active), noticeCmd)

			case "r", "R":
				if m.serviceStatusLoading {
					return m, m.setNotice("loading service status...")
				}
				if !m.serviceState.Active && !m.serviceState.UnitInstalled {
					return m, m.setNotice("core service not installed; switch to SERVICE tab to install")
				}
				noticeCmd := m.setNotice("restarting main service...")
				return m, tea.Batch(runMainServiceAction("restart", m.active), noticeCmd)

			case "l", "L":
				m.infoShowLogs = true
				m.serviceFollow = false
				m.overrideMsg = ""
				return m, refreshServiceLogs(m.getLargeInfoLineCount())

			case "f", "F":
				m.serviceFollow = !m.serviceFollow
				m.infoShowLogs = true
				m.overrideMsg = ""
				if m.serviceFollow {
					return m, tea.Batch(refreshServiceLogs(m.getLargeInfoLineCount()), tickServiceLogs())
				}
				return m, nil
			}

		// =============================================================
		// SERVICE TAB (List-based management)
		// =============================================================
		case tabService:
			switch s {
			case "up", "k":
				m.moveListCursor(-1, len(m.managedServices))
				m.overrideMsg = ""
				return m, nil

			case "down", "j":
				m.moveListCursor(1, len(m.managedServices))
				m.overrideMsg = ""
				return m, nil

			case "pgup":
				m.pageListCursor(-1, len(m.managedServices))
				m.overrideMsg = ""
				return m, nil

			case "pgdown":
				m.pageListCursor(1, len(m.managedServices))
				m.overrideMsg = ""
				return m, nil

			case "home":
				m.jumpListCursor(0, len(m.managedServices))
				m.overrideMsg = ""
				return m, nil

			case "end":
				m.jumpListCursor(len(m.managedServices)-1, len(m.managedServices))
				m.overrideMsg = ""
				return m, nil

			case "enter":
				if m.cursor >= 0 && m.cursor < len(m.managedServices) {
					item := m.managedServices[m.cursor]
					m.servicePropMode = true
					m.servicePropEdit = false
					m.serviceValidationError = ""
					m.serviceConfigItem = item
					m.servicePropIndex = 0
					m.serviceProps = loadServiceProperties(m.staging, item)
					m.infoShowLogs = false
					m.serviceFollow = false
					m.transientMsg = ""
					m.transientUntil = time.Time{}
					m.overrideMsg = ""
					return m, nil
				}
				return m, nil

			case "i", "I":
				return m, m.openServiceSetup()

			case " ", "s", "S":
				if m.cursor >= 0 && m.cursor < len(m.managedServices) {
					item := m.managedServices[m.cursor]
					if isGatewayPathdItem(effectiveServiceRole(m.active, m.staging), item) {
						return m, m.setNotice("pathd service is server-only; cannot start or enable on gateway")
					}
					if !item.Installed && item.Status == "Not Installed" {
						return m, m.setNotice("service units not installed: press [I] to install")
					}
					if serviceHasStagedChanges(m.active, m.staging, item) {
						return m, m.setNotice("pending changes: press [A] to apply first")
					}
					action := "start"
					if item.Active {
						action = "stop"
					}
					noticeCmd := m.setNotice(fmt.Sprintf("%sing %s...", action, item.DisplayName))
					return m, tea.Batch(runUnitServiceAction(action, item.UnitName, m.active), noticeCmd)
				}

			case "e", "E":
				if m.cursor >= 0 && m.cursor < len(m.managedServices) {
					item := m.managedServices[m.cursor]
					if isGatewayPathdItem(effectiveServiceRole(m.active, m.staging), item) {
						return m, m.setNotice("pathd service is server-only; cannot start or enable on gateway")
					}
					if !item.Installed && item.Status == "Not Installed" {
						return m, m.setNotice("service units not installed: press [I] to install")
					}
					noticeCmd := m.setNotice(fmt.Sprintf("enabling %s...", item.DisplayName))
					return m, tea.Batch(runUnitServiceAction("enable", item.UnitName, m.active), noticeCmd)
				}

			case "d", "D":
				if m.cursor >= 0 && m.cursor < len(m.managedServices) {
					item := m.managedServices[m.cursor]
					if isGatewayPathdItem(effectiveServiceRole(m.active, m.staging), item) {
						return m, m.setNotice("pathd service is server-only; cannot start or enable on gateway")
					}
					if !item.Installed && item.Status == "Not Installed" {
						return m, m.setNotice("service units not installed: press [I] to install")
					}
					noticeCmd := m.setNotice(fmt.Sprintf("disabling %s...", item.DisplayName))
					return m, tea.Batch(runUnitServiceAction("disable", item.UnitName, m.active), noticeCmd)
				}

			case "r", "R":
				if m.cursor >= 0 && m.cursor < len(m.managedServices) {
					item := m.managedServices[m.cursor]
					if isGatewayPathdItem(effectiveServiceRole(m.active, m.staging), item) {
						return m, m.setNotice("pathd service is server-only; cannot start or enable on gateway")
					}
					if !item.Installed && item.Status == "Not Installed" {
						return m, m.setNotice("service units not installed: press [I] to install")
					}
					if serviceHasStagedChanges(m.active, m.staging, item) {
						return m, m.setNotice("pending changes: press [A] to apply first")
					}
					noticeCmd := m.setNotice(fmt.Sprintf("restarting %s...", item.DisplayName))
					return m, tea.Batch(runUnitServiceAction("restart", item.UnitName, m.active), noticeCmd)
				}

			case "l", "L":
				if m.cursor >= 0 && m.cursor < len(m.managedServices) {
					item := m.managedServices[m.cursor]
					m.infoShowLogs = true
					m.serviceFollow = false
					m.overrideMsg = ""
					return m, refreshUnitLogs(item.UnitName, m.getLargeInfoLineCount())
				}
				return m, nil

			case "f", "F":
				if m.cursor >= 0 && m.cursor < len(m.managedServices) {
					item := m.managedServices[m.cursor]
					m.serviceFollow = !m.serviceFollow
					m.infoShowLogs = true
					m.overrideMsg = ""
					if m.serviceFollow {
						return m, tea.Batch(refreshUnitLogs(item.UnitName, m.getLargeInfoLineCount()), tickServiceLogs())
					}
				}
				return m, nil
			}

		// =============================================================
		// PRESETS TAB
		// =============================================================
		case tabPresets:
			presetCount := 0
			if m.staging != nil {
				presetCount = len(m.staging.Presets)
			}
			switch s {
			case "up", "k":
				if m.moveListCursor(-1, presetCount) {
					m.overrideMsg = ""
				}
				return m, nil

			case "down", "j":
				if m.moveListCursor(1, presetCount) {
					m.overrideMsg = ""
				}
				return m, nil

			case "pgup":
				if m.pageListCursor(-1, presetCount) {
					m.overrideMsg = ""
				}
				return m, nil

			case "pgdown":
				if m.pageListCursor(1, presetCount) {
					m.overrideMsg = ""
				}
				return m, nil

			case "home":
				if m.jumpListCursor(0, presetCount) {
					m.overrideMsg = ""
				}
				return m, nil

			case "end":
				if m.jumpListCursor(presetCount-1, presetCount) {
					m.overrideMsg = ""
				}
				return m, nil

			case "enter":
				if m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.Presets) {
					m.presetConfigIdx = m.cursor
					m.presetProps = loadPresetProperties(m.staging, m.cursor)
					m.presetPropIndex = 0
					m.presetPropMode = true
					m.presetPropEdit = false
					m.presetValidationError = ""
					m.overrideMsg = ""
				}
				return m, nil

			case " ":
				if m.staging != nil && m.cursor < len(m.staging.Presets) {
					m.staging.Presets[m.cursor].Enabled = !m.staging.Presets[m.cursor].Enabled
					m.saveStagingConfig()
					m.overrideMsg = ""
					return m, m.setNotice(fmt.Sprintf("preset %s toggled", m.staging.Presets[m.cursor].Mode))
				}
				return m, nil

			case "r", "R":
				if m.staging != nil && m.cursor < len(m.staging.Presets) {
					m.staging.Presets[m.cursor].RegenFlag = !m.staging.Presets[m.cursor].RegenFlag
					m.saveStagingConfig()
					m.overrideMsg = ""
					return m, m.setNotice(fmt.Sprintf("regen flag toggled for %s", m.staging.Presets[m.cursor].Mode))
				}
				return m, nil
			}

		// =============================================================
		// RELAYS TAB
		// =============================================================
		case tabRelays:
			relayCount := 0
			if m.staging != nil {
				relayCount = len(m.staging.CustomOutbounds)
			}
			switch s {
			case "up", "k":
				m.moveListCursor(-1, relayCount)
				m.overrideMsg = ""
				return m, nil

			case "down", "j":
				m.moveListCursor(1, relayCount)
				m.overrideMsg = ""
				return m, nil

			case "pgup":
				m.pageListCursor(-1, relayCount)
				m.overrideMsg = ""
				return m, nil

			case "pgdown":
				m.pageListCursor(1, relayCount)
				m.overrideMsg = ""
				return m, nil

			case "home":
				m.jumpListCursor(0, relayCount)
				m.overrideMsg = ""
				return m, nil

			case "end":
				m.jumpListCursor(relayCount-1, relayCount)
				m.overrideMsg = ""
				return m, nil

			case "enter":
				if m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.CustomOutbounds) {
					alias := m.staging.CustomOutbounds[m.cursor].Alias
					m.relayConfigAlias = alias
					m.relayMenuItems = loadRelayMenuItems(m.staging, alias)
					m.relayMenuIndex = 0
					m.relayMenuMode = true
					m.relayPropMode = false
					m.relayPropEdit = false
					m.relayValidationError = ""
					m.infoShowLogs = false
					m.serviceFollow = false
					m.transientMsg = ""
					m.transientUntil = time.Time{}
					m.overrideMsg = ""
					return m, nil
				}
				return m, nil

			case "t", "T":
				if m.staging != nil && m.cursor < len(m.staging.CustomOutbounds) {
					alias := m.staging.CustomOutbounds[m.cursor].Alias
					m.relayLoading = alias
					m.relayResults[alias] = relayTestMsg{alias: alias, tcp: "Wait..", udp: "Wait..", dns: "Wait..", ipv4: "--", ipv6: "--"}
					m.relayViewMode[alias] = "test"
					m.setOverride(fmt.Sprintf("Testing connectivity for relay '%s'...\nPlease wait...", alias))
					return m, fetchRelayTest(alias)
				}

			case "i", "I":
				if m.staging != nil && m.cursor < len(m.staging.CustomOutbounds) {
					alias := m.staging.CustomOutbounds[m.cursor].Alias
					m.relayLoading = alias
					m.relayViewMode[alias] = "info"
					m.setOverride(fmt.Sprintf("Querying landing profile & unlock for relay '%s'...\nPlease wait...", alias))
					return m, fetchRelayInfo(alias)
				}

			case "s", "S":
				if m.staging != nil && m.cursor < len(m.staging.CustomOutbounds) {
					alias := m.staging.CustomOutbounds[m.cursor].Alias
					m.relayLoading = alias
					m.relayViewMode[alias] = "speed"
					m.setOverride(fmt.Sprintf("Running speed test on relay '%s'...\nPlease wait...", alias))
					return m, fetchRelaySpeed(alias, m.isLargeInfo(), m.width, m.height)
				}

			case "p", "P":
				if m.staging == nil || len(m.staging.RelaySubs) == 0 {
					return m, m.setNotice("no upstream subscriptions configured (use 'relay sub add')")
				}
				m.setOverride("Updating upstream subscriptions in STAGING...\nPlease wait...")
				return m, updateRelaySubsCmd()

			case "v", "V":
				if m.staging != nil && m.cursor < len(m.staging.CustomOutbounds) {
					co := &m.staging.CustomOutbounds[m.cursor]
					co.AllowPrivateTargets = !co.AllowPrivateTargets
					m.saveStagingConfig()
					m.overrideMsg = ""
					status := "BLOCKED"
					if co.AllowPrivateTargets {
						status = "ALLOWED"
					}
					return m, m.setNotice(fmt.Sprintf("relay %s private targets: %s", co.Alias, status))
				}
				return m, nil

			case "n", "N":
				m.relayAlias = ""
				m.startInput(inputAddRelayAlias, "New Relay Alias (Leave empty to extract from link)", "")
				return m, nil

			case "x", "X":
				if m.staging != nil && len(m.staging.CustomOutbounds) > 0 && m.cursor < len(m.staging.CustomOutbounds) {
					deleted := m.staging.CustomOutbounds[m.cursor].Alias
					idx := m.cursor
					m.staging.CustomOutbounds = append(m.staging.CustomOutbounds[:idx], m.staging.CustomOutbounds[idx+1:]...)
					m.saveStagingConfig()
					if m.cursor >= len(m.staging.CustomOutbounds) {
						m.cursor = len(m.staging.CustomOutbounds) - 1
					}
					if m.cursor < 0 {
						m.cursor = 0
					}
					m.clampListScroll(len(m.staging.CustomOutbounds))
					m.overrideMsg = ""
					return m, m.setNotice(fmt.Sprintf("removed relay %s", deleted))
				}
				return m, nil
			}

		// =============================================================
		// GUESTS TAB
		// =============================================================
		case tabGuests:
			guestCount := 0
			if m.staging != nil {
				guestCount = len(m.staging.Guests)
			}
			switch s {
			case "up", "k":
				m.moveListCursor(-1, guestCount)
				m.overrideMsg = ""
				return m, nil

			case "down", "j":
				m.moveListCursor(1, guestCount)
				m.overrideMsg = ""
				return m, nil

			case "pgup":
				m.pageListCursor(-1, guestCount)
				m.overrideMsg = ""
				return m, nil

			case "pgdown":
				m.pageListCursor(1, guestCount)
				m.overrideMsg = ""
				return m, nil

			case "home":
				m.jumpListCursor(0, guestCount)
				m.overrideMsg = ""
				return m, nil

			case "end":
				m.jumpListCursor(guestCount-1, guestCount)
				m.overrideMsg = ""
				return m, nil

			case " ":
				if m.staging != nil && m.cursor < len(m.staging.Guests) {
					g := &m.staging.Guests[m.cursor]
					var actionName string
					if g.Enabled {
						g.Enabled = false
						g.DisabledReason = config.GuestDisabledManual
						actionName = "paused"
					} else {
						g.Enabled = true
						g.DisabledReason = ""
						actionName = "resumed"
					}
					m.saveStagingConfig()
					m.overrideMsg = ""
					return m, m.setNotice(fmt.Sprintf("guest %s %s", g.Alias, actionName))
				}
				return m, nil

			case "n", "N":
				m.startInput(inputAddGuest, "New Guest Alias", "")
				return m, nil

			case "x", "X":
				if m.staging != nil && len(m.staging.Guests) > 0 && m.cursor < len(m.staging.Guests) {
					deleted := m.staging.Guests[m.cursor].Alias
					idx := m.cursor
					m.staging.Guests = append(m.staging.Guests[:idx], m.staging.Guests[idx+1:]...)
					m.saveStagingConfig()
					if m.cursor >= len(m.staging.Guests) {
						m.cursor = len(m.staging.Guests) - 1
					}
					if m.cursor < 0 {
						m.cursor = 0
					}
					m.clampListScroll(len(m.staging.Guests))
					m.overrideMsg = ""
					return m, m.setNotice(fmt.Sprintf("removed guest %s", deleted))
				}
				return m, nil

			case "l", "L":
				if m.staging != nil && m.cursor < len(m.staging.Guests) {
					current := config.FormatByteSize(m.staging.Guests[m.cursor].EffectiveLimitBytes())
					if m.staging.Guests[m.cursor].EffectiveLimitBytes() < 0 {
						current = "-1"
					}
					m.startInput(inputSetGuestQuota, "Quota Limit (e.g. 500MB, 10GB, 1TB, -1 for unlimited, 0 for paused)", current)
				}
				return m, nil

			case "e", "E":
				if m.staging != nil && m.cursor < len(m.staging.Guests) {
					g := m.staging.Guests[m.cursor]
					choices := []string{"Custom...", "default"}
					var epNames []string
					if m.staging.Endpoints != nil {
						for name := range m.staging.Endpoints {
							name = strings.TrimSpace(name)
							if name != "" && name != "default" {
								epNames = append(epNames, name)
							}
						}
					}
					sort.Strings(epNames)
					choices = append(choices, epNames...)

					m.infoSelectMode = true
					m.infoSelectTitle = "Endpoint for " + g.Alias
					m.infoSelectChoices = choices
					m.infoSelectTarget = "guest-endpoint-choice"
					m.infoSelectIdx = 1

					currentEp := g.Endpoint
					if currentEp == "" {
						currentEp = "default"
					}
					matched := false
					for i, c := range choices {
						if i == 0 {
							continue
						}
						if c == currentEp {
							m.infoSelectIdx = i
							matched = true
							break
						}
					}
					if !matched {
						m.infoSelectIdx = 0
					}
					m.overrideMsg = ""
				}
				return m, nil

			case "z", "Z":
				if m.staging != nil && m.cursor < len(m.staging.Guests) {
					current := fmt.Sprintf("%d", m.staging.Guests[m.cursor].ResetDay)
					m.startInput(inputSetGuestZero, "Reset Day (1-31) or 0 to clear used bytes", current)
				}
				return m, nil

			case "r", "R", "enter":
				if m.staging != nil && m.cursor < len(m.staging.Guests) {
					g := m.staging.Guests[m.cursor]
					choices := []string{"Custom...", "Direct"}
					for _, co := range m.staging.CustomOutbounds {
						if strings.TrimSpace(co.Alias) != "" {
							choices = append(choices, co.Alias)
						}
					}

					m.infoSelectMode = true
					m.infoSelectTitle = "Outbound for " + g.Alias
					m.infoSelectChoices = choices
					m.infoSelectTarget = "guest-outbound-choice"
					m.infoSelectIdx = 1

					currentRelay := g.OutboundLink
					if currentRelay != "" {
						matched := false
						for i, c := range choices {
							if i == 0 {
								continue
							}
							if c == currentRelay {
								m.infoSelectIdx = i
								matched = true
								break
							}
						}
						if !matched {
							m.infoSelectIdx = 0
						}
					}
					m.overrideMsg = ""
				}
				return m, nil
			}

		// =============================================================
		// GATEWAY TAB
		// =============================================================
		case tabGateway:
			gwCount := gatewayRowCount()
			switch s {
			case "up", "k":
				m.moveListCursor(-1, gwCount)
				m.overrideMsg = ""
				return m, nil

			case "down", "j":
				m.moveListCursor(1, gwCount)
				m.overrideMsg = ""
				return m, nil

			case "pgup":
				m.pageListCursor(-1, gwCount)
				m.overrideMsg = ""
				return m, nil

			case "pgdown":
				m.pageListCursor(1, gwCount)
				m.overrideMsg = ""
				return m, nil

			case "home":
				m.jumpListCursor(0, gwCount)
				m.overrideMsg = ""
				return m, nil

			case "end":
				m.jumpListCursor(gwCount-1, gwCount)
				m.overrideMsg = ""
				return m, nil

			case "/":
				m.gwSearchMode = true
				m.gwSearchQuery = ""
				m.refreshGatewaySearch()
				m.textInput.SetValue("")
				m.textInput.Focus()
				m.overrideMsg = ""
				return m, nil

			case " ":
				if m.cursor == gwRowRules {
					isActive := m.gwNftables && m.gwTProxy && m.gwForward
					if isActive {
						noticeCmd := m.setNotice("Applying 'gateway down' runtime rules...")
						return m, tea.Batch(runGatewayDown(), noticeCmd)
					} else {
						noticeCmd := m.setNotice("Applying 'gateway up' runtime rules...")
						return m, tea.Batch(runGatewayUp(m.active), noticeCmd)
					}
				}
				if m.staging != nil {
					if f := gatewayFieldAt(m.cursor); f != nil {
						if m.gwSnapshot.isFieldReadOnly(f.Key) {
							return m, m.setNotice(fmt.Sprintf("%s is read-only (defined outside AUTO-CONFIG)", f.Label))
						}
						if f.Kind == gwKindBool {
							cur := f.Get(&m.staging.Gateway)
							newVal := "false"
							if cur != "true" {
								newVal = "true"
							}
							updatedConf, err := persistGatewayField(m.staging, f, newVal)
							if err != nil {
								m.setOverride(fmt.Sprintf("Gateway field %s rejected:\n%v", f.Label, err))
								return m, m.setNotice("invalid gateway value")
							}
							m.applyGatewayConfSnapshot(updatedConf)
							m.overrideMsg = ""
							return m, tea.Batch(m.setNotice(fmt.Sprintf("%s → %s", f.Label, newVal)), m.triggerGatewayRefresh(false, true))
						}
					}
				}
				return m, nil

			case "x", "X", "backspace", "delete":
				if m.staging != nil {
					if f := gatewayFieldAt(m.cursor); f != nil && m.gwSnapshot.isFieldReadOnly(f.Key) {
						return m, m.setNotice(fmt.Sprintf("%s is read-only (defined outside AUTO-CONFIG)", f.Label))
					}
				}
				return m, nil

			case "left", "h", "right", "l":
				// Quick-cycle enum/relay fields without opening the selector.
				if m.staging != nil {
					if f := gatewayFieldAt(m.cursor); f != nil {
						var choices []string
						switch f.Kind {
						case gwKindEnum:
							choices = f.Choices
						case gwKindRelay:
							choices = relayChoices(m.staging)
						}
						if len(choices) > 0 {
							if m.gwSnapshot.isFieldReadOnly(f.Key) {
								return m, m.setNotice(fmt.Sprintf("%s is read-only (defined outside AUTO-CONFIG)", f.Label))
							}
							cur := f.Get(&m.staging.Gateway)
							idx := -1
							for i, c := range choices {
								if c == cur {
									idx = i
									break
								}
							}
							if s == "left" || s == "h" {
								if idx <= 0 {
									idx = len(choices) - 1
								} else {
									idx--
								}
							} else {
								if idx < 0 || idx == len(choices)-1 {
									idx = 0
								} else {
									idx++
								}
							}
							updatedConf, err := persistGatewayField(m.staging, f, choices[idx])
							if err != nil {
								m.setOverride(fmt.Sprintf("Gateway field %s rejected:\n%v", f.Label, err))
								return m, m.setNotice("invalid gateway value")
							}
							m.applyGatewayConfSnapshot(updatedConf)
							m.overrideMsg = ""
							return m, tea.Batch(m.setNotice(fmt.Sprintf("%s → %s", f.Label, choices[idx])), m.triggerGatewayRefresh(false, true))
						}
					}
				}
				return m, nil

			case "enter":
				if m.cursor == gatewayRulesRow() {
					m.enterGatewayRules()
					return m, nil
				}
				if m.staging != nil {
					if f := gatewayFieldAt(m.cursor); f != nil {
						if m.gwSnapshot.isFieldReadOnly(f.Key) {
							return m, m.setNotice(fmt.Sprintf("%s is read-only (defined outside AUTO-CONFIG)", f.Label))
						}
						switch f.Kind {
						case gwKindBool:
							cur := f.Get(&m.staging.Gateway)
							newVal := "false"
							if cur != "true" {
								newVal = "true"
							}
							updatedConf, err := persistGatewayField(m.staging, f, newVal)
							if err != nil {
								m.setOverride(fmt.Sprintf("Gateway field %s rejected:\n%v", f.Label, err))
								return m, m.setNotice("invalid gateway value")
							}
							m.applyGatewayConfSnapshot(updatedConf)
							m.overrideMsg = ""
							return m, tea.Batch(m.setNotice(fmt.Sprintf("%s → %s", f.Label, newVal)), m.triggerGatewayRefresh(false, true))
						case gwKindEnum:
							choices := append([]string{}, f.Choices...)
							m.infoSelectMode = true
							m.infoSelectMulti = false
							m.infoSelectChecked = nil
							m.infoSelectTitle = f.Label
							m.infoSelectChoices = choices
							m.infoSelectTarget = "gw-field:" + f.Key
							m.infoSelectIdx = 0
							cur := f.Get(&m.staging.Gateway)
							for i, c := range choices {
								if c == cur {
									m.infoSelectIdx = i
									break
								}
							}
							m.overrideMsg = ""
						case gwKindRelay:
							m.infoSelectMode = true
							m.infoSelectMulti = false
							m.infoSelectChecked = nil
							m.infoSelectTitle = f.Label
							m.infoSelectChoices = relayChoices(m.staging)
							m.infoSelectTarget = "gw-field:" + f.Key
							m.infoSelectIdx = 0
							cur := f.Get(&m.staging.Gateway)
							for i, c := range m.infoSelectChoices {
								if c == cur {
									m.infoSelectIdx = i
									break
								}
							}
							m.overrideMsg = ""
						case gwKindMultiIface:
							choices, checked := interfaceChoices(m.gatewayLocalInterfaceNames(), splitCSVField(f.Get(&m.staging.Gateway)))
							m.infoSelectMode = true
							m.infoSelectMulti = true
							m.infoSelectChecked = checked
							m.infoSelectTitle = f.Label
							m.infoSelectChoices = choices
							m.infoSelectTarget = "gw-field:" + f.Key
							m.infoSelectIdx = 0
							m.overrideMsg = ""
						case gwKindWanIface:
							cur := normalizeWAN(m.staging.Gateway.WANInterface)
							choices := []string{wanAuto}
							choices = append(choices, m.gatewayLocalInterfaceNames()...)
							m.infoSelectMulti = false
							m.infoSelectChecked = nil
							m.infoSelectIdx = 0
							found := false
							for i, c := range choices {
								if c == cur {
									m.infoSelectIdx = i
									found = true
									break
								}
							}
							if !found {
								choices = append(choices, cur+missingSuffix)
								m.infoSelectIdx = len(choices) - 1
							}
							m.infoSelectMode = true
							m.infoSelectTitle = f.Label
							m.infoSelectChoices = choices
							m.infoSelectTarget = "gw-field:" + f.Key
							m.overrideMsg = ""
						case gwKindText, gwKindInt, gwKindList:
							m.gwInputKey = f.Key
							if f.Key == "bypass_countries" {
								m.startInput(inputBypassCountries, "Bypass Countries (comma separated, e.g. CN)", strings.Join(m.staging.Gateway.BypassCountries, ", "))
							} else {
								m.startInput(inputGatewayField, f.Label, f.Get(&m.staging.Gateway))
							}
						case gwKindRoute:
							m.enterGatewayRoutes(f.Key)
							if !m.gwSnapshot.ConfLoaded {
								return m, m.triggerGatewayRefresh(true, false)
							}
							return m, nil
						}
					}
				}
				return m, nil

			case "t", "T":
				if f := gatewayFieldAt(m.cursor); f != nil {
					if f.Key == "local" {
						m.gwLocalTestIP = "testing..."
						noticeCmd := m.setNotice("Testing local proxy IP...")
						return m, tea.Batch(testLocalProxy(m.active), noticeCmd)
					}
					if f.Key == "lan" {
						m.gwLANTestIP = "testing..."
						noticeCmd := m.setNotice("Testing simulated LAN IP...")
						return m, tea.Batch(testLANGateway(m.active), noticeCmd)
					}
				}
				return m, nil
			}
		}
	}
	return m, nil
}

func (m *Model) nextTab() {
	tabs := m.getVisibleTabs()
	for i, t := range tabs {
		if t == m.currentTab {
			m.currentTab = tabs[(i+1)%len(tabs)]
			m.cursor = 0
			m.listScroll = 0
			m.statusScroll = 0
			m.infoShowLogs = false
			m.serviceFollow = false
			m.infoSelectMode = false
			m.servicePropMode = false
			m.servicePropEdit = false
			m.serviceValidationError = ""
			m.presetPropMode = false
			m.presetPropEdit = false
			m.presetSkinPending = ""
			m.presetProbing = false
			m.presetProbeLabel = ""
			m.presetValidationError = ""
			m.exitGatewayRules()
			m.overrideMsg = ""
			return
		}
	}
}

func (m *Model) prevTab() {
	tabs := m.getVisibleTabs()
	for i, t := range tabs {
		if t == m.currentTab {
			m.currentTab = tabs[(i-1+len(tabs))%len(tabs)]
			m.cursor = 0
			m.listScroll = 0
			m.statusScroll = 0
			m.infoShowLogs = false
			m.serviceFollow = false
			m.infoSelectMode = false
			m.servicePropMode = false
			m.servicePropEdit = false
			m.serviceValidationError = ""
			m.presetPropMode = false
			m.presetPropEdit = false
			m.presetSkinPending = ""
			m.presetProbing = false
			m.presetProbeLabel = ""
			m.presetValidationError = ""
			m.exitGatewayRules()
			m.overrideMsg = ""
			return
		}
	}
}

func (m *Model) startInput(mode inputMode, title string, defaultVal string) {
	m.inputMode = mode
	m.inputValidationError = ""
	m.textInput.SetValue(defaultVal)
	m.textInput.Focus()
	m.infoShowLogs = false
	m.infoSelectMode = false
	m.transientMsg = ""
	m.transientUntil = time.Time{}
	m.overrideMsg = ""
}

func (m Model) submitInput() (tea.Model, tea.Cmd) {
	val := strings.TrimSpace(m.textInput.Value())
	switch m.inputMode {
	case inputAddRelayAlias:
		m.relayAlias = val
		m.startInput(inputAddRelay, "Paste Relay Link (vless://, vmess://, ss://)", "")
		return m, nil

	case inputAddRelay:
		if val != "" {
			alias := strings.TrimSpace(m.relayAlias)
			outboundConfig, err := xray.ParseProxyLink(val)
			if err != nil {
				m.inputMode = inputNone
				m.setOverride(fmt.Sprintf("Relay Link Parse Error:\n%v", err))
				return m, m.setNotice("invalid relay link")
			}
			if alias == "" {
				spec, err := sharelink.Parse(val)
				if err == nil && strings.TrimSpace(spec.Remark) != "" {
					alias = strings.TrimSpace(spec.Remark)
				}
			}
			if alias == "" {
				alias = fmt.Sprintf("relay-%d", len(m.staging.CustomOutbounds)+1)
			}
			co := config.CustomOutbound{
				Alias:   alias,
				Enabled: true,
				Config:  outboundConfig,
			}
			m.staging.CustomOutbounds = append(m.staging.CustomOutbounds, co)
			m.saveStagingConfig()
			m.inputMode = inputNone
			m.overrideMsg = ""
			return m, m.setNotice(fmt.Sprintf("added relay %s", alias))
		}
		m.inputMode = inputNone

	case inputAddGuest:
		if val != "" {
			cleanVal, err := config.CleanGuestAlias(val)
			if err != nil {
				m.inputMode = inputNone
				m.overrideMsg = ""
				return m, m.setNotice(fmt.Sprintf("invalid guest alias %q: %v", val, err))
			}
			for _, g := range m.staging.Guests {
				if strings.EqualFold(g.Alias, cleanVal) || config.SanitizeGuestAlias(g.Alias) == config.SanitizeGuestAlias(cleanVal) {
					m.inputMode = inputNone
					m.overrideMsg = ""
					return m, m.setNotice(fmt.Sprintf("guest %q already exists", cleanVal))
				}
			}
			g := config.GuestConfig{
				UUID:       uuid.New().String(),
				Alias:      cleanVal,
				Enabled:    true,
				QuotaGB:    -1,
				LimitBytes: -1,
				Endpoint:   "default",
				ResetDay:   1,
				SubToken:   uuid.New().String(),
				UsedBytes:  0,
			}
			m.staging.Guests = append(m.staging.Guests, g)
			m.saveStagingConfig()
			m.inputMode = inputNone
			m.overrideMsg = ""
			return m, m.setNotice(fmt.Sprintf("added guest %s", cleanVal))
		}
		m.inputMode = inputNone

	case inputSetGuestQuota:
		if m.cursor < len(m.staging.Guests) {
			byteVal, err := config.ParseByteSize(val)
			if err != nil {
				m.inputMode = inputNone
				m.setOverride(fmt.Sprintf("Quota Parse Error:\n%v\n(Enter e.g. 500MB, 10GB, 1TB, -1 for unlimited, 0 for paused)", err))
				return m, m.setNotice("invalid quota value")
			}
			m.staging.Guests[m.cursor].LimitBytes = byteVal
			if byteVal > 0 {
				m.staging.Guests[m.cursor].QuotaGB = float64(byteVal) / float64(config.GigaByte)
			} else {
				m.staging.Guests[m.cursor].QuotaGB = float64(byteVal)
			}
			if byteVal == 0 {
				m.staging.Guests[m.cursor].Enabled = false
				m.staging.Guests[m.cursor].DisabledReason = config.GuestDisabledQuotaZero
			} else {
				if m.staging.Guests[m.cursor].DisabledReason != config.GuestDisabledManual {
					m.staging.Guests[m.cursor].Enabled = true
					m.staging.Guests[m.cursor].DisabledReason = config.GuestDisabledNone
				}
			}
			m.saveStagingConfig()
			m.inputMode = inputNone
			m.overrideMsg = ""
			return m, m.setNotice(fmt.Sprintf("quota => %s", config.FormatByteSize(byteVal)))
		}
		m.inputMode = inputNone

	case inputSetGuestZero:
		if m.cursor < len(m.staging.Guests) {
			if val == "0" {
				m.staging.Guests[m.cursor].UsedBytes = 0
				m.saveStagingConfig()
				m.inputMode = inputNone
				m.overrideMsg = ""
				return m, m.setNotice(fmt.Sprintf("guest %s traffic cleared (Used: 0 GB)", m.staging.Guests[m.cursor].Alias))
			}
			day, err := strconv.Atoi(val)
			if err != nil || day < 1 || day > 31 {
				m.inputMode = inputNone
				m.setOverride(fmt.Sprintf("Reset Day Error:\nmust be an integer between 1 and 31, or 0 to clear used bytes"))
				return m, m.setNotice("invalid reset day")
			}
			m.staging.Guests[m.cursor].ResetDay = day
			m.saveStagingConfig()
			m.inputMode = inputNone
			m.overrideMsg = ""
			return m, m.setNotice(fmt.Sprintf("guest %s reset day set to %d", m.staging.Guests[m.cursor].Alias, day))
		}
		m.inputMode = inputNone

	case inputSetGuestOutbound:
		if m.cursor < len(m.staging.Guests) {
			if val == "" || strings.EqualFold(val, "direct") {
				m.staging.Guests[m.cursor].OutboundLink = ""
				m.staging.Guests[m.cursor].OutboundConf = nil
				m.saveStagingConfig()
				m.inputMode = inputNone
				m.overrideMsg = ""
				return m, m.setNotice(fmt.Sprintf("guest %s relay set to Direct", m.staging.Guests[m.cursor].Alias))
			}
			var matchedRelay *config.CustomOutbound
			if m.staging != nil {
				for _, co := range m.staging.CustomOutbounds {
					if co.Alias == val {
						matchedRelay = &co
						break
					}
				}
			}
			if matchedRelay != nil {
				m.staging.Guests[m.cursor].OutboundLink = matchedRelay.Alias
				m.staging.Guests[m.cursor].OutboundConf = matchedRelay.Config
				m.saveStagingConfig()
				m.inputMode = inputNone
				m.overrideMsg = ""
				return m, m.setNotice(fmt.Sprintf("guest %s relay bound to %s", m.staging.Guests[m.cursor].Alias, matchedRelay.Alias))
			}
			outboundConfig, err := xray.ParseProxyLink(val)
			if err != nil {
				m.inputMode = inputNone
				m.setOverride(fmt.Sprintf("Relay Parse Error:\n%v\n(Enter a configured relay alias or valid proxy link)", err))
				return m, m.setNotice("invalid relay link or alias")
			}
			m.staging.Guests[m.cursor].OutboundLink = val
			m.staging.Guests[m.cursor].OutboundConf = outboundConfig
			m.saveStagingConfig()
			m.inputMode = inputNone
			m.overrideMsg = ""
			return m, m.setNotice(fmt.Sprintf("guest %s relay updated via link", m.staging.Guests[m.cursor].Alias))
		}
		m.inputMode = inputNone

	case inputSetGuestEndpoint:
		if m.cursor < len(m.staging.Guests) {
			val = strings.TrimSpace(val)
			if val == "" {
				val = "default"
			}
			m.staging.Guests[m.cursor].Endpoint = val
			m.saveStagingConfig()
			m.inputMode = inputNone
			m.overrideMsg = ""
			return m, m.setNotice(fmt.Sprintf("guest %s endpoint => %s", m.staging.Guests[m.cursor].Alias, val))
		}
		m.inputMode = inputNone

	case inputBypassCountries:
		codes, err := validateCountryCodes(val)
		if err != nil {
			m.inputValidationError = err.Error()
			return m, nil
		}
		if m.staging != nil {
			if f := gatewayFieldByKey("bypass_countries"); f != nil {
				updatedConf, perr := persistGatewayField(m.staging, f, strings.Join(codes, ", "))
				if perr != nil {
					m.inputValidationError = perr.Error()
					return m, nil
				}
				m.applyGatewayConfSnapshot(updatedConf)
			} else {
				m.staging.Gateway.BypassCountries = codes
				m.saveStagingConfig()
			}
		}
		m.inputMode = inputNone
		m.inputValidationError = ""
		m.overrideMsg = ""
		return m, m.triggerGatewayRefresh(false, true)

	case inputGatewayField:
		f := gatewayFieldByKey(m.gwInputKey)
		if f == nil || m.staging == nil {
			m.inputMode = inputNone
			return m, nil
		}
		updatedConf, err := persistGatewayField(m.staging, f, val)
		if err != nil {
			m.inputValidationError = err.Error()
			return m, nil
		}
		m.applyGatewayConfSnapshot(updatedConf)
		m.inputMode = inputNone
		m.inputValidationError = ""
		m.overrideMsg = ""
		return m, tea.Batch(m.setNotice(fmt.Sprintf("%s → %s", f.Label, val)), m.triggerGatewayRefresh(false, true))

	default:
		m.inputMode = inputNone
	}
	return m, nil
}

func (m Model) confirmInfoSelect() (tea.Model, tea.Cmd) {
	if m.infoSelectMulti {
		target := m.infoSelectTarget
		names := joinChecked(m.infoSelectChoices, m.infoSelectChecked)
		m.infoSelectMode = false
		m.infoSelectMulti = false
		m.infoSelectChecked = nil
		m.overrideMsg = ""
		if strings.HasPrefix(target, "gw-field:") && m.staging != nil {
			f := gatewayFieldByKey(strings.TrimPrefix(target, "gw-field:"))
			val := strings.Join(names, ",")
			if f != nil {
				updatedConf, err := persistGatewayField(m.staging, f, val)
				if err != nil {
					m.setOverride(fmt.Sprintf("Gateway field %s rejected:\n%v", f.Label, err))
					return m, m.setNotice("invalid gateway value")
				}
				m.applyGatewayConfSnapshot(updatedConf)
				return m, tea.Batch(m.setNotice(fmt.Sprintf("%s → %s", f.Label, val)), m.triggerGatewayRefresh(false, true))
			}
		}
		if target == "gw-iface" && m.staging != nil {
			m.staging.Gateway.LANInterface = strings.Join(names, ",")
			m.staging.Gateway.LANInterfaces = append([]string(nil), names...)
			m.saveStagingConfig()
			return m, m.triggerGatewayRefresh(true, true)
		}
		return m, nil
	}
	if m.infoSelectIdx < 0 || m.infoSelectIdx >= len(m.infoSelectChoices) {
		m.infoSelectMode = false
		return m, nil
	}
	choice := m.infoSelectChoices[m.infoSelectIdx]
	var noticeText string

	switch m.infoSelectTarget {
	case "guest-endpoint-choice":
		m.infoSelectMode = false
		if m.staging != nil && m.cursor < len(m.staging.Guests) {
			if choice == "Custom..." {
				current := m.staging.Guests[m.cursor].Endpoint
				if current == "" {
					current = "default"
				}
				m.startInput(inputSetGuestEndpoint, "Endpoint Spec (e.g. default, v6-pool, custom-ep)", current)
				return m, nil
			}
			m.staging.Guests[m.cursor].Endpoint = choice
			m.saveStagingConfig()
			return m, m.setNotice(fmt.Sprintf("guest %s endpoint => %s", m.staging.Guests[m.cursor].Alias, choice))
		}

	case "guest-outbound-choice":
		m.infoSelectMode = false
		if m.staging != nil && m.cursor < len(m.staging.Guests) {
			if choice == "Custom..." {
				m.startInput(inputSetGuestOutbound, "Relay Alias (e.g. hk-01, direct) or Link (vless://, vmess://)", m.staging.Guests[m.cursor].OutboundLink)
				return m, nil
			}
			if choice == "Direct" {
				m.staging.Guests[m.cursor].OutboundLink = ""
				m.staging.Guests[m.cursor].OutboundConf = nil
				m.saveStagingConfig()
				return m, m.setNotice(fmt.Sprintf("guest %s relay set to Direct", m.staging.Guests[m.cursor].Alias))
			}
			m.staging.Guests[m.cursor].OutboundLink = choice
			m.staging.Guests[m.cursor].OutboundConf = nil
			for _, co := range m.staging.CustomOutbounds {
				if co.Alias == choice {
					m.staging.Guests[m.cursor].OutboundConf = co.Config
					break
				}
			}
			m.saveStagingConfig()
			return m, m.setNotice(fmt.Sprintf("guest %s relay bound to %s", m.staging.Guests[m.cursor].Alias, choice))
		}
	case "gw-state":
		if m.staging != nil {
			m.staging.Gateway.State = choice
			m.saveStagingConfig()
			m.infoSelectMode = false
			m.overrideMsg = ""
			return m, m.triggerGatewayRefresh(true, true)
		}
	case "gw-dns-mode":
		if m.staging != nil {
			m.staging.Gateway.DNSMode = choice
			m.saveStagingConfig()
			m.infoSelectMode = false
			m.overrideMsg = ""
			return m, m.triggerGatewayRefresh(true, true)
		}
	case "gw-wan":
		if m.staging != nil {
			choice = trimMissing(choice)
			if choice == wanAuto {
				choice = ""
			}
			m.staging.Gateway.WANInterface = choice
			m.saveStagingConfig()
			m.infoSelectMode = false
			m.overrideMsg = ""
			return m, m.triggerGatewayRefresh(true, true)
		}
	case "gw-relay":
		if m.staging != nil {
			if choice == "direct" {
				choice = ""
			}
			m.staging.Gateway.RelayAlias = choice
			m.saveStagingConfig()
			m.infoSelectMode = false
			m.overrideMsg = ""
			return m, m.triggerGatewayRefresh(true, true)
		}
	default:
		if strings.HasPrefix(m.infoSelectTarget, "gw-field:") && m.staging != nil {
			f := gatewayFieldByKey(strings.TrimPrefix(m.infoSelectTarget, "gw-field:"))
			if f != nil {
				updatedConf, err := persistGatewayField(m.staging, f, choice)
				if err != nil {
					m.setOverride(fmt.Sprintf("Gateway field %s rejected:\n%v", f.Label, err))
					m.infoSelectMode = false
					return m, m.setNotice("invalid gateway value")
				}
				m.applyGatewayConfSnapshot(updatedConf)
				noticeText = fmt.Sprintf("%s → %s", f.Label, choice)
				m.infoSelectMode = false
				m.overrideMsg = ""
				return m, tea.Batch(m.setNotice(noticeText), m.triggerGatewayRefresh(false, true))
			}
		}
	}

	m.infoSelectMode = false
	m.overrideMsg = ""
	if noticeText != "" {
		return m, m.setNotice(noticeText)
	}
	return m, nil
}

func (m Model) inputTitle() string {
	switch m.inputMode {
	case inputAddRelayAlias:
		return "New Relay Alias (Leave empty to extract from link)"
	case inputAddRelay:
		return "Paste Relay Link (vless://, vmess://, ss://)"
	case inputAddGuest:
		return "New Guest Alias"
	case inputSetGuestQuota:
		return "Quota Limit (e.g. 500MB, 10GB, 1TB, -1 for unlimited, 0 for paused)"
	case inputSetGuestZero:
		return "Reset Day (1-31) or 0 to clear used bytes"
	case inputSetGuestOutbound:
		return "Relay Alias (e.g. hk-01, direct) or Link (vless://, vmess://)"
	case inputSetGuestEndpoint:
		return "Endpoint (e.g. default, v6-pool, custom-ep)"
	case inputBypassCountries:
		return "Bypass Countries (comma separated, e.g. CN)"
	default:
		return "Input"
	}
}

func (m Model) getLargeInfoLineCount() int {
	return max(5, int(float64(m.height)*0.40))
}

func (m Model) footerLineCount() int {
	return len(strings.Split(m.renderFooter(), "\n"))
}

func (m Model) detailPaneHeight() int {
	return m.detailPaneHeightForFooter(1)
}

func (m Model) detailPaneHeightForFooter(footerLines int) int {
	if footerLines < 1 {
		footerLines = 1
	}
	detailHeight := m.height / 5
	if m.largeInfo {
		detailHeight = int(float64(m.height) * 0.40)
	}
	if detailHeight < 4 {
		detailHeight = 4
	}

	mainHeight := m.height - detailHeight - footerLines
	if mainHeight < 5 {
		detailHeight = max(2, m.height-5-footerLines)
	}
	return detailHeight
}

func (m Model) layoutHeights() (mainHeight, detailHeight, footerHeight int, footerText string) {
	footerText = m.renderFooter()
	footerHeight = len(strings.Split(footerText, "\n"))
	detailHeight = m.detailPaneHeightForFooter(footerHeight)
	if m.height <= 0 {
		return 15, detailHeight, footerHeight, footerText
	}
	mainHeight = m.height - detailHeight - footerHeight
	if mainHeight < 1 {
		mainHeight = 1
	}
	if mainHeight+detailHeight+footerHeight > m.height {
		detailHeight = max(1, m.height-mainHeight-footerHeight)
	}
	return mainHeight, detailHeight, footerHeight, footerText
}

func (m Model) mainPaneHeight() int {
	mainHeight, _, _, _ := m.layoutHeights()
	return mainHeight
}

func (m Model) tablePageSize() int {
	mainHeight := m.mainPaneHeight()
	headerLines := 2
	if m.currentTab == tabGateway && m.width > 0 && m.width < 115 {
		headerLines = 3
	}
	if m.currentTab == tabGateway {
		// Group header rows consume visual lines beyond the data-row count.
		headerLines += gatewayGroupHeaderCount()
	}
	avail := mainHeight - headerLines
	if avail <= 1 {
		return 1
	}
	return max(1, avail-1)
}

func (m *Model) clampListScroll(total int) {
	if total <= 0 {
		m.cursor = 0
		m.listScroll = 0
		return
	}
	if m.cursor < 0 {
		m.cursor = 0
	} else if m.cursor >= total {
		m.cursor = total - 1
	}
	pageSize := m.tablePageSize()
	if total <= pageSize {
		m.listScroll = 0
		return
	}
	maxStart := total - pageSize
	if m.listScroll < 0 {
		m.listScroll = 0
	} else if m.listScroll > maxStart {
		m.listScroll = maxStart
	}
	if m.cursor < m.listScroll {
		m.listScroll = m.cursor
	} else if m.cursor >= m.listScroll+pageSize {
		m.listScroll = m.cursor - pageSize + 1
	}
	if m.listScroll > maxStart {
		m.listScroll = maxStart
	}
}

func (m *Model) moveListCursor(delta, total int) bool {
	if total <= 0 {
		return false
	}
	prev := m.cursor
	m.cursor += delta
	if m.cursor < 0 {
		m.cursor = 0
	} else if m.cursor >= total {
		m.cursor = total - 1
	}
	m.clampListScroll(total)
	return m.cursor != prev
}

func (m *Model) pageListCursor(dir, total int) bool {
	if total <= 0 {
		return false
	}
	prevCursor := m.cursor
	prevScroll := m.listScroll
	pageSize := m.tablePageSize()
	step := dir * pageSize
	m.cursor += step
	m.listScroll += step
	if m.cursor < 0 {
		m.cursor = 0
	} else if m.cursor >= total {
		m.cursor = total - 1
	}
	m.clampListScroll(total)
	return m.cursor != prevCursor || m.listScroll != prevScroll
}

func (m *Model) jumpListCursor(idx, total int) bool {
	if total <= 0 {
		return false
	}
	prev := m.cursor
	m.cursor = idx
	m.clampListScroll(total)
	return m.cursor != prev
}

func (m *Model) clampCurrentTabCursor() {
	switch m.currentTab {
	case tabService:
		m.clampListScroll(len(m.managedServices))
	case tabPresets:
		if m.staging != nil {
			m.clampListScroll(len(m.staging.Presets))
		}
	case tabRelays:
		if m.staging != nil {
			m.clampListScroll(len(m.staging.CustomOutbounds))
		}
	case tabGuests:
		if m.staging != nil {
			m.clampListScroll(len(m.staging.Guests))
		}
	case tabGateway:
		m.clampListScroll(gatewayRowCount())
	}
}

func (m Model) statusMaxScroll() int {
	cWidth := m.contentWidth()
	mainHeight := m.mainPaneHeight()
	full := renderStatusWindowWithState(m.active, m.serviceState, m.lastStats, cWidth, 0, 0, m.serviceStatusLoading, m.hasStaging)
	totalLines := len(strings.Split(strings.TrimSuffix(full, "\n"), "\n"))
	visible := mainHeight
	if totalLines > mainHeight && mainHeight >= 2 {
		visible = mainHeight - 1
	}
	if totalLines <= visible {
		return 0
	}
	return totalLines - visible
}

func (m *Model) clampStatusScroll() {
	if m.statusScroll < 0 {
		m.statusScroll = 0
		return
	}
	maxS := m.statusMaxScroll()
	if m.statusScroll > maxS {
		m.statusScroll = maxS
	}
}

func (m Model) contentWidth() int {
	if m.width <= 0 {
		return 68
	}
	cWidth := m.width - 12
	if cWidth < 1 {
		cWidth = 1
	}
	return cWidth
}

func (m Model) isLargeInfo() bool {
	return m.largeInfo && m.detailPaneHeight() >= 8
}

func (m Model) View() string {
	if m.setupStage != setupStageNone {
		mainHeight, detailHeight, _, footerText := m.layoutHeights()
		sidebar := m.renderSetupSidebar(mainHeight)
		cWidth := m.contentWidth()
		content := RenderSetupWindow(
			m.setupPreflight,
			m.setupStage,
			m.selectedSetupRole(),
			m.setupSteps,
			m.setupInstallPlan,
			m.setupErr,
			cWidth,
			mainHeight,
			m.setupScroll,
		)
		rightPane := lipgloss.NewStyle().Height(mainHeight).MaxHeight(mainHeight).MaxWidth(cWidth).Render(content)
		mainArea := lipgloss.JoinHorizontal(lipgloss.Top, sidebar, rightPane)
		detailPane := m.renderSetupDetailPane(detailHeight)
		return mainArea + "\n" + detailPane + "\n" + footerText
	}

	if m.staging == nil && m.active == nil {
		return "Error: No configuration found."
	}

	// 1. Calculate Heights
	mainHeight, detailHeight, _, footerText := m.layoutHeights()

	// 2. Render Main Area
	sidebar := m.renderSidebar(mainHeight)
	cWidth := m.contentWidth()

	var content string
	switch m.currentTab {
	case tabStatus:
		content = renderStatusWindowWithState(m.active, m.serviceState, m.lastStats, cWidth, mainHeight, m.statusScroll, m.serviceStatusLoading, m.hasStaging)
	case tabService:
		content = renderServiceListWindowWithState(m.active, m.staging, m.managedServices, m.cursor, cWidth, mainHeight, m.listScroll, m.serviceStatusLoading)
	case tabPresets:
		content = RenderPresetsWindow(m.active, m.staging, m.cursor, cWidth, mainHeight, m.listScroll)
	case tabRelays:
		content = RenderRelaysWindow(m.active, m.staging, m.cursor, cWidth, m.relayResults, mainHeight, m.listScroll)
	case tabGuests:
		content = RenderGuestsWindow(m.active, m.staging, m.cursor, cWidth, mainHeight, m.listScroll)
	case tabGateway:
		content = RenderGatewayWindow(m.active, m.staging, m.cursor, cWidth, m.gwNftables, m.gwTProxy, m.gwTun, m.gwForward, m.gwLocalTestIP, m.gwLANTestIP, mainHeight, m.listScroll, m.gwSnapshot)
	}

	rightPane := lipgloss.NewStyle().Height(mainHeight).MaxHeight(mainHeight).MaxWidth(cWidth).Render(content)
	mainArea := lipgloss.JoinHorizontal(lipgloss.Top, sidebar, rightPane)

	// 3. Render Detail Pane (Info Bar)
	detailContent := m.getSelectedDetailContent()
	detailPane := m.renderDetailPane(detailContent, detailHeight)

	return mainArea + "\n" + detailPane + "\n" + footerText
}

func (m Model) resolveTargetNodes(cfg *config.UserConfig, epSpec string) []xray.TargetNode {
	if m.useLocalIP {
		ip := m.localIP
		if ip == "" {
			ip = "127.0.0.1"
		}
		return []xray.TargetNode{{Address: ip}}
	}
	if epSpec == "" {
		epSpec = "default"
	}
	defaultIP := m.cachedIP
	if defaultIP == "" {
		defaultIP = m.localIP
	}
	if defaultIP == "" {
		defaultIP = "127.0.0.1"
	}
	targets, err := endpoint.ResolveTargetsWithDefaultIP(cfg, epSpec, "tui", false, defaultIP)
	if err == nil && len(targets) > 0 {
		nodes := make([]xray.TargetNode, len(targets))
		for i, t := range targets {
			nodes[i] = xray.TargetNode{Address: t.Address, Alias: t.Alias}
		}
		return nodes
	}
	return []xray.TargetNode{{Address: defaultIP}}
}

func (m Model) getSelectedCopyContent() string {
	switch m.currentTab {
	case tabStatus:
		return buildStatusReportWithState(m.active, m.serviceState, m.lastStats, m.serviceStatusLoading, m.hasStaging)
	case tabService:
		if m.cursor >= 0 && m.cursor < len(m.managedServices) {
			return BuildServiceReport(m.managedServices[m.cursor], effectiveServiceRole(m.active, m.staging))
		}
	case tabPresets:
		return m.getSelectedLink()
	case tabRelays:
		if m.staging != nil && m.staging.Role == "gateway" {
			return ""
		}
		if m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.CustomOutbounds) {
			co := m.staging.CustomOutbounds[m.cursor]
			targets := m.resolveTargetNodes(m.staging, "default")
			links := xray.GenerateRelayLinksWithTargets(m.staging, targets, co)
			if len(links) > 0 {
				return links[0]
			}
		}
	case tabGuests:
		if m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.Guests) {
			g := m.staging.Guests[m.cursor]
			ep := g.Endpoint
			if ep == "" {
				ep = "default"
			}
			targets := m.resolveTargetNodes(m.staging, ep)
			links := xray.GenerateGuestLinksWithTargets(m.staging, targets, g.UUID, g.Alias)
			if len(links) > 0 {
				return links[0]
			}
		}
	}
	return ""
}

func (m Model) getSelectedLink() string {
	if m.currentTab == tabPresets && m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.Presets) {
		m1 := m.staging.Presets[m.cursor]
		m1.Enabled = true
		tempCfg := *m.staging
		tempCfg.Presets = []config.ModeInfo{m1}
		targets := m.resolveTargetNodes(m.staging, "default")
		links := xray.GenerateLinksWithTargets(&tempCfg, targets)
		if len(links) > 0 {
			return links[0]
		}
	}
	if m.currentTab == tabRelays && m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.CustomOutbounds) {
		if m.staging.Role == "gateway" {
			return ""
		}
		co := m.staging.CustomOutbounds[m.cursor]
		targets := m.resolveTargetNodes(m.staging, "default")
		links := xray.GenerateRelayLinksWithTargets(m.staging, targets, co)
		if len(links) > 0 {
			return links[0]
		}
	}
	if m.currentTab == tabGuests && m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.Guests) {
		g := m.staging.Guests[m.cursor]
		ep := g.Endpoint
		if ep == "" {
			ep = "default"
		}
		targets := m.resolveTargetNodes(m.staging, ep)
		links := xray.GenerateGuestLinksWithTargets(m.staging, targets, g.UUID, g.Alias)
		if len(links) > 0 {
			return links[0]
		}
	}
	return ""
}

func (m Model) getSelectedDetailContent() string {
	if m.currentTab == tabStatus {
		return ""
	}
	if m.currentTab == tabService {
		if m.cursor >= 0 && m.cursor < len(m.managedServices) {
			return BuildServiceReport(m.managedServices[m.cursor], effectiveServiceRole(m.active, m.staging))
		}
		return ""
	}
	if m.currentTab == tabPresets && m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.Presets) {
		return BuildPresetReport(m.active, m.staging, m.cursor)
	}
	if m.currentTab == tabRelays && m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.CustomOutbounds) {
		co := m.staging.CustomOutbounds[m.cursor]
		viewMode := m.relayViewMode[co.Alias]
		if viewMode == "info" && m.relayInfoMap[co.Alias] != "" {
			return m.relayInfoMap[co.Alias]
		}
		if viewMode == "speed" && m.relaySpeedMap[co.Alias] != "" {
			return m.relaySpeedMap[co.Alias]
		}
		if viewMode == "test" && m.relayTestMap[co.Alias] != "" {
			return m.relayTestMap[co.Alias]
		}
		privStr := "BLOCKED"
		if co.AllowPrivateTargets {
			privStr = "ALLOWED"
		}
		link := m.getSelectedLink()
		var b strings.Builder
		b.WriteString(fmt.Sprintf("Relay:    %s\n", co.Alias))
		b.WriteString(fmt.Sprintf("Private:  %s (RFC1918 / loopback access)\n", privStr))
		b.WriteString(fmt.Sprintf("Proxy:    %s\n", formatRelayProxySummary(co)))
		if m.staging.Role == config.RoleGateway {
			b.WriteString(fmt.Sprintf("PathLink: %s\n", formatRelayPathSummary(co)))
		}
		if link != "" {
			b.WriteString(fmt.Sprintf("Link:     %s", link))
		}
		return strings.TrimSpace(b.String())
	}
	if m.currentTab == tabGuests && m.staging != nil && m.cursor >= 0 && m.cursor < len(m.staging.Guests) {
		g := m.staging.Guests[m.cursor]
		var b strings.Builder
		b.WriteString(fmt.Sprintf("Guest:    %s (UUID: %s)\n", g.Alias, g.UUID))
		b.WriteString(fmt.Sprintf("Quota:    %s  Used: %s\n", formatGuestQuota(g.QuotaGB), config.FormatByteSize(g.UsedBytes)))
		ep := g.Endpoint
		if ep == "" {
			ep = "default"
		}
		b.WriteString(fmt.Sprintf("Endpoint: %s\n", ep))
		b.WriteString(fmt.Sprintf("Relay:    %s\n", guestOutboundLabel(g)))
		if g.OutboundLink != "" {
			b.WriteString(fmt.Sprintf("Relay To: %s\n", g.OutboundLink))
		}
		if g.SubToken != "" && m.staging != nil {
			subHost := sub.ResolveSubAddressWithDefaultIP(m.staging, m.cachedIP)
			b.WriteString(fmt.Sprintf("Sub URL:  %s\n", guestSubURL(subHost, m.staging.GuestSubPort, g.SubToken)))
		}
		link := m.getSelectedLink()
		if link != "" {
			b.WriteString(fmt.Sprintf("Link:     %s", link))
		}
		return strings.TrimSpace(b.String())
	}
	if m.currentTab == tabGateway && m.staging != nil && m.cursor >= 0 && m.cursor < gatewayRowCount() {
		return BuildGatewayReport(m.active, m.staging, m.cursor, m.gwNftables, m.gwTProxy, m.gwTun, m.gwForward, m.gwLocalTestIP, m.gwLANTestIP, m.gwSnapshot)
	}
	return ""
}

func (m Model) renderDetailPane(detailContent string, height int) string {
	lineWidth := m.width
	if lineWidth <= 0 {
		lineWidth = 80
	} else if lineWidth < 10 {
		lineWidth = 10
	}

	title := "INFO"
	if m.currentTab == tabPresets {
		title = "LINK"
	}
	isPromptTitle := false
	isFollowTitle := false
	isErrorTitle := false

	if m.svcSetupStage != svcSetupNone {
		title, isPromptTitle, isErrorTitle = m.svcSetupTitleAndState()
	} else if m.servicePropEdit {
		if m.servicePropIndex >= 0 && m.servicePropIndex < len(m.serviceProps) {
			prop := m.serviceProps[m.servicePropIndex]
			if m.serviceValidationError != "" {
				title = " [" + m.serviceValidationError + "] Setting " + prop.Label + " "
				isErrorTitle = true
			} else {
				title = " Setting " + prop.Label + " "
				isPromptTitle = true
			}
		}
	} else if m.servicePropMode {
		title = " Select " + m.serviceConfigItem.DisplayName + " "
		isPromptTitle = true
	} else if m.presetProbing {
		title = " " + m.presetProbeLabel + " "
		isPromptTitle = true
	} else if m.presetPropEdit {
		if m.presetPropIndex >= 0 && m.presetPropIndex < len(m.presetProps) {
			prop := m.presetProps[m.presetPropIndex]
			editLabel := prop.Label
			if prop.Key == "Skin" && m.presetSkinPending != "" {
				editLabel = fmt.Sprintf("Skin Domain (%s)", m.presetSkinPending)
			} else if prop.Key == "Skin" {
				editLabel = "Skin Template"
			}
			if m.presetValidationError != "" {
				title = " [" + m.presetValidationError + "] Setting " + editLabel + " "
				isErrorTitle = true
			} else {
				title = " Setting " + editLabel + " "
				isPromptTitle = true
			}
		}
	} else if m.presetPropMode {
		modeName := "Preset"
		if m.staging != nil && m.presetConfigIdx >= 0 && m.presetConfigIdx < len(m.staging.Presets) {
			modeName = string(m.staging.Presets[m.presetConfigIdx].Mode)
		}
		if m.presetValidationError != "" {
			title = " [" + m.presetValidationError + "] Preset " + modeName + " "
			isErrorTitle = true
		} else {
			title = " Preset " + modeName + " "
			isPromptTitle = true
		}
	} else if m.relayPropEdit {
		if m.relayPropIndex >= 0 && m.relayPropIndex < len(m.relayProps) {
			prop := m.relayProps[m.relayPropIndex]
			if m.relayValidationError != "" {
				title = " [" + m.relayValidationError + "] Setting " + prop.Label + " "
				isErrorTitle = true
			} else {
				title = " Setting " + prop.Label + " "
				isPromptTitle = true
			}
		}
	} else if m.relayPropMode {
		title = " Relay " + m.relayConfigAlias + " › " + relaySectionLabel(m.relayPropSection) + " "
		isPromptTitle = true
	} else if m.relayMenuMode {
		if m.relayValidationError != "" {
			title = " [" + m.relayValidationError + "] Relay " + m.relayConfigAlias + " "
			isErrorTitle = true
		} else {
			title = " Relay " + m.relayConfigAlias + " "
			isPromptTitle = true
		}
	} else if m.gwRuleMode {
		if m.gwRuleValidationError != "" {
			title = " [" + m.gwRuleValidationError + "] " + m.gwRuleEditTitle() + " "
			isErrorTitle = true
		} else {
			title = " " + m.gwRuleEditTitle() + " "
			isPromptTitle = true
		}
	} else if m.gwSearchMode {
		title = " Search Gateway Fields "
		isPromptTitle = true
	} else if m.inputMode != inputNone {
		if m.inputValidationError != "" {
			title = " [" + m.inputValidationError + "] Setting " + m.inputTitle() + " "
			isErrorTitle = true
		} else {
			title = " Setting " + m.inputTitle() + " "
			isPromptTitle = true
		}
	} else if m.infoSelectMode {
		title = " Setting " + m.infoSelectTitle + " "
		isPromptTitle = true
	} else if m.serviceFollow {
		title = " LOGS (FOLLOWING) "
		isFollowTitle = true
	}

	var styledTitle string
	if isErrorTitle {
		styledTitle = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Render(title)
	} else if isPromptTitle {
		styledTitle = lipgloss.NewStyle().Foreground(lipgloss.Color("33")).Render(title)
	} else if isFollowTitle {
		styledTitle = lipgloss.NewStyle().Foreground(lipgloss.Color("2")).Render(title)
	} else {
		styledTitle = title
	}

	var rightBadges []string
	showShortcuts := m.svcSetupStage == svcSetupNone && !m.servicePropEdit && !m.servicePropMode && !m.presetProbing && !m.presetPropEdit && !m.presetPropMode && !m.relayPropEdit && !m.relayPropMode && !m.relayMenuMode && m.inputMode == inputNone && !m.infoSelectMode && !m.gwRuleMode
	if showShortcuts {
		hasStaged := m.hasStaging ||
			(m.currentTab == tabService && hasAnyServiceStagedChanges(m.active, m.staging, m.managedServices)) ||
			(m.currentTab == tabGateway && HasGatewayStagedChanges(m.active, m.staging))

		var applyBadge string
		if m.getFlash().IsActive("apply") {
			applyBadge = m.getFlash().Render("apply", "[A] Apply", lipgloss.NewStyle())
		} else if hasStaged {
			applyBadge = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("33")).Render("[A] Apply")
		} else {
			applyBadge = lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("[A] Apply")
		}

		var undoBadge string
		if m.getFlash().IsActive("undo") {
			undoBadge = m.getFlash().Render("undo", "[U] Undo", lipgloss.NewStyle())
		} else if hasStaged {
			undoBadge = "[U] Undo"
		} else {
			undoBadge = lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("[U] Undo")
		}

		rightBadges = []string{applyBadge, undoBadge, "[+/-] Height", "[Q] Quit"}
	}

	header := detailPaneHeaderWithBadges(styledTitle, title, rightBadges, lineWidth)

	var rawLines []string

	maxBodyLines := height - 1
	if maxBodyLines < 0 {
		maxBodyLines = 0
	}

	if m.svcSetupStage != svcSetupNone {
		rawLines = append(rawLines, m.renderSvcSetupBody(lineWidth, maxBodyLines)...)
	} else if m.servicePropEdit {
		if m.servicePropIndex >= 0 && m.servicePropIndex < len(m.serviceProps) {
			prop := m.serviceProps[m.servicePropIndex]
			if prop.Type == PropInput {
				rawLines = append(rawLines, "  "+m.textInput.View())
			} else if prop.Type == PropChoice && maxBodyLines > 0 {
				rawLines = append(rawLines, RenderVerticalChoiceListWidth(m.serviceChoiceOptions, m.serviceChoiceIdx, maxBodyLines, lineWidth)...)
			}
		}
	} else if m.servicePropMode {
		if len(m.serviceProps) == 0 {
			rawLines = append(rawLines, wrapVisual("  Core service configuration is managed in PRESETS / GATEWAY / GUESTS.", lineWidth)...)
		} else if maxBodyLines > 0 {
			rawLines = append(rawLines, RenderServicePropertyListWindow(m.serviceProps, m.servicePropIndex, lineWidth, maxBodyLines)...)
		}
	} else if m.gwSearchMode {
		q := m.gwSearchQuery
		if q == "" {
			q = "(type to filter fields)"
		}
		rawLines = append(rawLines, wrapVisual("  /"+q, lineWidth)...)
		if len(m.gwSearchCandidates) == 0 {
			rawLines = append(rawLines, wrapVisual("  no matching fields", lineWidth)...)
		} else if maxBodyLines > 1 {
			var labels []string
			for _, idx := range m.gwSearchCandidates {
				f := &gatewayFields[idx]
				labels = append(labels, fmt.Sprintf("%s  [set %s]", f.Label, f.Key))
			}
			avail := maxBodyLines - 1
			rawLines = append(rawLines, RenderVerticalChoiceListWidth(labels, m.gwSearchIdx, avail, lineWidth)...)
		}
	} else if m.gwRuleMode {
		rawLines = append(rawLines, m.renderGatewayRuleLines(lineWidth, maxBodyLines)...)
	} else if m.presetProbing {
		rawLines = append(rawLines, wrapVisual("  "+m.presetProbeLabel, lineWidth)...)
	} else if m.presetPropEdit {
		if m.presetPropIndex >= 0 && m.presetPropIndex < len(m.presetProps) {
			prop := m.presetProps[m.presetPropIndex]
			if prop.Key == "Skin" && m.presetSkinPending == "" {
				if maxBodyLines > 0 {
					rawLines = append(rawLines, RenderVerticalChoiceListWidth(m.presetChoiceOptions, m.presetChoiceIdx, maxBodyLines, lineWidth)...)
				}
			} else {
				rawLines = append(rawLines, "  "+m.textInput.View())
			}
		}
	} else if m.presetPropMode {
		if maxBodyLines > 0 {
			rawLines = append(rawLines, RenderServicePropertyListWindow(m.presetProps, m.presetPropIndex, lineWidth, maxBodyLines)...)
		}
	} else if m.relayPropEdit {
		rawLines = append(rawLines, "  "+m.textInput.View())
	} else if m.relayPropMode {
		if maxBodyLines > 0 {
			rawLines = append(rawLines, RenderServicePropertyListWindow(m.relayProps, m.relayPropIndex, lineWidth, maxBodyLines)...)
		}
	} else if m.relayMenuMode {
		if maxBodyLines > 0 {
			rawLines = append(rawLines, RenderRelayMenuListWindow(m.relayMenuItems, m.relayMenuIndex, lineWidth, maxBodyLines)...)
		}
	} else if m.inputMode != inputNone {
		rawLines = append(rawLines, "  "+m.textInput.View())
	} else if m.infoSelectMode {
		if maxBodyLines > 0 {
			if m.infoSelectMulti {
				rawLines = append(rawLines, RenderMultiChoiceListWidth(m.infoSelectChoices, m.infoSelectChecked, m.infoSelectIdx, maxBodyLines, lineWidth)...)
			} else {
				rawLines = append(rawLines, RenderVerticalChoiceListWidth(m.infoSelectChoices, m.infoSelectIdx, maxBodyLines, lineWidth)...)
			}
		}
	} else if time.Now().Before(m.transientUntil) && m.transientMsg != "" {
		for _, l := range strings.Split(strings.TrimSpace(m.transientMsg), "\n") {
			rawLines = append(rawLines, wrapVisual("  "+l, lineWidth)...)
		}
	} else if m.infoShowLogs {
		logLines := strings.Split(strings.TrimSpace(m.serviceLogs), "\n")
		maxLines := max(1, maxBodyLines)
		start := 0
		if len(logLines) > maxLines {
			start = len(logLines) - maxLines
		}
		for i := start; i < len(logLines); i++ {
			rawLines = append(rawLines, ansi.Truncate(logLines[i], lineWidth, ""))
		}
	} else if strings.TrimSpace(m.overrideMsg) != "" {
		for _, l := range strings.Split(strings.TrimSpace(m.overrideMsg), "\n") {
			rawLines = append(rawLines, wrapVisual(l, lineWidth)...)
		}
	} else if strings.TrimSpace(detailContent) != "" {
		for _, l := range strings.Split(strings.TrimSpace(detailContent), "\n") {
			rawLines = append(rawLines, wrapVisual(l, lineWidth)...)
		}
	}

	// Flatten all lines so NO individual element contains internal newlines
	var flatBodyLines []string
	for _, l := range rawLines {
		for _, sub := range strings.Split(l, "\n") {
			if visualWidth(sub) > lineWidth {
				sub = ansi.Truncate(sub, lineWidth, "")
			}
			flatBodyLines = append(flatBodyLines, sub)
		}
	}

	if len(flatBodyLines) > maxBodyLines {
		flatBodyLines = flatBodyLines[:maxBodyLines]
	}

	var allLines []string
	allLines = append(allLines, header)
	allLines = append(allLines, flatBodyLines...)
	for len(allLines) < height {
		allLines = append(allLines, "")
	}
	if len(allLines) > height && height > 0 {
		allLines = allLines[:height]
	}

	return strings.Join(allLines, "\n")
}

func wrapHard(s string, width int) []string {
	return wrapVisual(s, width)
}

func detailPaneHeader(title string, width int) string {
	tWidth := visualWidth(title)
	if width > 5 && tWidth > width-5 {
		title = truncateVisual(title, width-5)
		tWidth = visualWidth(title)
	}
	dashes := width - tWidth - 5
	if dashes < 1 {
		dashes = 1
	}
	return "┌─ " + title + " " + strings.Repeat("─", dashes) + "┐"
}

func detailPaneCustomHeader(styledTitle, rawTitle string, width int) string {
	tWidth := visualWidth(rawTitle)
	if width > 5 && tWidth > width-5 {
		styledTitle = ansi.Truncate(styledTitle, width-5, "..")
		tWidth = visualWidth(styledTitle)
	}
	dashes := width - tWidth - 5
	if dashes < 1 {
		dashes = 1
	}
	return "┌─ " + styledTitle + " " + strings.Repeat("─", dashes) + "┐"
}

func detailPaneHeaderWithBadges(styledTitle, rawTitle string, badges []string, width int) string {
	styledTitle = normalizeDisplayText(styledTitle)
	rawTitle = normalizeDisplayText(rawTitle)
	titleLen := visualWidth(rawTitle)
	if width > 5 && titleLen > width-5 {
		styledTitle = ansi.Truncate(styledTitle, width-5, "..")
		titleLen = visualWidth(styledTitle)
	}
	leftOverhead := 3 + titleLen + 1 // "┌─ " + rawTitle + " "
	rightOverhead := 4               // " ──┐"

	if len(badges) == 0 || width < leftOverhead+rightOverhead+2 {
		dashes := width - titleLen - 5
		if dashes < 1 {
			dashes = 1
		}
		return "┌─ " + styledTitle + " " + strings.Repeat("─", dashes) + "┐"
	}

	candidateSets := [][]string{
		badges,
	}
	if len(badges) >= 4 {
		candidateSets = append(candidateSets,
			[]string{badges[0], badges[2], badges[3]}, // drop [U] Undo
			[]string{badges[0], badges[3]},            // drop [+/-] Height
			[]string{badges[3]},                       // drop [A] Apply, keep [Q] Quit
		)
	}

	for _, set := range candidateSets {
		joined := strings.Join(set, "  ")
		bWidth := lipgloss.Width(joined)
		needed := leftOverhead + 1 + bWidth + rightOverhead
		if width >= needed+1 {
			dashes := width - needed
			return "┌─ " + styledTitle + " " + strings.Repeat("─", dashes) + " " + joined + " ──┐"
		}
	}

	dashes := width - titleLen - 5
	if dashes < 1 {
		dashes = 1
	}
	return "┌─ " + styledTitle + " " + strings.Repeat("─", dashes) + "┐"
}

func (m Model) renderFooter() string {
	var badges []string
	isCopied := m.getFlash().IsActive("copy")
	copyLink := m.getSelectedLink()

	if m.setupStage != setupStageNone {
		badges = m.renderSetupFooterBadges()
	} else if m.svcSetupStage != svcSetupNone {
		badges = m.renderSvcSetupFooterBadges()
	} else if m.servicePropEdit {
		if m.servicePropIndex >= 0 && m.servicePropIndex < len(m.serviceProps) {
			prop := m.serviceProps[m.servicePropIndex]
			if prop.Type == PropChoice {
				badges = []string{"[↑/↓] Select", "[Enter] Confirm", "[Esc] Cancel"}
			} else if prop.Key == "Token" {
				badges = []string{"[Enter] Confirm", "[Alt + G] Generate", "[Esc] Cancel"}
			} else {
				badges = []string{"[Enter] Confirm", "[Esc] Cancel"}
			}
		}
	} else if m.servicePropMode {
		if len(m.serviceProps) == 0 {
			badges = []string{"[Esc] Back"}
		} else {
			badges = []string{"[↑/↓] Select", "[Enter] Edit", "[Space] Toggle", "[Esc] Back"}
		}
	} else if m.presetProbing {
		badges = []string{"[Esc] Cancel"}
	} else if m.presetPropEdit {
		if m.presetPropIndex >= 0 && m.presetPropIndex < len(m.presetProps) && m.presetProps[m.presetPropIndex].Key == "Skin" && m.presetSkinPending == "" {
			confirmLabel := "[Enter] Next"
			if m.presetChoiceIdx >= 0 && m.presetChoiceIdx < len(m.presetChoiceOptions) && m.presetChoiceOptions[m.presetChoiceIdx] == "OFF" {
				confirmLabel = "[Enter] Confirm"
			}
			badges = []string{"[↑/↓] Select", confirmLabel, "[Esc] Cancel"}
		} else {
			badges = []string{"[Enter] Confirm", "[Esc] Cancel"}
		}
	} else if m.presetPropMode {
		if presetPropsHaveBool(m.presetProps) {
			badges = []string{"[↑/↓] Select", "[Enter] Edit", "[Space] Toggle", "[Esc] Back"}
		} else {
			badges = []string{"[↑/↓] Select", "[Enter] Edit", "[Esc] Back"}
		}
	} else if m.relayPropEdit {
		if m.relayPropIndex >= 0 && m.relayPropIndex < len(m.relayProps) && m.relayProps[m.relayPropIndex].Key == "Token" {
			badges = []string{"[Enter] Confirm", "[Alt + G] Generate", "[Esc] Cancel"}
		} else {
			badges = []string{"[Enter] Confirm", "[Esc] Cancel"}
		}
	} else if m.relayPropMode {
		badges = []string{"[↑/↓] Select", "[Enter] Edit", "[Esc] Back"}
	} else if m.relayMenuMode {
		badges = []string{"[↑/↓] Select", "[Enter] Open", "[Esc] Back"}
	} else if m.gwRuleMode {
		if m.gwRuleEdit {
			badges = []string{"[Enter] Confirm", "[Esc] Cancel"}
		} else {
			if m.gwRuleFixed {
				badges = []string{"[↑/↓] Select", "[Enter] Edit/View", "[N] New", "[X] Remove", "[Esc] Back"}
			} else {
				badges = []string{"[←/→] Category", "[↑/↓] Select", "[Enter] Edit", "[N] New", "[X] Remove", "[Esc] Back"}
			}
		}
	} else if m.infoSelectMode {
		if m.infoSelectMulti {
			badges = []string{"[↑/↓] Move", "[PgUp/PgDn] Page", "[Space] Toggle", "[Enter] Confirm", "[Esc] Cancel"}
		} else {
			badges = []string{"[↑/↓] Select", "[PgUp/PgDn] Page", "[Enter] Confirm", "[Esc] Cancel"}
		}
	} else if m.inputMode != inputNone {
		badges = []string{"[Enter] Confirm", "[Esc] Cancel"}
	} else {
		switch m.currentTab {
		case tabStatus:
			badges = append(badges, "[S] Toggle", "[R] Restart", "[L] Logs", "[F] Follow", "[PgUp/PgDn] Scroll")
		case tabService:
			if m.serviceStatusLoading && len(m.managedServices) == 0 {
				badges = append(badges, "[I] Setup", "[L] Logs", "[F] Follow")
			} else if !anyManagedServiceInstalled(m.managedServices) {
				badges = append(badges, "[I] Install", "[Enter] Config", "[L] Logs", "[F] Follow")
			} else {
				badges = append(badges, "[Enter] Config", "[Space/S] Toggle", "[R] Restart", "[E] Enable", "[D] Disable", "[I] Setup", "[L] Logs", "[F] Follow")
			}
		case tabPresets:
			badges = append(badges, "[Enter] Config", "[Space] Toggle", "[R] Regen", "[C] Copy")
		case tabRelays:
			badges = append(badges, "[Enter] Config", "[T] Test", "[I] Info", "[S] Speed", "[V] Private", "[P] Pull Subs", "[N] New", "[X] Remove", "[C] Copy", "[PgUp/PgDn] Page")
		case tabGuests:
			badges = append(badges, "[Space] Toggle", "[N] New", "[X] Remove", "[L] Limit", "[E] Endpoint", "[Z] Zero", "[R] Relay", "[C] Copy", "[PgUp/PgDn] Page")
		case tabGateway:
			if m.gwSearchMode {
				badges = append(badges, "[Enter] Jump", "[Esc] Cancel", "[↑/↓] Select")
			} else if m.cursor == gwRowRules {
				badges = append(badges, "[Space] Toggle Rules", "[/] Search")
			} else if f := gatewayFieldAt(m.cursor); f != nil {
				if m.gwSnapshot.isFieldReadOnly(f.Key) {
					badges = append(badges, "[/] Search")
				} else {
					switch f.Kind {
					case gwKindBool:
						badges = append(badges, "[Space] Toggle", "[/] Search")
					case gwKindRoute:
						badges = append(badges, "[Enter] View/Edit Routes", "[/] Search")
					default:
						badges = append(badges, "[Enter] Edit", "[/] Search")
					}
				}
				if f.Key == "local" || f.Key == "lan" {
					badges = append(badges, "[T] Test Route")
				}
			} else if m.cursor == gatewayRulesRow() {
				badges = append(badges, "[Enter] Edit Rules", "[/] Search")
			} else {
				badges = append(badges, "[Enter] Edit", "[/] Search")
			}
		}
	}

	var formattedBadges []string
	for _, badge := range badges {
		if strings.HasPrefix(badge, "[C]") {
			if isCopied {
				badgeStr := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(lipgloss.Color("2")).Render("[C] Copy")
				formattedBadges = append(formattedBadges, badgeStr)
			} else if copyLink != "" {
				badgeStr := formatOSC8Hyperlink(copyLink, "[C] Copy")
				formattedBadges = append(formattedBadges, badgeStr)
			} else {
				formattedBadges = append(formattedBadges, "[C] Copy")
			}
		} else {
			formattedBadges = append(formattedBadges, badge)
		}
	}

	maxBadgeWidth := 78
	if m.width > 2 {
		maxBadgeWidth = m.width - 2
	} else if m.width > 0 {
		maxBadgeWidth = m.width
	}
	lines := wrapBadges(formattedBadges, maxBadgeWidth)
	s := strings.Join(lines, "\n")
	style := lipgloss.NewStyle().Bold(true).BorderStyle(lipgloss.NormalBorder()).BorderTop(true)
	if m.width > 0 {
		style = style.Width(m.width).MaxWidth(m.width)
	}
	return style.Render(s)
}

func wrapBadges(badges []string, maxWidth int) []string {
	if maxWidth < 1 {
		maxWidth = 1
	}
	var lines []string
	var currentLine []string
	currentLen := 0

	for _, badge := range badges {
		bLen := lipgloss.Width(badge)
		if len(currentLine) == 0 {
			currentLine = append(currentLine, badge)
			currentLen = bLen
		} else if currentLen+2+bLen <= maxWidth {
			currentLine = append(currentLine, badge)
			currentLen += 2 + bLen
		} else {
			lines = append(lines, strings.Join(currentLine, "  "))
			currentLine = []string{badge}
			currentLen = bLen
		}
	}
	if len(currentLine) > 0 {
		lines = append(lines, strings.Join(currentLine, "  "))
	}
	return lines
}

func (m Model) getVisibleTabs() []sessionTab {
	if m.active == nil || m.active.Role == config.RoleServer {
		return []sessionTab{tabStatus, tabService, tabPresets, tabRelays, tabGuests}
	}
	return []sessionTab{tabStatus, tabService, tabGateway, tabRelays}
}

func (m Model) renderSidebar(height int) string {
	var b strings.Builder
	visible := m.getVisibleTabs()

	tabNames := map[sessionTab]string{
		tabStatus:  "STATUS",
		tabService: "SERVICE",
		tabPresets: "PRESETS",
		tabRelays:  "RELAYS",
		tabGuests:  "GUESTS",
		tabGateway: "GATEWAY",
	}

	for _, tab := range visible {
		name := tabNames[tab]
		line := " " + name + " "
		if tab == m.currentTab {
			b.WriteString(lipgloss.NewStyle().Reverse(true).Render(line))
		} else {
			b.WriteString(line)
		}
		b.WriteString("\n")
	}
	return lipgloss.NewStyle().Width(11).Height(height).MaxHeight(height).BorderStyle(lipgloss.NormalBorder()).BorderRight(true).Render(b.String())
}

func writeOSC52(text string) {
	if text == "" {
		return
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	fmt.Fprintf(os.Stdout, "\x1b]52;c;%s\x07", b64)
}

func formatOSC8Hyperlink(url, label string) string {
	if url == "" {
		return label
	}
	return fmt.Sprintf("\x1b]8;;%s\x1b\\%s\x1b]8;;\x1b\\", url, label)
}

func Start() error {
	// Ensure dark background is fixed defensively even if called outside cmd/xray-proxya.
	lipgloss.SetHasDarkBackground(true)
	p := tea.NewProgram(InitialModel(), tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func runMainServiceAction(action string, active *config.UserConfig) tea.Cmd {
	snap := cloneUserConfig(active)
	return func() tea.Msg {
		err := service.DefaultManager.ExecuteAction(action, service.MainUnit, false)
		return serviceActionMsg{
			action:     action,
			err:        err,
			state:      getServiceStateFn(),
			managed:    queryManagedServicesFn(snap),
			hasManaged: true,
		}
	}
}

func runUnitServiceAction(action, unit string, active *config.UserConfig) tea.Cmd {
	snap := cloneUserConfig(active)
	return func() tea.Msg {
		err := service.DefaultManager.ExecuteAction(action, unit, false)
		return serviceActionMsg{
			action:     fmt.Sprintf("%s %s", action, unit),
			err:        err,
			state:      getServiceStateFn(),
			managed:    queryManagedServicesFn(snap),
			hasManaged: true,
		}
	}
}

func (m Model) performApply() tea.Cmd {
	checkConflicts := m.currentTab == tabGateway || m.isGatewayRole()
	readConf := gwReadStagingConfFn
	return func() tea.Msg {
		if checkConflicts {
			if _, _, _, conflicts := parseGatewayConfOwnership(readConf()); len(conflicts) > 0 {
				return applyResultMsg{conflicts: conflicts}
			}
		}
		exe, err := os.Executable()
		if err != nil {
			return applyResultMsg{err: err}
		}
		args := []string{"apply", "--force"}
		cmd := exec.Command(exe, args...)
		out, err := cmd.CombinedOutput()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if err != nil {
			return applyResultMsg{lines: lines, err: err}
		}
		active, _ := loadActiveConfigFn()
		hasStaging := stagingExistsFn()
		var staging *config.UserConfig
		if hasStaging {
			staging, _ = loadConfigExFn(true)
		}
		if staging == nil {
			staging = cloneUserConfig(active)
		}
		return applyResultMsg{
			lines:        lines,
			loaded:       true,
			active:       active,
			staging:      staging,
			hasStaging:   hasStaging,
			serviceState: getServiceStateFn(),
			managed:      queryManagedServicesFn(active),
		}
	}
}

func checkGatewayStatus() (nft bool, tproxy bool, tun bool, fwd bool) {
	if out, err := exec.Command("ip", "route", "show", "table", "100").Output(); err == nil {
		if strings.Contains(string(out), "local default dev lo") || strings.Contains(string(out), "default") {
			tproxy = true
		}
	}
	if iface, err := net.InterfaceByName("proxya-tun"); err == nil && (iface.Flags&net.FlagUp != 0) {
		tun = true
	}
	cmd := exec.Command("nft", "list", "table", "inet", "xray_proxya")
	if err := cmd.Run(); err == nil {
		nft = true
	}
	fwd = tune.IsIPv4ForwardingEnabled()
	return
}

type gatewayActionResultMsg struct {
	action string
	err    error
}

func runGatewayUp(cfg *config.UserConfig) tea.Cmd {
	return func() tea.Msg {
		err := gateway.Up(cfg)
		return gatewayActionResultMsg{action: "up", err: err}
	}
}

func runGatewayDown() tea.Cmd {
	return func() tea.Msg {
		return gatewayActionResultMsg{action: "down", err: gateway.Down()}
	}
}

type gatewayTestResultMsg struct {
	row int
	ip  string
	err error
}

func testLocalProxy(cfg *config.UserConfig) tea.Cmd {
	return func() tea.Msg {
		if cfg == nil || cfg.Gateway.State != "proxy" || !cfg.Gateway.LocalEnabled {
			return gatewayTestResultMsg{row: 0, err: fmt.Errorf("local transparent proxy is disabled")}
		}
		ip, err := gateway.RunLocalProxyTest(cfg)
		return gatewayTestResultMsg{row: 0, ip: ip, err: err}
	}
}

func testLANGateway(cfg *config.UserConfig) tea.Cmd {
	return func() tea.Msg {
		if cfg == nil || cfg.Gateway.State != "proxy" || !cfg.Gateway.LANEnabled {
			return gatewayTestResultMsg{row: 1, err: fmt.Errorf("LAN transparent gateway is disabled")}
		}
		ip, err := gateway.RunSimulatedLANTest(cfg)
		return gatewayTestResultMsg{row: 1, ip: ip, err: err}
	}
}

func summarizeActionResult(lines []string, err error) string {
	if err != nil {
		return fmt.Sprintf("apply failed: %v", err)
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return lines[i]
		}
	}
	return "apply succeeded"
}

func guestSubURL(host string, port int, token string) string {
	return sub.FormatSubURL(host, port, token)
}

func isAltG(msg tea.KeyMsg) bool {
	s := strings.ToLower(msg.String())
	if s == "alt+g" || s == "esc+g" {
		return true
	}
	if msg.Alt && len(msg.Runes) > 0 && (msg.Runes[0] == 'g' || msg.Runes[0] == 'G') {
		return true
	}
	if len(msg.Runes) == 2 && msg.Runes[0] == 0x1b && (msg.Runes[1] == 'g' || msg.Runes[1] == 'G') {
		return true
	}
	return false
}
