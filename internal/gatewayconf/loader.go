package gatewayconf

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"xray-proxya/internal/config"
)

func updateGatewayContent(content string, gw *config.GatewayConfig) string {
	// Stage 1: scalar `set` keys are owned by the AUTO-CONFIG managed block.
	// Files without a block keep the legacy in-place semantics (existing
	// lines updated, cleared lines commented out outside AUTO-CONFIG) so
	// published configs and other writers are unaffected; the TUI gateway
	// editor adopts the block explicitly via AdoptAutoConfig on first edit.
	if HasAutoConfig(content) {
		content = SyncAutoConfig(content, gw)
		content = UpsertZoneInterfaces(content, gw)
	} else {
		content = updateGatewayContentLegacy(content, gw)
	}

	// Rules, DNS records, and domain rules are declarative and edited in
	// gateway.conf directly. The compiled GatewayConfig expands them
	// (device/group -> mac rules), so writing them back unconditionally
	// would duplicate lines. Only rewrite them when the caller actually changed them.
	curRules, curDNS, curDomainRules, curDestRules, ok := compiledDeclaratives(content)
	if !ok {
		return content
	}
	if !slicesEqual(curRules, gw.Rules) {
		content = ClearRules(content)
		for _, r := range gw.Rules {
			content = UpdateRule(content, r)
		}
	}
	if !dnsMapsEqual(curDNS, gw.DNSRecords) {
		content = ClearDNSRecords(content)
		domains := make([]string, 0, len(gw.DNSRecords))
		for d := range gw.DNSRecords {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		for _, d := range domains {
			content = UpdateDNSRecord(content, d, gw.DNSRecords[d])
		}
	}
	if !slicesEqual(curDomainRules, gw.DomainRules) {
		content = ClearDomainRules(content)
		for _, dr := range gw.DomainRules {
			content = UpdateDomainRule(content, dr)
		}
	}
	if !slicesEqual(curDestRules, gw.DestRules) {
		content = ClearDestRules(content)
		for _, dr := range gw.DestRules {
			content = UpdateDestRule(content, dr)
		}
	}

	return content
}

// updateGatewayContentLegacy preserves the pre-AUTO-CONFIG in-place semantics
// for files that have not adopted the managed block yet.
func updateGatewayContentLegacy(content string, gw *config.GatewayConfig) string {
	if gw.State != "" {
		content = UpdateSetIfExists(content, "state", gw.State)
	} else {
		content = DeleteSet(content, "state")
	}
	if gw.Mode != "" {
		content = UpdateSetIfExists(content, "mode", gw.Mode)
	}
	if gw.TUNEnabled {
		content = UpdateSetIfExists(content, "tun", "true")
	} else {
		content = UpdateSetIfExists(content, "tun", "false")
	}
	if gw.FailOpen {
		content = UpdateSetIfExists(content, "fail_open", "true")
	} else {
		content = UpdateSetIfExists(content, "fail_open", "false")
	}
	if gw.LocalEnabled {
		content = UpdateSetIfExists(content, "local", "true")
	} else {
		content = UpdateSetIfExists(content, "local", "false")
	}
	if gw.LANEnabled {
		content = UpdateSetIfExists(content, "lan", "true")
	} else {
		content = UpdateSetIfExists(content, "lan", "false")
	}
	if gw.NATDisabled {
		content = UpdateSetIfExists(content, "nat", "false")
	} else {
		content = UpdateSetIfExists(content, "nat", "true")
	}
	if gw.TProxyPort > 0 {
		content = UpdateSetIfExists(content, "tproxy_port", strconv.Itoa(gw.TProxyPort))
	} else {
		content = DeleteSet(content, "tproxy_port")
	}
	if gw.RelayAlias != "" {
		content = UpdateSetIfExists(content, "relay", gw.RelayAlias)
	} else {
		content = DeleteSet(content, "relay")
	}
	if gw.TCPRelay != "" {
		content = UpdateSetIfExists(content, "tcp_relay", gw.TCPRelay)
	} else {
		content = DeleteSet(content, "tcp_relay")
	}
	if gw.UDPRelay != "" {
		content = UpdateSetIfExists(content, "udp_relay", gw.UDPRelay)
	} else {
		content = DeleteSet(content, "udp_relay")
	}
	switch strings.ToLower(strings.TrimSpace(gw.QUICPolicy)) {
	case "":
		content = DeleteSet(content, "quic")
	case config.QUICPolicyUDP:
		content = UpdateSetIfExists(content, "quic", config.QUICPolicyUDP)
	default:
		content = UpdateSet(content, "quic", strings.ToLower(strings.TrimSpace(gw.QUICPolicy)))
	}
	if gw.WANInterface != "" {
		content = UpdateSetIfExists(content, "wan", gw.WANInterface)
	} else {
		content = UpdateSetIfExists(content, "wan", "auto")
	}
	if len(gw.LANInterfaces) > 0 {
		content = UpdateSetIfExists(content, "lan_interfaces", strings.Join(gw.LANInterfaces, ","))
	} else if gw.LANInterface != "" {
		content = UpdateSetIfExists(content, "lan_interfaces", gw.LANInterface)
	} else {
		content = DeleteSet(content, "lan_interfaces")
	}
	if len(gw.BypassCountries) > 0 {
		content = UpdateSetIfExists(content, "bypass_countries", strings.Join(gw.BypassCountries, ","))
	} else {
		content = DeleteSet(content, "bypass_countries")
	}
	if len(gw.BypassDNS) > 0 {
		content = UpdateSetIfExists(content, "bypass_dns", strings.Join(gw.BypassDNS, ","))
	} else {
		content = DeleteSet(content, "bypass_dns")
	}
	switch strings.ToLower(strings.TrimSpace(gw.DNSMode)) {
	case "":
		content = DeleteSet(content, "dns_mode")
	case config.DNSModeIntercept:
		content = UpdateSetIfExists(content, "dns_mode", config.DNSModeIntercept)
	default:
		content = UpdateSet(content, "dns_mode", strings.ToLower(strings.TrimSpace(gw.DNSMode)))
	}
	if gw.DNSListen != "" {
		content = UpdateSetIfExists(content, "dns_listen", gw.DNSListen)
	} else {
		content = UpdateSetIfExists(content, "dns_listen", "off")
	}
	if gw.DNSStrategy != "" {
		content = UpdateSetIfExists(content, "dns_strategy", gw.DNSStrategy)
	} else {
		content = DeleteSet(content, "dns_strategy")
	}
	if len(gw.DNSServers) > 0 {
		content = UpdateSetIfExists(content, "dns_servers", strings.Join(gw.DNSServers, ", "))
	} else {
		content = DeleteSet(content, "dns_servers")
	}
	if gw.BootstrapDNS != "" {
		content = UpdateSetIfExists(content, "bootstrap_dns", gw.BootstrapDNS)
	} else {
		content = DeleteSet(content, "bootstrap_dns")
	}
	return content
}

// AdoptAutoConfigFile materializes the AUTO-CONFIG block in the staging
// gateway.conf (creating it from the active file when needed) and syncs it
// to gw. It is the TUI gateway editor's explicit adoption entry point: the
// first field edit moves managed `set` lines into the block, after which
// DetectConflicts guards outside lines.
func AdoptAutoConfigFile(gw *config.GatewayConfig) error {
	if gw == nil {
		return nil
	}
	return ModifyGatewayConf(func(content string) string {
		content = SyncAutoConfig(content, gw)
		content = UpsertZoneInterfaces(content, gw)
		return content
	})
}

func init() {
	config.GatewayConfigGenerator = GenerateFromUserConfig
	config.GatewayConfigLoader = func(staging bool, userCfg *config.UserConfig) (*config.GatewayConfig, error) {
		var confPath string
		if staging {
			confPath = config.GetGatewayConfPathEx(true)
			if _, err := os.Stat(confPath); err == nil {
				// staging file exists
			} else {
				confPath = config.GetGatewayConfPathEx(false)
			}
		} else {
			confPath = config.GetGatewayConfPathEx(false)
		}

		if _, err := os.Stat(confPath); os.IsNotExist(err) {
			return nil, nil
		}

		data, err := os.ReadFile(confPath)
		if err != nil {
			return nil, err
		}

		ast, err := Parse(string(data))
		if err != nil {
			return nil, err
		}

		return Compile(ast, WithUserConfig(userCfg))
	}

	config.GatewayConfigSaver = func(gw *config.GatewayConfig, staging bool) error {
		if gw == nil {
			return nil
		}
		targetPath := config.GetGatewayConfPathEx(staging)
		if _, err := os.Stat(targetPath); err == nil {
			return InPlaceUpdateFile(targetPath, func(content string) string {
				return updateGatewayContent(content, gw)
			})
		}

		if staging {
			// If saving to staging and gateway.conf.staging doesn't exist yet,
			// check whether active gateway.conf exists.
			actPath := config.GetGatewayConfPathEx(false)
			if actData, err := os.ReadFile(actPath); err == nil {
				// Base staging content on active gateway.conf
				updated := updateGatewayContent(string(actData), gw)
				// If the updated content is identical to active, no gateway changes are pending!
				// Do not create an unnecessary phantom gateway.conf.staging file.
				if updated == string(actData) {
					return nil
				}
				if err := os.MkdirAll(filepath.Dir(targetPath), 0700); err != nil {
					return err
				}
				return os.WriteFile(targetPath, []byte(updated), 0600)
			}
		}

		content := Generate(gw)
		if err := os.MkdirAll(filepath.Dir(targetPath), 0700); err != nil {
			return err
		}
		return os.WriteFile(targetPath, []byte(content), 0600)
	}
}

// compiledDeclaratives compiles content and returns its effective rules, DNS
// records, domain rules, and dest rules. On any parse/compile error it returns
// ok=false so callers do not wipe or comment out existing declaratives.
func compiledDeclaratives(content string) ([]config.GatewayRule, map[string][]string, []config.GatewayDomainRule, []config.GatewayDestRule, bool) {
	ast, err := Parse(content)
	if err != nil {
		return nil, nil, nil, nil, false
	}
	gw, err := Compile(ast)
	if err != nil || gw == nil {
		return nil, nil, nil, nil, false
	}
	return gw.Rules, gw.DNSRecords, gw.DomainRules, gw.DestRules, true
}

func slicesEqual[T any](a, b []T) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func dnsMapsEqual(a, b map[string][]string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}
