package xray

import (
	"encoding/json"
	"testing"

	"xray-proxya/internal/config"
)

func decodeGeneratedXray(t *testing.T, cfg *config.UserConfig) map[string]interface{} {
	t.Helper()
	raw, err := GenerateXrayJSON(cfg, nil, "")
	if err != nil {
		t.Fatalf("GenerateXrayJSON() error = %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("json.Unmarshal() error = %v\nraw:\n%s", err, string(raw))
	}
	return parsed
}

func findBalancerByTag(parsed map[string]interface{}, tag string) map[string]interface{} {
	routing, _ := parsed["routing"].(map[string]interface{})
	balancers, _ := routing["balancers"].([]interface{})
	for _, raw := range balancers {
		b, _ := raw.(map[string]interface{})
		if b["tag"] == tag {
			return b
		}
	}
	return nil
}

func TestGenerateXrayJSON_APIServicesIncludesRoutingService(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			RelayAlias:   "r1",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "r1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)
	apiCfg, ok := parsed["api"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing api config in generated JSON")
	}
	services := toStringSlice(apiCfg["services"])
	for _, want := range []string{"HandlerService", "LoggerService", "StatsService", "RoutingService"} {
		found := false
		for _, s := range services {
			if s == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("api.services = %v, missing %q", services, want)
		}
	}
}

func TestGenerateXrayJSON_SplitDefault_BalancerNoObservatoryAndDefaultQUIC(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "p1",
			UDPRelay:     "p2",
			// QUICPolicy unset -> defaults to "udp"
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)

	// No observatory in Phase 1 (zero background probes).
	if _, hasObs := parsed["observatory"]; hasObs {
		t.Fatalf("observatory must NOT be emitted in Phase 1")
	}
	if _, hasBurst := parsed["burstObservatory"]; hasBurst {
		t.Fatalf("burstObservatory must NOT be emitted in Phase 1")
	}

	// Default quic=udp must NOT force sniffing on tproxy-in.
	tproxyIn := findInboundByTag(parsed, "tproxy-in")
	if tproxyIn == nil {
		t.Fatal("missing tproxy-in inbound")
	}
	if _, hasSniff := tproxyIn["sniffing"]; hasSniff {
		t.Errorf("tproxy-in must NOT enable sniffing when quic=udp and no domain rules")
	}

	// Verify routing rules & balancer.
	routing := parsed["routing"].(map[string]interface{})
	rules := routing["rules"].([]interface{})
	var tcpRule, udpRule map[string]interface{}
	for _, raw := range rules {
		r := raw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		if len(inbs) != 1 || inbs[0] != "tproxy-in" {
			continue
		}
		if protos := toStringSlice(r["protocol"]); len(protos) > 0 {
			t.Errorf("unexpected protocol rule when quic=udp: %v", r)
		}
		if r["network"] == "tcp" {
			tcpRule = r
		}
		if r["network"] == "udp" {
			udpRule = r
		}
	}
	if tcpRule == nil || tcpRule["balancerTag"] != "balancer-p1-fallback-blocked" {
		t.Fatalf("expected TCP rule -> balancer-p1-fallback-blocked, got %v", tcpRule)
	}
	if udpRule == nil {
		t.Fatalf("missing UDP rule for tproxy-in")
	}
	balTag, _ := udpRule["balancerTag"].(string)
	if balTag == "" {
		t.Fatalf("expected UDP rule to use balancerTag, got %v", udpRule)
	}
	bal := findBalancerByTag(parsed, balTag)
	if bal == nil {
		t.Fatalf("balancer %q not found in routing.balancers", balTag)
	}
	if sel := toStringSlice(bal["selector"]); len(sel) != 1 || sel[0] != "outbound-p2" {
		t.Errorf("balancer selector = %v, want [outbound-p2]", sel)
	}
	if _, hasFallback := bal["fallbackTag"]; hasFallback {
		t.Errorf("balancer must omit fallbackTag in Phase 1 (no observatory), got %v", bal["fallbackTag"])
	}
	if balTag != "balancer-p2-fallback-p1" {
		t.Errorf("balancer tag = %q, want balancer-p2-fallback-p1", balTag)
	}
	if _, hasStrategy := bal["strategy"]; hasStrategy {
		t.Errorf("balancer must use default strategy (no explicit strategy field), got %v", bal["strategy"])
	}
}

func TestGenerateXrayJSON_QUICPolicy_TCPAndBlock_OnlyOnSplitPaths(t *testing.T) {
	for _, policy := range []string{config.QUICPolicyTCP, config.QUICPolicyBlock} {
		t.Run("split_and_nonsplit_"+policy, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role:        config.RoleGateway,
				APIInbound:  10085,
				TestInbound: 10809,
				Gateway: config.GatewayConfig{
					State:        "proxy",
					Mode:         "tproxy",
					TUNEnabled:   true,
					LocalEnabled: true,
					LANEnabled:   true,
					TProxyPort:   12345,
					RelayAlias:   "p1",
					UDPRelay:     "p2",
					QUICPolicy:   policy,
					Rules: []config.GatewayRule{
						// Non-split rule: must NOT get QUIC override rule
						{MAC: "52:54:00:83:00:11", Target: "p3"},
					},
				},
				CustomOutbounds: []config.CustomOutbound{
					{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
					{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
					{Alias: "p3", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				},
			}

			parsed := decodeGeneratedXray(t, cfg)

			// Sniffing with routeOnly: true must be enabled on gateway inbounds.
			assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tproxy-in"), "tproxy-in")
			assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tproxy-in-p3"), "tproxy-in-p3")
			assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tun-in"), "tun-in")

			rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
			for _, inbTag := range []string{"tproxy-in", "tun-in"} {
				quicIdx := -1
				udpIdx := -1
				var quicRule map[string]interface{}
				for i, raw := range rules {
					r := raw.(map[string]interface{})
					inbs := toStringSlice(r["inboundTag"])
					if len(inbs) != 1 || inbs[0] != inbTag {
						continue
					}
					if protos := toStringSlice(r["protocol"]); len(protos) == 1 && protos[0] == "quic" {
						quicIdx = i
						quicRule = r
					}
					if r["network"] == "udp" {
						udpIdx = i
					}
				}
				if quicIdx < 0 || udpIdx < 0 || quicIdx >= udpIdx {
					t.Fatalf("%s: expected protocol=[quic] rule (%d) BEFORE network=udp (%d)", inbTag, quicIdx, udpIdx)
				}
				if policy == config.QUICPolicyBlock {
					if quicRule["outboundTag"] != "blocked" {
						t.Errorf("%s: quic=block rule outboundTag = %v, want blocked", inbTag, quicRule["outboundTag"])
					}
				} else {
					if quicRule["balancerTag"] != "balancer-p1-fallback-blocked" {
						t.Errorf("%s: quic=tcp rule balancerTag = %v, want balancer-p1-fallback-blocked", inbTag, quicRule["balancerTag"])
					}
				}
			}

			// Non-split inbound tproxy-in-p3 must NOT have a protocol=[quic] rule.
			for _, raw := range rules {
				r := raw.(map[string]interface{})
				inbs := toStringSlice(r["inboundTag"])
				if len(inbs) == 1 && inbs[0] == "tproxy-in-p3" {
					if protos := toStringSlice(r["protocol"]); len(protos) > 0 {
						t.Errorf("non-split inbound tproxy-in-p3 must NOT have QUIC rule: %v", r)
					}
				}
			}
		})

		t.Run("nonsplit_only_no_sniffing_"+policy, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role:        config.RoleGateway,
				APIInbound:  10085,
				TestInbound: 10809,
				Gateway: config.GatewayConfig{
					State:        "proxy",
					Mode:         "tproxy",
					LocalEnabled: true,
					RelayAlias:   "p1",
					QUICPolicy:   policy,
				},
				CustomOutbounds: []config.CustomOutbound{
					{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				},
			}
			parsed := decodeGeneratedXray(t, cfg)
			tproxyIn := findInboundByTag(parsed, "tproxy-in")
			if _, hasSniff := tproxyIn["sniffing"]; hasSniff {
				t.Errorf("quic=%s with NO split paths must NOT force sniffing on tproxy-in", policy)
			}
			rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
			for _, raw := range rules {
				r := raw.(map[string]interface{})
				if protos := toStringSlice(r["protocol"]); len(protos) > 0 {
					t.Errorf("quic=%s with NO split paths must NOT emit QUIC rules: %v", policy, r)
				}
			}
		})
	}
}

func TestGenerateXrayJSON_AdvancedLocalSplitFallbacksAndDNSAnchoring(t *testing.T) {
	tests := []struct {
		name             string
		localPrimary     string
		localTCP         string
		localUDP         string
		wantFallbackTag  string
		wantTCPBalancer  bool
		wantTCPOutbound  string
		wantUDPBalancer  bool
		wantDNSPort53Out string
	}{
		{
			name:             "local block primary with tcp=p2 udp=p1",
			localPrimary:     "block",
			localTCP:         "p2",
			localUDP:         "p1",
			wantFallbackTag:  "blocked",
			wantTCPBalancer:  true,
			wantUDPBalancer:  true,
			wantDNSPort53Out: "dns-out", // p2 becomes selectedDNSAlias
		},
		{
			name:             "local direct primary with tcp=p2 udp=p1",
			localPrimary:     "direct",
			localTCP:         "p2",
			localUDP:         "p1",
			wantFallbackTag:  "direct",
			wantTCPBalancer:  true,
			wantUDPBalancer:  true,
			wantDNSPort53Out: "dns-out", // p2 becomes selectedDNSAlias
		},
		{
			name:             "local direct primary with udp=p1 only (TCP=direct)",
			localPrimary:     "direct",
			localTCP:         "",
			localUDP:         "p1",
			wantFallbackTag:  "direct",
			wantTCPBalancer:  false,
			wantTCPOutbound:  "direct",
			wantUDPBalancer:  true,
			wantDNSPort53Out: "direct",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role:        config.RoleGateway,
				APIInbound:  10085,
				TestInbound: 10809,
				Gateway: config.GatewayConfig{
					State:         "proxy",
					Mode:          "tproxy",
					LocalEnabled:  true,
					LANEnabled:    false,
					TProxyPort:    12345,
					RelayAlias:    "direct",
					LocalRelay:    tc.localPrimary,
					LocalTCPRelay: tc.localTCP,
					LocalUDPRelay: tc.localUDP,
				},
				CustomOutbounds: []config.CustomOutbound{
					{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
					{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				},
			}

			parsed := decodeGeneratedXray(t, cfg)
			rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})

			var tcpRule, udpRule map[string]interface{}
			foundDirectDNS := false
			for _, raw := range rules {
				r := raw.(map[string]interface{})
				inbs := toStringSlice(r["inboundTag"])
				if len(inbs) != 1 || inbs[0] != "tproxy-in" {
					continue
				}
				if r["port"] == "53" && r["outboundTag"] == "direct" {
					foundDirectDNS = true
				}
				if r["network"] == "tcp" {
					tcpRule = r
				}
				if r["network"] == "udp" {
					udpRule = r
				}
			}

			if tc.wantDNSPort53Out == "direct" {
				if !foundDirectDNS {
					t.Errorf("expected explicit port 53 -> direct rule for tproxy-in when TCP=direct")
				}
			} else {
				// Verify dns-out dialerProxy points to outbound-p2
				outbounds := parsed["outbounds"].([]interface{})
				foundDialer := ""
				for _, raw := range outbounds {
					om := raw.(map[string]interface{})
					if om["tag"] == "dns-out" {
						ss, _ := om["streamSettings"].(map[string]interface{})
						so, _ := ss["sockopt"].(map[string]interface{})
						foundDialer, _ = so["dialerProxy"].(string)
					}
				}
				if foundDialer != "outbound-p2" {
					t.Errorf("dns-out dialerProxy = %q, want outbound-p2", foundDialer)
				}
			}

			if tc.wantTCPBalancer {
				balTag, _ := tcpRule["balancerTag"].(string)
				bal := findBalancerByTag(parsed, balTag)
				if bal == nil {
					t.Fatalf("missing TCP balancer %q (rule=%v)", balTag, tcpRule)
				}
				if sel := toStringSlice(bal["selector"]); len(sel) != 1 || sel[0] != "outbound-p2" {
					t.Errorf("TCP balancer selector = %v, want [outbound-p2]", sel)
				}
				if _, hasFallback := bal["fallbackTag"]; hasFallback {
					t.Errorf("TCP balancer must omit fallbackTag in Phase 1 (no observatory), got %v", bal["fallbackTag"])
				}
				wantTCPBalTag := "balancer-p2-fallback-" + tc.wantFallbackTag
				if balTag != wantTCPBalTag {
					t.Errorf("TCP balancer tag = %q, want %q", balTag, wantTCPBalTag)
				}
			} else if tcpRule["outboundTag"] != tc.wantTCPOutbound {
				t.Errorf("TCP rule outboundTag = %v, want %q", tcpRule["outboundTag"], tc.wantTCPOutbound)
			}

			if tc.wantUDPBalancer {
				balTag, _ := udpRule["balancerTag"].(string)
				bal := findBalancerByTag(parsed, balTag)
				if bal == nil {
					t.Fatalf("missing UDP balancer %q (rule=%v)", balTag, udpRule)
				}
				if sel := toStringSlice(bal["selector"]); len(sel) != 1 || sel[0] != "outbound-p1" {
					t.Errorf("UDP balancer selector = %v, want [outbound-p1]", sel)
				}
				if _, hasFallback := bal["fallbackTag"]; hasFallback {
					t.Errorf("UDP balancer must omit fallbackTag in Phase 1 (no observatory), got %v", bal["fallbackTag"])
				}
				wantUDPBalTag := "balancer-p1-fallback-" + tc.wantFallbackTag
				if balTag != wantUDPBalTag {
					t.Errorf("UDP balancer tag = %q, want %q", balTag, wantUDPBalTag)
				}
			}
		})
	}
}

func TestGenerateXrayJSON_SplitAllowPrivateTargetsPerProtocolAndQUIC(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "pub",
			UDPRelay:     "priv",
			QUICPolicy:   config.QUICPolicyTCP,
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "pub", Enabled: true, AllowPrivateTargets: false, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "priv", Enabled: true, AllowPrivateTargets: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})

	loopbackIdx := -1
	privGuardIdx := -1
	privQuicDirectIdx := -1
	privUDPIdx := -1
	pubQuicIdx := -1
	pubTCPIdx := -1
	pubUDPIdx := -1

	for i, raw := range rules {
		r := raw.(map[string]interface{})
		ips := toStringSlice(r["ip"])
		inbs := toStringSlice(r["inboundTag"])
		protos := toStringSlice(r["protocol"])
		netw, _ := r["network"].(string)
		outTag, _ := r["outboundTag"].(string)
		balTag, _ := r["balancerTag"].(string)

		if len(ips) == 2 && ips[0] == "127.0.0.0/8" && outTag == "blocked" {
			loopbackIdx = i
		}
		if len(ips) == len(privateIPCIDRs) && len(inbs) == 0 && outTag == "direct" {
			privGuardIdx = i
		}
		if len(inbs) == 1 && inbs[0] == "tproxy-in" {
			if len(ips) == len(privateIPCIDRs) {
				if len(protos) == 1 && protos[0] == "quic" && outTag == "direct" {
					privQuicDirectIdx = i
				}
				if netw == "udp" && balTag != "" {
					privUDPIdx = i
				}
				if netw == "tcp" {
					t.Errorf("TCP relay 'pub' has AllowPrivateTargets=false; must NOT have private-IP TCP rule above private guard: %v", r)
				}
			} else if len(ips) == 0 {
				if len(protos) == 1 && protos[0] == "quic" && (outTag == "outbound-pub" || balTag == "balancer-pub-fallback-blocked") {
					pubQuicIdx = i
				}
				if netw == "tcp" && (outTag == "outbound-pub" || balTag == "balancer-pub-fallback-blocked") {
					pubTCPIdx = i
				}
				if netw == "udp" && balTag != "" {
					pubUDPIdx = i
				}
			}
		}
	}

	if !(loopbackIdx >= 0 && loopbackIdx < privQuicDirectIdx && privQuicDirectIdx < privUDPIdx && privUDPIdx < privGuardIdx) {
		t.Fatalf("invalid private-phase order: loopback=%d privQuicDirect=%d privUDP=%d privGuard=%d",
			loopbackIdx, privQuicDirectIdx, privUDPIdx, privGuardIdx)
	}
	if !(privGuardIdx < pubQuicIdx && pubQuicIdx < pubTCPIdx && pubTCPIdx < pubUDPIdx) {
		t.Fatalf("invalid public-phase order: privGuard=%d pubQuic=%d pubTCP=%d pubUDP=%d",
			privGuardIdx, pubQuicIdx, pubTCPIdx, pubUDPIdx)
	}
}

func TestGenerateXrayJSON_SplitFailClosedOnDisabledRelay(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LocalEnabled: true,
			TProxyPort:   12345,
			RelayAlias:   "p1",
			UDPRelay:     "p2-disabled",
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "p2-disabled", Enabled: false, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)
	routing := parsed["routing"].(map[string]interface{})
	if bals, ok := routing["balancers"]; ok {
		for _, raw := range bals.([]interface{}) {
			b := raw.(map[string]interface{})
			for _, sel := range toStringSlice(b["selector"]) {
				if sel == "outbound-p2-disabled" {
					t.Fatalf("must NOT emit balancer referencing disabled relay: %v", b)
				}
			}
		}
	}

	rules := routing["rules"].([]interface{})
	foundTCP := false
	foundUDPBlocked := false
	for _, raw := range rules {
		r := raw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		if len(inbs) != 1 || inbs[0] != "tproxy-in" {
			continue
		}
		if r["network"] == "tcp" && (r["outboundTag"] == "outbound-p1" || r["balancerTag"] == "balancer-p1-fallback-blocked") {
			foundTCP = true
		}
		if r["network"] == "udp" && r["outboundTag"] == "blocked" {
			foundUDPBlocked = true
		}
	}
	if !foundTCP || !foundUDPBlocked {
		t.Fatalf("expected TCP->outbound-p1 (%v) and disabled UDP->blocked (%v)", foundTCP, foundUDPBlocked)
	}
}

func TestGenerateXrayJSON_SplitWithDomainRulesAndBlockTCP(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:        "proxy",
			Mode:         "tproxy",
			LANEnabled:   true,
			TProxyPort:   12345,
			RelayAlias:   "p1",
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "block", UDPTarget: "p2"},
			},
			DomainRules: []config.GatewayDomainRule{
				{Domain: "example.com", Target: "p1"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)
	bindings := config.GatewayTProxyBindings(cfg)
	if len(bindings) != 2 {
		t.Fatalf("expected 2 TProxy bindings, got %+v", bindings)
	}
	extraTag := "tproxy-in-" + sanitizeTagComponent(bindings[1].Key)
	if findInboundByTag(parsed, extraTag) == nil {
		t.Fatalf("missing extra TProxy inbound %q", extraTag)
	}

	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	foundDNSBlocked := false
	foundTCPBlocked := false
	foundUDPBalancer := false
	for _, raw := range rules {
		r := raw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		if len(inbs) != 1 || inbs[0] != extraTag {
			continue
		}
		if r["port"] == "53" && r["outboundTag"] == "blocked" {
			foundDNSBlocked = true
		}
		if r["network"] == "tcp" && r["outboundTag"] == "blocked" {
			foundTCPBlocked = true
		}
		if r["network"] == "udp" {
			if balTag, _ := r["balancerTag"].(string); balTag != "" {
				bal := findBalancerByTag(parsed, balTag)
				if bal != nil && balTag == "balancer-p2-fallback-blocked" {
					if _, hasFallback := bal["fallbackTag"]; !hasFallback {
						foundUDPBalancer = true
					}
				}
			}
		}
	}
	if !foundDNSBlocked || !foundTCPBlocked || !foundUDPBalancer {
		t.Fatalf("extra split rule assertions failed: dnsBlocked=%v tcpBlocked=%v udpBalancer=%v",
			foundDNSBlocked, foundTCPBlocked, foundUDPBalancer)
	}
}

func TestGenerateXrayJSON_RuleLevelQUIC_NonSplitBlockDirectAndRelay(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:         "proxy",
			Mode:          "tproxy",
			LANEnabled:    true,
			TProxyPort:    12345,
			RelayAlias:    "p1",
			LANInterfaces: []string{"eth1"},
			Rules: []config.GatewayRule{
				{MAC: "52:54:00:83:00:11", Target: "p1", QUICPolicy: "block"},
				{MAC: "52:54:00:83:00:12", Target: "p1", QUICPolicy: "direct"},
				{MAC: "52:54:00:83:00:13", Target: "p1", QUICPolicy: "p2"},
				{MAC: "52:54:00:83:00:14", Target: "direct", QUICPolicy: "block"},
				{MAC: "52:54:00:83:00:15", Target: "direct", QUICPolicy: "p2"},
				// Non-split with quic=tcp (TCP == UDP) must skip QUIC rule.
				{MAC: "52:54:00:83:00:16", Target: "p1", QUICPolicy: "tcp"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)
	if _, hasObs := parsed["observatory"]; hasObs {
		t.Fatal("observatory must NOT be emitted in Phase 1")
	}

	bindings := config.GatewayTProxyBindings(cfg)
	tagByKey := map[string]string{}
	for _, b := range bindings {
		tag := "tproxy-in"
		if !b.IsBase {
			tag = "tproxy-in-" + sanitizeTagComponent(b.Key)
		}
		tagByKey[b.Key] = tag
		assertGatewayPayloadSniffing(t, findInboundByTag(parsed, tag), tag)
	}

	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	findPublicRules := func(inbTag string) (quicIdx, catchAllIdx int, quicRule, catchAllRule map[string]interface{}, hasDirectDNS bool) {
		quicIdx, catchAllIdx = -1, -1
		for i, raw := range rules {
			r := raw.(map[string]interface{})
			inbs := toStringSlice(r["inboundTag"])
			if len(inbs) != 1 || inbs[0] != inbTag {
				continue
			}
			if r["port"] == "53" && r["outboundTag"] == "direct" {
				hasDirectDNS = true
				continue
			}
			if len(toStringSlice(r["ip"])) > 0 {
				continue
			}
			if protos := toStringSlice(r["protocol"]); len(protos) == 1 && protos[0] == "quic" {
				quicIdx = i
				quicRule = r
			} else if r["network"] == nil && r["port"] == nil {
				catchAllIdx = i
				catchAllRule = r
			}
		}
		return
	}

	// 1. p1 + quic=block
	tBlock := tagByKey[cfg.Gateway.Rules[0].EffectiveProfile().ProfileKey()]
	qIdx, cIdx, qRule, cRule, _ := findPublicRules(tBlock)
	if !(qIdx >= 0 && cIdx > qIdx && qRule["outboundTag"] == "blocked" && cRule["balancerTag"] == "balancer-p1-fallback-blocked") {
		t.Errorf("p1+quic=block: qIdx=%d cIdx=%d qRule=%v cRule=%v", qIdx, cIdx, qRule, cRule)
	}

	// 2. p1 + quic=direct
	tDirect := tagByKey[cfg.Gateway.Rules[1].EffectiveProfile().ProfileKey()]
	qIdx, cIdx, qRule, cRule, _ = findPublicRules(tDirect)
	if !(qIdx >= 0 && cIdx > qIdx && qRule["outboundTag"] == "direct" && cRule["balancerTag"] == "balancer-p1-fallback-blocked") {
		t.Errorf("p1+quic=direct: qIdx=%d cIdx=%d qRule=%v cRule=%v", qIdx, cIdx, qRule, cRule)
	}

	// 3. p1 + quic=p2 -> single-selector balancer without fallbackTag
	tRelay := tagByKey[cfg.Gateway.Rules[2].EffectiveProfile().ProfileKey()]
	qIdx, cIdx, qRule, cRule, _ = findPublicRules(tRelay)
	if !(qIdx >= 0 && cIdx > qIdx && cRule["balancerTag"] == "balancer-p1-fallback-blocked") {
		t.Fatalf("p1+quic=p2: qIdx=%d cIdx=%d qRule=%v cRule=%v", qIdx, cIdx, qRule, cRule)
	}
	balTag, _ := qRule["balancerTag"].(string)
	bal := findBalancerByTag(parsed, balTag)
	if bal == nil || balTag != "balancer-p2-fallback-p1" {
		t.Fatalf("p1+quic=p2: expected balancer-p2-fallback-p1, got tag=%q bal=%v", balTag, bal)
	}
	if sel := toStringSlice(bal["selector"]); len(sel) != 1 || sel[0] != "outbound-p2" {
		t.Errorf("p1+quic=p2 balancer selector = %v, want [outbound-p2]", sel)
	}
	if _, hasFallback := bal["fallbackTag"]; hasFallback {
		t.Errorf("p1+quic=p2 balancer must omit fallbackTag, got %v", bal["fallbackTag"])
	}

	// 4. direct + quic=block -> :53 direct, QUIC blocked, catch-all direct
	tDirBlock := tagByKey[cfg.Gateway.Rules[3].EffectiveProfile().ProfileKey()]
	qIdx, cIdx, qRule, cRule, hasDirDNS := findPublicRules(tDirBlock)
	if !(hasDirDNS && qIdx >= 0 && cIdx > qIdx && qRule["outboundTag"] == "blocked" && cRule["outboundTag"] == "direct") {
		t.Errorf("direct+quic=block: hasDirDNS=%v qIdx=%d cIdx=%d qRule=%v cRule=%v", hasDirDNS, qIdx, cIdx, qRule, cRule)
	}

	// 5. direct + quic=p2 -> :53 direct, QUIC via balancer-p2-fallback-direct, catch-all direct
	tDirRelay := tagByKey[cfg.Gateway.Rules[4].EffectiveProfile().ProfileKey()]
	qIdx, cIdx, qRule, cRule, hasDirDNS = findPublicRules(tDirRelay)
	if !(hasDirDNS && qIdx >= 0 && cIdx > qIdx && cRule["outboundTag"] == "direct") {
		t.Fatalf("direct+quic=p2: hasDirDNS=%v qIdx=%d cIdx=%d qRule=%v cRule=%v", hasDirDNS, qIdx, cIdx, qRule, cRule)
	}
	dirBalTag, _ := qRule["balancerTag"].(string)
	dirBal := findBalancerByTag(parsed, dirBalTag)
	if dirBal == nil || dirBalTag != "balancer-p2-fallback-direct" {
		t.Fatalf("direct+quic=p2: expected balancer-p2-fallback-direct, got tag=%q bal=%v", dirBalTag, dirBal)
	}
	if _, hasFallback := dirBal["fallbackTag"]; hasFallback {
		t.Errorf("direct+quic=p2 balancer must omit fallbackTag, got %v", dirBal["fallbackTag"])
	}

	// 6. p1 + quic=tcp (non-split) -> NO QUIC rule
	tNonSplitTCP := tagByKey[cfg.Gateway.Rules[5].EffectiveProfile().ProfileKey()]
	qIdx, cIdx, _, cRule, _ = findPublicRules(tNonSplitTCP)
	if qIdx >= 0 || cIdx < 0 || cRule["balancerTag"] != "balancer-p1-fallback-blocked" {
		t.Errorf("non-split p1+quic=tcp must skip QUIC rule: qIdx=%d cIdx=%d cRule=%v", qIdx, cIdx, cRule)
	}
}

func TestGenerateXrayJSON_RuleLevelQUIC_OptOutAndSplitTCP(t *testing.T) {
	t.Run("opt_out_only_disables_sniffing", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role:        config.RoleGateway,
			APIInbound:  10085,
			TestInbound: 10809,
			Gateway: config.GatewayConfig{
				State:           "proxy",
				Mode:            "tproxy",
				LocalEnabled:    true,
				TProxyPort:      12345,
				RelayAlias:      "direct",
				QUICPolicy:      config.QUICPolicyBlock,
				LocalRelay:      "p1",
				LocalUDPRelay:   "p2",
				LocalQUICPolicy: config.QUICPolicyUDP, // explicit opt-out from global block!
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
		}
		parsed := decodeGeneratedXray(t, cfg)
		tproxyIn := findInboundByTag(parsed, "tproxy-in")
		if _, hasSniff := tproxyIn["sniffing"]; hasSniff {
			t.Errorf("explicit quic=udp opt-out with no other active QUIC override must NOT enable sniffing")
		}
		rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
		for _, raw := range rules {
			r := raw.(map[string]interface{})
			if protos := toStringSlice(r["protocol"]); len(protos) > 0 {
				t.Errorf("unexpected QUIC rule on opted-out inbound: %v", r)
			}
		}
	})

	t.Run("mixed_global_block_and_rule_opt_out", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role:        config.RoleGateway,
			APIInbound:  10085,
			TestInbound: 10809,
			Gateway: config.GatewayConfig{
				State:        "proxy",
				Mode:         "tproxy",
				LANEnabled:   true,
				TProxyPort:   12345,
				RelayAlias:   "p1",
				UDPRelay:     "p2", // inherits global quic=block
				QUICPolicy:   config.QUICPolicyBlock,
				Rules: []config.GatewayRule{
					{MAC: "52:54:00:83:00:11", Target: "p1", UDPTarget: "p2", QUICPolicy: config.QUICPolicyUDP},
				},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
		}
		parsed := decodeGeneratedXray(t, cfg)
		assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tproxy-in"), "tproxy-in")
		optOutKey := cfg.Gateway.Rules[0].EffectiveProfile().ProfileKey()
		optOutTag := "tproxy-in-" + sanitizeTagComponent(optOutKey)
		if findInboundByTag(parsed, optOutTag) == nil {
			t.Fatalf("missing opt-out inbound %q", optOutTag)
		}

		rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
		baseHasQUICBlock := false
		optOutHasQUIC := false
		for _, raw := range rules {
			r := raw.(map[string]interface{})
			inbs := toStringSlice(r["inboundTag"])
			if len(inbs) != 1 {
				continue
			}
			if protos := toStringSlice(r["protocol"]); len(protos) == 1 && protos[0] == "quic" {
				if inbs[0] == "tproxy-in" && r["outboundTag"] == "blocked" {
					baseHasQUICBlock = true
				}
				if inbs[0] == optOutTag {
					optOutHasQUIC = true
				}
			}
		}
		if !baseHasQUICBlock {
			t.Errorf("expected base split inbound tproxy-in to inherit global quic=block")
		}
		if optOutHasQUIC {
			t.Errorf("opt-out inbound %q with quic=udp must NOT emit protocol=[quic] rule", optOutTag)
		}
	})

	t.Run("rule_quic_tcp_when_global_udp", func(t *testing.T) {
		cfg := &config.UserConfig{
			Role:        config.RoleGateway,
			APIInbound:  10085,
			TestInbound: 10809,
			Gateway: config.GatewayConfig{
				State:        "proxy",
				Mode:         "tproxy",
				LANEnabled:   true,
				TProxyPort:   12345,
				RelayAlias:   "p1",
				QUICPolicy:   config.QUICPolicyUDP,
				Rules: []config.GatewayRule{
					{MAC: "52:54:00:83:00:11", Target: "block", TCPTarget: "p1", UDPTarget: "p2", QUICPolicy: config.QUICPolicyTCP},
				},
			},
			CustomOutbounds: []config.CustomOutbound{
				{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
			},
		}
		parsed := decodeGeneratedXray(t, cfg)
		ruleTag := "tproxy-in-" + sanitizeTagComponent(cfg.Gateway.Rules[0].EffectiveProfile().ProfileKey())
		assertGatewayPayloadSniffing(t, findInboundByTag(parsed, ruleTag), ruleTag)

		rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
		quicIdx, udpIdx := -1, -1
		var quicBal string
		for i, raw := range rules {
			r := raw.(map[string]interface{})
			inbs := toStringSlice(r["inboundTag"])
			if len(inbs) != 1 || inbs[0] != ruleTag || len(toStringSlice(r["ip"])) > 0 {
				continue
			}
			if protos := toStringSlice(r["protocol"]); len(protos) == 1 && protos[0] == "quic" {
				quicIdx = i
				quicBal, _ = r["balancerTag"].(string)
			}
			if r["network"] == "udp" {
				udpIdx = i
			}
		}
		if quicIdx < 0 || udpIdx < 0 || quicIdx >= udpIdx {
			t.Fatalf("expected quic=tcp rule (%d) BEFORE udp (%d)", quicIdx, udpIdx)
		}
		if quicBal != "balancer-p1-fallback-blocked" {
			t.Errorf("quic=tcp balancerTag = %q, want balancer-p1-fallback-blocked", quicBal)
		}
	})
}

func TestGenerateXrayJSON_RuleLevelQUIC_OrderingAfterDomainAndDNS(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:           "proxy",
			Mode:            "tproxy",
			LocalEnabled:    true,
			TProxyPort:      12345,
			RelayAlias:      "p1",
			LocalRelay:      "p1",
			LocalQUICPolicy: "block",
			DomainRules: []config.GatewayDomainRule{
				{Domain: "example.com", Target: "p2"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "p1", Enabled: true, AllowPrivateTargets: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "p2", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)
	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	localTag := "tproxy-in-" + sanitizeTagComponent(cfg.Gateway.EffectiveLocalProfile().ProfileKey())

	dnsIdx := -1
	privDomIdx, privQuicIdx, privCatchIdx := -1, -1, -1
	privGuardIdx := -1
	pubDomIdx, pubQuicIdx, pubCatchIdx := -1, -1, -1

	for i, raw := range rules {
		r := raw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		ips := toStringSlice(r["ip"])
		doms := toStringSlice(r["domain"])
		protos := toStringSlice(r["protocol"])
		if r["port"] == "53" && len(inbs) == 0 {
			dnsIdx = i
		}
		if len(ips) == len(privateIPCIDRs) && len(inbs) == 0 && r["outboundTag"] == "direct" {
			privGuardIdx = i
		}
		if len(doms) > 0 && len(ips) > 0 {
			privDomIdx = i
		}
		if len(doms) > 0 && len(ips) == 0 && len(inbs) > 0 && inbs[0] != "dns-internal" {
			pubDomIdx = i
		}
		if len(inbs) == 1 && inbs[0] == "tproxy-in" && len(protos) > 0 {
			t.Errorf("default inbound tproxy-in (no quic=) must NOT emit QUIC rule: %v", r)
		}
		if len(inbs) == 1 && inbs[0] == localTag {
			if len(ips) == len(privateIPCIDRs) {
				if len(protos) == 1 && protos[0] == "quic" && r["outboundTag"] == "blocked" {
					privQuicIdx = i
				} else if len(protos) == 0 && len(doms) == 0 && (r["outboundTag"] == "outbound-p1" || r["balancerTag"] == "balancer-p1-fallback-blocked") {
					privCatchIdx = i
				}
			} else if len(ips) == 0 && r["port"] == nil {
				if len(protos) == 1 && protos[0] == "quic" && r["outboundTag"] == "blocked" {
					pubQuicIdx = i
				} else if len(protos) == 0 && len(doms) == 0 && (r["outboundTag"] == "outbound-p1" || r["balancerTag"] == "balancer-p1-fallback-blocked") {
					pubCatchIdx = i
				}
			}
		}
	}

	if !(dnsIdx >= 0 && dnsIdx < privDomIdx && privDomIdx < privQuicIdx && privQuicIdx < privCatchIdx && privCatchIdx < privGuardIdx) {
		t.Fatalf("invalid private-phase order: dns=%d privDom=%d privQuic=%d privCatch=%d privGuard=%d",
			dnsIdx, privDomIdx, privQuicIdx, privCatchIdx, privGuardIdx)
	}
	if !(privGuardIdx < pubDomIdx && pubDomIdx < pubQuicIdx && pubQuicIdx < pubCatchIdx) {
		t.Fatalf("invalid public-phase order: privGuard=%d pubDom=%d pubQuic=%d pubCatch=%d",
			privGuardIdx, pubDomIdx, pubQuicIdx, pubCatchIdx)
	}
}

func TestGenerateXrayJSON_RuleLevelQUIC_AllowPrivateAndFailClosed(t *testing.T) {
	cfg := &config.UserConfig{
		Role:        config.RoleGateway,
		APIInbound:  10085,
		TestInbound: 10809,
		Gateway: config.GatewayConfig{
			State:           "proxy",
			Mode:            "tproxy",
			LANEnabled:      true,
			TProxyPort:      12345,
			RelayAlias:      "pub",
			BypassCountries: []string{"cn"},
			Rules: []config.GatewayRule{
				// priv base (AllowPrivateTargets=true) with quic=pub (AllowPrivateTargets=false):
				// private QUIC must go direct, NOT leak to pub or priv!
				{MAC: "52:54:00:83:00:11", Target: "priv", QUICPolicy: "pub"},
				// direct base with quic=priv (AllowPrivateTargets=true):
				// private QUIC goes to balancer-priv-fallback-direct above private guard!
				{MAC: "52:54:00:83:00:12", Target: "direct", QUICPolicy: "priv"},
				// direct base with disabled quic relay: fail-closed -> blocked, NO balancer, NO bypass_countries!
				{MAC: "52:54:00:83:00:13", Target: "direct", QUICPolicy: "dead-relay"},
			},
		},
		CustomOutbounds: []config.CustomOutbound{
			{Alias: "pub", Enabled: true, AllowPrivateTargets: false, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "priv", Enabled: true, AllowPrivateTargets: true, Config: map[string]interface{}{"protocol": "freedom"}},
			{Alias: "dead-relay", Enabled: false, Config: map[string]interface{}{"protocol": "freedom"}},
		},
	}

	parsed := decodeGeneratedXray(t, cfg)
	routing := parsed["routing"].(map[string]interface{})
	rules := routing["rules"].([]interface{})

	// Must never emit a balancer for dead-relay.
	if bals, ok := routing["balancers"].([]interface{}); ok {
		for _, raw := range bals {
			b := raw.(map[string]interface{})
			for _, sel := range toStringSlice(b["selector"]) {
				if sel == "outbound-dead-relay" {
					t.Fatalf("must NOT emit balancer for disabled relay: %v", b)
				}
			}
		}
	}

	tag1 := "tproxy-in-" + sanitizeTagComponent(cfg.Gateway.Rules[0].EffectiveProfile().ProfileKey())
	tag2 := "tproxy-in-" + sanitizeTagComponent(cfg.Gateway.Rules[1].EffectiveProfile().ProfileKey())
	tag3 := "tproxy-in-" + sanitizeTagComponent(cfg.Gateway.Rules[2].EffectiveProfile().ProfileKey())

	privGuardIdx := -1
	r1PrivQuicDirect, r1PrivBase := -1, -1
	r2PrivQuicBal, r2PubQuicBal := -1, -1
	r3PrivQuicBlocked, r3PubQuicBlocked := -1, -1
	r3HasGeoIP := false

	for i, raw := range rules {
		r := raw.(map[string]interface{})
		inbs := toStringSlice(r["inboundTag"])
		ips := toStringSlice(r["ip"])
		protos := toStringSlice(r["protocol"])
		if len(ips) == len(privateIPCIDRs) && len(inbs) == 0 && r["outboundTag"] == "direct" {
			privGuardIdx = i
		}
		if len(inbs) != 1 {
			continue
		}
		switch inbs[0] {
		case tag1:
			if len(ips) == len(privateIPCIDRs) {
				if len(protos) == 1 && protos[0] == "quic" && r["outboundTag"] == "direct" {
					r1PrivQuicDirect = i
				}
				if len(protos) == 0 && (r["outboundTag"] == "outbound-priv" || r["balancerTag"] == "balancer-priv-fallback-pub") {
					r1PrivBase = i
				}
			}
		case tag2:
			if len(protos) == 1 && protos[0] == "quic" && r["balancerTag"] == "balancer-priv-fallback-direct" {
				if len(ips) == len(privateIPCIDRs) {
					r2PrivQuicBal = i
				} else if len(ips) == 0 {
					r2PubQuicBal = i
				}
			}
		case tag3:
			if len(ips) == 1 && ips[0] == "geoip:cn" {
				r3HasGeoIP = true
			}
			if len(protos) == 1 && protos[0] == "quic" && r["outboundTag"] == "blocked" {
				if len(ips) == len(privateIPCIDRs) {
					r3PrivQuicBlocked = i
				} else if len(ips) == 0 {
					r3PubQuicBlocked = i
				}
			}
		}
	}

	if !(r1PrivQuicDirect >= 0 && r1PrivQuicDirect < r1PrivBase && r1PrivBase < privGuardIdx) {
		t.Errorf("rule1 private QUIC isolation failed: privQuicDirect=%d privBase=%d privGuard=%d", r1PrivQuicDirect, r1PrivBase, privGuardIdx)
	}
	if !(r2PrivQuicBal >= 0 && r2PrivQuicBal < privGuardIdx && privGuardIdx < r2PubQuicBal) {
		t.Errorf("rule2 private+public QUIC balancer failed: privQuicBal=%d privGuard=%d pubQuicBal=%d", r2PrivQuicBal, privGuardIdx, r2PubQuicBal)
	}
	if !(r3PrivQuicBlocked >= 0 && r3PrivQuicBlocked < privGuardIdx && privGuardIdx < r3PubQuicBlocked) {
		t.Errorf("rule3 fail-closed QUIC failed: privQuicBlocked=%d privGuard=%d pubQuicBlocked=%d", r3PrivQuicBlocked, privGuardIdx, r3PubQuicBlocked)
	}
	if r3HasGeoIP {
		t.Errorf("rule3 (direct + disabled quic relay) must NOT emit bypass_countries geoip rule that could bypass fail-closed QUIC block")
	}
}

func TestGenerateXrayJSON_RuleLevelQUIC_LocalDirectAndRelayBlock(t *testing.T) {
	for _, tc := range []struct {
		name           string
		localRelay     string
		wantDNSDirect  bool
		wantCatchAll   string
	}{
		{name: "local direct quic=block", localRelay: "direct", wantDNSDirect: true, wantCatchAll: "direct"},
		{name: "local p1 quic=block", localRelay: "p1", wantDNSDirect: false, wantCatchAll: "balancer-p1-fallback-direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.UserConfig{
				Role:        config.RoleGateway,
				APIInbound:  10085,
				TestInbound: 10809,
				Gateway: config.GatewayConfig{
					State:           "proxy",
					Mode:            "tproxy",
					LocalEnabled:    true,
					LANEnabled:      false,
					TProxyPort:      12345,
					RelayAlias:      "direct",
					LocalRelay:      tc.localRelay,
					LocalQUICPolicy: "block",
				},
				CustomOutbounds: []config.CustomOutbound{
					{Alias: "p1", Enabled: true, Config: map[string]interface{}{"protocol": "freedom"}},
				},
			}
			parsed := decodeGeneratedXray(t, cfg)
			assertGatewayPayloadSniffing(t, findInboundByTag(parsed, "tproxy-in"), "tproxy-in")

			rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
			foundDirectDNS := false
			pubQuicIdx, pubCatchIdx := -1, -1
			var catchOut string
			for i, raw := range rules {
				r := raw.(map[string]interface{})
				inbs := toStringSlice(r["inboundTag"])
				if len(inbs) != 1 || inbs[0] != "tproxy-in" {
					continue
				}
				if r["port"] == "53" && r["outboundTag"] == "direct" {
					foundDirectDNS = true
					continue
				}
				if len(toStringSlice(r["ip"])) > 0 {
					continue
				}
				if protos := toStringSlice(r["protocol"]); len(protos) == 1 && protos[0] == "quic" && r["outboundTag"] == "blocked" {
					pubQuicIdx = i
				} else if r["port"] == nil && r["network"] == nil {
					pubCatchIdx = i
					catchOut, _ = r["outboundTag"].(string)
					if catchOut == "" {
						catchOut, _ = r["balancerTag"].(string)
					}
				}
			}
			if foundDirectDNS != tc.wantDNSDirect {
				t.Errorf("foundDirectDNS = %v, want %v", foundDirectDNS, tc.wantDNSDirect)
			}
			if !(pubQuicIdx >= 0 && pubCatchIdx > pubQuicIdx && catchOut == tc.wantCatchAll) {
				t.Errorf("expected QUIC block (%d) before catch-all (%d -> %q, want %q)", pubQuicIdx, pubCatchIdx, catchOut, tc.wantCatchAll)
			}
		})
	}
}
