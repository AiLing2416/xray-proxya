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
	if tcpRule == nil || tcpRule["outboundTag"] != "outbound-p1" {
		t.Fatalf("expected TCP rule -> outbound-p1, got %v", tcpRule)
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
					if quicRule["outboundTag"] != "outbound-p1" {
						t.Errorf("%s: quic=tcp rule outboundTag = %v, want outbound-p1", inbTag, quicRule["outboundTag"])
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
				if len(protos) == 1 && protos[0] == "quic" && outTag == "outbound-pub" {
					pubQuicIdx = i
				}
				if netw == "tcp" && outTag == "outbound-pub" {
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
	if bals, ok := routing["balancers"]; ok && len(bals.([]interface{})) > 0 {
		t.Fatalf("must NOT emit balancer referencing disabled relay: %v", bals)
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
		if r["network"] == "tcp" && r["outboundTag"] == "outbound-p1" {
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
