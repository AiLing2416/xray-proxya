package main

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"xray-proxya/internal/config"
	"xray-proxya/pkg/utils"
)

func TestAuditConfigPortsBothPresetsSharePort(t *testing.T) {
	// Find a free TCP+UDP port
	ports, err := utils.GetFreePorts(1)
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	sharedPort := ports[0]

	apiPort, err := utils.GetFreePort()
	if err != nil {
		t.Fatalf("failed to allocate free API port: %v", err)
	}

	cfg := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: sharedPort},
			{Mode: config.ModeVLESSReality, Enabled: false, Port: 8443},
			{Mode: config.ModeVLESSXHTTP, Enabled: false, Port: 8080},
			{Mode: config.ModeVMessWS, Enabled: false, Port: 8081},
			{Mode: config.ModeShadowsocks, Enabled: false, Port: 8082},
			{Mode: config.ModeHysteria2, Enabled: true, Port: sharedPort},
		},
	}

	changed, err := auditConfigPorts(cfg, false)
	if err != nil {
		t.Fatalf("expected auditConfigPorts to succeed for both presets sharing port, got: %v", err)
	}
	if changed {
		t.Fatalf("expected changed=false when ports are free, got changed=true")
	}
	if cfg.Presets[0].Port != sharedPort || cfg.Presets[5].Port != sharedPort {
		t.Fatalf("preset ports drifted unexpectedly: vision=%d, hysteria2=%d, want=%d",
			cfg.Presets[0].Port, cfg.Presets[5].Port, sharedPort)
	}
}

func TestAuditConfigPortsTCPOccupiedDistinguishesProtocols(t *testing.T) {
	ports, err := utils.GetFreePorts(1)
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	targetPort := ports[0]

	// Occupy TCP port only
	tcpLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		t.Fatalf("failed to listen on TCP port %d: %v", targetPort, err)
	}
	defer tcpLn.Close()

	apiPort, err := utils.GetFreePort()
	if err != nil {
		t.Fatalf("failed to allocate free API port: %v", err)
	}

	// 1. Only Preset 6 (hysteria2) enabled: TCP occupied should NOT block hysteria2
	cfgHy2Only := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: false, Port: targetPort},
			{Mode: config.ModeHysteria2, Enabled: true, Port: targetPort},
		},
	}

	changed, err := auditConfigPorts(cfgHy2Only, false)
	if err != nil {
		t.Fatalf("hysteria2 should not fail when only TCP port is occupied: %v", err)
	}
	if changed {
		t.Fatalf("hysteria2 should not drift when its UDP port is free")
	}
	if cfgHy2Only.Presets[1].Port != targetPort {
		t.Fatalf("hysteria2 port changed to %d, want %d", cfgHy2Only.Presets[1].Port, targetPort)
	}

	// 2. Preset 1 (TCP) enabled without --audit: should fail
	cfgVisionOnly := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: targetPort},
			{Mode: config.ModeHysteria2, Enabled: false, Port: targetPort},
		},
	}

	_, err = auditConfigPorts(cfgVisionOnly, false)
	if err == nil {
		t.Fatalf("expected error for TCP preset when TCP port is occupied, got nil")
	}
	if !strings.Contains(err.Error(), "is occupied") {
		t.Fatalf("unexpected error message: %v", err)
	}

	// 3. Preset 1 (TCP) enabled with --audit: should drift to new port
	changed, err = auditConfigPorts(cfgVisionOnly, true)
	if err != nil {
		t.Fatalf("expected audit to succeed with runAudit=true: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true when TCP port was occupied")
	}
	if cfgVisionOnly.Presets[0].Port == targetPort {
		t.Fatalf("expected vision port to drift away from occupied port %d", targetPort)
	}
}

func TestAuditConfigPortsUDPOccupiedDistinguishesProtocols(t *testing.T) {
	ports, err := utils.GetFreePorts(1)
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	targetPort := ports[0]

	// Occupy UDP port only
	udpConn, err := net.ListenPacket("udp", fmt.Sprintf(":%d", targetPort))
	if err != nil {
		t.Fatalf("failed to listen on UDP port %d: %v", targetPort, err)
	}
	defer udpConn.Close()

	apiPort, err := utils.GetFreePort()
	if err != nil {
		t.Fatalf("failed to allocate free API port: %v", err)
	}

	// 1. Only Preset 1 (vless-vision-reality-tcp) enabled: UDP occupied should NOT block Vision
	cfgVisionOnly := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: targetPort},
			{Mode: config.ModeHysteria2, Enabled: false, Port: targetPort},
		},
	}

	changed, err := auditConfigPorts(cfgVisionOnly, false)
	if err != nil {
		t.Fatalf("vision preset should not fail when only UDP port is occupied: %v", err)
	}
	if changed {
		t.Fatalf("vision preset should not drift when its TCP port is free")
	}
	if cfgVisionOnly.Presets[0].Port != targetPort {
		t.Fatalf("vision port changed to %d, want %d", cfgVisionOnly.Presets[0].Port, targetPort)
	}

	// 2. Preset 6 (hysteria2) enabled without --audit: should fail
	cfgHy2Only := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: false, Port: targetPort},
			{Mode: config.ModeHysteria2, Enabled: true, Port: targetPort},
		},
	}

	_, err = auditConfigPorts(cfgHy2Only, false)
	if err == nil {
		t.Fatalf("expected error for hysteria2 when UDP port is occupied, got nil")
	}
	if !strings.Contains(err.Error(), "is occupied") {
		t.Fatalf("unexpected error message: %v", err)
	}

	// 3. Preset 6 (hysteria2) enabled with --audit: should drift to new free UDP port
	changed, err = auditConfigPorts(cfgHy2Only, true)
	if err != nil {
		t.Fatalf("expected audit to succeed with runAudit=true for hysteria2: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true when UDP port was occupied")
	}
	newUDPPort := cfgHy2Only.Presets[1].Port
	if newUDPPort == targetPort {
		t.Fatalf("expected hysteria2 port to drift away from occupied port %d", targetPort)
	}
	if !utils.IsUDPPortFree(newUDPPort) {
		t.Fatalf("hysteria2 drifted to port %d which is not free on UDP", newUDPPort)
	}
}

func TestAuditConfigPortsTwoTCPPresetsSharePortCollides(t *testing.T) {
	ports, err := utils.GetFreePorts(1)
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	sharedPort := ports[0]

	apiPort, err := utils.GetFreePort()
	if err != nil {
		t.Fatalf("failed to allocate free API port: %v", err)
	}

	// Two TCP presets (Vision and Reality) sharing the same port
	cfg := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: sharedPort},
			{Mode: config.ModeVLESSReality, Enabled: true, Port: sharedPort},
		},
	}

	// 1. Without --audit: should detect collision and return error
	_, err = auditConfigPorts(cfg, false)
	if err == nil {
		t.Fatalf("expected error when two TCP presets share the same port, got nil")
	}
	if !strings.Contains(err.Error(), "is occupied") {
		t.Fatalf("unexpected error message: %v", err)
	}

	// 2. With --audit: should resolve collision by drifting one preset to an unclaimed port
	changed, err := auditConfigPorts(cfg, true)
	if err != nil {
		t.Fatalf("expected audit to succeed with runAudit=true: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true due to port collision resolution")
	}
	if cfg.Presets[0].Port == cfg.Presets[1].Port {
		t.Fatalf("both TCP presets still have the same port: %d", cfg.Presets[0].Port)
	}
}

func TestAuditConfigPortsShadowsocksRequiresBothTCPAndUDP(t *testing.T) {
	ports, err := utils.GetFreePorts(1)
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	targetPort := ports[0]

	apiPort, err := utils.GetFreePort()
	if err != nil {
		t.Fatalf("failed to allocate free API port: %v", err)
	}

	// 1. UDP-only occupancy must block shadowsocks without --audit, and drift with --audit
	udpConn, err := net.ListenPacket("udp", fmt.Sprintf(":%d", targetPort))
	if err != nil {
		t.Fatalf("failed to listen on UDP port %d: %v", targetPort, err)
	}
	defer udpConn.Close()

	cfgSS := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeShadowsocks, Enabled: true, Port: targetPort},
		},
	}

	if _, err := auditConfigPorts(cfgSS, false); err == nil {
		t.Fatalf("expected error for shadowsocks when UDP port %d is occupied, got nil", targetPort)
	}

	changed, err := auditConfigPorts(cfgSS, true)
	if err != nil {
		t.Fatalf("expected audit to succeed for shadowsocks with runAudit=true: %v", err)
	}
	if !changed || cfgSS.Presets[0].Port == targetPort {
		t.Fatalf("expected shadowsocks port to drift away from UDP-occupied port %d, got %d (changed=%v)", targetPort, cfgSS.Presets[0].Port, changed)
	}
	if !utils.IsPortFree(cfgSS.Presets[0].Port) || !utils.IsUDPPortFree(cfgSS.Presets[0].Port) {
		t.Fatalf("shadowsocks drifted to port %d which is not free on both TCP and UDP", cfgSS.Presets[0].Port)
	}

	// 2. Shadowsocks and Hysteria2 sharing the same port must collide on UDP
	freePort, err := utils.GetFreePort()
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	cfgCollision := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeShadowsocks, Enabled: true, Port: freePort},
			{Mode: config.ModeHysteria2, Enabled: true, Port: freePort},
		},
	}
	if _, err := auditConfigPorts(cfgCollision, false); err == nil {
		t.Fatalf("expected UDP port collision between shadowsocks and hysteria2 on port %d, got nil", freePort)
	}
	changed, err = auditConfigPorts(cfgCollision, true)
	if err != nil {
		t.Fatalf("expected audit to resolve shadowsocks/hysteria2 collision: %v", err)
	}
	if !changed || cfgCollision.Presets[0].Port == cfgCollision.Presets[1].Port {
		t.Fatalf("expected shadowsocks and hysteria2 to have distinct ports after audit: ss=%d, hy2=%d",
			cfgCollision.Presets[0].Port, cfgCollision.Presets[1].Port)
	}
}

func TestAuditConfigPortsRespectsDistinctListenAddresses(t *testing.T) {
	ports, err := utils.GetFreePorts(1)
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	sharedPort := ports[0]

	apiPort, err := utils.GetFreePort()
	if err != nil {
		t.Fatalf("failed to allocate free API port: %v", err)
	}

	// Two TCP presets sharing the same port on distinct loopback IPs (127.0.0.1 vs 127.0.0.2) must NOT collide.
	cfgDistinct := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVLESSVision, Enabled: true, Port: sharedPort, Listen: "127.0.0.1"},
			{Mode: config.ModeVMessWS, Enabled: true, Port: sharedPort, Listen: "127.0.0.2"},
		},
	}
	changed, err := auditConfigPorts(cfgDistinct, false)
	if err != nil {
		t.Fatalf("expected distinct listen IPs sharing port %d to pass audit, got: %v", sharedPort, err)
	}
	if changed {
		t.Fatalf("expected changed=false for distinct listen IPs")
	}

	// Occupy 127.0.0.1:sharedPort; a preset listening only on 127.0.0.2:sharedPort must still pass.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sharedPort))
	if err != nil {
		t.Fatalf("failed to bind 127.0.0.1:%d: %v", sharedPort, err)
	}
	defer ln.Close()

	cfgOtherIP := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVMessWS, Enabled: true, Port: sharedPort, Listen: "127.0.0.2"},
		},
	}
	if _, err := auditConfigPorts(cfgOtherIP, false); err != nil {
		t.Fatalf("expected preset on 127.0.0.2:%d not to be blocked by 127.0.0.1:%d, got: %v", sharedPort, sharedPort, err)
	}

	// Multi-listen preset including the occupied 127.0.0.1 MUST fail without --audit.
	cfgMultiOccupied := &config.UserConfig{
		Role:       config.RoleServer,
		APIInbound: apiPort,
		Presets: []config.ModeInfo{
			{Mode: config.ModeVMessWS, Enabled: true, Port: sharedPort, Listen: "127.0.0.2,127.0.0.1"},
		},
	}
	if _, err := auditConfigPorts(cfgMultiOccupied, false); err == nil {
		t.Fatalf("expected multi-listen preset including occupied 127.0.0.1:%d to fail audit", sharedPort)
	}
}

