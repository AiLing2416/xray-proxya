package gracefulreload

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"
)

const tunInterfaceName = "proxya-tun"

var (
	runXrayAPIRemoveFn    = defaultRunXrayAPIRemove
	waitInterfaceAbsentFn = defaultWaitInterfaceAbsent
	waitPortFreeFn        = defaultWaitPortFree
)

// ExtractNonTProxyInboundTags parses a generated Xray JSON config and returns
// all inbound tags that are NOT TProxy inbounds ("tproxy-in" or "tproxy-in-*").
// The "api" inbound is returned separately via hasAPI so it can be removed last.
func ExtractNonTProxyInboundTags(xrayJSON []byte) (nonAPITags []string, hasAPI bool, hasTUN bool, err error) {
	var parsed struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(xrayJSON, &parsed); err != nil {
		return nil, false, false, fmt.Errorf("parse active Xray config inbounds: %w", err)
	}
	seen := make(map[string]bool)
	for _, inb := range parsed.Inbounds {
		tag := strings.TrimSpace(inb.Tag)
		if tag == "" {
			continue
		}
		if tag == "tproxy-in" || strings.HasPrefix(tag, "tproxy-in-") {
			continue
		}
		if tag == "api" {
			hasAPI = true
			continue
		}
		if tag == "tun-in" || strings.EqualFold(inb.Protocol, "tun") {
			hasTUN = true
		}
		if !seen[tag] {
			seen[tag] = true
			nonAPITags = append(nonAPITags, tag)
		}
	}
	return nonAPITags, hasAPI, hasTUN, nil
}

// RemoveNonTProxyInbounds releases all conflicting non-TProxy listeners (such as
// test-socks, dns-in, pathd-socks, relay-socks-*, relay-http-*, tun-in, and api)
// on the draining Xray instance via Xray's gRPC HandlerService.RemoveInbound,
// while leaving all tproxy-in* inbounds alive.
func RemoveNonTProxyInbounds(ctx context.Context, apiPort int, xrayJSON []byte) error {
	if apiPort <= 0 {
		return fmt.Errorf("cannot remove inbounds: Xray API port is not configured")
	}
	nonAPITags, hasAPI, hasTUN, err := ExtractNonTProxyInboundTags(xrayJSON)
	if err != nil {
		return err
	}

	if len(nonAPITags) > 0 {
		if err := runXrayAPIRemoveFn(ctx, apiPort, nonAPITags); err != nil {
			return fmt.Errorf("remove non-TProxy inbounds (%s): %w", strings.Join(nonAPITags, ", "), err)
		}
	}

	if hasTUN {
		if err := waitInterfaceAbsentFn(tunInterfaceName, 5*time.Second); err != nil {
			return fmt.Errorf("release %s from old Xray: %w", tunInterfaceName, err)
		}
	}

	if hasAPI {
		// Removing "api" shuts down the gRPC server itself, which may close the
		// RPC connection before the response finishes; verify the port is free.
		apiErr := runXrayAPIRemoveFn(ctx, apiPort, []string{"api"})
		if err := waitPortFreeFn(apiPort, 3*time.Second); err != nil {
			if apiErr != nil {
				return fmt.Errorf("remove api inbound on port %d: %v (%w)", apiPort, apiErr, err)
			}
			return fmt.Errorf("api port %d remained occupied after RemoveInbound: %w", apiPort, err)
		}
	}
	return nil
}

func defaultRunXrayAPIRemove(ctx context.Context, apiPort int, tags []string) error {
	if len(tags) == 0 {
		return nil
	}
	bin := xray.GetXrayBinaryPath()
	args := []string{
		"api", "rmi",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
		"-t", "3",
	}
	args = append(args, tags...)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+xray.GetXrayAssetPath())
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("xray api rmi: %s", msg)
	}
	return nil
}

func defaultWaitInterfaceAbsent(name string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := net.InterfaceByName(name); err != nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("interface %s still exists after %s", name, timeout)
}

func defaultWaitPortFree(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if utils.IsPortFree(port) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("port %d still occupied after %s", port, timeout)
}
