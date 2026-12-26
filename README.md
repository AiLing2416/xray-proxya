# Xray-Proxya

Xray-Proxya is a Go-based manager for two primary roles: deploying proxy servers with authentic web camouflage and running Linux transparent gateways (nftables TProxy & TUN). It features a staging-first configuration workflow, relay routing, multi-tenant isolation, and operational safety mechanisms tailored for Linux systems.

## Key Features

- **Staging-First Configuration**:
  - Configuration changes are written to a staging file and validated before activation.
  - `diff` (or `config diff`) inspects structured pending modifications before committing with `apply`.
- **Role-Based Deployment**:
  - `server`: Inbound protocol termination (VLESS Vision/REALITY with optional ML-DSA-65, Hysteria2, and Shadowsocks TCP+UDP), per-preset multi-listen addresses (`--listen`), web camouflage, and relay distribution.
  - `gateway`: High-performance transparent proxying via Linux native TProxy / TUN and declarative policy routing.
- **Authentic Web Camouflage**:
  - Embedded decoy web applications (**Nextcloud**, **File Browser**, and **Seafile**) bundled directly via Go `embed.FS`.
  - Built-in timing-attack defense simulating password evaluation latency to resist active probing.
  - Automated Let's Encrypt TLS certificate issuance and renewals on port 80, plus an optional path-authenticated streaming HTTP/HTTPS mirror proxy (`mirror`) mounted on active Web skins ([Architecture Guide](WIKI/skin-en.md)).
- **Transparent Gateway**:
  - Declarative configuration (`gateway.conf`) with live syntax validation, linting, and staging workflow.
  - Linux native TProxy dataplane by default with fallback to standalone TUN (`proxya-tun`).
  - Multi-LAN support, guest zone isolation (`isolate=true`), semantic aliases (devices, groups, zones), and declarative port forwarding.
  - Built-in DNS resolver with takeover modes (`dns_mode`: `intercept`, `local`, `off`), `bootstrap_dns` pre-proxy resolution, static A/AAAA records & internal `hosts` mappings, and client-traversed proxy relay routing.
  - Destination-domain (`gateway domain` / `domain <pattern> -> <target>`) and destination-address (`gateway dest` / `dest <proto>:<addr> -> <target>`) routing, using `routeOnly` payload sniffing for domains without FakeIP or GeoSite databases.
  - Per-protocol TCP/UDP split routing (`set tcp_relay`/`udp_relay` and rule-level `tcp=`/`udp=`) and QUIC policy control (`set quic` / `quic=`).
  - Passive failover (`set failover passive`) with multi-candidate hierarchical and explicit fallback (`set relay_fallback`, rule-level `fallback=` with `order:`/`random:` strategies), zero background probes in normal operation, confirmation probing (3 failures in 15s), `RoutingService` hot-switching, traffic-gated exponential backoff recovery, and 1h exhausted cooldown.
  - Graceful TProxy handover (`set reload_drain`) with A/B port slot draining (`apply --hard` to force hard restart).
  - Bidirectional SSH safety: prevents interception of inbound SSH listeners while permitting gateway outbound SSH connections, with interactive lockout protection.
  - Optional geographical country bypass ([Gateway Guide](WIKI/gateway_en.md)).
- **Relay Testing & Diagnostics**:
  - `relay test`: Concurrent multi-node diagnostic checks (`--concurrency`, `--fail-fast`) covering exit IPs, DNS resolution, and modern transports (H2, gRPC, WebSocket, XHTTP), returning non-zero exit status on probe failures.
  - `relay info`: Exit node profile inspection, streaming platform unlocks, and regional attributes with concurrent multi-node probing (`--concurrency`).
  - `relay speed`: Unified diagnostic cards and multi-provider bandwidth testing (Cloudflare, Fast.com, M-Lab NDT7, Ookla) featuring adaptive automated probing (`-a`), terminal 2D Unicode waveform charts (`-c`), and multi-threading (`-P`).
- **Multi-Tenant Guest Management**:
  - Independent UUID generation, customizable traffic quotas, staged alert notifications, and optional webhook delivery.
- **Operational Safety & System Integration**:
  - Automated host health diagnostics (`doctor check`).
  - Safe system resource uninstallation and data wipeout (`purge`).
  - PathLink loopback ICMP diagnostics through upstream relays ([PathLink Guide](WIKI/pathlink_en.md)).
  - Temporary runtime kernel parameter tuning without modifying `/etc/sysctl.conf`, including intelligent 3-stage auto-diagnosis (`tune auto`) and pure relay/gateway line-tuning mode (`tune auto -r`).
  - SELinux security module support for Fedora Server ([SELinux Guide](WIKI/selinux-en.md)).
  - Managed **Systemd, OpenRC, and Procd** service lifecycles and an interactive full-screen TUI dashboard (`tui`) featuring first-run `SETUP` onboarding (launchable before `init`), `SERVICE` `[I]` install/reinstall/uninstall & non-root user linger management, `PRESETS` Config menu (`Port`, two-step `Skin`, `SNI`/`Dest`, `Listen`, `ML-DSA-65`), `RELAYS` `Enter` menu (Local Proxy / PathLink), and registry-driven `GATEWAY` scalar and rule/local-route editors inside the `AUTO-CONFIG` managed block.

## Installation

### One-Click Install
```bash
curl -Ls https://raw.githubusercontent.com/AiLing2416/xray-proxya/main/install.sh | bash
```

The installer verifies and downloads release assets, placing the public `xray-proxya` binary in `~/.local/bin/` (or `/root/.local/bin/` for root).

### Manual Build
Requires Go 1.25+
```bash
git clone https://github.com/AiLing2416/xray-proxya
cd xray-proxya
CGO_ENABLED=0 go build -ldflags "-s -w" -o xray-proxya ./cmd/xray-proxya
CGO_ENABLED=0 go build -ldflags "-s -w" -o pathd ./cmd/xray-proxya-pathd
```

> [!NOTE]
> - **Pinned Xray-core (`v26.12.22`)**: Xray-Proxya targets pinned Xray-core `v26.12.22` (required for flat outbound settings, Freedom `firewall`, and DNS outbound `rules`). Existing users upgrading Xray-Proxya should also update Xray-core via `install.sh` (e.g., `--with-xray`) or manually; legacy outbound configs and `shadowsocks-tcp` presets are auto-migrated.
> - `pathd` is a companion binary for PathLink. Install it under `~/.local/share/xray-proxya/bin/pathd` (or `/root/.local/share/xray-proxya/bin/pathd` for root).
> - Privileged commands (such as `gateway`, `cert`, `service`, and `path`) require a full root environment. Switch via `sudo -i`, `su -`, or log in as `root` directly; avoid single-command `sudo xray-proxya ...` to ensure clean environment variables and configuration paths.

---

## Quick Start

> [!TIP]
> You can launch `xray-proxya tui` directly on first run (before `init`) for guided interactive `SETUP` onboarding—selecting a role, initializing configuration, installing service units, and configuring non-root user lingering.

### Scenario A: Deploying a Distribution Server

```bash
# 1. Initialize server role
xray-proxya init --role server

# 2. Issue a TLS certificate and bind a decoy skin to Preset 1 (VLESS Reality)
xray-proxya cert add sea.example.com
xray-proxya presets set 1 --skin seafile --skin-domain sea.example.com

# 3. Validate and apply staged configuration
xray-proxya apply

# 4. Install and start the systemd service
xray-proxya service install
xray-proxya service start

# 5. Display client connection links and QR codes
xray-proxya show --all
```

### Scenario B: Setting up a Transparent Gateway

```bash
# 1. Initialize gateway role (generates gateway.conf template in a root shell)
xray-proxya init --role gateway

# 2. Import an upstream relay node and verify connectivity
xray-proxya relay add upstream "vless://..."
xray-proxya apply
xray-proxya relay test upstream

# 3. Edit declarative gateway configuration (or configure via CLI)
xray-proxya gateway edit
# Or via CLI: xray-proxya gateway set upstream --lan eth0

# 4. Preview differences and apply staged configuration
xray-proxya diff
xray-proxya apply

# 5. Bring up transparent proxying and inspect state
xray-proxya gateway up
xray-proxya gateway status
xray-proxya gateway check
```
> For LAN routing setups, client configuration, and state semantics, see the [Transparent Gateway Guide](WIKI/gateway_en.md) ([中文教程](WIKI/gateway_zh.md)).

---

## Common Operations

```bash
# Inspect changes before applying
xray-proxya diff

# Run adaptive bandwidth test with live waveform chart
xray-proxya relay speed upstream --auto --chart

# Configure independent single-protocol SOCKS5 or HTTP local proxy listeners
xray-proxya proxy set my-proxy -p 10808
xray-proxya proxy set my-proxy --http-port 10809
xray-proxya proxy unset my-proxy --http

# Query egress IP of a local proxy instance
xray-proxya proxy probe my-proxy

# Export proxy environment variables for current shell
eval $(xray-proxya proxy env my-proxy)

# Run host and environment health diagnostics
xray-proxya doctor check

# Launch the interactive terminal dashboard
xray-proxya tui

# Safely preview resource cleanup
xray-proxya purge -i config,core,service --dry-run
```

---

## Advanced Documentation

- [Transparent Gateway Architecture & Guide](WIKI/gateway_en.md) ([中文](WIKI/gateway_zh.md))
- [PathLink ICMP Link Diagnostics](WIKI/pathlink_en.md) ([中文](WIKI/pathlink_zh.md))
- [Authentic Web Camouflage & Timing Defense](WIKI/skin-en.md) ([中文](WIKI/skin-zh.md))
- [SELinux Policy Guide for Fedora](WIKI/selinux-en.md) ([中文](WIKI/selinux-zh.md))

---

## CLI Reference

- `apply / undo`: Validate and commit (use `--hard` to bypass `reload_drain` graceful TProxy handover), or discard pending staging changes.
- `cert`: Manage ACME / Let's Encrypt TLS certificates (root-only).
- `completion`: Generate shell completion script for stdout (Bash, Zsh, Fish); use `doctor completion install` for managed profile setup.
- `config`: Inspect and upgrade configuration files.
- `diff`: Display structured differences between active and staging configurations.
- `doctor`: Automated environment diagnostics (`check`), managed shell completion (`completion install` with pinned `bash-completion` download via `--fetch-bash-completion` for framework-less Bash), SELinux management, backup/rollback, and user linger checks.
- `endpoint`: Manage connection endpoints and address providers for proxy nodes.
- `gateway`: Manage declarative transparent gateway configuration (`gateway.conf` with `AUTO-CONFIG` managed block), TProxy/TUN dataplanes, TCP/UDP split & QUIC policies (`tcp_relay`, `udp_relay`, `quic`), multi-candidate failover (`relay_fallback`, `fallback=`, `failover`, `failover_probe_url`), graceful handover (`reload_drain`), DNS (`dns_mode`, `bootstrap_dns`, records), destination-domain routing (`domain`), destination-address routing (`dest`), and rule-centric status/failover inspection (`status`).
- `guests`: Manage multi-tenant users, bandwidth quotas, alert triggers, and relay bindings.
- `logs`: Inspect unified journal or service logs across managed services.
- `mirror`: Manage the path-authenticated streaming HTTP/HTTPS mirror proxy mounted on active Web skins (Server role).
- `path`: Manage loopback PathLink ICMP diagnostic agent and probe tools (root-only).
- `presets`: Configure inbound protocol slots (Reality, Vision, KEM, ML-DSA-65, Hysteria2, Shadowsocks TCP+UDP), per-preset multi-listen addresses (`--listen`), batch updates (`presets set 1,2,3|all`), and web camouflage.
- `proxy`: Manage and run independent single-protocol or dual-protocol local SOCKS5/HTTP proxy listeners (`proxy set -p / --http-port`, `proxy unset --socks / --http`, `proxy run`), test connectivity, probe egress IPs, and export shell variables.
- `purge`: Safely delete and purge specified resources (`config`, `service`, `core`, `selinux`, `all`).
- `relay`: Manage relay nodes, upstream subscriptions (`relay sub`), and unified diagnostic suites (`test`, `info`, `speed`) with multi-node `--concurrency` (`test`/`info`).
- `run`: Run Xray core in the foreground for debugging.
- `service`: Install and control system services across Systemd, OpenRC, and Procd init systems.
- `show`: Display client connection links, guest subscriptions, and QR codes.
- `status`: Display systemd service overview, network state, and real-time traffic statistics.
- `sub`: Configure and control server subscription distribution services.
- `tui`: Launch the interactive terminal UI management dashboard (including first-run `SETUP` onboarding before `init`, `SERVICE` `[I]` install/linger management, `PRESETS` Config menu, `RELAYS` `Enter` menu, and `GATEWAY` scalar/rule/local-route editors).
- `tune`: Apply, rollback, and auto-diagnose (`tune auto` / `tune auto -r`) temporary runtime kernel sysctl profiles (root-only).
- `version`: Display version, Go build environment, and active Xray-core path.
