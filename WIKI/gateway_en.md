# Xray-Proxya Transparent Gateway Guide

This guide explains how to run Xray-Proxya as a transparent gateway. Gateway mode defaults to Linux `nftables`-based `tproxy`, while maintaining compatibility with `--mode tun` for standalone virtual network adapter setups.

## Goal

A transparent gateway lets one Linux host act as the LAN egress:

- The gateway host's own traffic can be transparently proxied.
- Neighbor LAN clients can use the gateway by pointing their default route to it.
- Xray outbound traffic is marked with `255` so it bypasses the transparent capture path and avoids loops.

## Roles

A typical setup has two or three machines:

- Upstream server: runs `xray-proxya init --role server` and exposes VLESS / Shadowsocks inbound links.
- Gateway: runs `xray-proxya init --role gateway` and handles transparent proxying.
- Client: a LAN test machine whose default route is temporarily pointed to the gateway.

## Runtime Principle

**Do not run single-command `sudo xray-proxya ...` across users.** Single-command `sudo` produces an uncleaned environment with conflicting `SUDO_USER`, `HOME`, `PATH`, and config directories, which easily causes split setups where binaries or configurations are read from unexpected paths.

When performing privileged operations (transparent gateway requires managing TUN, nftables, policy routing, and sysctl), use **Root Mode**:
- Switch to a clean, full root login environment using `sudo -i`, `su -`, or by logging in as `root` directly.
- Execute `xray-proxya` commands only after entering the root environment.

Commands in this guide assume a full root shell. If currently running as a standard user, switch to root first:

```bash
# Enter a full root environment (sudo -i or su - recommended)
sudo -i
# or
su -
```

> [!NOTE]
> Privileged operations modifying system firewall rules, interfaces, or services (such as `gateway up`, `down`, `set`, `apply`) require root. Read-only inspection commands (such as `gateway status`, `diff`, `export`, `rule list`, `dns list`, `check`) support direct execution by unprivileged standard users.

## Prepare An Upstream Node

On the upstream server:

```bash
xray-proxya init --role server
xray-proxya service install
xray-proxya service start
```

Export sharing links:

```bash
xray-proxya show --all
```

Use a link that passes connectivity tests, for example a Reality Vision TCP link.

## Initialize The Gateway

On the gateway host:

```bash
xray-proxya init --role gateway
```

Find the default egress interface:

```bash
ip -4 route show default
```

The interface after `dev` is the LAN/egress interface, for example:

```text
default via 10.50.0.1 dev eth0 proto static
```

Here the interface is `eth0`.

## Import The Upstream Node

```bash
xray-proxya relay add remote-v029 "vless://..."
xray-proxya apply
xray-proxya relay test remote-v029
```

Expected result:

```text
TCP: OK
UDP: OK
DNS: OK
```

If `relay test` fails, fix the upstream first before enabling transparent gateway rules.

## Configure Transparent Gateway

Xray-Proxya provides two approaches to configure a transparent gateway:
1. **Declarative Configuration Architecture (`gateway.conf`)**: Recommended. Uses a lightweight, crontab-like line syntax to declaratively manage interfaces, zones, device aliases, groups, L3 IP/CIDR routing, and port forwarding. It is easy to understand, text-editable, and ideal for version control and backup.
2. **Interactive CLI Configuration (`gateway set` / `gateway rule`)**: Suitable for quick ad-hoc adjustments or automation scripts, writing changes directly to the Staging area.

Both paradigms are fully interoperable under the hood; `gateway export -w` can export the active or staged configuration to `gateway.conf` at any time.

### Approach 1: Declarative Configuration via gateway.conf (Recommended)

#### 1. Configuration File Locations
- **Root Environment (Recommended for Gateway)**: `/root/.config/xray-proxya/gateway.conf`
- **Standard User Environment**: `~/.config/xray-proxya/gateway.conf`

#### 2. Quickstart Workflow
1. **Auto-Generate Initial Template**:
   When initializing the gateway role, the system automatically writes an annotated `gateway.conf` template containing detailed syntax comments and examples:
   ```bash
   xray-proxya init gateway
   ```
2. **Safe Interactive Editing**:
   Use the built-in edit command to edit the configuration file with your preferred editor. It respects `$EDITOR` or `$VISUAL` (falling back automatically to `nano`, `vim`, or `vi`):
   ```bash
   xray-proxya gateway edit
   ```
   > [!TIP]
   > `gateway edit` features **real-time syntax linting and compilation validation** upon exit. If syntax errors or references to non-existent upstream relays are detected, the editor prompts you to press `e` to continue fixing the file or `q` to safely exit (preserving disk changes) without loading invalid configurations into runtime.
3. **Export Current Configuration**:
   Reverse-export active or staged rules into a clean, formatted `gateway.conf`:
   ```bash
   # Output directly to stdout
   xray-proxya gateway export

   # Write back into the default gateway.conf file
   xray-proxya gateway export -w

   # Export to a custom file path
   xray-proxya gateway export /etc/xray-proxya/my-gateway.conf
   ```
4. **Compile and Apply**:
   ```bash
   xray-proxya apply
   ```
   `apply` automatically compiles `gateway.conf`, validates outbound targets, port forwards, and interface definitions, commits staged changes, and hot-reloads Xray multi-inbound processes and nftables firewall/policy routing rules.

#### 3. `AUTO-CONFIG` Managed Block & Hand-Written Coexistence
When modifying gateway settings via CLI (`gateway set`, etc.) or TUI, `gateway.conf` supports an `AUTO-CONFIG` managed block delimited by `# >>> AUTO-CONFIG` and `# <<< AUTO-CONFIG` so programmatic edits coexist cleanly with hand-written configuration:
- **Inside the Managed Block**: Stores CLI/TUI-owned global scalar `set <key> <value>` directives (such as `state`, `mode`, `relay`, `relay_fallback`, `failover`, `dns_mode`, etc.; `wan` and `lan_interfaces` are managed via `def zone` lines instead) as well as TUI-managed `local -> ...` and `zone <name> -> ...` route lines. Scalar keys matching built-in defaults are omitted (except `local` and `lan`, which are always emitted).
- **Outside Content Preserved**: All comments, `def zone`/`def device`/`def group` declarations, client/domain/dest/forward/DNS/hosts rules, and hand-written `local -> ...` / `zone ... -> ...` lines outside the block are preserved verbatim (hand-written `local`/`zone` routes outside the block are read-only in the TUI).
- **Adoption & Conflict Blocking**: Files without an `AUTO-CONFIG` block retain legacy in-place update behavior; once the block is adopted (e.g., on the first TUI gateway field edit), subsequent CLI/TUI scalar writes only modify lines inside the block. If any managed `set <key>` line appears *outside* the block after adoption (which would make the effective value order-dependent), `xray-proxya apply` (including `--force` and `--dry-run`) blocks applying until you move the line into the block or delete it.

---

### Approach 2: Interactive CLI Configuration

Set the transparent upstream and LAN interface (uses `tproxy` by default; optional `--mode tun` is available for legacy TUN setups):

```bash
xray-proxya gateway set --relay remote-v029 --lan eth0
# Or select TUN compatibility mode:
# xray-proxya gateway set --mode tun
xray-proxya gateway enable
xray-proxya apply
```

`apply` commits the staged configuration and synchronizes Gateway runtime when a Gateway setting changed. For a `proxy` state it restarts Xray and applies the managed routing and firewall rules.

---

## gateway.conf Syntax Specification And Examples

`gateway.conf` uses a plain-text line-oriented syntax, supporting comments starting with `#`. Directives are organized into the following categories:

### 1. Zone Definitions (`def zone`)
Define WAN egress and LAN service interfaces, with support for comma-separated interfaces and optional subnet annotations:
```text
# WAN egress interface
def zone wan eth0

# Standard LAN zone (supports multiple interfaces and optional subnet CIDR)
def zone lan eth1, vmbr0 subnet=192.168.1.0/24
```

### 2. Zone Network Isolation (`isolate=true`)
For guest networks (Guest Wi-Fi) or untrusted IoT subnets, specify `isolate=true` on the zone:
```text
# Define an isolated guest zone
def zone guest vmbr1 isolate=true
```
When `isolate=true` is enabled, Xray-Proxya enforces multiple safety defenses in nftables:
- **Bidirectional Inter-LAN & Hairpin Isolation**: In the forward chain, drops forwarding from the isolated interface (`vmbr1`) to any other LAN interface (`eth1`, `vmbr0`), drops L3 hairpin forwarding back onto `vmbr1`, and drops new connections initiated from main LAN interfaces into `vmbr1` (`ct state new drop`).
- **Connection Tracking Allowance**: Allows returning WAN packets via `ct state established,related accept`.
- **Gateway Host Management Whitelist**: In the input chain, allows only TProxy-intercepted traffic (`meta mark 1`), DHCP (`udp dport { 67, 68, 546, 547 }`), DNS (`tcp/udp dport 53`, subject to client `block` rules), and basic ICMP/ICMPv6 neighbor discovery (`echo-request`, `destination-unreachable`, `time-exceeded`, `nd-*`), followed by `iifname "vmbr1" drop` to block access to SSH, `:19999`, Xray API, and all other host ports.
- **Preserve Essential Services and WAN Access**: Essential DHCP/DNS and Internet access through WAN or assigned relay outbounds remain available while blocked devices remain dropped.

### 3. Device and Group Aliases (`def device` / `def group`)
Bind human-readable aliases to Layer-2 MAC addresses, and optionally associate them with a zone and static Layer-3 IP:
```text
# Device definition: def device <name> mac=<mac> [zone=<zone>] [ip=<ip>]
def device tv  mac=52:54:00:84:00:11 zone=lan ip=192.168.1.50
def device pad mac=52:54:00:84:00:12 zone=lan ip=192.168.1.51
def device nas mac=52:54:00:84:00:20 zone=lan ip=192.168.1.200

# Logical group: def group <name> <device1>, <device2>...
def group streaming tv, pad
```

### 4. Outbound Routing Rules
Specify egress traffic targets using `<subject> -> <target>` (or `=>`). The `<target>` may be `direct` (bypass proxy), `block` (drop traffic), or any active upstream relay alias (e.g., `hk-relay`):
```text
# 1. Gateway host local egress
local -> hk-relay

# 2. Zone-level default policy
zone lan -> hk-relay
zone guest -> direct

# 3. Logical group policy (automatically expanded to all group members)
group streaming -> us-relay

# 4. Device alias policy (overrides zone default)
device tv -> us-relay

# 5. Client MAC address rule
mac 52:54:00:84:00:11 -> hk-relay

# 6. Native Layer-3 IP and CIDR subnet rule
ip 192.168.1.95 -> hk-relay
ip 10.0.83.0/24 -> direct

# 7. Physical interface default rule
interface eth1 -> jp-relay
```

### 5. Port Forwarding Rules (`forward`)
Forward incoming WAN traffic to internal LAN hosts or device aliases for NAT traversal and service exposure:
```text
# Syntax: forward [wan:]<wan_port> -> <target>:<target_port> [proto=tcp|udp]

# Forward to a device alias (resolves device's declared IP, e.g. nas -> 192.168.1.200)
forward 8443 -> nas:443 proto=tcp

# Forward to an explicit IP address with UDP (e.g. WireGuard VPN service)
forward 51820 -> 192.168.1.100:51820 proto=udp

# Omit proto (defaults to forwarding both TCP and UDP)
forward 8080 -> 192.168.1.50:80
```
nftables automatically applies DNAT rules in the prerouting chain and allows forwarded flows via `ct status dnat accept`.

### 6. DNS and Local Domain Resolution
Declaratively configure DNS takeover mode (`dns_mode`), internal DNS listeners, upstream query resolvers, and static A/AAAA mapping records inside `gateway.conf`:
```text
# --- Global DNS Settings ---
# DNS takeover mode: intercept (default, hijack all :53 incl. gateway IP) | local (bypass gateway-destined :53 for local dnsmasq) | off (no :53 hijack)
set dns_mode intercept

# DNS listen port (only valid when dns_mode=intercept; mutually exclusive with local/off)
set dns_listen :53

# Query strategy (UseIP: dual-stack, or UseIPv4 / UseIPv6)
set dns_strategy UseIP

# Upstream DNS server chain (supports plain IP, DoH, DoT, ordered fallback)
set dns_servers 223.5.5.5, 1.1.1.1, https://1.1.1.1/dns-query, tls://8.8.8.8:853

# Bypass upstream DNS IPs (prevents recursive proxying loops)
set bypass_dns 223.5.5.5, 1.1.1.1, 8.8.8.8

# Pre-proxy bootstrap DNS (single server used to resolve proxy hostnames directly; supports plain IP, DoH, DoT)
set bootstrap_dns https://223.5.5.5/dns-query

# --- Static LAN DNS Records (A/AAAA) ---
dns router.lan -> 10.0.82.1
dns gateway.local -> 10.0.82.1, fd00:82::1
dns nas.lan -> 10.0.82.50, fd00:82::50

# --- Internal hosts mappings (Xray internal dns.hosts; supports three forms; 'host' is an alias) ---
hosts dns.alidns.com 223.5.5.5 223.6.6.6
hosts 10.0.82.20 upstream-a.internal upstream-b.internal
hosts upstream-c.internal -> 10.0.82.21
```

**DNS Takeover Modes (`set dns_mode` / `xray-proxya gateway dns set --mode`)**:
- **`intercept` (default)**: Hijacks all LAN `:53` DNS queries (including queries addressed to the gateway's own IP) to Xray TProxy.
- **`local`**: Queries whose destination is the gateway itself (`fib daddr type local`) on `:53` are **not** hijacked and are left for the host's local resolver (e.g., **OpenWrt `dnsmasq`**), while `:53` queries to external destinations are still hijacked as in `intercept`. **Recommended for OpenWrt or routers running `dnsmasq` locally** (make sure `dns_listen` is disabled).
- **`off`**: Disables `:53` hijacking completely (no DNS TProxy rules, no hijack-dependent DNS drop/accept special-casing, and Xray does not start a DNS listener); `:53` is treated like ordinary traffic according to each client's routing rule.

> [!NOTE]
> `local` and `off` modes cannot be combined with `dns_listen`. To switch from a custom `dns_listen` setup, run `xray-proxya gateway dns set --mode local --off` (or clear `dns_listen` in `gateway.conf`).

Additionally, when DNS hijacking is active (`intercept` / `local`):
- Port 53 DNS hijacking executes before LAN source-subnet guards so IPv6 link-local (`fe80::`) DNS queries are captured properly.
- Clients matching a specific relay rule (`mac`/`ip`/`interface -> <relay>`) have their DNS queries hijacked to that relay's TProxy listener.
- Clients matching `direct` (`-> direct`) still resolve DNS through their zone default relay (or global default relay) so local ISP DNS poisoning cannot bypass proxy DNS protection.
- Clients matching `block` (`-> block`) are dropped in `block_guard` before DNS hijacking, preventing both DNS resolution and outbound traffic.
- `local -> <relay>` sets the host's independent `local_relay`, allowing host traffic via `lo` to use a different relay from `zone lan -> <relay>`.
- When upstream relays use domain names, configure `set bootstrap_dns <server>` (or CLI `--bootstrap`) to provide a single direct/encrypted pre-proxy resolver, optionally paired with `hosts` mappings to avoid DNS bootstrap loops.

### 7. Destination-Domain Routing (`domain`)
Without FakeIP or GeoSite databases, the gateway can route HTTP/TLS/QUIC connections by destination domain to a specific relay, `direct`, or `block`. When domain rules are configured, Xray automatically enables `routeOnly: true` payload sniffing on gateway inbounds, preserving authentic DNS resolution while routing by domain in declaration order:

```text
# Syntax: domain <pattern> -> <target> [fallback=[random:|order:]<t1>[,<t2>...]]
# 1. Suffix match (matches example.com and *.example.com; domain:example.com is normalized to bare form)
domain example.com -> hk-relay

# 2. Exact match (matches api.example.com only)
domain full:api.example.com -> direct

# 3. Keyword substring match
domain keyword:openai -> us-relay

# 4. Regular expression match
domain regexp:^cdn[0-9]+\. -> direct

# 5. Block a specific domain
domain ads.example.net -> block
```

> [!NOTE]
> Only bare suffix domains, `domain:`, `full:`, `keyword:`, and `regexp:` patterns are supported. `geosite:`, `ext:`, IP literals, and wildcards (such as `*.example.com`) are explicitly rejected. Optional `fallback=...` is supported (without inheriting global `set relay_fallback`), while `tcp=`/`udp=`/`quic=` are not. Updating domain rules only regenerates Xray configuration without reloading nftables.

Equivalent CLI commands (staged; run `xray-proxya apply` to commit):
```bash
xray-proxya gateway domain list
xray-proxya gateway domain set example.com --to hk-relay
xray-proxya gateway domain set full:api.example.com direct
xray-proxya gateway domain remove example.com
xray-proxya gateway domain clear
```

### 7.1 Destination-Address Routing (`dest`)
Route traffic by destination IP/CIDR, optionally narrowed by protocol and port (range), for **every LAN client and the gateway host itself**. Unlike `ip <cidr> -> ...` (which matches the *source* address of a client), `dest` matches where traffic is going. Works for any protocol, including WireGuard/UDP, because it needs no payload sniffing. Rules are matched in declaration order and take precedence over per-client, zone, and default policies, as well as sniffed destination-domain (`domain`) rules:

```text
# Syntax: dest [tcp:|udp:]<ip|cidr>[:port|:lo-hi] -> <target> [fallback=[random:|order:]<t1>[,<t2>...]]
dest udp:13.192.127.108:51820 -> tky-relay      # one UDP port via a relay
dest tcp:[2406:da14::1]:443   -> tky-relay      # IPv6 needs brackets with a port
dest udp:198.51.100.0/24:51820-51830 -> block   # port range
dest 203.0.113.0/24           -> direct         # all protocols, bypass relays
```

> [!NOTE]
> - The protocol belongs in the spec; `tcp=` / `udp=` / `quic=` options are rejected on `dest` rules (write one rule per protocol instead).
> - Private, loopback, link-local, CGNAT, multicast and IPv4-mapped destinations are rejected: the gateway never intercepts them. Port 53 is reserved for DNS handling.
> - Without a protocol, relay rules intercept TCP and UDP only; other protocols (such as ICMP) fall through to the normal client policy.
> - A `dest` rule for an address the relay itself reaches is evaluated before the local outbound-endpoint bypass, so it also applies to gateway-host traffic.
> - `dest` rules apply only while the gateway is in proxy state: nft marking decides in tproxy mode, Xray routing by destination IP decides in tun mode. A disabled or forward-only gateway intercepts nothing, so `dest` rules are inert then too.
> - If the target relay is disabled or missing, matching traffic is dropped (fail-closed), never sent direct. The same applies during a proxy-outage fail-closed period, except that `-> direct` rules stay direct. Explicit `fallback=...` is supported to specify multi-candidate fallback or a `,direct` terminal (`dest` rules also do not inherit global `set relay_fallback`).
> - Adding, removing or retargeting a rule triggers a gateway runtime reload (nftables refresh in tproxy mode, Xray routing reload in tun mode). Rule-level `from=` scoping is not available yet.

Equivalent CLI commands (staged; run `xray-proxya apply` to commit):
```bash
xray-proxya gateway dest list
xray-proxya gateway dest set udp:13.192.127.108:51820 --to tky-relay
xray-proxya gateway dest remove udp:13.192.127.108:51820
xray-proxya gateway dest clear
```

### 8. TCP / UDP Split Routing (`set tcp_relay` / `udp_relay` and `tcp=` / `udp=`)
The gateway supports routing TCP and UDP traffic to different targets at both the global default level and per source rule (for example, sending TCP through a low-latency relay while sending UDP through a FullCone/QUIC relay or `direct`):

- **Global Split Parameters**:
  ```text
  set relay hk-relay
  set tcp_relay hk-relay
  set udp_relay hy2-relay
  ```
  - If only one of `set tcp_relay` or `set udp_relay` is specified, an explicit primary `set relay <target>` must also be configured (or both `set tcp_relay` and `set udp_relay` must be explicitly specified).
  - `<target>` may be `direct`, `block`, or an active upstream relay alias.
  - Explicit `local -> ...`, `zone ... -> ...`, and client rules do **not** implicitly inherit global `set tcp_relay` / `set udp_relay`; global split defaults apply only when no explicit rule overrides them.

- **Rule-Level Protocol Overrides (`tcp=` / `udp=`)**:
  Supported across all 8 source rule kinds (`local`, `zone`, `device`, `group`, `mac`, `interface`, `ip`, `rule`). Any omitted protocol falls back to the rule's primary `<target>`:
  ```text
  # Gateway host: proxy TCP via hk-relay, send UDP direct
  local -> hk-relay udp=direct

  # Zone default: TCP via hk-relay, UDP via hy2-relay
  zone lan -> hk-relay udp=hy2-relay

  # Block primary target while explicitly permitting specific protocols
  device tv -> block tcp=hk-relay udp=direct

  # Composite rule with per-protocol overrides
  rule mac=52:54:00:84:00:11 ip=192.168.1.50 interface=eth1 -> hk-relay tcp=hk-relay udp=hy2-relay
  ```

- **Restrictions & Runtime Semantics**:
  - A `local` rule **cannot** resolve its effective TCP target to `block` (e.g., `local -> block`, `local -> hk-relay tcp=block`, and `local -> block udp=hk-relay` are rejected so host and DNS traffic are never severed); to block host UDP only, use `local -> hk-relay udp=block` or `local -> block tcp=hk-relay`.
  - Destination-domain (`domain`) rules do **not** support `tcp=` / `udp=` overrides.
  - When DNS hijacking (`intercept` / `local`) is enabled, `:53` DNS hijacking anchors to the profile's **effective TCP target** (`:53` is dropped if the TCP target resolves to `block`).
  - When a rule blocks one protocol and sends the other `direct` (with no relay or QUIC TProxy sniffing required), `nftables` enforces single-protocol drops in `block_guard` (`meta l4proto tcp drop` or `meta l4proto udp drop`) without allocating a TProxy listener.

### 9. QUIC Policy Control (`set quic` and Rule-Level `quic=`)
To control HTTP/3 / QUIC traffic independently of generic UDP (for example, forcing browsers to fall back to TCP, bypassing UDP relays, or blocking QUIC), the gateway supports global and rule-level QUIC policies:

- **Global QUIC Policy (`set quic <udp|tcp|block>`)**:
  ```text
  # udp (default): QUIC follows the profile's effective UDP target
  # tcp: on split profiles (TCP != UDP), route QUIC via the effective TCP target
  # block: on split profiles (TCP != UDP), drop QUIC via Xray sniffing
  set quic block
  ```
  - Global `set quic` only accepts `udp`, `tcp`, or `block` (not `direct` or a relay alias) and applies only to split profiles where `TCP != UDP`.

- **Rule-Level QUIC Override (`quic=`)**:
  Supported on all 8 source rule kinds; accepts `udp`, `tcp`, `block`, `direct`, or an active relay alias:
  ```text
  # Rule-level values: udp | tcp | block | direct | <relay_alias>
  local -> direct quic=block
  zone guest -> direct quic=block
  device tv -> hk-relay udp=hy2-relay quic=udp
  mac 52:54:00:84:00:11 -> hk-relay quic=direct
  ip 192.168.1.95 -> direct quic=hk-relay
  ```
  - `quic=udp`: Explicitly follows the rule's own effective UDP target (suppressing global `set quic tcp/block`).
  - `quic=tcp`: Routes QUIC via the rule's effective TCP target when split (`TCP != UDP`).
  - `quic=block` / `quic=direct` / `quic=<relay>`: Automatically enables Xray `routeOnly: true` payload sniffing (`protocol: ["quic"]`) for that profile—even when the primary target is `direct` (such as `zone guest -> direct quic=block`).
  - **Restrictions**: Destination-domain (`domain`) rules do **not** support `quic=`; `local -> block quic=direct` is still rejected because the effective `local` TCP target is `block`.

### 10. Passive Failover (`set failover` / `failover_probe_url` / `relay_fallback`)
When the gateway is in `proxy` state with `failover` set to `passive` (the default), it emits single-selector balancers for active relay paths (default, `local`, `zone`, client rules, internal DNS, plus `domain`/`dest` rules with explicit `fallback=`) and manages multi-candidate failover with a **zero-background-probe** passive controller:

- **Declarative Parameters & Multi-Candidate Fallback DSL**:
  ```text
  # Failover mode: passive (default when omitted) | off (aliases: on/auto -> passive, none/disabled -> off)
  set failover passive

  # Optional HTTP/HTTPS URL for confirmation & recovery probes (default: https://www.gstatic.com/generate_204; set off/none/"" to reset)
  set failover_probe_url https://www.gstatic.com/generate_204

  # Global fallback chain: set relay_fallback [random:|order:]<target1>[,<target2>...]
  set relay hk-relay
  set relay_fallback order:jp-relay,sg-relay,direct

  # Rule-level explicit fallback (all 8 source rule kinds plus domain / dest; omitted strategy defaults to random)
  local -> hk-relay fallback=jp-relay,sg-relay
  zone lan -> hk-relay udp=hy2-relay fallback=order:jp-relay,direct
  mac 52:54:00:84:00:11 -> us-relay fallback=hk-relay,block
  domain full:api.example.com -> hk-relay fallback=order:jp-relay,direct
  dest udp:13.192.127.108:51820 -> tky-relay fallback=hk-relay,sg-relay
  ```
  - **Strategy & Terminal Action**: `order:` tries candidates sequentially; `random:` (the default when no prefix is given) shuffles the remaining pool after any strictly ordered prefix. A single terminal action (`block` or `direct`) may appear only as the last element; when omitted, the terminal defaults to **fail-closed `block`**. Single-item `fallback=block` or `fallback=direct` is also valid, and duplicate relay candidates are deduplicated preserving first-seen order.
  - **Fallback Chain Resolution Order**:
    - **Source rules (`local`, `zone`, `device`, `group`, `mac`, `interface`, `ip`, `rule`)**: `protocol override (tcp=/udp=/quic=)` → `rule primary target` → if the rule sets explicit `fallback=`, its candidates and terminal are appended and **block implicit upward inheritance**; otherwise **implicit hierarchical inheritance** resolves `parent zone/interface target` (for interface-scoped MAC/IP rules) → `global set relay` → `global set relay_fallback` → `block`. Reaching `direct` or `block` at any step truncates the chain immediately at that terminal. Leading relays from protocol override, primary target, and implicit upward parents form an ordered prefix before applying `order` or `random` to the fallback pool.
    - **`domain` and `dest` rules**: Do **not** participate in implicit hierarchical inheritance. Without `fallback=`, they are single-target fail-closed (`block`); with explicit `fallback=`, they resolve `primary -> fallback candidates -> terminal`.

- **State Machine & Behavior**:
  1. **Normal State (`active`) — Zero Background Probes**: Omits Xray `observatory` / `fallbackTag` and runs zero periodic timers or background health checks. The controller passively inspects Xray's log stream in-process for genuine tunnel/dial/handshake failures (filtering out normal access logs, DNS NXDOMAIN, client cancellations, and remote HTTP 4xx/5xx responses, while suppressing noisy Xray `[Info]` lines from stdout/syslog).
  2. **Confirming State (`confirming`) — 3 Failures in 15s**: When the currently active outbound of a watched balancer records **3 tunnel/dial/handshake failures within a 15-second sliding window**, the controller triggers **1** active confirmation probe against `failover_probe_url` (**5s** timeout). If the probe succeeds (false-positive guard), the balancer returns immediately to its previous state (`active` or `fallback`).
  3. **Fallback State (`fallback`) — Candidate Chain & `RoutingService` Hot-Switch**: When confirmation fails, the controller initializes a round queue from the resolved candidate chain (strict ordered prefix followed by `order` or Fisher-Yates shuffled `random` pool), waits a randomized **`1s–5s` switch jitter**, and invokes Xray's local gRPC `RoutingService` (`OverrideBalancerTarget`) to hot-switch to the next candidate **without restarting Xray or disrupting unrelated flows**. If a candidate subsequently hits 3 failures in 15s and fails confirmation, the controller advances through the remaining queue.
  4. **Exponential Backoff & Active-Traffic-Gated Recovery**: While in `fallback`, recovery probes targeting the primary relay follow an exponential backoff schedule of **`1m → 2m → 5m → 10m`** with **`±15%` symmetric jitter**. Before probing, the controller queries Xray `StatsService`; if total traffic has not increased since the baseline (gateway is idle), the probe is skipped and rescheduled for the current backoff interval. Once a probe succeeds during active traffic, `ClearOverride` restores the primary outbound, resets queue/backoff state, and returns to `active`.
  5. **Exhausted Cooldown State (`cooldown`) — 1h Cooldown**: When the primary and all relay candidates fail, the controller switches (after **`1s–5s` switch jitter**) to the terminal outbound (`blocked` or `direct`) and enters `cooldown` for **`1h` (`±10%` jitter)**. Recovery probes pause during cooldown; upon expiration, `ClearOverride` restores the primary outbound and returns to `active` (retrying after `1m` if `ClearOverride` fails).

- **Status Inspection (Rule-Centric View)**:
  `xray-proxya gateway status` renders a **rule-centric** status view:
  - **`Gateway Overview`**: Summarizes `Runtime` (state/mode, `nftables`, `IPv4 forward`, and `TUN` when applicable), `Topology` (WAN/NAT, Local, LAN and isolated interfaces), `DNS`, `Failover` (mode and summary, e.g., `passive │ ● all healthy` or `passive │ ▲ 1 confirming, 1 fallback, 2 cooldown`), `Staging` (when pending changes exist), and `Health`.
  - **`Routing Rules`** & **`Domain & Dest Rules`**: Shows each `default`, `local`, `zone`, client rule, and `domain`/`dest` rule with its `Configured` target, live `Effective` target (e.g., `→ jp-relay (udp)` or `→ block` during failover), and `State` (`active`, `confirming`, `fallback (<elapsed>)`, `cooldown (<remaining>)`, `direct`, `block`, or `inactive`).
  - Rule tables exceeding 15 rows keep abnormal rules visible and collapse extra healthy rows; pass **`--all`** to display every rule, or **`--json`** to inspect the full `runtime.failover` per-balancer snapshot.

### 11. Graceful TProxy Handover (`reload_drain`)
In default `tproxy` mode, a standard `apply` restarts Xray and interrupts active long-lived connections. Configuring `reload_drain` enables in-process **A/B slot draining** inside `xray-proxya run` for zero-drop TProxy handovers:

- **Configuration**:
  ```text
  # Maximum seconds to drain existing TCP connections on the old Xray slot (integer 0..86400; 0 disables handover)
  set reload_drain 300
  ```
  > [!NOTE]
  > `reload_drain` accepts plain integer seconds only (e.g., `300`), not duration suffixes such as `300s`.

- **A/B Slot Handover Workflow**:
  1. When `xray-proxya apply` runs in active `tproxy` gateway mode (without `--hard`), it sends a reload request over the root-only Unix control socket (`reload.sock` in the config directory) to the `xray-proxya run` supervisor (which holds at most **1 active + 1 draining** Xray child process).
  2. The supervisor allocates a conflict-free contiguous TProxy port block (preferring the base port or deterministic offsets `+64/+128/+256/-64/-128`), strips conflicting non-TProxy inbounds on the old Xray via gRPC `RemoveInbound` (keeping old `tproxy-in*` listeners alive), and starts and verifies the new Xray instance on the alternate slot.
  3. The new Xray becomes `active` (taking over failover monitoring), and `apply` atomically updates `nftables`: `chain input` guards both active and draining TProxy ports, while `chain prerouting` uses `socket transparent 1 meta mark set 1 accept` (placed *after* `jump block_guard` so newly blocked clients are cut immediately) to keep established TCP sockets on the draining Xray while routing new flows to the new slot.
  4. The supervisor polls `/proc/<pid>/fd` and `/proc/<pid>/net/tcp{,6}` every **20s** and reaps the draining Xray as soon as 0 active TCP connections remain or `reload_drain` seconds elapse.

- **Bypassing Handover (`apply --hard`)**:
  To bypass `reload_drain` and force an immediate standard hard restart (or recover from a failed handover), run:
  ```bash
  xray-proxya apply --hard
  ```

---

## Native Layer-3 IP & CIDR Rules

### 1. Why Native L3 Rules Are Necessary
In typical Layer-2 LANs, gateways identify clients primarily by their MAC addresses. However, MAC addresses become unavailable or ambiguous in several common networking topologies:
- **Downstream Layer-3 Switches or VLAN Gateways**: When client traffic crosses a Layer-3 switch to reach Xray-Proxya, the source MAC in the Ethernet frame header is rewritten with the switch's interface MAC.
- **Wireless APs in Router/NAT Mode or Extenders**: Consumer routers or access points operating with NAT or L2 proxying mask client MAC addresses behind a single device MAC.
- **Container and Virtualized Bridge Networks**: Virtual bridge interfaces frequently strip or rewrite Layer-2 headers across virtual boundaries.

In these environments, MAC-based routing rules fail. Xray-Proxya introduces **native Layer-3 IP and CIDR rule evaluation**, matching packet source IP addresses and subnet masks directly in the kernel network stack.

### 2. Configuration and Usage
L3 rules can be defined declaratively in `gateway.conf` or interactively via the CLI:

- **Using `ip` Directives in `gateway.conf`**:
  ```text
  # Route single client IP through Hong Kong relay
  ip 192.168.1.95 -> hk-relay

  # Route entire subnet directly to WAN
  ip 10.0.83.0/24 -> direct

  # IPv6 addresses and subnets are fully supported
  ip fd00:82::/64 -> hk-relay
  ```

- **Using CLI `gateway rule set --ip`**:
  ```bash
  # Set relay target for a single client IP
  xray-proxya gateway rule set --ip 192.168.1.95 --to hk-relay

  # Route an entire CIDR subnet directly on physical interface eth1
  xray-proxya gateway rule set --ip 10.0.83.0/24 --iface eth1 --to direct

  # Block an unauthorized host or subnet
  xray-proxya gateway rule set --ip 192.168.1.199 --to block
  ```

- **List Active and Staged Rules**:
  ```bash
  xray-proxya gateway rule list
  ```

- **Underlying Execution**:
  The system compiles these into nftables `ip saddr` and `ip6 saddr` match sets. The Linux kernel evaluates CIDR prefixes using optimized radix tree lookups with negligible overhead.

## Interception Modes (Mode)

- `tproxy` (default): Primary interception mode. Uses Linux `nftables` (`table inet xray_proxya`) atomic socket TProxy redirection and policy routing `table 100 dev lo`. Delivers high performance and supports full per-client routing rules, multi-relay selection, `local_relay`, and per-zone defaults.
- `tun` (standalone virtual adapter compatibility mode): Starts Xray with the standalone `proxya-tun` virtual network interface (`172.16.255.1/30` and `fd00:eea:ff::1/126`) without installing `table 100` policy routes or `nftables` client routing rules. Useful only when external infrastructure manages routes into `proxya-tun` directly.

## State Semantics

Gateway transparent operation is root-only. The persistent configuration describes the desired state; `gateway up` and `gateway down` control the currently running state without changing that desired configuration.

- `proxy`: In default `tproxy` mode, installs `table inet xray_proxya` atomically and routes local (`LocalEnabled` with an active local relay) and/or LAN (`LANEnabled`) traffic through Xray TProxy listeners. If Xray fails to start or verify and `fail_open` is `false` (the default), a **Fail-Closed** protection table is installed/retained to drop proxied internet traffic rather than leaking the real WAN IP (while preserving SSH management, `block`, and `isolate`). Set `fail_open=true` only if you explicitly want failures to degrade to direct connections.
- `disabled`: Xray runs without gateway inbounds and Xray-Proxya cleans up all managed gateway rules.
- `forward-only`: Xray runs without gateway TProxy/TUN inbounds. Enables kernel forwarding and installs managed LAN-to-WAN NAT masquerade (unless `nat=false`), client `block` rules, and `isolate=true` isolation rules.
- LAN Gateway disabled: Xray-Proxya does not forward or transparently proxy LAN client traffic. A LAN client whose default route still points at this host can lose connectivity; that is intentional.

Bring runtime gateway rules up:

```bash
xray-proxya gateway up
xray-proxya gateway check
```

`gateway up` does the following (in default `tproxy` mode):

- Restarts the single Xray core with TProxy (and optional DNS/PathLink) inbounds enabled without clearing existing firewall protection first
- Enables IPv4/IPv6 forwarding and disables `rp_filter` / `send_redirects` on managed interfaces
- Configures policy routing: `fwmark 1 -> table 100 (local dev lo)`
- Atomically replaces `table inet xray_proxya` (`nft -f`) to enforce `block_guard`, DNS hijacking, client routing, port forwarding (`ct status dnat return` + family-specific DNAT), and NAT masquerade
- Excludes LAN subnets, RFC1918/ULA ranges, upstream proxy server endpoints, and SSH listener ports (port 22, `SSH_CONNECTION`, and `/etc/ssh/sshd_config` / `sshd_config.d/*.conf`)

## Inspect Runtime State

```bash
xray-proxya gateway status
xray-proxya gateway status --all
xray-proxya gateway status --json
xray-proxya gateway check
ip addr show proxya-tun
ip rule show
ip route show table 100
nft list table inet xray_proxya
```

A healthy `tproxy` setup should show:

- `ip rule` contains `fwmark 0x1 lookup 100`, `fwmark 0xff lookup main`, LAN subnet `pref 10010+`
- routing table `100` has `local default dev lo`
- nft table `inet xray_proxya` exists (without creating `proxya-tun` unless `mode = tun`)

## Test Gateway-Local Transparent Proxying

Run on the gateway:

```bash
curl -4 http://api.ipify.org
curl -4 https://api.ipify.org
```

The returned IP should be the upstream server's egress IP.

If DNS fails, check the local DNS service:

```bash
systemctl is-active systemd-resolved
cat /etc/resolv.conf
```

Current `gateway up` does not stop `systemd-resolved`. If an older version stopped it, restore it with:

```bash
systemctl start systemd-resolved
```

You can also bypass DNS for a connectivity test:

```bash
curl -4 --resolve api.ipify.org:80:104.26.12.205 http://api.ipify.org
```

## Test A Neighbor Client Through The Gateway

On the client, temporarily point the default route to the gateway:

```bash
ip route replace default via <gateway-lan-ip> dev <client-lan-iface>
```

Example:

```bash
ip route replace default via 10.50.0.103 dev eth0
```

Test:

```bash
curl -4 http://api.ipify.org
curl -4 https://api.ipify.org
```

The returned IP should be the upstream server's egress IP.

After testing, restore the original default route:

```bash
ip route replace default via <original-router-ip> dev <client-lan-iface>
```

Example:

```bash
ip route replace default via 10.50.0.1 dev eth0
```

## Bring Gateway Runtime Rules Down

```bash
xray-proxya gateway down
xray-proxya gateway check
```

`gateway down` first removes Xray-Proxya-managed nftables, policy routing, and table 100 entries, then restarts the single Xray core without gateway TProxy/TUN inbounds. The service remains running for non-Gateway features. The persistent `proxy` configuration remains unchanged; run `gateway up` to reactivate it.

To disable gateway mode at the configuration level:

```bash
xray-proxya gateway disable
xray-proxya apply
xray-proxya gateway down
```

## Per-Client Rules, NAT And Isolation Notes

- **Rule precedence follows strict 7-tier specificity**: Evaluated in kernel rule matching from highest to lowest specificity:
  1. `Interface + MAC + IP`
  2. `Interface + MAC`
  3. `Interface + IP`
  4. `MAC + IP`
  5. `MAC only`
  6. `IP / CIDR only` (longer prefix first: `/32` or `/128` > `/28` > `/24`)
  7. `Interface only`
  At equal specificity, `block` precedes non-block rules. All rules (including `block_guard` exceptions) evaluate both IPv4 and IPv6 uniformly without single-family negation leaks.
- **SSH Lockout Protection**:
  When using `gateway rule set` to add a rule targeting `block`, the command actively inspects the active SSH management session (`SSH_CONNECTION`, `SSH_CLIENT`, current ingress interface, client IP, and client MAC). If the proposed rule would sever the current management session, execution halts with a high-visibility warning, prompting for explicit confirmation (`[N/y]`). Operators using unattended scripts can bypass this with `--force`.
- **Zone Isolation (`isolate=true`)**: Interfaces marked with `isolate=true` use bidirectional forward drops (`iso -> other_lan`, `iso -> iso`, and `other_lan -> iso ct state new`) and a strict input whitelist allowing only TProxy-marked packets, DHCP, DNS, and basic ICMP/ICMPv6 neighbor discovery before dropping all other input (SSH, `:19999`, Xray API, etc.).
- **Rule targets must be valid**: `apply` rejects rules whose relay was deleted or disabled; a dangling rule found at runtime is dropped (fail-closed) instead of falling back to the default relay.
- **Interface names**: 1-15 characters from letters, digits, `.`, `-`, `_`.
- **Port conflicts**: `apply` checks TProxy ports (base port and one per extra relay, including `local_relay` and `zone -> relay`) against the API, test, DNS listener, preset and relay internal ports.
- **WAN and NAT**: the WAN interface is resolved once at `apply`; without `--wan` and without a default route a warning is printed and managed NAT is skipped. Managed masquerade lives in an `inet` table and therefore applies to IPv4 and IPv6 (NAT66). LANs are not isolated from each other (forward policy is accept), unless marked with `isolate=true`. Protecting inbound WAN traffic is the operator's responsibility.
- **IPv6**: all IPv4 and non link-local IPv6 prefixes on each LAN interface (for example ULA and GUA) are included in multi-subnet source guards and bypass rules. When a proxied LAN interface has no global/ULA IPv6 address, non-link-local IPv6 forwarding from that interface is dropped to prevent IPv6 leaks.

## Troubleshooting

### 1. How to verify TProxy runtime operation?

Under the default TProxy mode, no `proxya-tun` interface is created; traffic is transparently intercepted via the kernel nftables mangle table:

```bash
# 1. Inspect loaded nftables rules
nft list table inet xray_proxya

# 2. Verify policy routing rules and Table 100
ip rule show
ip route show table 100

# 3. Check Xray TProxy listener port
ss -tulpn | grep 53905

# 4. Run automated gateway diagnostics
xray-proxya gateway check
```

### 2. Standalone TUN mode issues with `proxya-tun`

If running in standalone TUN mode (`set mode tun` in `gateway.conf`):
- Ensure Xray service is running with active TUN configuration: `xray-proxya logs`
- If device or addresses are missing, re-run: `xray-proxya gateway up`

### 3. Upstream is active but transparent proxy requests time out

Check:
```bash
# Test direct upstream node connectivity
xray-proxya relay test <upstream-relay>

# Inspect active intercept status and logs for dropped or bypassed traffic
xray-proxya gateway status
xray-proxya logs --lines 50
```

### 4. Will SSH management be interrupted by transparent proxying?

`gateway up` automatically detects active SSH listener ports and client connection sessions, excluding SSH traffic and local LAN subnets in nftables prerouting and output chains. Potentially destructive rule changes also prompt for confirmation via interactive lockout detection.

## Command Summary

```bash
# Upstream relay management
xray-proxya relay add remote-v029 "vless://..."
xray-proxya relay test remote-v029

# Declarative gateway configuration (Recommended)
xray-proxya init gateway              # Initialize and generate annotated gateway.conf template
xray-proxya gateway edit              # Safely edit gateway.conf with real-time lint validation
xray-proxya gateway export            # Export declarative configuration to stdout
xray-proxya gateway export -w         # Write active/staged configuration back to gateway.conf
xray-proxya apply                     # Compile gateway.conf and hot-reload runtime
xray-proxya apply --hard              # Bypass reload_drain graceful handover and force hard restart

# Advanced gateway.conf directives (TCP/UDP split, QUIC, hierarchical failover, graceful reload)
# set tcp_relay hk-relay              # Global default TCP target
# set udp_relay hy2-relay             # Global default UDP target
# set quic block                      # Global split QUIC policy (udp | tcp | block)
# set relay_fallback order:jp-relay,sg-relay,direct  # Global fallback candidate chain
# set failover passive                # Passive failover mode (passive | off)
# set failover_probe_url https://www.gstatic.com/generate_204
# set reload_drain 300                # TProxy A/B slot drain timeout in seconds (0..86400)
# mac 52:54:00:84:00:11 -> hk-relay tcp=hk-relay udp=hy2-relay quic=block fallback=jp-relay,direct

# DNS & Static Record Management (STAGING)
xray-proxya gateway dns set --mode local --off
xray-proxya gateway dns set --mode intercept --servers 223.5.5.5,1.1.1.1 --listen :53
xray-proxya gateway dns set --bootstrap https://223.5.5.5/dns-query
xray-proxya gateway dns show
xray-proxya gateway dns record set nas.lan 10.0.82.50 fd00:82::50
xray-proxya gateway dns record list
xray-proxya gateway dns record del nas.lan
xray-proxya gateway dns status

# Destination-Domain Routing (STAGING)
xray-proxya gateway domain set example.com --to remote-v029
xray-proxya gateway domain set full:api.example.com direct
xray-proxya gateway domain list
xray-proxya gateway domain remove example.com
xray-proxya gateway domain clear

# Interactive CLI configuration
xray-proxya gateway set --relay remote-v029 --lan eth0
xray-proxya gateway rule set --ip 192.168.1.95 --to remote-v029
xray-proxya gateway rule set --mac 52:54:00:84:00:11 --to direct
xray-proxya gateway rule list
xray-proxya gateway enable
xray-proxya apply

# Runtime control and diagnostics (status/check support unprivileged execution)
xray-proxya gateway up
xray-proxya gateway check
xray-proxya gateway status
xray-proxya gateway status --all
xray-proxya gateway status --json
xray-proxya gateway down
```
