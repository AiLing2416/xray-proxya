# Xray-Proxya 透明网关教程

本文说明如何使用 Xray-Proxya 的透明网关模式。当前 gateway 默认采用基于 Linux `nftables` 的 `tproxy` 透明代理模式，同时兼容 `--mode tun` 独立虚拟网卡模式。

## 目标

透明网关用于让一台 Linux 主机承担局域网出口：

- 网关机本机流量可以透明进入代理。
- 局域网内其他设备把默认网关指向这台机器后，也可以透明进入代理。
- Xray 出站流量会打 `mark 255`，避免再次进入透明拦截路径形成回环。

## 角色

典型部署包含两台或三台机器：

- 上游服务器：运行 `xray-proxya init --role server`，提供 VLESS / Shadowsocks 等入站。
- Gateway：运行 `xray-proxya init --role gateway`，负责透明代理。
- Client：局域网内测试机，把默认路由临时指向 Gateway。

## 运行原则

**不要使用单命令 `sudo xray-proxya ...` 跨用户调用**。原因是单命令 `sudo` 会导致 `SUDO_USER`、`HOME`、`PATH` 和配置目录环境不纯净，容易出现“普通用户安装，root 环境找不到二进制或读错另一份配置”的问题。

若需执行特权操作（透明网关需要管理 TUN、nftables、策略路由和 sysctl），推荐使用 **Root 模式**：
- 先通过 `sudo -i`、`su -` 切换到完整的 root 登录环境，或直接以 `root` 用户登录；
- 进入 root 环境后再执行 `xray-proxya` 命令。

本文中的命令默认在完整的 root shell 中执行。若当前为普通用户，请先进入 root 环境：

```bash
# 切换至完整 root 环境（推荐使用 sudo -i 或 su -）
sudo -i
# 或
su -
```

> [!NOTE]
> 涉及网络规则与服务变更的特权操作（如 `gateway up`、`down`、`set`、`apply`）需要 root 环境。所有只读审计类命令（如 `gateway status`、`diff`、`export`、`rule list`、`dns list`、`check`）均已支持普通非特权用户直接运行。

## 准备上游节点

在上游服务器上初始化并启动服务：

```bash
xray-proxya init --role server
xray-proxya service install
xray-proxya service start
```

导出分享链接：

```bash
xray-proxya show --all
```

优先选择经测试可用的节点，例如 Reality Vision TCP 链接。

## 初始化 Gateway

在网关机上：

```bash
xray-proxya init --role gateway
```

确认默认出口接口：

```bash
ip -4 route show default
```

输出中 `dev` 后面的接口就是 LAN/出口接口，例如：

```text
default via 10.50.0.1 dev eth0 proto static
```

这里接口是 `eth0`。

## 导入上游节点

```bash
xray-proxya relay add remote-v029 "vless://..."
xray-proxya apply
xray-proxya relay test remote-v029
```

期望看到：

```text
TCP: OK
UDP: OK
DNS: OK
```

如果 `relay test` 不通过，不要继续配置透明网关，先修复上游节点。

## 配置透明网关

Xray-Proxya 支持两种透明网关配置方式：
1. **声明式配置文件体系 (`gateway.conf`)**：推荐方式。采用类似 Crontab 的轻量行语法，统一管理接口、区域、设备别名、群组、L3 IP/CIDR 分流及端口映射，直观清晰且便于版本管理与文本备份。
2. **CLI 命令行交互配置 (`gateway set` / `gateway rule`)**：适合快速简单配置或自动化脚本，修改直接写入 Staging 暂存区。

两者底层完全互通，`gateway export -w` 可随时将当前配置导出同步为 `gateway.conf`。

### 方式一：通过 gateway.conf 声明式配置（推荐）

#### 1. 配置文件位置
- **Root 运行环境（网关推荐）**：`/root/.config/xray-proxya/gateway.conf`
- **非特权用户环境**：`~/.config/xray-proxya/gateway.conf`

#### 2. 快速上手工作流
1. **自动生成初始模板**：
   在初始化网关角色时，系统会自动在配置目录生成包含完整英文语法注释和范例的 `gateway.conf`：
   ```bash
   xray-proxya init gateway
   ```
2. **安全交互式编辑**：
   使用内置命令安全编辑配置文件。系统将优先调用环境变量 `$EDITOR` 或 `$VISUAL`（未设置时自动依次探测 `nano`、`vim`、`vi`）：
   ```bash
   xray-proxya gateway edit
   ```
   > [!TIP]
   > `gateway edit` 具备保存退出时的**实时语法 Linting 与编译校验**机制。若存在语法错误或引用了不存在的上游 Relay，退出编辑器时会自动拦截报错，并提示按 `e` 重新编辑或按 `q` 退出（保留磁盘修改），绝不会将非法配置载入运行态。
3. **导出当前配置**：
   可将现有配置或 Staging 暂存规则反向导出为格式化 `gateway.conf` 文本：
   ```bash
   # 直接输出到标准输出 (stdout)
   xray-proxya gateway export

   # 将当前活跃/暂存配置写回默认 gateway.conf 文件
   xray-proxya gateway export -w

   # 导出到指定文件路径
   xray-proxya gateway export /etc/xray-proxya/my-gateway.conf
   ```
4. **编译与生效**：
   ```bash
   xray-proxya apply
   ```
   `apply` 会自动检测并编译 `gateway.conf`，校验所有出站目标、端口映射与接口有效性，提交至 Staging，并热重载 Xray 多入站服务及 nftables 防火墙/策略路由规则。

#### 3. `AUTO-CONFIG` 托管块与手写规则共存
当通过 CLI（`gateway set` 等）或 TUI 修改网关设置时，`gateway.conf` 支持使用 `# >>> AUTO-CONFIG` 与 `# <<< AUTO-CONFIG` 界定的托管块实现程序化更新与手写配置的共存：
- **托管块内部**：存放由 CLI/TUI 管理的全局标量 `set <key> <value>` 指令（如 `state`、`mode`、`relay`、`relay_fallback`、`failover`、`dns_mode` 等；`wan` 与 `lan_interfaces` 则通过 `def zone` 维护），以及 TUI 路由编辑器管理的 `local -> ...` / `zone <name> -> ...` 行。默认值的标量键会自动省略（`local` 与 `lan` 除外）。
- **块外内容保留**：托管块之外的所有注释、`def zone`/`def device`/`def group`、客户端/域名/目的地址/端口映射/DNS/hosts 规则以及手写的 `local -> ...` / `zone ... -> ...` 均原样保留（块外手写的 `local`/`zone` 路由在 TUI 中为只读）。
- **接管与冲突拦截**：尚未引入 `AUTO-CONFIG` 块的配置文件保持原有就地更新逻辑；一旦文件包含托管块（例如首次在 TUI 中编辑网关字段时自动接管），后续 CLI/TUI 标量写入只会修改块内指令。若此时块外仍出现受管 `set <key>` 指令（会导致生效值依赖行序），`xray-proxya apply`（含 `--force` 与 `--dry-run`）会直接阻断并报错，需将该行移入托管块内或删除后重试。

---

### 方式二：通过 CLI 命令行配置

设置透明上游和 LAN 接口（默认使用主力 `tproxy` 模式；若需兼容旧版 TUN 基础设施，可加 `--mode tun`）：

```bash
xray-proxya gateway set --relay remote-v029 --lan eth0
# 或选择 TUN 兼容模式：
# xray-proxya gateway set --mode tun
xray-proxya gateway enable
xray-proxya apply
```

`apply` 会提交暂存配置；当 Gateway 设置发生变化时，它还会同步 Gateway 运行态。对于 `proxy` 状态，它会重启 Xray 并应用受管路由和防火墙规则。

---

## gateway.conf 语法规范与示例

`gateway.conf` 采用纯文本行语法，支持使用 `#` 添加单行或行尾注释。主要指令涵盖以下类别：

### 1. 区域定义 (`def zone`)
用于定义网络出口（WAN）与内网业务接口（LAN），支持绑定多网卡与关联子网：
```text
# WAN 出口接口
def zone wan eth0

# 普通 LAN 接口（支持逗号分隔多网卡，可选标注所属 subnet CIDR）
def zone lan eth1, vmbr0 subnet=192.168.1.0/24
```

### 2. 区域网络隔离 (`isolate=true`)
对于访客网络（Guest Wi-Fi）或不可信的 IoT 设备网段，可为区域指定 `isolate=true` 参数：
```text
# 定义隔离的访客区域
def zone guest vmbr1 isolate=true
```
启用 `isolate=true` 后，Xray-Proxya 将在 nftables 中自动下沉多重安全隔离机制：
- **双向跨网段与同网段防渗透**：在 forward 链中阻断隔离接口（`vmbr1`）流向其他任何 LAN 接口（`eth1`、`vmbr0`）及同接口的三层回环互转（`iifname "vmbr1" oifname "vmbr1" drop`），同时拦截主 LAN 主动向隔离区发起的新连接（`ct state new drop`）；
- **连接追踪放行**：通过 `ct state established,related accept` 放行已建立 WAN 出站连接的关联回包；
- **网关主机管理面严格白名单**：在 input 链针对隔离接口仅放行经 TProxy 劫持的流量（`meta mark 1`）、DHCP（`udp dport { 67, 68, 546, 547 }`）、DNS（`tcp/udp dport 53`，受前置 `block` 规则约束）及基础 ICMP/ICMPv6 邻居发现，随后 `iifname "vmbr1" drop` 封禁访问网关 SSH、`:19999`、Xray API 等所有管理端口；
- **基础网络服务与外网放行**：在未被 `block` 的前提下，访客设备可正常获取 DHCP/DNS 并通过 WAN 或分配的 Relay 出站访问互联网。

### 3. 设备别名与分组 (`def device` / `def group`)
通过易读别名绑定二层 MAC 地址，并支持关联所属区域与三层固定 IP：
```text
# 设备定义：def device <name> mac=<mac> [zone=<zone>] [ip=<ip>]
def device tv  mac=52:54:00:84:00:11 zone=lan ip=192.168.1.50
def device pad mac=52:54:00:84:00:12 zone=lan ip=192.168.1.51
def device nas mac=52:54:00:84:00:20 zone=lan ip=192.168.1.200

# 逻辑分组：def group <name> <device1>, <device2>...
def group streaming tv, pad
```

### 4. 规则流向指令 (Routing Rules)
通过 `<subject> -> <target>`（或 `=>`）指定流量出口。目标 `<target>` 可以为 `direct`（直连出站）、`block`（阻断流量）或已启用的上游 Relay 节点别名（如 `hk-relay`）：
```text
# 1. 网关主机本机出站流向
local -> hk-relay

# 2. 区域默认流向
zone lan -> hk-relay
zone guest -> direct

# 3. 逻辑分组流向（自动展开至组内所有成员）
group streaming -> us-relay

# 4. 指定设备别名流向（覆盖区域默认设置）
device tv -> us-relay

# 5. 指定客户端 MAC 地址规则
mac 52:54:00:84:00:11 -> hk-relay

# 6. 原生三层 IP 与 CIDR 子网规则
ip 192.168.1.95 -> hk-relay
ip 10.0.83.0/24 -> direct

# 7. 指定物理接口默认规则
interface eth1 -> jp-relay
```

### 5. 端口映射与 NAT 转发 (`forward`)
用于将 WAN 口入站端口映射至局域网内特定主机或设备别名，满足内网穿透与服务暴露需求：
```text
# 语法：forward [wan:]<wan_port> -> <target>:<target_port> [proto=tcp|udp]

# 映射到设备别名（自动解析设备绑定的 IP 地址，例如 nas -> 192.168.1.200）
forward 8443 -> nas:443 proto=tcp

# 映射到指定 IP 地址（指定 UDP 协议，例如 WireGuard 服务）
forward 51820 -> 192.168.1.100:51820 proto=udp

# 缺省 proto 选项（默认同时映射 TCP 与 UDP）
forward 8080 -> 192.168.1.50:80
```
配置端口映射后，nftables 会自动在 prerouting 链应用 DNAT 规则，并在 forward 链放行 `ct status dnat accept`。

### 6. DNS 与局域网静态解析
支持在 `gateway.conf` 中声明 DNS 接管模式（`dns_mode`）、内置 DNS 服务参数、上游解析节点与局域网静态 A/AAAA 记录：
```text
# --- 全局 DNS 参数设置 ---
# DNS 接管模式: intercept (默认，全量劫持 :53含网关本机IP) | local (放行指向网关自身的 :53 给本机 dnsmasq，仅劫持外部 :53) | off (完全关闭 :53 劫持，按普通流量处理)
set dns_mode intercept

# 监听端口（仅在 dns_mode=intercept 时允许配置；与 local/off 互斥）
set dns_listen :53

# 查询策略 (UseIP: IPv4+IPv6 双栈, 也可选 UseIPv4 / UseIPv6)
set dns_strategy UseIP

# 上游 DNS 列表 (支持标准 IP、DoH、DoT，按顺序匹配回退)
set dns_servers 223.5.5.5, 1.1.1.1, https://1.1.1.1/dns-query, tls://8.8.8.8:853

# 直连上游 DNS IP (防止 DNS 查询自身进入代理死循环)
set bypass_dns 223.5.5.5, 1.1.1.1, 8.8.8.8

# 代理前引导 DNS（单节点，仅用于直连解析代理服务器自身域名，支持纯 IP、DoH、DoT）
set bootstrap_dns https://223.5.5.5/dns-query

# --- 局域网静态解析记录 (A/AAAA) ---
dns router.lan -> 10.0.82.1
dns gateway.local -> 10.0.82.1, fd00:82::1
dns nas.lan -> 10.0.82.50, fd00:82::50

# --- 内部 hosts 映射（写入 Xray 内部 dns.hosts，支持三种写法；host 可作为 hosts 别名） ---
hosts dns.alidns.com 223.5.5.5 223.6.6.6
hosts 10.0.82.20 upstream-a.internal upstream-b.internal
hosts upstream-c.internal -> 10.0.82.21
```

**三种 DNS 接管模式 (`set dns_mode` / `xray-proxya gateway dns set --mode`)**：
- **`intercept`（默认）**：劫持局域网所有 `:53` DNS 请求（包括发往网关自身 IP 的查询）至 Xray TProxy，适合由 Xray 统一管理 DNS 与静态记录的场景。
- **`local`**：目的地址为网关自身 IP（nftables `fib daddr type local`）的 `:53` 请求**不劫持**，直接交由网关本机解析器（如 **OpenWrt `dnsmasq`**）处理；发往其他外部 IP 的 `:53` 请求仍按 `intercept` 方式劫持。**在 OpenWrt 等本机常驻 `dnsmasq` 提供局域网 DHCP/DNS 的软路由环境中推荐使用 `local` 模式**（需先关闭 `dns_listen`）。
- **`off`**：完全关闭 `:53` 劫持与相关特殊规则（不生成 `:53` TProxy / 丢弃 / 放行规则，Xray 不启动 `dns-in` 监听），`:53` 流量按客户端对应的普通策略（`direct` / `relay` / `block`）转发。

> [!NOTE]
> `local` 与 `off` 模式不可与 `set dns_listen` 同时启用；若需切换至 `local` 或 `off`，请先执行 `xray-proxya gateway dns set --mode local --off`（或在 `gateway.conf` 中移除 `dns_listen` / 设为 `off`）。

此外，在启用 DNS 劫持（`intercept` / `local`）时具备如下安全保障：
- `:53` 端口劫持位于 LAN 源网段守卫之前，确保 IPv6 链路本地地址（`fe80::`）发起的 DNS 请求也能正常截获；
- 匹配指定 Relay 规则（`mac`/`ip`/`interface -> <relay>`）的客户端，其 DNS 请求自动导向对应 Relay 的 TProxy 端口解析；
- 匹配 `direct` 规则的客户端，其 `:53` DNS 流量仍经所属区域默认 Relay（或全局默认 Relay）解析，防止本地运营商 DNS 污染；
- 匹配 `block` 规则的客户端会在 `block_guard` 阶段（早于 `:53` 劫持）被直接丢弃，既禁出站也禁 DNS 解析；
- `local -> <relay>` 绑定宿主机独立 `local_relay`，使本机通过 `lo` 的出站流量可与 `zone lan -> <relay>` 独立分流。
- 当上游 Relay 节点使用域名地址时，可配置 `set bootstrap_dns <server>`（或 CLI `--bootstrap`）指定单个前置解析器直连解析代理域名，配合 `hosts` 静态映射可避免 DNS 鸡生蛋循环。

### 7. 目的域名分流 (`domain`)
无需 FakeIP 与 GeoSite 数据库，网关支持直接按目的域名将 HTTP/TLS/QUIC 流量分流至指定 Relay、`direct` 或 `block`。启用域名规则后，Xray 会在网关入站自动开启 `routeOnly: true` 的流量嗅探（Sniffing），从而在不破坏真实 DNS 解析结果的前提下完成按域名路由。规则按声明顺序匹配：

```text
# 语法：domain <pattern> -> <target> [fallback=[random:|order:]<t1>[,<t2>...]]
# 1. 后缀匹配（匹配 example.com 及 *.example.com；domain:example.com 会归一化为裸域名）
domain example.com -> hk-relay

# 2. 精确匹配（仅匹配 api.example.com）
domain full:api.example.com -> direct

# 3. 关键词子串匹配
domain keyword:openai -> us-relay

# 4. 正则表达式匹配
domain regexp:^cdn[0-9]+\. -> direct

# 5. 阻断特定域名
domain ads.example.net -> block
```

> [!NOTE]
> 仅支持裸域名（后缀）、`domain:`、`full:`、`keyword:`、`regexp:` 五种形式；明确拒绝 `geosite:`、`ext:`、纯 IP 字面量与通配符（如 `*.example.com`）。支持附加 `fallback=...` 指定显式故障转移链（不继承全局 `set relay_fallback`），但不支持 `tcp=`/`udp=`/`quic=`。修改域名规则仅触发 Xray 配置重载，无需刷新 nftables。

对应 CLI 命令（写入 STAGING，需 `xray-proxya apply` 生效）：
```bash
xray-proxya gateway domain list
xray-proxya gateway domain set example.com --to hk-relay
xray-proxya gateway domain set full:api.example.com direct
xray-proxya gateway domain remove example.com
xray-proxya gateway domain clear
```

### 7.1 目的地址分流 (`dest`)
按目的 IP/CIDR（可选协议及端口/端口范围）对**所有 LAN 客户端以及网关本机**的流量分流。与匹配客户端*源地址*的 `ip <cidr> -> ...` 不同，`dest` 匹配的是流量要去往的地方；无需嗅探载荷，因此适用于 WireGuard/UDP 等任意协议。规则按声明顺序匹配，优先级高于按设备、区域、默认策略以及按域名嗅探的 `domain` 规则：

```text
# 语法：dest [tcp:|udp:]<ip|cidr>[:port|:lo-hi] -> <target> [fallback=[random:|order:]<t1>[,<t2>...]]
dest udp:13.192.127.108:51820 -> tky-relay      # 指定 UDP 端口走某个 Relay
dest tcp:[2406:da14::1]:443   -> tky-relay      # IPv6 带端口时需加方括号
dest udp:198.51.100.0/24:51820-51830 -> block   # 端口范围
dest 203.0.113.0/24           -> direct         # 所有协议，绕过 Relay
```

> [!NOTE]
> - 协议写在目的地址里；`dest` 规则不支持 `tcp=` / `udp=` / `quic=` 选项（需要时按协议分别写两条规则）。
> - 私网、环回、链路本地、CGNAT、组播及 IPv4 映射地址会被拒绝（网关本就不会拦截这些目的地址）；53 端口保留给 DNS 处理。
> - 不写协议时，Relay 规则只拦截 TCP 与 UDP；ICMP 等其他协议仍按客户端原有策略处理。
> - `dest` 规则在本机出站端点放行（outbound-endpoint bypass）之前判定，因此对网关本机流量同样生效。
> - `dest` 仅在网关处于代理状态时生效：tproxy 模式由 nft 标记判定，tun 模式由 Xray 路由按目的 IP 判定；网关停用或处于 forward-only 时不拦截流量，`dest` 规则同样不生效。
> - 目标 Relay 被禁用或不存在时，匹配流量会被丢弃（fail-closed），绝不会直连；代理故障的保护期间同样如此，但 `-> direct` 的规则仍保持直连。可通过 `fallback=...` 显式配置多候选故障转移链或 `,direct` 终结动作（`dest` 规则同样不继承全局 `set relay_fallback`）。
> - 增删或修改规则会触发网关运行时重载（tproxy 模式刷新 nftables，tun 模式重载 Xray 路由）。暂不支持按规则的 `from=` 作用域。

对应 CLI 命令（写入 STAGING，需 `xray-proxya apply` 生效）：
```bash
xray-proxya gateway dest list
xray-proxya gateway dest set udp:13.192.127.108:51820 --to tky-relay
xray-proxya gateway dest remove udp:13.192.127.108:51820
xray-proxya gateway dest clear
```

### 8. TCP / UDP 协议分流 (`set tcp_relay` / `udp_relay` 与 `tcp=` / `udp=`)
网关支持为默认策略及每条源规则分别指定 TCP 与 UDP 流量目标（例如 TCP 走低延迟稳定节点，UDP 走支持 FullCone/QUIC 的节点或直连）：

- **全局协议分流参数**：
  ```text
  set relay hk-relay
  set tcp_relay hk-relay
  set udp_relay hy2-relay
  ```
  - 当仅配置 `set tcp_relay` 或 `set udp_relay` 其中一项时，必须同时显式配置主目标 `set relay <target>`（或同时显式配置 `set tcp_relay` 与 `set udp_relay`）；
  - `<target>` 可为 `direct`、`block` 或已启用的上游 Relay 别名；
  - 显式声明的 `local -> ...`、`zone ... -> ...` 及客户端规则**不会**隐式继承全局 `set tcp_relay` / `set udp_relay`，仅在未匹配更具体规则时适用全局默认策略。

- **规则级协议覆盖 (`tcp=` / `udp=`)**：
  支持全部 8 种源规则（`local`、`zone`、`device`、`group`、`mac`、`interface`、`ip`、`rule`）。未指定的协议自动回退到规则主目标：
  ```text
  # 宿主机本机：TCP 走 hk-relay，UDP 直连
  local -> hk-relay udp=direct

  # 区域默认：TCP 走 hk-relay，UDP 走 hy2-relay
  zone lan -> hk-relay udp=hy2-relay

  # 组合示例：主目标阻断，显式放行特定协议
  device tv -> block tcp=hk-relay udp=direct

  # 复合条件规则覆盖
  rule mac=52:54:00:84:00:11 ip=192.168.1.50 interface=eth1 -> hk-relay tcp=hk-relay udp=hy2-relay
  ```

- **约束与运行语义**：
  - `local` 规则的有效 TCP 目标**不能**解析为 `block`（如 `local -> block`、`local -> hk-relay tcp=block` 或 `local -> block udp=hk-relay` 均会被拒绝，避免切断宿主机与 DNS 流量）；若仅需阻断本机 UDP，可写作 `local -> hk-relay udp=block` 或 `local -> block tcp=hk-relay`；
  - `domain` 目的域名规则**不支持** `tcp=` / `udp=` 选项；
  - 开启 DNS 劫持（`intercept` / `local`）时，`:53` DNS 劫持路径锚定规则的**有效 TCP 目标**（TCP 为 `block` 时丢弃 `:53`）；
  - 当某规则仅一侧为 `block`、另一侧为 `direct`（且未触发 QUIC TProxy 嗅探）时，`nftables` 在 `block_guard` 阶段按单协议丢弃（`meta l4proto tcp drop` 或 `meta l4proto udp drop`），无需额外分配 TProxy 监听口。

### 9. QUIC 策略控制 (`set quic` 与规则级 `quic=`)
针对 HTTP/3 / QUIC 流量（如需要强制回落至 TCP、直连或阻断），网关支持全局与规则级 QUIC 策略：

- **全局 QUIC 策略 (`set quic <udp|tcp|block>`)**：
  ```text
  # 默认 udp（QUIC 跟随当前策略的有效 UDP 目标）
  # tcp: 当规则处于 TCP/UDP 分流状态（TCP != UDP）时，将 QUIC 改道至有效 TCP 目标
  # block: 当规则处于 TCP/UDP 分流状态时，通过 Xray 嗅探阻断 QUIC
  set quic block
  ```
  - 全局 `set quic` 仅允许 `udp`、`tcp`、`block`（不支持 `direct` 或 Relay 别名），且仅对 TCP 与 UDP 目标不同的分流规则生效。

- **规则级 QUIC 覆盖 (`quic=`)**：
  支持全部 8 种源规则，允许值为 `udp`、`tcp`、`block`、`direct` 或已启用的 Relay 别名：
  ```text
  # 规则级可用值：udp | tcp | block | direct | <relay_alias>
  local -> direct quic=block
  zone guest -> direct quic=block
  device tv -> hk-relay udp=hy2-relay quic=udp
  mac 52:54:00:84:00:11 -> hk-relay quic=direct
  ip 192.168.1.95 -> direct quic=hk-relay
  ```
  - `quic=udp`：显式跟随该规则自身的有效 UDP 目标（可覆盖全局 `set quic tcp/block`）；
  - `quic=tcp`：当该规则为 TCP/UDP 分流时，将 QUIC 路由至其有效 TCP 目标；
  - `quic=block` / `quic=direct` / `quic=<relay>`：即使规则主目标为 `direct`（如 `zone guest -> direct quic=block`），也会自动为该策略启用 Xray `routeOnly: true` 负载嗅探，先匹配 `protocol: ["quic"]` 后再执行其余 UDP/TCP 规则；
  - **限制**：`domain` 目的域名规则**不支持** `quic=` 选项；`local -> block quic=direct` 仍因 TCP 为 `block` 而被拒绝。

### 10. 被动故障转移 (Passive Failover)
当网关处于 `proxy` 状态且 `failover` 为 `passive`（默认）时，系统为所有活跃的 Relay 路径（包括全局默认、`local`、`zone`、客户端规则、DNS 内部解析以及显式配置了 `fallback=` 的 `domain`/`dest` 规则）生成单选择器均衡器（Balancer），并由内置的**零后台探测**被动故障转移控制器按多候选链进行热切换管理：

- **全局参数与多候选回退链 DSL**：
  ```text
  # 故障转移模式：passive（默认，未配置时即启用）| off（关闭；on/auto 归一化为 passive，none/disabled 归一化为 off）
  set failover passive

  # 自定义确认与恢复探测 URL（默认 https://www.gstatic.com/generate_204；设为 off/none/"" 可恢复默认）
  set failover_probe_url https://www.gstatic.com/generate_204

  # 全局默认故障转移链：set relay_fallback [random:|order:]<target1>[,<target2>...]
  set relay hk-relay
  set relay_fallback order:jp-relay,sg-relay,direct

  # 规则级显式回退链（支持全部 8 种源规则以及 domain / dest 规则；省略策略前缀时默认为 random）
  local -> hk-relay fallback=jp-relay,sg-relay
  zone lan -> hk-relay udp=hy2-relay fallback=order:jp-relay,direct
  mac 52:54:00:84:00:11 -> us-relay fallback=hk-relay,block
  domain full:api.example.com -> hk-relay fallback=order:jp-relay,direct
  dest udp:13.192.127.108:51820 -> tky-relay fallback=hk-relay,sg-relay
  ```
  - **策略与终结动作**：`order:` 按声明顺序依次尝试候选节点；`random:`（省略策略前缀时的默认值）在严格有序前缀之后对剩余候选池随机洗牌尝试。列表末尾可附加单个终结动作 `block` 或 `direct`（不能出现在列表中间）；省略终结动作时默认 **Fail-Closed 为 `block`**。单值 `fallback=block` 或 `fallback=direct` 同样合法，重复的 Relay 别名会按首次出现顺序自动去重。
  - **回退链解析顺序**：
    - **源规则（`local` / `zone` / `device` / `group` / `mac` / `interface` / `ip` / `rule`）**：`协议覆盖 (tcp=/udp=/quic=)` → `规则主目标` → 若规则设置了显式 `fallback=`，则直接追加其候选链与终结动作并**阻断向上继承**；否则执行**层级向上隐式继承**：`所属 zone/interface 默认目标`（仅绑定了接口的 MAC/IP 客户端规则适用）→ `全局 set relay` → `全局 set relay_fallback` → `block`。其中在任意一层遇到 `direct` 或 `block` 时，回退链立即在此截断并以此作为终结动作。由协议覆盖、主目标及隐式上游层级继承得到的引导节点组成**严格有序前缀**，之后再按 `order`/`random` 策略消费 `fallback` 池。
    - **`domain` 与 `dest` 规则**：**不参与**层级向上隐式继承。未写 `fallback=` 时仅使用自身目标并以 `block` 终结（Fail-Closed）；显式设置 `fallback=` 后按 `主目标 -> fallback 候选 -> 终结动作` 执行。

- **工作原理与状态机**：
  1. **正常态 (`active`) — 零后台探测**：不配置 Xray `observatory` / `fallbackTag`，也不启动任何定时探测或后台轮询；仅在内存中旁路解析 Xray 运行日志中的真实隧道/拨号/握手错误（自动屏蔽普通访问日志、DNS NXDOMAIN、客户端主动取消及远端 HTTP 4xx/5xx 响应，并抑制冗余 `[Info]` 日志输出至标准输出/syslog）。
  2. **确认态 (`confirming`) — 15s 内 3 次失败触发确认**：当受监控均衡器当前正在使用的出站在 **15 秒滑动窗口内累计 3 次**隧道/拨号/握手失败时，立即触发 **1 次**针对 `failover_probe_url` 的主动确认探测（超时 **5 秒**）。若确认探测成功（防误判），立即回到原状态（`active` 或 `fallback`）。
  3. **回退态 (`fallback`) — 候选链与 `RoutingService` 热切换**：确认探测失败后，控制器根据解析好的回退链初始化本轮候选队列（先按顺序排入有序前缀，再按 `order` 或 `random` 策略排入候选池），经过 **`1s–5s` 随机切换抖动（Jitter）** 后通过 Xray 本地 gRPC `RoutingService`（`OverrideBalancerTarget`）将受影响均衡器热切换至下一个可用候选节点，**全程不重启 Xray 进程**，也不中断其他正常连接。若当前候选节点后续再次在 15s 内失败 3 次且确认探测失败，控制器会沿队列继续顺延切换至下一候选节点。
  4. **指数退避与有流量门控恢复**：处于 `fallback` 状态时，按 **`1 分钟 → 2 分钟 → 5 分钟 → 10 分钟`**（附带 **±15%** 随机抖动）的指数退避周期安排针对主目标的恢复探测；每次到期前先查询 Xray `StatsService` 累计流量，若网关处于完全空闲状态则跳过探测并按当前退避周期重新调度。一旦在活跃流量下主目标恢复探测成功，立即通过 gRPC `ClearOverride` 切回主出站、重置候选队列与退避计数，并停止恢复定时器回到 `active`。
  5. **耗尽冷却态 (`cooldown`) — 1 小时冷却**：当主目标与候选队列中的所有 Relay 均失败耗尽后，控制器经 **`1s–5s` 随机抖动**将均衡器切换至终结目标（`blocked` 或 `direct`），并进入 **`1 小时`（±10% 抖动）** 的 `cooldown` 冷却期。冷却期间暂停恢复探测；冷却计时到期后，控制器自动调用 `ClearOverride` 将均衡器重置回主出站并恢复为 `active` 状态（若清除失败则按首个退避间隔 `1m` 重试）。

- **状态查看（以规则为中心的视图）**：
  运行 `xray-proxya gateway status` 时，输出采用**以规则为中心**的汇总视图：
  - **`Gateway Overview`**：展示 `Runtime`（状态/模式、`nftables`、`IPv4 forward` 以及适用时的 `TUN`）、`Topology`（WAN/NAT、Local、LAN 与隔离接口）、`DNS`、`Failover`（运行模式与异常汇总，如 `passive │ ● all healthy` 或 `passive │ ▲ 1 confirming, 1 fallback, 2 cooldown`）、`Staging`（存在未提交变更时显示）与 `Health` 检查结果。
  - **`Routing Rules`** 与 **`Domain & Dest Rules`**：逐条列出 `default`、`local`、`zone`、客户端规则以及 `domain`/`dest` 规则的 `Configured` 配置目标、`Effective` 当前实时生效目标（例如故障切换时显示 `→ jp-relay (udp)` 或 `→ block`）以及实时状态（`active`、`confirming`、`fallback (<已持续>)`、`cooldown (<剩余>)`、`direct`、`block`、`inactive`）。
  - 规则总数超过 15 条时默认折叠多余的健康规则（始终保留异常规则），可加 **`--all`** 展开全部；如需查看每个底层均衡器的完整运行时快照，可运行 `xray-proxya gateway status --json`。

### 11. TProxy 平滑热重载 (`reload_drain`)
在默认 `tproxy` 模式下，普通 `apply` 会重启 Xray 并短暂中断既有长连接。启用 `reload_drain` 后，`xray-proxya run` 进程内托管的双槽位（A/B Slot）监督器可实现**零断流热切换**：

- **配置方式**：
  ```text
  # 设置旧 Xray 实例连接排空的最大等待秒数（整数 0..86400；0 表示关闭，使用常规重启）
  set reload_drain 300
  ```
  > [!NOTE]
  > `reload_drain` 仅接受纯整数秒数（如 `300`），不接受 `300s` 等时间后缀。

- **A/B 槽位切换流程**：
  1. 执行 `xray-proxya apply` 时，若当前与目标均为 `gateway` 角色且处于已启用的 `tproxy` 运行态，系统通过根目录配置下的控制套接字（`reload.sock`）向 `xray-proxya run` 发起平滑移交请求（同一时刻最多保留 **1 个活跃实例 + 1 个排空实例**）。
  2. 监督器自动分配无冲突的备选连续 TProxy 端口段（优先复用基础端口或偏移 `+64/+128/+256/-64/-128` 槽位），先通过 Xray gRPC `RemoveInbound` 释放旧实例上会冲突的非 TProxy 入站（保留旧 `tproxy-in*` 监听），随后启动新槽位 Xray 并校验端口就绪。
  3. 晋升新 Xray 为活跃槽位（接管故障转移监控），`apply` 原子更新 `nftables`：在 `input` 链同时保护新旧两套 TProxy 端口，在 `prerouting` 链通过 `socket transparent 1 meta mark set 1 accept` 让既有 TCP 连接继续由旧 Xray 处理（位于 `jump block_guard` 之后，确保新加入 `block` 的设备立即被切断），同时将所有新连接导向新槽位端口。
  4. 监督器每 **20 秒**巡检 `/proc/<pid>/fd` 与 `/proc/<pid>/net/tcp{,6}`，一旦旧实例活跃 TCP 连接归零或达到 `reload_drain` 超时上限，立即回收旧实例及临时槽位配置。

- **强制硬重启 (`apply --hard`)**：
  若需跳过 `reload_drain` 平滑移交（或在平滑移交失败后强制恢复），可执行：
  ```bash
  xray-proxya apply --hard
  ```

---

## 原生三层 IP/CIDR 规则下沉

### 1. 为什么需要原生 L3 规则？
在经典二层局域网中，网关主要依赖终端的 MAC 地址识别设备。但在以下实际组网拓扑中，二层 MAC 会因转发节点的解封装而丢失：
- **下挂三层交换机或 VLAN 汇聚网关**：终端经由三层路由到达网关时，以太网帧头的源 MAC 会被三层交换机替换为自身接口 MAC；
- **下挂路由/NAT 模式无线 AP 或中继器**：部分商用 AP 或家庭路由器将无线客户端统一做 SNAT 或二层代理，使得网关看到的 MAC 全部同质化；
- **容器与虚拟化网桥网络**：虚拟网络设备在跨 host 转发时通常剥离或重写原始 MAC。

此时，基于 MAC 的分流规则无法准确识别具体设备或网段。Xray-Proxya 引入**原生三层 IP 与 CIDR 规则下沉**，直接在内核 IP 层执行源地址与子网匹配。

### 2. 配置与使用方式
既可以在 `gateway.conf` 中声明，也可以通过 CLI 命令行即时操作：

- **在 `gateway.conf` 中使用 `ip` 指令**：
  ```text
  # 单个终端 IP 走香港节点
  ip 192.168.1.95 -> hk-relay

  # 整个子网段直连
  ip 10.0.83.0/24 -> direct

  # IPv6 地址或网段同样支持
  ip fd00:82::/64 -> hk-relay
  ```

- **通过 CLI 命令 `gateway rule set --ip` 操作**：
  ```bash
  # 为指定 IP 设定出口 Relay
  xray-proxya gateway rule set --ip 192.168.1.95 --to hk-relay

  # 为整段子网设定直连，并限定来自 eth1 物理网卡
  xray-proxya gateway rule set --ip 10.0.83.0/24 --iface eth1 --to direct

  # 阻断特定恶意 IP 或未授权网段
  xray-proxya gateway rule set --ip 192.168.1.199 --to block
  ```

- **查看规则列表**：
  ```bash
  xray-proxya gateway rule list
  ```

- **底层执行机制**：
  系统在 nftables 中动态生成针对 `ip saddr` 或 `ip6 saddr` 的匹配规则，高效利用内核哈希树结构完成 CIDR 前缀匹配，性能开销极低。

## 拦截模式说明 (Mode)

- `tproxy`（默认）：主力拦截模式。基于 Linux `nftables`（`table inet xray_proxya`）原子规则替换与策略路由 `table 100 dev lo` 进行透明重定向，性能优异且支持完整的 7 级精度客户端分流规则、多 Relay 分发、`local_relay` 与多区域默认出口。
- `tun`（独立虚拟网卡兼容模式）：仅启用 `proxya-tun` 虚拟网卡（IP `172.16.255.1/30`、`fd00:eea:ff::1/126`），不配置 `table 100` 策略路由与 `nftables` 客户端分流规则，适用于由外部基础设施自行接管虚拟网卡路由的兼容场景。

## 状态语义

透明 Gateway 只支持 root 运行。持久配置描述期望状态；`gateway up` 和 `gateway down` 只控制当前运行态，不会改变该期望配置。

- `proxy`：在默认 `tproxy` 模式下原子下发 `table inet xray_proxya`，由本机代理（需配置有效本地 Relay）与/或 LAN 网关通过 TProxy 监听口透明代理流量。当 Xray 启动或自检失败且 `fail_open=false`（默认）时，系统启用/保留 **Fail-Closed 保护表** 丢弃受代理保护的公网出站流量以防泄露真实 IP（同时保留 SSH 管理端口、`block` 与 `isolate` 防护）；仅在显式配置 `set fail_open true` 时才会降级为放行直连。
- `disabled`：Xray 不启用网关入站，Xray-Proxya 清理所有受管网关规则。
- `forward-only`：Xray 不启用 TProxy/TUN 网关入站，仅开启内核转发并下发受管 LAN→WAN NAT 伪装（除非配置 `set nat false`）、`block` 规则与 `isolate=true` 隔离规则。
- 关闭 LAN 网关：Xray-Proxya 不再转发或透明代理 LAN 客户端流量。默认路由仍指向本机的 LAN 客户端可能断网；这是预期行为。

应用 gateway 运行态规则：

```bash
xray-proxya gateway up
xray-proxya gateway check
```

`gateway up` 会执行（默认 `tproxy` 模式）：

- 在不提前清空已有防火墙规则的前提下重启 Xray 服务（消除空白窗）
- 开启 IPv4/IPv6 转发并关闭相关接口的 `rp_filter` / `send_redirects`
- 配置策略路由：`fwmark 1 -> table 100 (local dev lo)`
- 通过 `nft -f` 原子替换 `table inet xray_proxya`，统一部署 `block_guard`、DNS 劫持、客户端分流、端口映射（含 `ct status dnat return` 与协议族显式 DNAT）与 NAT 伪装
- 自动旁路 LAN 全子网、私有网段（RFC1918/ULA）、上游代理节点端点及 SSH 监听端口（22、`SSH_CONNECTION` 与 `/etc/ssh/sshd_config` / `sshd_config.d/*.conf`）

## 检查状态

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

正常情况下（`tproxy` 模式）应看到：

- `ip rule` 中包含 `fwmark 0x1 lookup 100`、`fwmark 0xff lookup main` 及 LAN 子网 `pref 10010+`
- table `100` 包含 `local default dev lo`
- nft table `inet xray_proxya` 存在（默认不创建 `proxya-tun`，仅 `mode = tun` 时创建虚拟网卡）

## 测试网关机本机透明代理

在 Gateway 上执行：

```bash
curl -4 http://api.ipify.org
curl -4 https://api.ipify.org
```

返回值应为上游服务器出口 IP。

如果 DNS 失败，先检查本机 DNS 服务：

```bash
systemctl is-active systemd-resolved
cat /etc/resolv.conf
```

当前版本的 `gateway up` 不会停止 `systemd-resolved`。如果系统之前被旧版本停止过，可以恢复：

```bash
systemctl start systemd-resolved
```

也可以绕过 DNS 做连通性测试：

```bash
curl -4 --resolve api.ipify.org:80:104.26.12.205 http://api.ipify.org
```

## 测试邻居设备指定 Gateway

在 Client 上临时把默认网关改为 Gateway：

```bash
ip route replace default via <gateway-lan-ip> dev <client-lan-iface>
```

例如：

```bash
ip route replace default via 10.50.0.103 dev eth0
```

测试：

```bash
curl -4 http://api.ipify.org
curl -4 https://api.ipify.org
```

返回值应为上游服务器出口 IP。

测试完成后恢复默认路由：

```bash
ip route replace default via <original-router-ip> dev <client-lan-iface>
```

例如：

```bash
ip route replace default via 10.50.0.1 dev eth0
```

## 关闭透明网关运行态

```bash
xray-proxya gateway down
xray-proxya gateway check
```

`gateway down` 会先清理 Xray-Proxya 管理的 nftables、policy routing 和 table 100，然后重启单一 Xray 核心为不带网关 TProxy/TUN 入站模式。服务会继续运行以支持非 Gateway 功能；持久的 `proxy` 配置保持不变，运行 `gateway up` 可再次启用它。

如果要在配置层禁用 gateway：

```bash
xray-proxya gateway disable
xray-proxya apply
xray-proxya gateway down
```

## 按客户端规则、NAT 与隔离说明

- **规则优先级按 7 级特异性严格排序**：内核规则匹配遵循特异性从高到低原则：
  1. `接口 + MAC + IP` (`interface + mac + ip`)
  2. `接口 + MAC` (`interface + mac`)
  3. `接口 + IP` (`interface + ip`)
  4. `MAC + IP` (`mac + ip`)
  5. `独立 MAC` (`mac only`)
  6. `独立 IP / CIDR`（长前缀优先：`/32` 或 `/128` > `/28` > `/24`）
  7. `独立接口` (`interface only`)
  同精度下 `block` 优先。所有规则（含 `block_guard` 放行例外）同时保护 IPv4 与 IPv6，避免单协议族取反导致 IPv6 漏出。
- **管理员 SSH 防锁死保护 (Lockout Protection)**：
  当通过 `gateway rule set` 尝试添加包含 `block` 目标的规则时，系统会自动探测当前活跃的 SSH 管理会话（分析 `SSH_CONNECTION`、`SSH_CLIENT`、当前管理网卡接口、客户端 IP 及 MAC）。若检测到该规则可能切断当前连接导致无法管理，系统会立即拦截并弹出红色高危警示，提示锁死风险，要求管理员显式确认 `[N/y]`；若在自动化运维脚本中确认需要操作，可传入 `--force` 强制应用。
- **访客区域隔离 (`isolate=true`)**：被标记为 isolated 的区域在 forward 链双向阻断跨区域及同接口三层互转，并在 input 链采用严格白名单（仅放行 TProxy 标记流量、DHCP、DNS 与基础 ICMP/ND）后丢弃其余所有管理端口访问。
- **规则目标必须有效**：规则指向的 relay 被删除或禁用时，`apply` 会拒绝；运行时遗留的失效规则会被丢弃（fail-closed），不会回退到默认 relay。
- **接口名规范**：仅允许 1-15 个字符的字母、数字、`.`、`-`、`_`。
- **端口冲突**：`apply` 会检查 TProxy 端口（基础端口与每个额外 relay 端口，含 `local_relay` 与 `zone -> relay`）是否与 API、测试、DNS 监听、预设、relay 内部端口冲突。
- **WAN 与 NAT**：WAN 接口在 `apply` 时解析一次；未配置 `--wan` 且检测不到默认路由时会打印警告并跳过受管 NAT。受管 NAT 的 masquerade 使用 `inet` 表，同时作用于 IPv4 与 IPv6（即 NAT66）。不同普通 LAN 之间默认不做隔离（forward 策略为 accept），除非接口被标记为 `isolate=true`。保护 WAN 侧入站由用户自行负责。
- **IPv6**：接口上的全部 IPv4 与非链路本地 IPv6 前缀（如 ULA 与 GUA）都会纳入多子网源地址守卫与旁路；若启用代理的 LAN 接口没有全局/ULA IPv6 地址，将丢弃该接口上的非链路本地 IPv6 转发以防止直连泄漏。

## 常见问题

### 1. 如何确认 TProxy 运行态是否正常工作？

在默认的 TProxy 模式下，系统不创建 `proxya-tun` 网卡，流量直接由内核 nftables mangle 表透明分流：

```bash
# 1. 检查 nftables 规则是否载入
nft list table inet xray_proxya

# 2. 检查策略路由规则与 table 100
ip rule show
ip route show table 100

# 3. 检查 Xray TProxy 端口是否处于监听状态
ss -tulpn | grep 53905

# 4. 查看网关健康诊断
xray-proxya gateway check
```

### 2. 使用 TUN 兼容模式时提示 `proxya-tun` 异常

若在 `gateway.conf` 中配置了 `set mode tun`：
- 确认 Xray 服务正常启动且加载了 TUN 配置：`xray-proxya logs`
- 若提示设备或 IP 丢失，重新执行：`xray-proxya gateway up`

### 3. 上游可用，但透明代理客户端请求超时

检查：
```bash
# 检查网关机器针对上游的连通性
xray-proxya relay test <upstream-relay>

# 观察是否有针对本地 SSH 或私有网段的误拦截
xray-proxya gateway status
xray-proxya logs --lines 50
```

### 4. SSH 连接会不会被透明代理影响

`gateway up` 会自动探测当前活跃的 SSH 管理端口与连接会话，并在 nftables prerouting/output 链中对 SSH 端口及局域网段进行显式豁免；添加危险规则时系统具备交互式防锁死拦截。

## 命令速查

```bash
# 上游节点管理
xray-proxya relay add remote-v029 "vless://..."
xray-proxya relay test remote-v029

# 声明式网关配置（推荐）
xray-proxya init gateway              # 初始化并生成带有注释的 gateway.conf 模板
xray-proxya gateway edit              # 安全交互式编辑 gateway.conf（保存时实时 Lint 校验）
xray-proxya gateway export            # 导出声明式配置至控制台 (stdout)
xray-proxya gateway export -w         # 将当前活跃/暂存配置写回 gateway.conf 文件
xray-proxya apply                     # 自动编译 gateway.conf 并热重载运行态
xray-proxya apply --hard              # 跳过 reload_drain 平滑移交，强制常规重启

# gateway.conf 高级指令示例（协议分流 / QUIC / 多级故障转移 / 平滑热重载）
# set tcp_relay hk-relay              # 全局默认 TCP 节点
# set udp_relay hy2-relay             # 全局默认 UDP 节点
# set quic block                      # 全局分流 QUIC 策略 (udp | tcp | block)
# set relay_fallback order:jp-relay,sg-relay,direct  # 全局故障转移候选链
# set failover passive                # 被动故障转移模式 (passive | off)
# set failover_probe_url https://www.gstatic.com/generate_204
# set reload_drain 300                # TProxy A/B 槽位平滑排空秒数 (0..86400)
# mac 52:54:00:84:00:11 -> hk-relay tcp=hk-relay udp=hy2-relay quic=block fallback=jp-relay,direct

# DNS & 静态解析管理 (STAGING)
xray-proxya gateway dns set --mode local --off
xray-proxya gateway dns set --mode intercept --servers 223.5.5.5,1.1.1.1 --listen :53
xray-proxya gateway dns set --bootstrap https://223.5.5.5/dns-query
xray-proxya gateway dns show
xray-proxya gateway dns record set nas.lan 10.0.82.50 fd00:82::50
xray-proxya gateway dns record list
xray-proxya gateway dns record del nas.lan
xray-proxya gateway dns status

# 目的域名分流管理 (STAGING)
xray-proxya gateway domain set example.com --to remote-v029
xray-proxya gateway domain set full:api.example.com direct
xray-proxya gateway domain list
xray-proxya gateway domain remove example.com
xray-proxya gateway domain clear

# CLI 命令行交互配置
xray-proxya gateway set --relay remote-v029 --lan eth0
xray-proxya gateway rule set --ip 192.168.1.95 --to remote-v029
xray-proxya gateway rule set --mac 52:54:00:84:00:11 --to direct
xray-proxya gateway rule list
xray-proxya gateway enable
xray-proxya apply

# 运行态控制与诊断 (status/check 支持非特权执行)
xray-proxya gateway up
xray-proxya gateway check
xray-proxya gateway status
xray-proxya gateway status --all
xray-proxya gateway status --json
xray-proxya gateway down
```
