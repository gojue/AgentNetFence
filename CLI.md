# AgentNetFence 命令行指南

AgentNetFence 是**面向 Agent 沙箱的网络防火墙与凭据保护服务**。`anf` 在可信 Linux 宿主上按运行执行出站策略。对于[受管 HTTPS 请求](docs/features/credentials.md)，它在验证上游证书后注入凭据，并检查响应是否回显本次密钥。

Go 模块为 `github.com/gojue/agentnetfence`。`anf`、`anf-policy`、`anf-ingress` 和 `anf-exit` 均使用 Cobra。运行 `anf --help` 查看命令列表，运行 `anf help serve` 或 `anf serve --help` 查看该命令的参数。

参数写在子命令后，推荐 `--config FILE`，兼容 `-config FILE` 和 `-config=FILE`。未知参数、重复配置项和多余的位置参数会导致命令失败。帮助和命令结果写入标准输出，结构化错误写入标准错误。

首个接入对象为 Firecracker，无需修改 VMM。一个 `anf` 进程可管理多个独占网络槽位，沿用各 MicroVM 的 TAP 接口。[远程模式](docs/deployment/data-plane.md#策略服务契约)支持按进程归属拉取授权并监测退出，当前用于隔离环境联调。策略语义与示例见 [策略说明](docs/features/policy.md) 和 [三台 VM 配置](examples/slots.json)。

**主机按每次运行执行四层和域名白名单的并集。** 平台禁区优先。四层授权允许任意 TCP 字节，包括命中 TCP 443 的连接。只有四层未命中的 HTTP 或 HTTPS 请求才走域名检查。可按站点限制 HTTP 方法和路径，资源和账户权限仍由目标服务核准。可单独配置[受控代发](docs/features/exits.md)。不要给有站点隔离要求的共享地址再叠加宽四层权限。

## 动态调度 v2

首次初始化和重新启动的区别、控制器审批目录、证据源、节点 bootstrap 和权限要求见 [v2 部署指南](docs/deployment/README.md)。控制器和节点各自使用专用状态目录，禁止混用不同类型的账本。

```sh
# 控制面只在首次部署时执行 init
anf-policy init --config /etc/anf-policy/server.json
anf-policy check --config /etc/anf-policy/server.json
anf-policy serve --config /etc/anf-policy/server.json

# Linux 节点通过本地 Unix socket 动态接收 VMM 身份
anf serve --remote /etc/anf/bootstrap.json --takeover \
  --state /var/lib/anf/remote/node.json --worker-socket /run/anf/worker.sock
anf status --state /var/lib/anf/remote/node.json
```

双宿主验收使用独立的 [Go 模拟调度器](e2e/lab/cluster/README.md)。它在 macOS 与 `anf-policy` 协作，通过 SSH 管理两台运行 `anf` 的 Ubuntu。已部署后从项目根目录执行 `python3 e2e/lab/cluster/accept.py --root "$ROOT"`。实验需要专用目录和真实 KVM 权限。

## 先在本地离线查看决策

在本目录使用 Go 1.26 或以上版本。以下命令不会访问示例站点、修改网络或启动服务。首次构建若没有依赖缓存，需要从获准的软件源取得 go.mod 中的依赖。

```sh
go build -trimpath -buildvcs=false -o ./anf ./cmd/anf
./anf --help
./anf decide --help
./anf check --config examples/slots.json
./anf preview --config examples/templates.json --vm vm-a --hints examples/hints.json
./anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.10:6379
./anf decide --config examples/slots.json --vm vm-b --dst 10.60.1.10:6379
./anf decide --config examples/slots.json --vm vm-a --dst 93.184.216.34:443
./anf decide --config examples/slots.json --vm vm-a --dst 93.184.216.34:443 --domain github.com --answers 93.184.216.35
./anf decide --config examples/slots.json --vm vm-a --dst 93.184.216.34:443 --domain github.com --answers 10.1.1.1
./anf rules --config examples/slots.json --vm vm-a
```

五次演算的预期结果依次为 `allow_tcp`、`deny`、`await_domain`、`allow_domain` 和 `deny`。所有 IP 均为演算输入，不表示域名的实际解析值。

| 命令 | 输出与边界 |
|---|---|
| `check` | 校验 JSON、策略和槽位字段，报告是否需要 CA。不会读密钥、探测 netns 或验证内核 |
| `preview` | 离线输出每个绑定的许可、排除项、来源和风险。可用 `--vm` 过滤输出，用 `--hints` 导入[合成观测](examples/hints.json)。不会联网解析，也不会自动填充申请。详见[模板与权限预览](docs/features/policy.md#模板与权限预览) |
| `decide` | 模拟受信上层提供域名和 DNS 应答。`--method` 和 `--path` 成对提供，使用时还须指定 `--domain`。路径不含查询或片段。所有 `await_*` 均未获放行。只供离线分析，不提供运行时授权。真实运行另加宿主本机地址禁区 |
| `rules` | 只在标准输出生成一个槽位的初装 nftables 事务。它接管业务 TCP，不携带业务白名单，不能代替用户态进程 |
| `diff --config OLD --candidate NEW` | 比较有效目标、到期例外、凭据范围和旧连接影响。可加 `--hints FILE`、`--observations FILE` |
| `trial --config OLD --candidate NEW --observations FILE` | 共享已有观测，只报告变化，不发起额外请求或使用凭据 |
| `batch --config OLD --candidate NEW --vms LIST --out FILE` | 在可信目录独占创建待复核的完整快照，禁止推迟撤权。用法见[发布前检查](docs/features/rollout.md) |
| `update --config FILE --delta FILE` | 核对基准版本与现有运行后写入完整本地快照。输出 `published` 不代表已经激活 |
| `status --state FILE` | 读取最近持久化的版本、阶段、运行及审计损失。见[生命周期和状态回读](docs/features/lifecycle.md) |
| `fetch --remote FILE` | 经双向 TLS 拉取并校验全量授权，仅输出摘要 |
| `serve` | 在 Linux 宿主监听获授权的槽位，输出 JSON 事件。本地快照默认由编排器安装网络规则，可加 `--takeover --inventory FILE` 自动接管。远程授权必须指定 `--takeover --state FILE`。两种方式均不创建 TAP 或操作 Firecracker |

## 配置契约

本节描述 `--config` 本地模式，每个文件代表一台宿主当前的完整快照。由受信编排方写入可信目录，严禁 guest 及非授权进程改写。使用 `update` 时配置须为服务用户所有的 0600 普通文件。配置上限 8 MiB，拒绝重复字段、未知字段和 null 值。

| 字段 | 含义 |
|---|---|
| `generation` | 正整数，本地重载和重启须高于持久化版本。不要删除状态文件或锁标记来绕过检查 |
| `node` | 宿主标识。调度归属、签发授权、外部模板和出口按各自约束核验所属节点 |
| `deny` | 平台明令禁止的 IP 或规范 CIDR。请提供真实管理网段、其他沙箱网段及必要禁区，不可照搬示例。内置拒绝回环、链路本地、特殊目标等。激活时额外排除宿主接口地址、当前 guest 和 DNS 网关地址 |
| `internal` | 允许内网域名解析到的服务网段，公网域名不能解析到这里。网段本身不授予任何访问权。启用环境目录后内网直连另需精确例外 |
| `ca.cert`、`ca.key` | [本机专用二级 CA](internal/issuer/issuer.go) 的单张 PEM 和对应私钥文件路径。私钥仅允许 0400 或 0600，禁止符号链接。有域名策略时启动必须提供，示例故意不含密钥 |
| `ca.trust` | 可选的[宿主签发授权文件](docs/deployment/issuer.md)。与 `node` 一起固定宿主归属、证书指纹、有效期和撤销状态 |
| `http2` | 默认关闭。启用后在域名授权的 TLS 连接上支持 [HTTP/2 与 gRPC 逐流处理](docs/features/protocols.md) |
| `resolvers` | 可选的[分区解析器与同区故障切换](docs/features/policy.md#dns-分区与故障切换) |
| `relays`、`exits` | 中转服务地址禁区及运行的[出口上限](docs/features/exits.md)。宿主直连和受托出口分别核验 |
| `environments`、`bindings[].environment` | 限定运行可用的内网、站名及按运行、地址、端口和到期时间登记的[直连例外](examples/environment.json) |
| `services`、`bindings[].credential_refs` | [业务托管服务](docs/features/credentials.md)和本次运行引用的别名。未解析的引用阻止该运行转发 |
| `limits` | 可选的[资源上限](#资源保护)，按运行、租户和节点分别控制 |
| `tenants` | 可选的本地租户目录。每项有 `name`、`rules` 和 `templates`，每份模板有 `name` 和 `rules`。[完整示例](examples/templates.json) |
| `template_source` | 与 `tenants` 互斥。按节点、路径、版本、作用域与摘要固定[本地共享模板](docs/features/policy.md#共享模板目录) |
| `bindings[].state`、`online_only` | 省略状态等同 `active`。预热、暂停或退役使用 `warm`、`paused` 或 `retired`，均不得携带授权。这些字段描述本地快照的绑定 |
| `bindings[].tenant`、`bindings[].template` | 配有目录时两项必填。省略整个目录时兼容原配置，可单独指定租户用于配额统计。同一运行不得换租户 |
| `bindings` | VM 的完整绑定数组。每项指定 `vm`、`run`、`slot`，用 `rules` 提交本次申请。省略或清空申请时无业务权限。`bindings` 本身必填，空数组关闭全部运行。VM 标识与 netns 名称各自唯一 |
| `expires_at` | 绑定可选的 RFC3339 到期时间，到期关闭该运行。省略时持续至配置被更换、运行删除或进程退出。实验以外建议强制短租约并配套续期 |
| `slot` | 已创建的命名 netns、TAP、静态 guest IPv4 和 MAC、透明监听端口。可选 `dns` 为槽内 TAP 自有网关 IPv4。开启后只为本次运行获准的域名提供 TCP/UDP 53 查询，返回核验后的一个 A 记录，TTL 为 0 |
| `rules.tcp` | 每项为 IPv4 或规范 CIDR 加非零端口，精确端口匹配，不限制应用协议。启用网关 DNS 后禁止其他 TCP 53。未启用时显式开放 TCP 53 会赋予原始字节通道 |
| `rules.api` | [按站点限制方法和路径](docs/features/policy.md#按方法和路径限制-api)。`host` 引用已有域名规则，`allow` 列出允许的请求。普通代理不需要凭据。受管服务的 `services[].api` 还会独立检查 |
| `rules.domains`、`rules.internal_domains` | 分别为公网和内网[域名规则](docs/features/policy.md#域名规则和-dns)。支持精确名和 `*.example.com` 形式。后者匹配各级子域，不含主域。内外网规则不得重叠，`decide --domain` 只接受具体站名 |

### API 调用演算

[双沙箱示例](examples/api.json)使用合成站点。以下命令不访问外网，也不需要真实密钥。

```sh
./anf preview --config examples/api.json
./anf decide --config examples/api.json --vm vm-a --dst 8.8.8.8:443 --domain catalog.example.test --answers 8.8.8.8 --method GET --path /v1/products/42
./anf decide --config examples/api.json --vm vm-a --dst 8.8.8.8:443 --domain catalog.example.test --answers 8.8.8.8 --method DELETE --path /v1/products/42
./anf decide --config examples/api.json --vm vm-b --dst 8.8.8.8:443 --domain orders.example.test --answers 8.8.8.8 --method POST --path /v1/orders
```

三个判定依次为 `allow_domain`、`deny` 和 `await_service_check`。最后一个请求仍需在线核验凭据、上游 TLS 和响应。受限站点缺少方法和路径时返回 `await_api_check`。预览输出 `api` 和 `managed`，不读取凭据文件。

使用 [SSE 示例](examples/sse.json)核对大模型接口。预览应显示 `sse-v1` 和 `POST /v1/chat/completions`，离线判定应为 `await_service_check`。实际接入还需[配置证书和凭据](docs/features/credentials.md#sse-流式响应)。

```sh
./anf preview --config examples/sse.json
./anf decide --config examples/sse.json --vm vm-a --dst 8.8.8.8:443 --domain llm.example.test --answers 8.8.8.8 --method POST --path /v1/chat/completions
```

### 代理证书

以下是域名场景的顶层配置片段。证书平台先认证二级 CA 来源和所属主机。本机校验证书、配对私钥、签发用途和有效期。部署示例启用 [`ca.trust`](docs/deployment/issuer.md#配置与核验) 核对节点指纹、期限和撤销状态。

```json
{
  "node": "node-a",
  "ca": {
    "cert": "/etc/anf/proxy/intermediate.pem",
    "key": "/etc/anf/proxy/intermediate.key",
    "trust": "/etc/anf/proxy/authorization.json"
  }
}
```

保留 guest 正常业务信任库，默认额外信任本域统一的 ANF 一级根 CA 公共证书。可选仅额外信任当前宿主二级 CA，换主时必须切换信任锚。由镜像和编排器决定[客户端信任模式](docs/deployment/issuer.md#选择客户端信任模式)，两种模式的宿主参数相同。`tls.root` 只用于管理 mTLS，`ca.trust` 是本机签发授权文件。该代理为获准站点生成短期叶证书，在内存缓存最多 256 项。上游 TLS 依赖宿主系统信任库，按原站名验签，不允许跳过验证。应用自带信任库、证书固定、双向 TLS 和跨机迁移需另验。

## 发布与回读

`serve --config` 默认在本地配置文件名后加 `.state`，也可通过 `--state FILE` 单独指定。重启本地服务须有更高版本。远程模式必须显式指定独立的 `--state FILE`，重启时保留原有状态并重新核验入口。两种状态文件均由单进程独占，父目录禁止组及其他用户写入。

```sh
./anf update --config /etc/anf/node.json --delta /etc/anf/change.json
./anf status --state /etc/anf/node.json.state
```

`update` 只修改已登记运行，支持替换申请、续租、暂停、恢复和删除。由编排方在确认发布成功后发送 SIGHUP，再核对状态和现场监听。命令参数、变更格式、隔离与回收见[运行生命周期](docs/features/lifecycle.md)。完整的离线操作序列见[分批示例](docs/features/rollout.md)。

## Linux 接入边界

**切勿把槽位规则装在宿主默认网络命名空间。** 规则默认拒绝输入、转发和输出，适用前提是每台 VM 有全新且独占的网络空间，无额外管理通道。现有共享桥、路由或重定向须先核对，不能在未知拓扑上直接叠加。

编排方先暂停业务，创建独占的命名空间和 TAP，配置网关与到 guest 的直连回程，关闭转发，排除额外网卡、桥接、NAT 和其他旁路。服务进程从宿主原始网络命名空间启动，出站连接也从宿主发起。部署前核对 [Linux TPROXY](https://docs.kernel.org/networking/tproxy.html) 与 [nftables](https://netfilter.org/projects/nftables/manpage.html) 的 netdev ingress、tproxy、socket 和 fib 能力。

| 策略来源 | 编排器安装规则与路由（默认） | AgentNetFence 安装并回读（显式启用） |
|---|---|---|
| 本地快照 | `anf serve --config /etc/anf/node.json` | `anf serve --config /etc/anf/node.json --takeover --inventory /etc/anf/inventory.json` |
| 远程授权 | 仅支持动态登记和自动接管 | `anf serve --remote /etc/anf/bootstrap.json --state /var/lib/anf/remote/node.json --takeover` |

两种来源都可以在 `serve` 命令中追加 `--audit-domain off`、`--audit-domain sha256` 或 `--audit-domain plain`。默认省略站名。隔离实验可选明文，生产环境按数据访问和保留要求选择。用 `action`、`reason_code`、`stage` 和 `policy_id` 排查阻断，见[审计字段和查询](docs/features/audit.md#从拒绝日志定位原因)。

**手动接入。** 编排器在槽位内检查、安装并回读 `anf rules` 生成的事务，使用独占表 `netdev sg_tap` 和 `inet sg_slot`。路由表 1047 需包含 `local 0.0.0.0/0 dev lo`，策略路由优先级 1047，匹配 `fwmark 0x4e47/0xffffffff lookup 1047`。普通 `serve` 不检查这些规则。服务需有进入命名空间和创建透明套接字的权限。

### 自动接管

`--takeover` 仅适用于 `serve`。本地模式接管清单中的全部槽位，远程模式按 Worker 登记逐个接管。请勿预装手动规则。先在[隔离 Linux 宿主](docs/development/testing.md#隔离宿主接管测试)验证目标环境。

1. **登记运行。** 本地自动接管使用可信编排方的[启动清单](examples/inventory.json)，顶层只含 `node` 和非空 `instances`。绑定的身份、租户、模板、环境、在线要求和槽位须与清单匹配。远程模式的[启动文件](docs/deployment/data-plane.md#宿主启动文件)不接受 `instances` 字段或 `--inventory` 参数。Worker 通过 `--worker-socket` 指定的本机套接字动态登记，默认路径为 `/run/anf/worker.sock`。
2. **核对环境。** 每个 VMM 已持有本槽 TAP，并在对应的 `/var/run/netns/<netns>` 中运行。仅允许已 UP 的 `lo` 和唯一未挂桥的 TAP。TAP 只设一个与 guest 同网段的网关 IPv4，若配置 `dns` 则必须与该网关地址相同。槽内 `net.ipv4.ip_forward` 和 TAP 的 `forwarding` 均为 0。只保留内核直连和本地路由、默认 IPv4 策略规则，nft 规则集必须为空。
3. **检查权限。** 确认服务可读取 VMM 的 `/proc` 信息，执行 `pidfd_open`、`pidfd_getfd`、`TUNGETIFF`、`TUNGETDEVNETNS`、`setns` 和 `SIOCGSKNS`，能管理槽内网络及绑定所需端口。使用固定路径 `/usr/sbin/ip` 和 `/usr/sbin/nft`。权限不足、工具缺失或回读格式不兼容均停止接管。
4. **核实就绪。** 本地自动接管先验证入口，再检查 `snapshot active` 和活动绑定数。远程节点还要上报 `applied`，平台确认调度操作为 `active` 且运行、版本、租期匹配。两种模式都要复核实际监听、允许与拒绝路径及目标回执。SIGHUP 只触发策略同步。

**故障与恢复。** 程序每 2 秒触发一次归属和入口复核，检查耗时另计。套接字、规则回读及分槽丢弃计数见[入口审计](docs/features/audit.md#自动接管的入口复核与丢包计数)。本地清单模式下，入口漂移或检查失败会停止该组服务。动态登记模式按运行监测，单运行入口失效时隔离该运行。程序不会自动修复或清空规则。安装可能只完成部分槽位，正常退出也会保留已安装的规则和路由。编排器须持续隔离，等待旧监听与连接关闭后销毁并重建全新槽位，再用最新可信清单和策略恢复。禁止在仍承载 guest 的槽位清空防护或直接重试。

**协议边界。** 透明接管覆盖 IPv4 TCP。四层放行 TCP 443 时可透传端到端 HTTP/2，同时放行该地址端口上的其他站点。域名模式处理 HTTP 80 和 HTTPS 443。默认 TLS 协商 HTTP/1.1，可启用 [HTTP/2 逐流核验](docs/features/protocols.md)。业务 UDP、QUIC、HTTP/3、IPv6 和 IP 分片由入口规则丢弃。仅网关 DNS 设有 UDP 例外。CONNECT 隧道、Upgrade 和带已声明请求尾字段的报文按协议边界拒绝。普通代理逐请求独立解析和建立上游连接，不自动跟随跳转。受控代发另有方法、URL 和逐跳核验约束。

### 精细化撤权

本地 SIGHUP 和远端拉取都使用完整快照。以更高版本提交更改后，同一运行会按原授权方式复核连接。单纯延长尚有效的有限租期可保留原连接。规则变化时，仍受其他 TCP 许可覆盖的连接继续使用，域名连接需保留原站名、信任域及合法的全部解析候选。已失权或尚无法确认归属的连接关闭，未完成的拨号和解析会被取消。

撤掉唯一的 TCP 443 许可后，已透传的连接必须关闭。新连接可重新按域名判定。给同一 IP 新增 TCP 443 许可时，原域名代理仍逐请求检查。详见[更新与故障范围](docs/architecture.md#更新与故障范围)。

运行、入口、出口或托管服务变更，删除绑定，缩短、取消或新设截止时间会关闭对应绑定的全部旧连接。共享签发材料、解析器配置或 HTTP/2 开关变更可影响全部运行。本地清单整组安装失败会停服。远程单运行安装失败只隔离对应运行，共享状态损坏或清理失败可导致停服。断开连接无法撤回已送达的写请求，代理不会自动重放。

### 监听故障与恢复

运行中遇到临时 TCP 接收或 UDP 读取错误，按 5、10、20、40、80、160 毫秒依次退避。成功接收后计数清零，撤权、租约到期或进程退出可立即打断等待。连续第七次失败或遇到永久错误时，记录 `listener_isolated`，关闭该运行的两个监听和旧连接。检查事件中的 `vm`、`run`、`transport` 和 `retries`，确认相邻运行仍在服务。

远程运行失败时先隔离、解绑并核实回收，再以新运行重新申请。以下恢复流程限本地文件模式。排除故障后，通过更高版本的完整快照恢复，必须保留最新禁区和撤权。相同运行、相同槽位重新绑定时若仍耗尽文件描述符、内存或网络缓冲，记录 `listener_unavailable` 并维持隔离。此时 `snapshot active` 的 `bindings` 只统计实际活动的槽位。初装、换主、新槽位绑定失败或共享校验失败仍会停止整组。

### 资源保护

[`limits`](internal/budget/budget.go) 对所有运行使用相同的分层参数。每次接入须同时符合三层预算。未指定租户的运行共享一个匿名租户。省略或填 0 使用各字段默认值，负数拒绝。表中容量按二进制单位展示，JSON 填字节整数。

| 字段 | `run` | `tenant` | `node` | 计量 |
|---|---:|---:|---:|---|
| `tcp` | 128 | 512 | 4096 | 每条 TCP 连接，包括空闲、待读头及透传流 |
| `dns` | 16 | 64 | 512 | 每个 UDP 查询、TCP DNS 会话或 HTTP 请求的宿主解析 |
| `tls` | 16 | 64 | 256 | guest 侧握手及 HTTPS 上游建连与握手 |
| `requests` | 32 | 128 | 1024 | 每个处理中的 HTTP 请求或 h2 流，复用连接也重新申请 |
| `buffer_bytes` | 16 MiB | 64 MiB | 512 MiB | TCP 预留 64 KiB，DNS 8 KiB，HTTP 请求 128 KiB，握手预留其字节上限，各项叠加 |
| `bytes_per_second` | 64 MiB | 256 MiB | 1024 MiB | 以固定一秒窗口合计 guest 侧读取和尝试写入的字节，包含 TLS 记录和 DNS 报文 |

`limits.handshake_bytes` 默认 131072，最大 1048576。每次握手分别限制输入。`limits.handshake_ms` 默认及最大 8000 毫秒。HTTP 读头超时 8 秒，`MaxHeaderBytes` 配置为 32 KiB。原始 TCP 命中后仍立即拨号，支持服务端先发。TCP 最长 15 分钟。全进程同时接入的 TCP 与 UDP 查询合计另有 4096 项硬上限。

- 超额不排队。新 TCP 连接关闭，UDP 查询丢弃，进入 HTTP 处理后无法取得额度时返回 503，HTTP/1 关闭连接，h2 按流处理。握手超时或超长会终止该次握手，上游握手失败可返回 502。带宽不足时停止转发该连接或丢弃该报文。均不放宽授权或切换路径。
- 观察 `tcp_limit`、`dns_limit`、`tls_limit`、`request_limit` 与 `bandwidth_limit`。超额日志按运行限频，不能作为累计拒绝次数。重载保留现有占用和窗口用量，缩容从下一次申请或计费起生效。撤权和快照回执无需申请数据面额度。
- 预留值用于约束代理并发，实际内存还包含 Go 运行时和内核缓冲。固定窗口允许边界突发。部署前应按文件描述符、CPU、日志吞吐和内存实测留出控制面余量，并保持单运行、单租户配额低于共享上限。

单机进程同时包含特权监听、代理和主机签发能力。部署方仍需独立核对进程权限、调度归属、最终出口和管理网络。请求关联、上游回执和审计丢失见[关联审计](docs/features/audit.md)。

## 配套服务

[外部 CA 体系](docs/deployment/issuer.md)管理签发与客户端信任。按[控制面搭建](docs/deployment/policy-server.md)发布首版空授权，再按[数据面搭建](docs/deployment/data-plane.md)关联实际 VMM 与入口。未启用专用出口或服务发布时，无需启动 `anf-exit` 和 `anf-ingress`。

| 可执行文件 | 作用与启用条件 |
|---|---|
| [`anf-policy`](docs/deployment/policy-server.md) | 在受信管理网络按证书和调度记录提供全量策略。初始化独立账本后才能启动 |
| [`anf-exit`](docs/features/exits.md) | 通过受限 Unix 套接字处理已核准的 HTTPS 代发，由末跳复核目标 |
| [`anf-ingress`](docs/features/inbound.md) | 独立的双向 TLS 入站发布服务。`anf serve` 默认不发布业务端口 |

## 远端授权与进程绑定

`anf fetch --remote FILE` 验证管理身份、受众、版本下限和快照结构，仅输出摘要。控制器可能记录本次发放的版本与租期。它不核验进程，也不代表节点已安装策略。远程服务在运行登记后拉取策略，按剩余租期约三分之一、最长 6 秒轮询。SIGHUP 可提前触发同步。具体的重试与失效语义见[远程策略](docs/deployment/data-plane.md#版本续租与故障)。

本地与远端两种模式互斥。本地快照以原子替换发布更高版本，SIGHUP 重载，SIGTERM 停止服务。重载无效或共享校验失败会停止本进程的所有槽位，默认拒绝规则必须独立保留。详见[运行身份](docs/deployment/runtime.md)、[启动文件与服务端响应](docs/deployment/data-plane.md#宿主启动文件)及[策略来源实现](internal/source/)。业务输出使用 stdout，运行日志由 zerolog 以 JSON 写入 stderr。

## 复核与构建

推送到 `master` 或向 PR 推送新提交时，CI 都会运行 `python3 e2e/run.py`。测试依赖和证据边界见 [集成测试](docs/development/testing.md)。下列命令用于单独复核。

```sh
go mod verify
go test -race -count=5 ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o anf-linux-amd64 ./cmd/anf
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -o anf-linux-arm64 ./cmd/anf
```

上述测试涉及内存连接、回环服务、模拟解析器和临时合成证书。双 Firecracker 实机验证另见[实验说明](e2e/lab/README.md)。源码入口分别是 [白名单判断](internal/policy/policy.go)、[槽位接管](internal/ingress/listen_linux.go)、[DNS](internal/proxy/dns.go)、[转发](internal/proxy/gateway.go)、[HTTP 和扩展接口](internal/proxy/http.go)、[运行切换](internal/node/node.go) 及 [CLI](cmd/anf/main.go)。
