# E2B 的出站白名单在哪里执行

[项目首页](../../README-zh_hans.md) · [AgentNetFence 授权规则](../features/policy.md) · [OpenSandbox 对比](opensandbox.md)

**E2B 在 microVM 外执行内置出站白名单。** [E2B 的官方说明](https://e2b.dev/newsletter/2026-11-how-a-malicious-webpage-compromised-meta-muse)将执行点放在宿主。即使应用在 guest 内拥有 root 权限，宿主仍能独立决定是否向目标建立连接。选型时应确认业务能否接受 HTTPS 只检查握手中的站名，并评估策略变更后旧连接多久失效。

**评估范围**　以 2026-12-24 查阅的 [Internet access](https://docs.e2b.dev/network/internet-access) 文档和 [e2b-dev/runtime 17530141eaf0](https://github.com/e2b-dev/runtime/commit/17530141eaf09b873dd3fe0707398891fb44c063) 为准。下文分别标明产品配置与公开源码的行为。未运行 E2B 实例，也未核实托管集群的构建、开关或性能。

## 为什么文档中还有 guest 内的 root 操作

| 位置 | 具体职责 | 判断依据 |
|---|---|---|
| 可信调用方和平台 API | 通过 `Sandbox.create` 或 `updateNetwork` 为指定沙箱设置策略。管理凭据应留在 guest 外 | [出站配置](https://docs.e2b.dev/network/internet-access#updating-network-settings-on-a-running-sandbox) · [更新接口鉴权](https://docs.e2b.dev/api-reference/sandboxes/update-sandbox-network) |
| guest 内 | 应用发起连接，`envd` 提供命令和文件等服务。修改 `/etc/resolv.conf` 或 `/etc/hosts` 影响客户端如何找地址，安装 CA 影响客户端信任谁 | [组件分工](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/README.md#L41-L49) · [DNS 配置](https://docs.e2b.dev/network/internet-access#dns-when-you-filter-by-domain) |
| 宿主 Linux 与出站代理 | 编排器管理每个沙箱的网络命名空间、TAP、veth 和防火墙。宿主代理决定是否连接上游 | [节点职责](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/docs/ARCHITECTURE.md#L1836-L1837) · [网络槽位](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/docs/ARCHITECTURE.md#L810-L816) |

修改解析器会改变应用看到的地址。安装 CA 会改变客户端信任的签发者。这些动作都不会把宿主规则的管理权限交给 guest。[E2B 的 guest 防火墙说明](https://docs.e2b.dev/network/restrict-public-access#running-a-firewall-inside-the-sandbox)区分了用户自设防火墙与平台强制执行的私网、链路本地禁区。平台管理通道的回包和 Firecracker 提供的元数据服务 MMDS 各有独立边界，关闭公网出站时也要分别核对。

## 从 TAP 到目标服务

[Firecracker 的设计](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md#threat-containment)将虚拟网卡接到宿主 TAP，流量过滤交由宿主实施。以下简图省略平台专用服务及可选代理。

```mermaid
flowchart TD
    G["microVM 内 · 应用 → guest 内核 → virtio-net"]
    subgraph H["宿主 Linux"]
        T["TAP · 每个沙箱独立的网络命名空间"] --> F["nftables 入口规则"]
        F -->|普通 TCP| P["veth → 重定向到宿主 TCP 代理"]
        F -->|其他协议| N["按地址及协议规则过滤"]
        P -->|拒绝| X["关闭连接"]
        P -->|允许| C["代理新建上游连接"]
    end
    G --> T
    N -->|允许转发| U["目标服务"]
    C --> U
```

1. **宿主分配槽位。** 每台沙箱使用宿主侧独立的网络命名空间。[槽位创建](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/sandbox/network/network.go#L91-L308)和[内核规则](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/sandbox/network/firewall.go#L750-L795)展示了 TAP、veth、平台规则与非 TCP 用户地址策略。
2. **代理接收 TCP 连接。** [普通 TCP 分流](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/tcpfirewall/proxy.go#L100-L179)按端口选取检查方式。TCP 80 读取 HTTP Host，443 读取 TLS ClientHello 中的 SNI，其他端口检查地址。代理[查找沙箱并取得原目标](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/tcpfirewall/proxy.go#L271-L336)，按运行限制并发。
3. **代理决定实际拨号地址。** [授权与拨号逻辑](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/tcpfirewall/handlers.go#L52-L224)先检查允许域名，再检查允许网段。域名命中时由代理重新解析，并在上游握手前核对选中地址是否处于禁区。仅地址命中时使用原目标。两者都命中时，这条公开路径优先按域名拨号。

**验收要观察上游连接。** guest 的 `connect()` 成功可能只说明宿主代理已接受连接。放行要结合上游握手、应用响应和目标回执判断。拒绝时还应确认上游没有收到相应连接或请求。见[官方对被拒 TCP 的说明](https://docs.e2b.dev/network/internet-access#behavior-of-blocked-tcp-connections)。

## 只允许访问一个站点时，要确认哪些权限

例如只允许访问 `api.example.com`。按[产品文档](https://docs.e2b.dev/network/internet-access#domain-based-filtering)，需同时设置 `denyOut: ['0.0.0.0/0']` 和 `allowOut: ['api.example.com']`。单独关闭公网可用 `allowInternetAccess: false`。如果只想开放 **HTTPS 443**，这个域名允许项还不够，TCP 80 也会查询同一允许表。DNS 服务器还有独立例外。

| 关注点 | E2B 评估版本 | AgentNetFence 的做法与代价 |
|---|---|---|
| 默认策略与内网 | [用户规则](https://docs.e2b.dev/network/internet-access#priority-rules)默认开放公网，用户地址规则中允许优先。域名只可加入允许表。标准托管环境的私网禁区独立生效 | 有效运行的空业务白名单拒绝业务流量，平台禁区优先。允许访问的内网范围由可信宿主界定 |
| 地址与端口 | [域名过滤](https://docs.e2b.dev/network/internet-access#domain-based-filtering)支持精确名和通配符。普通接口无法用单个 IP 允许项限定仅 TCP 6379 | 按 IP 或 CIDR 加 TCP 端口授权。地址端口与域名同时命中时，[四层授权优先](../../internal/policy/policy.go)，固定到原目标。共享地址上的其他站点也可能获得访问权 |
| HTTPS | 普通路径透传 TLS，兼容端到端加密，代理无法逐次核对加密后的 Host 或 HTTP/2 `:authority` | 域名代理终止 TLS，逐请求核验站名并校验上游证书。客户端需信任代理 CA。默认使用 HTTP/1.1，可启用 [HTTP/2 逐流授权](../features/protocols.md) |
| DNS 与 UDP | 域名模式[默认放行整个 `8.8.8.8` 地址](https://docs.e2b.dev/network/internet-access#dns-when-you-filter-by-domain)，指定其他解析器也会放行整 IP。`dnsServers: []` 可取消自动例外。QUIC 和 HTTP/3 不受域名过滤保护 | 专用 DNS 只在槽位网关应答获准名称，解析不新增四层授权。业务 UDP 默认拒绝 |
| 凭据 | [按主机变换请求头](https://docs.e2b.dev/network/internet-access#per-host-request-transforms)可以在沙箱外注入凭据，变换配置本身不授予出站权限。命中变换的 HTTPS 需要终止 TLS。自建时需核对[默认代理的 CA 接口](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/tcpfirewall/proxy.go#L204-L206)和客户端信任库 | [受管 HTTPS](../features/credentials.md) 可为指定站点注入凭据并按约定过滤响应。目标服务仍须核验业务权限 |
| 容量 | 槽位可池化，代理维护两段连接。产品文档列出[每沙箱 1,500 条并发出站 TCP 的上限](https://docs.e2b.dev/network/internet-access#outbound-connection-limit) | 评估并发、握手率、描述符、DNS 时延及重载延迟，不能从配额直接推算吞吐 |

## 更新策略时，哪些连接仍可能存活

- **配置范围。** [运行中更新](https://docs.e2b.dev/network/internet-access#updating-network-settings-on-a-running-sandbox)整份替换出站配置。空对象清空允许和拒绝表，漏传 DNS 恢复默认设置，漏传变换规则清空对应规则。使用[自带 SOCKS5 出口](https://docs.e2b.dev/network/byop)时，域名目标由该代理最终解析。代理不可达时受管 TCP 连接失败，更新中省略代理会取消这条路由。UDP 不经过该代理。
- **TCP 存量流。** [编排器](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/server/sandboxes.go#L890-L933)顺序更新内核和代理配置。普通代理路径按连接读取策略，源码中未见逐条关闭已建立 TCP 的逻辑。评估时应考虑旧流继续传输的可能。[更新持久化逻辑](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/api/internal/orchestrator/update_network.go#L106-L147)包含节点已应用但存储失败并返回 500 的分支。收到错误时需要重新核对生效状态。
- **UDP 存量流。** [2026-10-26 更新记录](https://docs.e2b.dev/changelog)说明平台已修复旧 UDP 流在撤权后继续放行的问题。[内核规则](https://github.com/e2b-dev/runtime/blob/17530141eaf09b873dd3fe0707398891fb44c063/packages/orchestrator/pkg/sandbox/network/firewall.go#L750-L795)对 guest 主动发起的 UDP 逐包判定。这项修复无法说明 TCP 的断流行为。

同一次运行仅调整访问权限时，AgentNetFence [逐条复核已有连接](../architecture.md#更新与故障范围)，关闭失权或无法确认授权的连接，保留仍获准的连接。运行身份或网络入口变化时，原连接全部关闭。域名代理还会[逐请求核验](../../internal/proxy/http.go)。把这两种时机分开观察，才能判断撤权速度与业务连续性。

**建议对照测试**　在获授权的测试环境中，用两个沙箱同时保持三组连接，分别对应 A 被撤权的目标、A 仍获准的目标和 B 未变化的目标。策略更新后，分别检查原连接、后续请求和新建连接，再验证配置失败及槽位复用。测试方法与范围见 [AgentNetFence 集成测试](../development/testing.md)。
