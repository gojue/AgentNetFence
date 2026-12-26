# OpenSandbox 的网络与凭据管控

[项目首页](../../README-zh_hans.md) · [AgentNetFence 授权规则](../features/policy.md) · [E2B 对比](e2b.md)

**Fast Sandbox 在 Firecracker 虚拟机外执行网络策略。** 同一 Fastlet Pod 内的 VM 可以共享出口服务，每个 VM 仍有独立的策略和凭据版本。选型前要分别确认需求是否涉及目标地址与端口、每次 HTTP 请求的站名以及凭据的使用范围。三者的执行位置和撤销时机各不相同。

**评估范围**　2026-12-24，依据 OpenSandbox [`ed8ad962402c`](https://github.com/opensandbox-group/OpenSandbox/tree/ed8ad962402ccd741ca5f2050742c902ccaba7cf)、[构建清单](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/manifests/third-party/fast-sandbox.commit#L12-L13)指定的 Fastlet 网络驱动 [`02da5c9800db`](https://github.com/opensandbox-group/fast-sandbox/blob/02da5c9800db0bf9e6d13b3c99d8ca4a908eb3eb/internal/fastlet/network/guest_vm_linux_driver.go#L26-L65) 和相应公开文档。本文讨论这些版本的代码路径和配置语义，未验证真实集群流量、跨 VM 隔离、故障恢复或性能。

## 容器与 Firecracker 的执行边界

| 场景 | 规则在哪里执行 | 适用边界 |
|---|---|---|
| Docker bridge 或按需 Kubernetes 容器 | 业务容器与 egress sidecar 共享网络命名空间，sidecar 持有 `NET_ADMIN`，业务容器去掉该能力 | 依赖容器权限隔离。普通按需创建通常须带 `networkPolicy` 才会附加 sidecar。预热容器池需在模板中预置 |
| Fast Sandbox · Firecracker | 每个 VM 有独立 TAP 和槽位网络命名空间。同一 Fastlet Pod 的多个 VM 共享 guest 外的 egress 进程，按槽位源 IP 分配各自的策略和凭据状态 | guest root 无权直接改 Pod 规则。共享组件使得入口归属、旧槽复用和共用进程的故障范围更加重要 |
| Ingress Gateway | 由集群入口代理接入外部请求，按租户、沙箱和端口寻找当前后端 | 解决谁能访问沙箱服务，出站另由 egress 约束 |

依据见 [OpenSandbox 出站架构](https://open-sandbox.ai/architecture/network/egress)、[Fast Sandbox 网络](https://open-sandbox.ai/architecture/fast-sandbox/networking)、[Docker 加入网络空间](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/services/docker/docker_service.py#L1049-L1068)和 [Kubernetes 权限配置](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/services/k8s/egress_helper.py#L149-L164)。

```mermaid
flowchart TD
    ext["外部客户端"] --> gw["集群 Ingress Gateway"]
    gw -.->|按需查询后端| fp["FastPath 路由查询"]
    gw -->|转发业务请求| backend["Fastlet 代理 · 可经中心代理"]
    backend --> vm["目标 Firecracker guest · 指定服务端口"]
    subgraph host["guest 外 · 宿主 Linux 网络"]
        slot["独立槽位 netns · TAP → SNAT 为槽位 IP → veth"]
        subgraph pod["Fastlet Pod · 多个 VM 共享"]
            selectIP["按槽位源 IP 选择沙箱策略"]
            dns["网关 DNS → 判断域名"]
            rule["nftables · 静态地址、TCP 端口和动态 IP 集合"]
            normal["FORWARD · 转发检查"]
            intercepted["DNAT → INPUT · 按原目标检查"]
            mitm["共享 mitmdump · 透传或终止 TLS"]
            selectIP -->|DNS 查询| dns
            dns -->|写入有期限的地址许可| rule
            selectIP -->|业务连接| rule
            rule --> normal
            rule --> intercepted --> mitm
        end
        slot --> selectIP
    end
    vm --> slot
    normal -->|允许| dst["目标服务"]
    mitm -->|允许| dst
```

图示为启用透明代理的典型路径，省略回包、管理服务与拒绝分支。实际转发路径先在 PREROUTING 标记，FORWARD 拒绝未获准的新流。被重定向到本地代理的流量经过 INPUT，用 conntrack 保存的原目的地址和端口判定。只审查 FORWARD 会遗漏这一段。[Fastlet 槽位和地址转换](https://github.com/opensandbox-group/fast-sandbox/blob/02da5c9800db0bf9e6d13b3c99d8ca4a908eb3eb/internal/fastlet/network/guest_vm_linux_driver.go#L26-L65) · [同网段隔离](https://github.com/opensandbox-group/fast-sandbox/blob/02da5c9800db0bf9e6d13b3c99d8ca4a908eb3eb/internal/fastlet/network/guest_vm_linux_driver.go#L118-L145) · [Pod 规则](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L1051-L1139) · [代理重定向](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/iptables/gateway_mitm.go#L15-L49)

**共享的范围。** 同一个 Fastlet Pod 内只有一套 egress 进程、nftables 主表和 DNS 监听器，可选共享 MITM。主表按槽位转换后的源地址查 `vmap`，跳转至对应沙箱的规则链。每个沙箱有自己的静态规则、动态地址租约和凭据版本。同一个目标可以对 A 放行、对 B 拒绝。多个沙箱仍会共同承担进程故障、容量耗尽和整表重建的影响。[槽位分派](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L1051-L1095) · [共享 DNS](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/fastsandbox/run.go#L212-L260)

**重定向位置。** 普通容器的 sidecar 在工作负载共享的网络命名空间中安装 [OUTPUT 规则](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/iptables/redirect.go#L80-L108)。Firecracker 路径的 [DNS 重定向](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/iptables/gateway_dns.go#L72-L88)和 [MITM 重定向](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/iptables/gateway_mitm.go#L15-L49)都在 guest 外、Fastlet Pod 的 PREROUTING。前者只接管发往已登记网关的 TCP/UDP 53，后者按配置处理选定的 TCP 端口。guest 中的解析器配置和 CA 信任决定客户端兼容性。

**为什么要校验入口身份。** 槽位 SNAT 让同一模板的多台 VM 可以共用 guest 地址。共享 egress 依据源 IP 分派，[源码说明](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L15-L19)要求源地址可信。[注册表](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/fastsandbox/subject/registry.go#L233-L248)与[激活流程](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/fastsandbox/actions.go#L488-L548)另行校验运行归属和代次。在 guest 拥有 root 的前提下，应由可信入口绑定 TAP、允许的源地址、槽位和运行代次，并验证生命周期交替时不会错用策略。网络拓扑本身无法证明所有输入下的跨 VM 隔离。

## 启动时拒绝，激活后默认允许还是拒绝

判断默认行为要沿创建请求追到最终生效的规则。尤其要区分省略 `networkPolicy`、传入空策略对象和启动阶段临时阻断这三种情况。

| 检查点 | 本版本行为 |
|---|---|
| 普通 sidecar | [服务端默认模式](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/config.py#L1371-L1397)为 `dns`，只控制 DNS 查询。需显式采用 `dns+nft` 才有通用数据包控制。独立的 `forward` 模式把 TCP 交给外部 CONNECT 网关，[不支持 Fast Sandbox](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/forward/forward_mode.go#L55-L81) |
| Fast Sandbox 创建 | [服务端创建映射](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/services/fast_sandbox/create_mapping.py#L224-L239)始终注册 egress。没有传 `networkPolicy` 时，明确写入 [`defaultAction: allow`](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/services/fast_sandbox/create_mapping.py#L43-L48)，平台规则仍然有效 |
| Fast Sandbox 传了策略、遗漏 `defaultAction` | [规范化函数](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/services/fast_sandbox/network_policy.py#L15-L33)将未指定的动作[补成拒绝](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/services/validators.py#L491-L502)。例如传入空策略对象与完全省略策略字段有不同结果 |
| 组件解析空对象 | [Go 解析器](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/policy/policy.go#L90-L105)读取空值或 `{}` 时生成拒绝策略。这个函数的默认值不能代表上层创建请求漏传字段的结果 |
| 激活和恢复 | 先注册为拒绝态，待本次运行的策略和所需代理状态获确认后激活。激活后的可达范围取决于实际下发的配置。平台策略文件在[示例池](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/manifests/pool/firecracker-egress-pool.yaml#L124-L139)中允许缺省 |

建议由可信创建服务强制显式下发默认拒绝策略。把平台禁区和总体 TCP 端口范围独立管理，检查实际挂载、版本和生效回执。平台提供 `deny.always`、`allow.always` 和 `reachable.ports.cap`。域名按合并后的顺序取首个匹配，IP 与端口拒绝规则在内核中先于允许规则处理，不能套用一条统一的冲突规则。[平台配置说明](https://open-sandbox.ai/guides/network-security) · [规则合并](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/policy/always_rules.go#L260-L274) · [域名索引](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/policy/domain_index.go#L25-L98) · [端口处理](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/policy/policy.go#L518-L555)

## DNS、地址与 TCP 端口如何配合

`components/egress/pkg/firewall` 实施地址与端口规则，DNS 代理为获准域名维护动态地址许可。

**DNSProxy 的必要性。** 静态地址与端口控制不依赖 DNS。OpenSandbox 的域名动态授权依赖受控解析，Fast Sandbox 当前启动过程会[初始化共享 DNS 代理](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/fastsandbox/run.go#L80-L111)。AgentNetFence 使用[槽位网关 DNS](../../internal/proxy/dns.go#L22-L84)，让标准客户端正常解析，只将允许的精确名称交给可信上游。即使后续连接被拒绝，向任意上游转发任意查询也可能暴露查询内容，形成额外的数据外发通道。[RFC 9076 §4.2](https://www.rfc-editor.org/rfc/rfc9076.html#section-4.2) 说明了查询名的可见性。仅放行网关的 53 端口也需配合查询策略和独立的业务流量控制。

### 防火墙能识别什么

- **支持精确 TCP 端口。** 可限定某一 IP、CIDR 的 TCP 6379，也可跨目标限制端口。域名规则不能直接携带 `ports`。[策略校验](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/policy/policy.go#L178-L217)
- **DNS 查询会产生有期限的地址许可。** 在 Fast Sandbox 的动态许可路径中， 被拒查询返回 NXDOMAIN。允许查询解析成功后，先安装该沙箱的动态地址许可，再返回 DNS 应答。安装失败时返回 SERVFAIL。动态许可有时限，活动 TCP 可续租，UDP/QUIC 不参与同样的续租。[DNS 应答](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/dnsproxy/proxy.go#L311-L370) · [地址写入](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L806-L846) · [续租](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/refresh.go#L303-L321)
- **共享地址限制了域名隔离能力。** 动态集合按 IP 匹配，自身不携带域名、协议或端口。其他拒绝规则仍能缩小范围。若获准站点与另一个站点共用 IP，仅凭这份地址许可无法区分它们。多个获准域名共享地址时，撤掉其中一个，另一份有效租约仍会保留该地址。[放行规则](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L1378-L1422) · [共享地址租约](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/refresh.go#L85-L122)

例如只希望访问 `api.example.com`，且该域名未绑定凭据。即使设置了默认拒绝，域名查询产生的 IP 许可仍可能覆盖共享地址上的其他服务。最终能否访问还取决于其他规则和目标服务。对需要逐请求确认站名的业务，应避免把 DNS 结果写成通用地址许可。

### 域名允许与 IP 拒绝同时命中

假定 `abc.test` 的唯一 A 记录是 `1.1.1.1`，策略允许该域名、无端口限制地拒绝该地址。只讨论策略已生效后的普通新建业务连接，排除基础设施例外、链式代理与已建立流。

| 执行点 | 结果 | 依据 |
|---|---|---|
| OpenSandbox DNS | 查询按名称允许。上游返回该 IP，动态许可安装成功时可正常答复 | [查询判断](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/dnsproxy/proxy.go#L311-L323) · [地址租约](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L813-L847) |
| 普通容器 `dns` | 这一模式只检查查询，不保障按 IP 拒绝业务连接 | [模式分派](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/sidecar/run.go#L92-L108) |
| 普通容器 `dns+nft` | 到该地址的常规新连接被拒绝。显式拒绝先于动态地址放行 | [新流规则](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/nftables/manager.go#L806-L839) |
| Fast Sandbox | FORWARD 会丢弃命中拒绝集合的包，即使已打允许标记。被转到本机代理的流量在 INPUT 按原始目的地址先拒绝、后检查动态许可 | [两条路径的判定](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L1360-L1422) |
| AgentNetFence | 若该地址属于平台禁区，原始目标检查就拒绝。宿主解析的候选里只要出现禁区地址，整组选择失败。若仅缺少四层授权，符合域名规则的站点仍可独立授权 | [原始目标](../../internal/policy/policy.go#L136-L159) · [全部候选](../../internal/policy/policy.go#L217-L242) |

在这个单域名、单地址的例子里，调换两条规则的顺序不改变上述结论。带端口的拒绝只覆盖匹配的 TCP 目标端口。OpenSandbox 面对多个解析地址会按实际目的地址检查，其他地址可能仍可达。反过来，拒绝某个域名的 DNS 查询也无法单独禁止对已获四层许可的 IP 建连。

## 入站请求如何找到目标沙箱

`components/ingress` 处理外部请求。以访问沙箱 A 的 8080 端口为例，Ingress 根据租户命名空间、沙箱 ID、端口查找当前后端。FastPath 提供路由查询，业务流量由入口直接或经中心代理送往当前 Fastlet 代理，再到 A 内的 8080 服务。这里的命名空间指租户范围，与槽位 Linux 网络命名空间用途不同。[官方入站路径](https://open-sandbox.ai/architecture/fast-sandbox/networking) · [后端解析](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/ingress/pkg/sandbox/fastsandbox_provider.go#L269-L286)

共享入口支持 HTTP 和 WebSocket，按需解析当前 Fastlet，可适应暂停、恢复和迁移。Fast Sandbox 的 Header/URI 路由签名限制命名空间、沙箱和端口，客户端不能指定 `expires`。FastPath 返回的后端路由信息另有有效期。单命名空间通配域名模式可不带路由签名，需前置用户鉴权和网络隔离。网关拒绝经普通 Fast Sandbox 路由访问 egress 管理端口 18080。

外部 TLS 终止和用户鉴权需要单独部署。已建立 WebSocket 的撤权需按运行验证，不能用下一次握手失败代替旧流断开。普通容器的可选 h2c gRPC 支持不能推及 Fastlet 路径。[入口架构](https://open-sandbox.ai/architecture/network/ingress) · [路由签发](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/server/opensandbox_server/services/fast_sandbox/endpoint.py#L55-L109) · [端口约束](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/ingress/pkg/sandbox/fastsandbox_provider.go#L269-L279) · [后端路由](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/ingress/pkg/sandbox/fastsandbox_provider.go#L425-L485) · [WebSocket 转发](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/ingress/pkg/proxy/websocket.go#L332-L349)

## MITM 会执行哪些策略

在启用透明代理的 Fast Sandbox 上，防火墙判断目的地址和端口是否可达。透明代理再判断哪些 TLS 连接需要解密，以及哪些请求可以使用凭据。解密分支还会检查请求的站名一致性。要评估“只允许访问指定站点”，还需考虑透传连接和未命中凭据绑定的请求。

[`components/egress/mitmproxy/config.yaml`](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmproxy/config.yaml#L13-L42)只定义静态默认配置，包括透明模式、推迟连接上游和大响应流式传输。实际监听地址和协议由 [`components/egress/pkg/mitm` 中的 Go 启动器](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/mitm/mitmproxy/launch.go#L372-L409)与[运行配置](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/fastsandbox/mitm.go#L15-L42)决定。常规 sidecar 可在本地回环接收重定向，Fast Sandbox 在 Pod 网络中部署共享监听器。`mitmscripts` 负责解密和请求级决策。

| 策略 | 能力 | 代价和限制 |
|---|---|---|
| Fast Sandbox 默认选择 `credential-bound` | 在先通过网络策略的流量中，只对命中凭据绑定的 TLS 主机申请解密。未知身份拒绝，已知身份下无 SNI、ECH 隐藏站名或未绑定主机可透传 | 减少解密和客户端信任适配。透传的请求没有逐次主机核验。已绑定的解密路径仅支持 HTTP/1.1，不适合只支持 HTTP/2 的 gRPC 服务 |
| `all` 且启用透明代理 | 对代理接管端口上的获准 HTTPS 扩大解密范围，可增加审计和自定义请求检查 | 增加 TLS 握手、内存和 CA 运维成本，需核对证书固定、独立信任库与例外。启用解密本身不建立精确域名白名单 |
| Vault 绑定 | 按主机、方法、路径等决定是否注入凭据。实时版本的解密 HTTP/1 请求在绑定选择前核对 Host、连接 SNI 和准入记录中的 SNI | 未命中凭据范围的请求可按普通流量继续。目标服务或网关仍需校验业务权限。凭据注入不授予额外出站权限 |

依据见 [Fast Sandbox 模式与限制](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/fastsandbox/interception.go#L98-L178)、[TLS 选择](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/tls_decision.py#L123-L154)、[逐请求核验](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L2639-L2671)和[绑定选择](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L2748-L2776)。[官方凭据指南](https://open-sandbox.ai/guides/credential-vault)将 Fast Sandbox 这项能力标为实验性。默认选择有前提，包括 `dns+nft`、开启透明代理、标准端口、池 CA 和上游证书验证。该模式与链式上游代理不能同时启用。

**响应清理的范围。** 已解密且实际注入凭据的请求会携带本次脱敏清单。静态绑定按值替换响应头里的已知秘密，包含部分编码形式。动态 exchange 还会删除与注入字段同名的响应头。`Cookie` 与 `Set-Cookie` 是两个字段。新签发的会话 Cookie 通常原样返回，若值恰好回显注入秘密，匹配片段会被替换为 `[REDACTED]`。正文不执行通用脱敏，TLS 透传时也无法检查 HTTP 响应。若要求 guest 拿不到派生会话，需在可信网关托管会话，或为相关接口单独制定响应规则，验证登录、重定向和流式业务。[响应钩子](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L3303-L3325) · [响应头处理](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L3353-L3387) · [动态凭据规则](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/credentialvault/resolver_redaction.go#L19-L43) · [官方 Vault 指南](https://open-sandbox.ai/guides/credential-vault)

**证书与凭据的存储位置。** Fastlet 预置[池 CA 与私钥](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/mitm/mitmproxy/cacert_seed.go#L60-L98)，guest 仅需信任公有证书。池内共享便于恢复，也扩大了私钥轮换与故障影响范围。CA 加载失败时策略管理仍可服务，[应检查 MITM 自身的健康状态](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/fastsandbox/run.go#L152-L177)。[示例池的 Vault 卷](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/manifests/pool/firecracker-egress-pool.yaml#L152-L166)使用 `emptyDir: {}`，未指定内存介质。不能将凭据留在 guest 外直接解读为不落节点磁盘。部署时需核查卷、检查点、恢复数据和清理过程。

## 撤权、故障和业务连续性

| 变化 | 评估版本的行为与边界 |
|---|---|
| Fast Sandbox 修改单个网络策略 | 重新计算未过期且仍获授权的地址许可。普通 FORWARD 和代理 INPUT 会先接受 ESTABLISHED/RELATED，旧流可能继续。没有证据支持立即逐目标断流。[单策略更新](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L601-L610) · [存量流处理](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L1060-L1081) |
| 经典容器 sidecar 主动撤权 | `dns+nft` 的部分组合支持显式 `dropEstablished=true`，默认关闭。通过 DROP 阻止匹配存量流继续通信，客户端可能等待超时。DNS-only、实验性 revision 及透明代理叠加链式上游不支持。不能将此接口视为 Fast Sandbox 的保证。[接口说明](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/specs/egress-api.yaml#L83-L102) · [能力检查](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/sidecar/policy_server.go#L988-L1007) |
| 首次添加、移除或轮换凭据 | 首次绑定前的旧透传连接仍然透传，需重连。解绑后限制受影响的解密连接继续接收新请求。已接纳请求默认有 30 秒排空时间，长流要处理重连。策略或 Vault 更新返回代理未确认的 503 时可能已经持久化，应先回读版本。[凭据生命周期](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/docs/guides/credential-vault.md#L247-L262) |
| 多沙箱更新与平台规则变化 | 支持合并内核事务，失败后按沙箱分别重试。平台规则热重载会重建整表并清除共享进程内所有沙箱的 DNS 租约。已建立流仍可继续，同 Pod 其他沙箱的新连接可能要等再次解析。[批处理](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L672-L745) · [平台热重载](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L968-L981) |

**工程判断。** 共享 DNS、代理和内核映射能摊薄每台 VM 的固定开销。每次 DNS 学习、规则变动和 TLS 截获仍有成本。建议按单 Pod 的活跃 VM 数、并发解密连接、DNS 许可数量、策略更新尾延迟和代理重启恢复时间做容量评估。出现策略与代理状态不一致时，先隔离受影响运行，再恢复经过确认的完整策略，不允许改为直连。

## 与 E2B、AgentNetFence 的取舍

| 需求 | OpenSandbox Fast Sandbox | E2B 普通公开路径 | AgentNetFence 当前路径 |
|---|---|---|---|
| guest 外强制执行 | Fastlet Pod 共享出口，按槽位 IP 分派 | 宿主槽位和 TCP 代理 | 独立槽位和透明监听器，绑定运行 |
| 未提供业务白名单 | 创建漏传策略则默认允许，另受平台规则限制 | 公网默认允许 | 有效运行空白名单拒绝 |
| 地址加 TCP 端口 | 支持 | 公共接口未提供通用组合 | 支持 |
| 普通域名授权 | DNS 结果临时授权 IP，按需叠加 MITM | HTTP Host 或 TLS SNI，域名命中后重新解析拨号 | 四层未命中时按精确名或子域通配符逐请求核验，HTTPS 终止 TLS，并校验上游 |
| 撤权 | 普通网络旧流与解密连接分开处理 | 未查到旧 TCP 即时撤销保证 | 同一运行仅调整访问权限时[逐条复核旧连接](../architecture.md#更新与故障范围)，保留仍获准的连接 |
| 值得借鉴或保留 | 策略分批、版本确认、Vault、共享资源限额 | 宿主重解析、透传兼容性 | 独立四层和域名许可，拒绝不降级 |

对照依据见 [E2B 公开路径](e2b.md)、[AgentNetFence 策略语义](../features/policy.md)及[绑定变更处理](../../internal/node/node.go)。四层授权允许任意 TCP 字节，AgentNetFence 的逐请求检查只适用于进入域名代理的流量。

### 可借鉴的设计

下表列出可独立验证的改进方向。当前实现与计划的区别见[路线图](../development/roadmap.md)。

| 机制 | 对 AgentNetFence 的建议和验收重点 |
|---|---|
| [按授权登记连接](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/tls_registry.py#L232-L277) | 按运行、授权类型、实际地址和端口、精确主机登记。撤权先停止接受该目标的新请求，再关闭相关旧流，分别验证同 IP 的其他站点和其他 VM 是否受影响 |
| [先阻断再激活](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/internal/fastsandbox/actions.go#L488-L548)与[分批失败隔离](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/firewall/fastsandboxnft/fastsandboxnft.go#L460-L468) | 分别确认入口、策略与代理版本。复用槽位前确认旧运行已失效。局部故障只隔离能确定范围的运行，全局禁区更新失败时不得沿用旧权限 |
| [DNS 上游健康探测](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/dnsproxy/upstream.go#L61-L124) | 区分拒绝、无记录、超时和候选地址不合规。仅在解析服务故障时切换到同一信任域的其他上游 |
| [TLS 独立配额](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/tls_registry.py#L294-L335)与[拒绝采样](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/observability/droptelemetry/rules.go#L48-L77) | 在[连接数限制](../../CLI.md#linux-接入边界)之外分别限制每次运行和全局的 TLS 解密占用。按有限的原因类型计数并限制日志速率 |
| [凭据版本与轮换](https://open-sandbox.ai/guides/credential-vault) | 若需要托管凭据，绑定到运行、目标、版本及有效期。分别定义新发 Cookie、响应正文和旧会话的处理要求 |
| [独立入站网关](https://open-sandbox.ai/architecture/fast-sandbox/networking) | 发布沙箱应用端口时先鉴权，再按租户、运行和端口解析后端。验证迁移后的当前后端和原有 WebSocket 的撤权 |

**建议验收顺序**　在授权的隔离环境中，先验证同模板 VM 的来源绑定、快照恢复和槽位复用。再检查共享地址上的域名隔离、目标端口限制及代理故障时的默认拒绝。最后区分已撤权目标、同一 VM 仍获准目标和相邻 VM 的存量连接，分别观察转发决策与目标回执。AgentNetFence 已覆盖的范围见[集成测试](../development/testing.md)。
