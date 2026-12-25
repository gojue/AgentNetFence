# AgentNetFence · AI Agent 沙箱出站网络管控

[English](README.md) · **汉字**

AgentNetFence（命令行 `anf`）在可信 Linux 宿主上为每次 MicroVM 运行执行独立的网络策略。即使 guest 拥有 root 权限，应用也无需配置专用代理。首个接入对象是 Firecracker，无需修改 VMM。

[同类方案对比](#同类沙箱防火墙对比) · [E2B 架构图](#e2b-调度与网络管控) · [服务与搭建](#从证书到策略执行) · [快速验证](#快速验证) · [架构与接管位置](#架构与接管位置) · [策略来源](#策略来源) · [PR 测试](#pr-与测试) · [文档导航](#文档导航) · [研发入口](#研发入口) · [许可证](#许可证)

![使用相同 IP 的沙箱 A 和 B 分别访问数据库、文档和 fetch，平台禁区对两者均拒绝](images/agentnetfence-product.png)

上图来自[三台沙箱示例](examples/slots.json)。A 可以访问指定数据库端口和文档站，B 只允许代理访问示例站点 `fetch.example.test`，C 的空业务白名单默认拒绝。图中展示网络许可，应用仍需完成鉴权。[产品图 SVG](images/agentnetfence-product.svg)

## 同类沙箱防火墙对比

**撤掉一个数据库端口的权限，其他连接还能继续用吗？** 在 [Linux 撤权实验](docs/testing.md#linux-接管与撤权验证记录)中，AgentNetFence 只关闭沙箱 A 的 8 条失权连接。A 的另外 6 条和沙箱 B 的 12 条连接均可继续传输，无需重连。

✅ 支持　❌ 已确认不满足该场景　⚠️ 有条件或尚未核实

| 能力 | **[AgentNetFence](docs/policy.md)** | [E2B](https://docs.e2b.dev/network/internet-access) | [OpenSandbox](https://open-sandbox.ai/architecture/fast-sandbox/networking) | [CubeSandbox](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md) |
|:---|:---:|:---:|:---:|:---:|
| **TCP 连接终止（撤权时）** | ✅ [含空闲连接](docs/architecture.md#更新与故障范围) | ⚠️ [未核实](docs/comparisons/e2b.md#更新策略时哪些连接仍可能存活) | ⚠️ [旧连接可能保留](docs/comparisons/opensandbox.md#撤权故障和业务连续性) | ❌ [下次发包才复核](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md#what-happens-to-connections-that-are-already-open) |
| **重新授权（跨宿主恢复）** | ✅ [暂停期间撤权，4 次均通过](docs/testing.md#v2-双宿主生命周期验收) | ⚠️ [仅核实暂停前更新](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L361-L424) | ⚠️ [沿用快照策略](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/snapshot.sh#L311-L321) | ⚠️ [仅核实更新后克隆](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L344-L366) |
| **HTTPS 主机名校验（逐请求）** | ✅ [支持共享 IP 和 HTTP/2](docs/http2.md) | ⚠️ [普通白名单仅查 SNI](https://docs.e2b.dev/network/internet-access#domain-based-filtering) | ⚠️ [默认仅解密绑定凭据的站点](https://open-sandbox.ai/architecture/fast-sandbox/networking) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| API 访问控制 | ✅ [方法和路径（含前缀）](docs/policy.md#按方法和路径限制-api) | ⚠️ [已核实按主机改写](https://docs.e2b.dev/network/internet-access#per-host-request-transforms) | ⚠️ [Vault 限制凭据范围](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L2748-L2761) | ✅ [方法和路径规则](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| 凭据注入 | ✅ [Bearer 和 API Key](docs/managed-requests.md#凭据注入) | ✅ [Secret.fill](https://docs.e2b.dev/secrets) | ✅ [Vault](https://open-sandbox.ai/guides/credential-vault) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md#credential-injection) |
| **响应正文过滤（密钥回显）** | ✅ [文本、JSON 和 SSE](docs/managed-requests.md#sse-流式响应) | ❌ [上游可能回传](https://docs.e2b.dev/secrets) | ⚠️ [仅核实响应头脱敏](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L3303-L3387) | ❌ [测试中可见回显](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_l7_egress.py#L169-L194) |

OpenSandbox 以 Fast Sandbox 为准。第三方能力依据 2026-12-25 核对的公开文档、源码和测试用例，未运行第三方实例。

[API 示例](examples/api.json)中，沙箱 A 只能读取商品，沙箱 B 只能提交订单。B 无需持有密钥。代理验证上游 HTTPS 证书后，才将 API 密钥注入请求头。JSON 和文本响应最多 1 MiB，若包含本次密钥，代理会拦截整段响应。

**大模型可以边生成、边返回。** 按 [SSE 示例](examples/sse.json)将受管服务设为 `"response": "sse-v1"`，客户端请求带上 `"stream": true`。代理立即转发已确认安全的事件，无需等待模型生成完毕。即使密钥分散在多次网络读取或多个 `delta.content` 中，代理也会暂存可疑片段，确认回显后丢弃并中断该流。[检查范围与限制](docs/managed-requests.md#sse-流式响应)

逐请求检查 HTTPS 需要客户端信任代理 CA。启用 API 规则时禁止同时透传 TCP 80 或 443。

## 核心能力

| 能力 | 使用效果 |
|---|---|
| 按运行隔离 | 同一宿主管理多个槽位，复用 IP、MAC 或镜像不共享权限。远程模式和本地自动接管均以进程启动身份和 pidfd 约束每个运行 |
| 限定可达范围 | 平台禁区优先。TCP 精确到 IPv4 或 CIDR 加目标端口，HTTP 与 HTTPS 支持[精确域名和通配符](docs/policy.md#域名规则和-dns)。`*.example.com` 覆盖各级子域，主域需单独授权 |
| 模板与预览 | 租户和模板共同限定申请范围。[`anf preview`](docs/policy.md#模板与权限预览)列出实际获准范围、禁区、来源以及共享 IP 等风险 |
| 故障隔离 | 单个运行的监听接收故障可独立退避和隔离。按运行、租户和节点[限制并发、缓冲和带宽](CLI.md#资源保护) |
| 受控 DNS | 网关提供专用查询服务，支持[公网和内网分区](docs/resolvers.md)。域名解析不自动生成 IP 权限，域名代理在宿主重新解析并核对全部候选地址 |
| 策略更新 | 支持本地快照、单运行变更和双向 TLS 全量拉取。同一运行换版时按原授权方式逐连接复核，保留仍获准的连接，关闭失权或无法判定的连接 |
| 可验证 | CLI 可[比较两个版本、试运行及分批生成快照](docs/rollout.md)，JSON 事件可关联运行、连接、请求和响应来源。PR 逐项核对代理判定和目标回执 |

**适用边界**　当前为联调版本，已实现多运行时共用的进程映射接口。云端存储、重新调度和镜像信任分发由部署平台负责，[双宿主实机实验](docs/testing.md#v2-双宿主生命周期验收)已覆盖 Firecracker 内存快照与数据盘冷启动。实际云平台跨机恢复仍需联调。其他 VMM 需要验证独占虚拟网卡、调度归属与回收流程。历史实机证据限 Firecracker，尚无通用兼容性或生产规模结论。

## E2B 调度与网络管控

**E2B 决定沙箱在哪台宿主运行，`anf-policy` 根据审批和归属确定可访问的目标，`anf` 在宿主上执行。** 每台宿主用独立证书主动拉取本机策略。沙箱的业务流量只经过宿主数据面，无需绕行调度器或控制器。

[![E2B 通过 Worker 登记运行，anf 向 anf-policy 拉取本机策略并回报状态，跨宿主恢复时重新授权](images/agentnetfence-v2-architecture.png)](images/agentnetfence-v2-architecture.svg)

[架构图 SVG](images/agentnetfence-v2-architecture.svg) · [三方职责与交付条件](docs/architecture.md#e2b-调度与网络管控) · [v2 调度接入](docs/deployment.md) · [生命周期时序图及接口](docs/api/README.md) · [双宿主部署拓扑](e2e/lab/cluster/README.md#双宿主部署拓扑) · [换主与越权拉取验收](e2e/lab/cluster/README.md#v2-验收判据)

## 从证书到策略执行

远程部署由三项服务协作。**默认设计支持同一信任域内的镜像跨宿主恢复**。镜像预置专用一级根 CA 公共证书，每台宿主用独立的二级 CA 和私钥签发短期站点证书。换主时无需搬运宿主密钥，网络授权必须按新运行重新取得。

| 搭建顺序 | 部署位置 | 交付结果 |
|---|---|---|
| 1 · [MITM 证书管理](docs/issuer.md) | 外部 PKI、镜像构建器及宿主 | 管理专用根，审批各节点证书，为受管客户端选择统一根信任或单宿主信任 |
| 2 · [网络策略控制面](docs/policy-server.md) | 管理网络中的 `anf-policy` | 验证节点管理证书，按调度归属返回全量快照，记录已发放的最长租期 |
| 3 · [宿主数据面](docs/data-plane.md) | 每台 Linux 宿主的 `anf` | 关联 VMM、运行与 TAP，执行 DNS、TCP、HTTP 和 HTTPS 策略，处理撤权和审计 |

统一根是推荐的默认部署方式。要求只信任当前宿主时，可选择独立中间 CA 信任，换主须更新受管客户端。两种模式均由平台准备信任库，`anf` 不修改 guest 镜像。[存量镜像升级](docs/issuer.md#存量镜像如何升级)需显式核对信任锚。控制面 mTLS 另用一套身份。只用本地快照可省去远程控制面，纯四层中继不需要 MITM CA。

[三项服务如何协作](docs/architecture.md#三项核心服务) · [云端快照恢复流程](docs/architecture.md#从云端恢复到另一台宿主) · [两种信任模式的验收](docs/requirements.md#证书与跨宿主恢复验收)

## 快速验证

在项目根目录使用 Go 1.26 或以上版本。以下命令只演算示例配置，不接管本机网络。

```sh
go build -mod=readonly -o ./anf ./cmd/anf
./anf --help
./anf decide --help
./anf check --config examples/slots.json
./anf preview --config examples/templates.json --hints examples/hints.json
./anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.10:6379
./anf decide --config examples/slots.json --vm vm-b --dst 10.60.1.10:6379
```

预览示例中，A 申请了一个共享地址所在的网段，输出会标出 `shared_ip` 和被禁区排除的 `10.60.2.3/32`。B 未申请任何权限。后两条命令使用独立的三槽位示例，预期 A 返回 `allow_tcp`，B 返回 `deny`。完整配置见[命令行指南](CLI.md)。想知道域名允许、解析出的 IP 被拒绝时如何判定，可按[冲突示例](docs/policy.md#冲突示例)逐步复现。

## 架构与接管位置

![VMM 进程身份与策略按 VM 和 Run 对应，TAP 校验入口，TPROXY 拦截 TCP，AgentNetFence 按原目标和站名执行授权](images/agentnetfence-architecture.png)

1. **TAP 入口**　每次运行使用独占网络命名空间。nftables 在 netdev ingress 校验来源和协议，普通 FORWARD 默认丢弃。
2. **透明接管**　PREROUTING 中的 TPROXY 与策略路由把 TCP 送到本槽监听，保留原始目的。UDP 只给网关 DNS 开专用例外。本地文件模式默认由编排器安装并回读规则与路由。动态模式要求 `--takeover`，本地模式也可显式启用。接管后，AgentNetFence 可在独占的全新槽位完成安装和漂移检查。
3. **授权与拨号**　先查平台禁区，再查地址与 TCP 端口。四层命中允许任意字节，也会覆盖该 IP 和端口上的其他站点。仅未命中的 HTTP 80、HTTPS 443 才核验请求的具体站名。检查失败即停止。

[架构与故障范围](docs/architecture.md) · [架构图 SVG](images/agentnetfence-architecture.svg) · [Linux 接入说明](CLI.md#linux-接入边界)

## 策略来源

| 命令 | 用途 |
|---|---|
| `anf serve --config FILE` | 沿用本地快照。编排器负责运行归属，SIGHUP 重载更高版本 |
| `anf update --config FILE --delta CHANGE` | 在本地核对基准版本、节点和运行后原子写入新快照。发布后另行重载并核验 |
| `anf status --state FILE` | 回读最近一次持久化的版本、阶段、运行和隔离状态。采样无法单独证明服务存活 |
| `anf-policy init --config FILE` | 首次建立[控制器账本](docs/policy-server.md)，已有状态拒绝覆盖 |
| `anf-policy check --config FILE` | 只读核验配置、审批目录和账本 |
| `anf-policy serve --config FILE` | 使用管理 mTLS 接收调度操作，按节点归属签发短租约 |
| `anf fetch --remote FILE` | 拉取本节点的完整快照并输出校验摘要，不接管流量 |
| `anf serve --remote FILE --state STATE --takeover` | 监听本机 Worker 的登记、隔离与解绑，按运行安装远端授权并回报状态 |

本地文件自动接管需要 `--takeover --inventory INVENTORY` 和[运行清单](examples/inventory.json)。远程模式启动时没有固定运行清单，Worker 经私有 Unix socket 登记每次运行。两者都要求 VMM 已持有独占 TAP，业务仍隔离。

本地快照的状态文件默认在配置路径后加 `.state`。远程模式必须显式指定持久状态文件。两类状态独立保存，统一用 `anf status --state FILE` 核查。迁移或复用槽位前，先确认旧运行失权，保留版本水位与退役记录。[进程绑定](docs/runtime.md) · [故障与恢复](docs/remote-policy.md#版本续租与故障)

## PR 与测试

每个新特性都需要自动化用例。PR 的每次新提交都要通过 [AgentNetFence E2E](.github/workflows/e2e.yml)。先按[集成测试指南](docs/testing.md#本地执行)准备三个 Go 模块的依赖，再从仓库根目录运行。

```sh
python3 e2e/run.py
```

测试包含命令行演算、信号重载、模拟入口回读与漂移、回环双向 TLS、监听故障、满载撤权、模板预览和 53 个代理场景。Linux 上还会验证 pidfd 生命周期。KVM、TAP 和真实业务流量需要在隔离宿主单独验证。

## 文档导航

| 想了解的问题 | 阅读入口 |
|---|---|
| 如何搭建三项服务 | [证书与信任](docs/issuer.md) · [策略控制面](docs/policy-server.md) · [宿主数据面](docs/data-plane.md) |
| 宿主从哪里接管流量，能否适配其他 MicroVM | [宿主网络架构](docs/architecture.md) · [运行身份与接入](docs/runtime.md) |
| 哪些连接会被允许，DNS、TCP 与域名规则如何配合 | [策略判定与离线示例](docs/policy.md) · [命令与配置](CLI.md) |
| 如何提供远程策略，何时撤权或断流 | [全量策略服务端](docs/policy-server.md) · [节点拉取与租期](docs/remote-policy.md) · [运行生命周期](docs/lifecycle.md) |
| 如何复用模板、预估变化和分批发布 | [共享目录](docs/shared-catalog.md) · [发布前差异和试运行](docs/rollout.md) |
| 如何使用站点代理、业务身份和出口 | [节点签发授权](docs/issuer.md) · [HTTP/2 与 gRPC](docs/http2.md) · [托管请求](docs/managed-requests.md) · [出口约束](docs/exits.md) |
| 如何显式发布入站服务 | [独立入站入口](docs/inbound.md) |
| 如何核对目标回执、入口漂移与丢弃 | [关联审计](docs/audit.md) · [内核核验与计数](docs/ingress-audit.md) |
| 哪些功能已经实现，哪些仍在计划中 | [32 项需求与 17 组验收场景](docs/requirements.md) · [实现进度与路线图](docs/roadmap.md) |
| 如何复现实验和提交改动 | [测试导航](e2e/README.md) · [集成测试](docs/testing.md) · [协作规则](AGENTS.md) · [PR 模板](.github/pull_request_template.md) |
| 不同方案如何处理出站授权 | [E2B](docs/comparisons/e2b.md) · [OpenSandbox](docs/comparisons/opensandbox.md) |
| 与其他沙箱的网络测试相比还缺什么 | [CubeSandbox、OpenSandbox、E2B 用例对照](docs/comparisons/network-e2e.md) · [逐项 CSV](docs/comparisons/network-e2e.csv) |

## 研发入口

| 要做的事 | 从哪里开始 |
|---|---|
| 了解需求与实现 | [需求与场景](docs/requirements.md) · [实现进度](docs/roadmap.md) · [验证方法与记录](docs/testing.md) |
| 查看测试用例 | [双沙箱用例生成脚本](e2e/lab/policy-matrix/plan.py) · [实机验证步骤](e2e/lab/policy-matrix/README.md) |
| 核对宿主策略 | [生成两台沙箱的策略与域名映射](e2e/lab/policy-matrix/plan.py) · [各槽位独立加载的 nftables 入口规则](e2e/lab/policy-matrix/policy/ingress.nft) |
| 维护实验环境 | [双沙箱](e2e/lab/README.md) · [SSH over vsock](e2e/lab/interactive/README.md) · [双宿主验收](e2e/lab/cluster/README.md) |

## 许可证

Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.

AgentNetFence 采用 [Apache License 2.0](LICENSE)（`Apache-2.0`）。第三方组件沿用各自的许可证，相关声明见 [datagrams](e2e/lab/datagrams/THIRD_PARTY_NOTICES.md) 和 [protocols](e2e/lab/policy-matrix/protocols/THIRD_PARTY_NOTICES.md)。
